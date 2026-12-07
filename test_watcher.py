"""Offline tests: python3 test_watcher.py"""
import os
import tempfile
import time
import unittest

import watcher as W


class FakeNotify:
    def __init__(self):
        self.sent = []

    def send(self, title, message, priority="default", tags=None, click=None):
        self.sent.append((title, priority))


def word(n):
    return format(n, "064x")


def addr_word(a):
    return "0" * 24 + a[2:]


def encode_addr_array(addrs):
    return "0x" + word(32) + word(len(addrs)) + "".join(addr_word(a) for a in addrs)


def encode_string(s):
    b = s.encode().hex()
    return "0x" + word(32) + word(len(s)) + b.ljust(64, "0")


class TestCrypto(unittest.TestCase):
    def test_keccak(self):
        self.assertEqual(W.keccak256(b"").hex(),
                         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(W.selector("transfer(address,uint256)"), "0xa9059cbb")
        self.assertEqual("0x" + W.keccak256(b"Transfer(address,address,uint256)").hex(), W.TRANSFER_TOPIC)

    def test_create_address(self):
        s = "0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0"
        self.assertEqual(W.create_address(s, 0), "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d")
        self.assertEqual(W.create_address(s, 1), "0x343c43a37d37dff08ae8c4a11544c718abb4fcf8")

    def test_decoders(self):
        a = ["0x" + "11" * 20, "0x" + "22" * 20]
        self.assertEqual(W.decode_address_array(encode_addr_array(a)), a)
        self.assertEqual(W.decode_address_array(encode_addr_array([])), [])
        self.assertIsNone(W.decode_address_array("0x" + word(5)))
        self.assertEqual(W.decode_string(encode_string("CASHCAT")), "CASHCAT")


class FakeGitHub(W.GitHubWatcher):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.prs, self.files, self.commits, self.commit_detail = [], {}, [], {}

    def api(self, path, etag_key=None):
        if "/pulls?" in path:
            return self.prs
        if "/files" in path:
            n = int(path.split("/pulls/")[1].split("/")[0])
            return self.files.get(n, []) if "page=1" in path else []
        if "/commits?" in path:
            return self.commits
        if "/commits/" in path:
            return self.commit_detail[path.rsplit("/", 1)[1]]


class TestGitHub(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mktemp()
        self.state = W.State(self.tmp)
        self.n = FakeNotify()
        self.g = FakeGitHub({"pr_title_keywords": ["robinhood"]}, self.state, self.n)

    def test_flow(self):
        g = self.g
        g.prs = [{"number": 1, "updated_at": "t1", "title": "old", "html_url": "u1"}]
        g.files = {1: [{"patch": "+  hoodeth:usdg\n"}]}
        g.poll()  # baseline: no alerts
        self.assertEqual(self.n.sent, [])
        # new PR adds cashcat
        g.prs.insert(0, {"number": 2, "updated_at": "t2", "title": "feat(statics): robinhood tokens",
                         "html_url": "u2"})
        g.files[2] = [{"patch": "@@\n-  hoodeth:usdg old\n+  hoodeth:usdg new\n+  hoodeth:CashCat,\n"}]
        g.poll()
        titles = [t for t, _ in self.n.sent]
        self.assertIn("BitGo added hoodeth:cashcat", titles)
        self.assertTrue(any(t.startswith("BitGo PR:") for t in titles))
        self.assertFalse(any("usdg" in t for t in titles))  # edit of existing line, not new
        # same PR updated again -> no duplicate alert
        g.prs[0]["updated_at"] = "t3"
        n_before = len(self.n.sent)
        g.poll()
        self.assertEqual(len(self.n.sent), n_before)
        # commit path, testnet token
        g.commits = [{"sha": "abc", "html_url": "c", "commit": {"message": "release"}}]
        g.commit_detail["abc"] = {"files": [{"patch": "+ thoodeth:pons\n"}]}
        g.poll()
        self.assertIn(("BitGo added thoodeth:pons (testnet)", "high"), self.n.sent)
        # state survives a restart
        self.state.save()
        s2 = W.State(self.tmp)
        self.assertIn("hoodeth:cashcat", s2.data["github"]["seen_tokens"])

    def test_rate_limited_first_run_keeps_baseline_pending(self):
        g = self.g
        g.prs = [{"number": 1, "updated_at": "t1", "title": "x", "html_url": "u1"}]
        g.files = {1: [{"patch": "+ hoodeth:old\n"}]}
        real_api = g.api

        def limited(path, etag_key=None):
            if "/files" in path:
                raise RuntimeError("GitHub rate limit")
            return real_api(path, etag_key)
        g.api = limited
        with self.assertRaises(RuntimeError):
            g.poll()
        self.assertFalse(g.st.get("initialized"))
        g.api = real_api
        g.poll()  # retry completes baseline silently
        self.assertTrue(g.st.get("initialized"))
        self.assertEqual(self.n.sent, [])


WALLET = "0x" + "aa" * 20
CONTRACT = "0x" + "cc" * 20
TOKEN = "0x" + "77" * 20
POOL = "0x" + "99" * 20
WETH = "0x" + "ee" * 20


class FakeRPC:
    def __init__(self):
        self.block = 100
        self.nonce = {WALLET: 0}
        self.balance = {WALLET: 0}
        self.code = {}
        self.whitelist = []
        self.logs = []

    def call(self, m, p):
        return self.batch([(m, p)])[0]

    def batch(self, calls):
        out = []
        for m, p in calls:
            if m == "eth_blockNumber":
                out.append(hex(self.block))
            elif m == "eth_getTransactionCount":
                out.append(hex(self.nonce.get(p[0], 0)))
            elif m == "eth_getBalance":
                out.append(hex(self.balance.get(p[0], 0)))
            elif m == "eth_getCode":
                out.append(self.code.get(p[0], "0x"))
            elif m == "eth_getLogs":
                f = p[0]
                lo, hi = int(f["fromBlock"], 16), int(f["toBlock"], 16)
                t = f["topics"]
                res = []
                for lg in self.logs:
                    if not lo <= lg["blockNumber"] <= hi:
                        continue
                    ok = all(want is None or lg["topics"][i] in want
                             for i, want in enumerate(t[1:], start=1))
                    if ok:
                        res.append(lg)
                out.append(res)
            elif m == "eth_call":
                to, data = p[0]["to"], p[0]["data"]
                if to == CONTRACT and data == W.selector("getAllApprovedTokens()"):
                    out.append(encode_addr_array(self.whitelist))
                elif to == POOL and data == W.selector("token0()"):
                    out.append("0x" + addr_word(TOKEN))
                elif to == POOL and data == W.selector("token1()"):
                    out.append("0x" + addr_word(WETH))
                elif data == W.selector("symbol()") and to in (TOKEN, WETH):
                    out.append(encode_string({TOKEN: "CASHCAT", WETH: "WETH"}[to]))
                else:
                    out.append(None)
            else:
                out.append(None)
        return out


class TestChain(unittest.TestCase):
    def test_flow(self):
        state = W.State(tempfile.mktemp())
        n = FakeNotify()
        rpc = FakeRPC()
        cfg = {"rpc_urls": ["x"], "explorer": "https://ex",
               "watch_wallets": [{"label": "WM", "address": WALLET}],
               "watch_contracts": [{"label": "WM trader", "address": CONTRACT}],
               "view_poll_seconds": 0,
               "transfer_rules": [{"name": "MM -> RH", "from": [WALLET],
                                   "to": ["0x" + "bb" * 20]}]}
        c = W.ChainWatcher("robinhood", cfg, state, n, rpc=rpc)
        c.poll()  # baseline
        self.assertEqual(n.sent, [])

        # wallet funded, sends first tx that deploys a contract
        rpc.balance[WALLET] = 10 ** 18
        rpc.nonce[WALLET] = 1
        deployed = W.create_address(WALLET, 0)
        rpc.code[deployed] = "0x6080"
        rpc.block = 105
        c.poll()
        titles = [t for t, _ in n.sent]
        self.assertTrue(any("funded for the first time" in t for t in titles))
        self.assertTrue(any("first transaction" in t for t in titles))
        self.assertTrue(any("deployed a contract" in t for t in titles))
        self.assertIn(deployed, c.contracts)

        # whitelist adds the cashcat/WETH pool
        rpc.whitelist = [POOL]
        n.sent.clear()
        c.poll()
        self.assertIn(("[robinhood] WM trader: getAllApprovedTokens added CASHCAT/WETH pool", "urgent"),
                      n.sent)

        # first token transfer + transfer rule
        rpc.logs.append({"address": TOKEN, "blockNumber": 110, "transactionHash": "0xtx", "logIndex": "0x0",
                         "topics": [W.TRANSFER_TOPIC, W.pad_topic(WALLET), W.pad_topic("0x" + "bb" * 20),
                                    ]})
        rpc.block = 120
        n.sent.clear()
        c.poll()
        titles = [t for t, _ in n.sent]
        self.assertIn("[robinhood] WM sent CASHCAT (first time)", titles)
        self.assertIn("[robinhood] MM -> RH: CASHCAT", titles)
        # no repeats
        n.sent.clear()
        rpc.block = 125
        c.poll()
        self.assertEqual(n.sent, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
