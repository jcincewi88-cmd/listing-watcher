#!/usr/bin/env python3
"""
Listing-signal watcher
======================

Watches for early signs that a token is about to be listed, the same way the
@3i cashcat write-up describes, and sends alerts to ntfy:

  1. BitGo GitHub   - new `hoodeth:<token>` (or any pattern you set) showing up
                      in BitGo/BitGoJS pull requests or commits.
  2. Wallet watch   - watched wallets (e.g. a Wintermute cluster) getting funded
                      or sending their first transaction, deploying contracts,
                      or touching a token for the first time.
  3. Contract watch - view functions like getAllApprovedTokens() on watched
                      contracts changing (e.g. a market maker whitelisting a
                      new token or pool).
  4. Transfer rules - token transfers from one set of wallets to another
                      (e.g. market maker -> exchange hot wallet).

Pure Python standard library, no installs needed. Python 3.9+.

Run:   python3 watcher.py                 (runs forever)
       python3 watcher.py --once          (one pass, then exit)
       python3 watcher.py --test-alert    (send a test ntfy alert)
"""

import argparse
import json
import os
import re
import sys
import time
import traceback
import urllib.error
import urllib.request

# --------------------------------------------------------------------------
# Keccak-256 (Ethereum's hash), pure Python so there's nothing to install
# --------------------------------------------------------------------------

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_M64 = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M64 if n else x


def _keccak_f(a):
    for rnd in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)]
             for x in range(5)]
        a[0][0] ^= _RC[rnd]
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data) + b"\x01"
    while len(msg) % rate:
        msg += b"\x00"
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


def selector(signature: str) -> str:
    return "0x" + keccak256(signature.encode()).hex()[:8]


TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def norm(addr: str) -> str:
    return addr.strip().lower()


def pad_topic(addr: str) -> str:
    return "0x" + "0" * 24 + norm(addr)[2:]


def topic_to_addr(topic: str) -> str:
    return "0x" + topic[-40:].lower()


def short(addr: str) -> str:
    return addr[:6] + "…" + addr[-4:]


def _rlp_bytes(b: bytes) -> bytes:
    if len(b) == 1 and b[0] < 0x80:
        return b
    return bytes([0x80 + len(b)]) + b


def create_address(sender: str, nonce: int) -> str:
    """Address of a contract deployed by `sender` with plain CREATE at `nonce`."""
    s = bytes.fromhex(norm(sender)[2:])
    n = b"" if nonce == 0 else nonce.to_bytes((nonce.bit_length() + 7) // 8, "big")
    payload = _rlp_bytes(s) + _rlp_bytes(n)
    rlp = bytes([0xC0 + len(payload)]) + payload
    return "0x" + keccak256(rlp)[-20:].hex()


def decode_address_array(data: str):
    """Decode an ABI-encoded address[] return value. Returns None if it isn't one."""
    h = data[2:] if data.startswith("0x") else data
    if len(h) < 128 or len(h) % 64:
        return None
    words = [h[i:i + 64] for i in range(0, len(h), 64)]
    try:
        off = int(words[0], 16)
        if off % 32 or off // 32 >= len(words):
            return None
        start = off // 32
        n = int(words[start], 16)
        if n > 10000 or start + 1 + n > len(words):
            return None
        out = []
        for w in words[start + 1:start + 1 + n]:
            if int(w[:24], 16) != 0:
                return None
            out.append("0x" + w[24:].lower())
        return out
    except ValueError:
        return None


def decode_string(data: str):
    h = data[2:] if data.startswith("0x") else data
    if not h:
        return None
    try:
        if len(h) >= 128:
            off = int(h[:64], 16)
            ln = int(h[off * 2:off * 2 + 64], 16)
            raw = bytes.fromhex(h[off * 2 + 64:off * 2 + 64 + ln * 2])
        else:  # bytes32-style symbol (old tokens)
            raw = bytes.fromhex(h[:64]).rstrip(b"\x00")
        s = raw.decode("utf-8", "replace").strip()
        return s or None
    except (ValueError, IndexError):
        return None


class HttpResult:
    def __init__(self, status, body, headers):
        self.status, self.body, self.headers = status, body, headers

    def json(self):
        return json.loads(self.body) if self.body else None


def http(url, data=None, headers=None, method=None, timeout=20) -> HttpResult:
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return HttpResult(r.status, r.read(), dict(r.headers))
    except urllib.error.HTTPError as e:
        body = e.read() if hasattr(e, "read") else b""
        return HttpResult(e.code, body, dict(e.headers or {}))


# --------------------------------------------------------------------------
# Notifications (ntfy)
# --------------------------------------------------------------------------


class Notifier:
    def __init__(self, cfg):
        n = cfg.get("ntfy", {})
        self.server = os.environ.get("NTFY_SERVER", n.get("server", "https://ntfy.sh")).rstrip("/")
        self.topic = os.environ.get("NTFY_TOPIC", n.get("topic", ""))
        self.token = os.environ.get("NTFY_TOKEN", n.get("token", ""))
        self.dry = os.environ.get("DRY_RUN") == "1" or not self.topic
        self.sent = []  # for tests

    def send(self, title, message, priority="default", tags=None, click=None):
        self.sent.append({"title": title, "message": message, "priority": priority})
        log(f"ALERT [{priority}] {title} | {message}")
        if self.dry:
            return
        url = self.topic if self.topic.startswith("http") else f"{self.server}/{self.topic}"
        headers = {
            # HTTP headers must be latin-1; ntfy accepts RFC 2047 for anything else
            "Title": "=?UTF-8?B?" + __import__("base64").b64encode(title.encode()).decode() + "?=",
            "Priority": priority,
        }
        if tags:
            headers["Tags"] = ",".join(tags)
        if click:
            headers["Click"] = click
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        for attempt in range(3):
            r = http(url, data=message.encode(), headers=headers, method="POST")
            if r.status < 300:
                return
            log(f"ntfy send failed ({r.status}), retrying")
            time.sleep(2 * (attempt + 1))


# --------------------------------------------------------------------------
# State (what we've already seen), saved to state.json
# --------------------------------------------------------------------------


class State:
    def __init__(self, path):
        self.path = path
        self.data = {}
        self.dirty = False
        if os.path.exists(path):
            with open(path) as f:
                self.data = json.load(f)

    def section(self, name):
        return self.data.setdefault(name, {})

    def touch(self):
        self.dirty = True

    def save(self):
        if not self.dirty:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path)
        self.dirty = False


# --------------------------------------------------------------------------
# 1. GitHub watcher (BitGo/BitGoJS by default)
# --------------------------------------------------------------------------


class GitHubWatcher:
    name = "github"

    def __init__(self, cfg, state, notify):
        self.cfg = cfg
        self.repos = cfg.get("repos", ["BitGo/BitGoJS"])
        self.patterns = [re.compile(p) for p in cfg.get("token_patterns", [r"\bt?hoodeth:[A-Za-z0-9_.\-]+"])]
        self.title_kw = [k.lower() for k in cfg.get("pr_title_keywords", [])]
        self.interval = cfg.get("poll_seconds", 15)
        self.state = state
        self.st = state.section("github")
        self.notify = notify
        self.token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN", "")
        self.blocked_until = 0
        self.pending_etags = {}

    # -- GitHub API -------------------------------------------------------
    def api(self, path, etag_key=None):
        if time.time() < self.blocked_until:
            raise RuntimeError("GitHub rate limit, waiting")
        h = {"Accept": "application/vnd.github+json", "User-Agent": "listing-watcher"}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        etags = self.st.setdefault("etags", {})
        if etag_key and etag_key in etags:
            h["If-None-Match"] = etags[etag_key]
        r = http("https://api.github.com" + path, headers=h)
        if r.status == 304:
            return None  # unchanged (and free against the rate limit)
        if r.status in (403, 429):
            reset = int(r.headers.get("X-RateLimit-Reset", time.time() + 60))
            self.blocked_until = max(reset, time.time() + 30)
            log(f"GitHub rate-limited until {time.strftime('%H:%M:%S', time.localtime(self.blocked_until))}"
                + ("" if self.token else " (set GITHUB_TOKEN to get 5000 requests/hour)"))
            raise RuntimeError("GitHub rate limit")
        if r.status >= 300:
            raise RuntimeError(f"GitHub {path} -> {r.status}")
        if etag_key and r.headers.get("ETag"):
            # saved only once the whole poll succeeds, so a failure mid-scan
            # doesn't turn the retry into a "nothing changed" 304
            self.pending_etags[etag_key] = r.headers["ETag"]
        return r.json()

    # -- scanning ---------------------------------------------------------
    def scan_patch(self, patch):
        """Tokens that appear on added lines but not removed lines = newly added."""
        added, removed = set(), set()
        for line in (patch or "").splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                bucket = added
            elif line.startswith("-") and not line.startswith("---"):
                bucket = removed
            else:
                continue
            for p in self.patterns:
                for m in p.finditer(line):
                    bucket.add(m.group(0).lower())
        return added - removed

    def report_tokens(self, tokens, where, url, quiet):
        seen = self.st.setdefault("seen_tokens", {})
        for t in sorted(tokens):
            if t in seen:
                continue
            seen[t] = {"first_seen": int(time.time()), "where": where, "url": url}
            self.state.touch()
            if not quiet:
                testnet = t.startswith("t")
                self.notify.send(
                    f"BitGo added {t}" + (" (testnet)" if testnet else ""),
                    f"New token entry `{t}` appeared in {where}.\n{url}",
                    priority="high" if testnet else "urgent",
                    tags=["rotating_light"], click=url)

    def poll(self):
        first_run = not self.st.get("initialized")
        self.pending_etags = {}
        for repo in self.repos:
            self.poll_pulls(repo, first_run)
            self.poll_commits(repo, first_run)
        self.st.setdefault("etags", {}).update(self.pending_etags)
        self.state.touch()
        if first_run:
            self.st["initialized"] = True
            self.state.touch()
            log(f"GitHub: baseline recorded ({len(self.st.get('seen_tokens', {}))} known tokens); "
                "alerts start from the next new one")

    def poll_pulls(self, repo, quiet):
        prs = self.api(f"/repos/{repo}/pulls?state=all&sort=updated&direction=desc&per_page=30",
                       etag_key=f"{repo}:pulls")
        if not prs:
            return
        upd = self.st.setdefault("pr_updated", {})
        for pr in prs:
            key = f"{repo}#{pr['number']}"
            if upd.get(key) == pr["updated_at"]:
                continue
            is_new_pr = key not in upd
            title = pr.get("title") or ""
            url = pr["html_url"]
            if is_new_pr and not quiet and any(k in title.lower() for k in self.title_kw):
                self.notify.send(f"BitGo PR: {title[:80]}", url, priority="default",
                                 tags=["eyes"], click=url)
            tokens = set()
            for page in (1, 2, 3):
                files = self.api(f"/repos/{repo}/pulls/{pr['number']}/files?per_page=100&page={page}")
                if not files:
                    break
                for f in files:
                    tokens |= self.scan_patch(f.get("patch"))
                if len(files) < 100:
                    break
            self.report_tokens(tokens, f"PR #{pr['number']} \"{title[:60]}\"", url, quiet)
            upd[key] = pr["updated_at"]  # only after its files were read successfully
            self.state.touch()
        # keep the map from growing forever
        if len(upd) > 500:
            for k in sorted(upd, key=upd.get)[:len(upd) - 500]:
                del upd[k]

    def poll_commits(self, repo, quiet):
        commits = self.api(f"/repos/{repo}/commits?per_page=20", etag_key=f"{repo}:commits")
        if not commits:
            return
        seen = self.st.setdefault("seen_commits", [])
        for c in reversed(commits):
            sha = c["sha"]
            if sha in seen:
                continue
            if not quiet:  # don't download history on first run
                detail = self.api(f"/repos/{repo}/commits/{sha}") or {}
                tokens = set()
                for f in detail.get("files", []):
                    tokens |= self.scan_patch(f.get("patch"))
                msg = ((c.get("commit", {}).get("message") or "").splitlines() or [""])[0][:60]
                self.report_tokens(tokens, f"commit {sha[:7]} \"{msg}\"", c["html_url"], quiet)
            seen.append(sha)
            self.state.touch()
        del seen[:-300]


# --------------------------------------------------------------------------
# JSON-RPC client
# --------------------------------------------------------------------------


class RPCError(Exception):
    pass


class RPC:
    def __init__(self, urls):
        self.urls = [os.path.expandvars(u) for u in urls]
        # drop URLs whose ${ENV_VAR} wasn't set
        self.urls = [u for u in self.urls if "$" not in u] or self.urls
        self.i = 0
        self._id = 0

    def _post(self, payload):
        last = None
        for attempt in range(len(self.urls) * 2):
            url = self.urls[self.i % len(self.urls)]
            try:
                r = http(url, data=json.dumps(payload).encode(),
                         headers={"Content-Type": "application/json", "User-Agent": "listing-watcher"},
                         method="POST", timeout=25)
                if r.status == 200:
                    return r.json()
                last = f"HTTP {r.status}"
            except Exception as e:  # network errors
                last = str(e)
            self.i += 1  # rotate to the next RPC
            time.sleep(min(2 ** attempt, 8))
        raise RPCError(f"all RPCs failed: {last}")

    def call(self, method, params):
        self._id += 1
        res = self._post({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params})
        if "error" in res:
            raise RPCError(f"{method}: {res['error']}")
        return res["result"]

    def batch(self, calls):
        """calls = [(method, params), ...] -> list of results (None where it errored)."""
        if not calls:
            return []
        out = []
        for i in range(0, len(calls), 50):
            chunk = calls[i:i + 50]
            payload = []
            for m, p in chunk:
                self._id += 1
                payload.append({"jsonrpc": "2.0", "id": self._id, "method": m, "params": p})
            res = self._post(payload)
            if isinstance(res, dict):  # some RPCs reject batches
                res = [self._post(p) for p in payload]
            by_id = {r.get("id"): r for r in res}
            out += [by_id.get(p["id"], {}).get("result") for p in payload]
        return out


# --------------------------------------------------------------------------
# 2-4. Chain watcher (one per chain)
# --------------------------------------------------------------------------


def _addr_map(items):
    """Accept [{"address":..,"label":..}] or {"label": "0x.."} or ["0x.."]."""
    out = {}
    if isinstance(items, dict):
        items = [{"label": k, "address": v} for k, v in items.items()]
    for it in items or []:
        if isinstance(it, str):
            it = {"address": it}
        a = it.get("address", "")
        if re.fullmatch(r"0x[0-9a-fA-F]{40}", a.strip()):
            out[norm(a)] = it.get("label") or short(a)
    return out


class ChainWatcher:
    def __init__(self, name, cfg, state, notify, rpc=None):
        self.name = name
        self.cfg = cfg
        self.state = state
        self.st = state.section("chain:" + name)
        self.notify = notify
        self.rpc = rpc or RPC(cfg["rpc_urls"])
        self.interval = cfg.get("poll_seconds", 3)
        self.view_interval = cfg.get("view_poll_seconds", 5)
        self.max_range = cfg.get("max_block_range", 1000)
        self.explorer = cfg.get("explorer", "").rstrip("/")
        self.view_fns = cfg.get("view_functions", ["getAllApprovedTokens()"])
        self.ignore_tokens = set(_addr_map(cfg.get("ignore_tokens", [])))
        self.rules = cfg.get("transfer_rules", [])
        self.last_view = 0
        self.sym_cache = self.st.setdefault("symbols", {})

    # -- helpers ----------------------------------------------------------
    @property
    def wallets(self):
        w = _addr_map(self.cfg.get("watch_wallets", []))
        w.update(self.st.get("discovered_wallets", {}))
        return w

    @property
    def contracts(self):
        c = _addr_map(self.cfg.get("watch_contracts", []))
        c.update(self.st.get("discovered_contracts", {}))
        return c

    def link(self, kind, value):
        return f"{self.explorer}/{kind}/{value}" if self.explorer else None

    def label_token(self, addr):
        """'SYMBOL' for a token, 'A/B pool' for a pool, else short address."""
        addr = norm(addr)
        if addr in self.sym_cache:
            return self.sym_cache[addr]
        label = None
        try:
            r = self.rpc.batch([
                ("eth_call", [{"to": addr, "data": selector("symbol()")}, "latest"]),
                ("eth_call", [{"to": addr, "data": selector("token0()")}, "latest"]),
                ("eth_call", [{"to": addr, "data": selector("token1()")}, "latest"]),
            ])
            t0 = r[1] and len(r[1]) >= 66 and "0x" + r[1][-40:]
            t1 = r[2] and len(r[2]) >= 66 and "0x" + r[2][-40:]
            if t0 and t1 and int(t0, 16) and int(t1, 16):
                label = f"{self.label_token(t0)}/{self.label_token(t1)} pool"
            elif r[0]:
                label = decode_string(r[0])
        except RPCError:
            pass
        label = label or short(addr)
        self.sym_cache[addr] = label
        self.state.touch()
        return label

    # -- main poll --------------------------------------------------------
    def poll(self):
        self.check_accounts()
        self.check_logs()
        if time.time() - self.last_view >= self.view_interval:
            self.last_view = time.time()
            self.check_views()

    # 2a. funding / first tx / deployments, via nonce + balance
    def check_accounts(self):
        wallets = self.wallets
        if not wallets:
            return
        addrs = list(wallets)
        calls = []
        for a in addrs:
            calls += [("eth_getTransactionCount", [a, "latest"]), ("eth_getBalance", [a, "latest"])]
        res = self.rpc.batch(calls)
        acct = self.st.setdefault("accounts", {})
        for i, a in enumerate(addrs):
            n_hex, b_hex = res[2 * i], res[2 * i + 1]
            if n_hex is None or b_hex is None:
                continue
            nonce, bal = int(n_hex, 16), int(b_hex, 16)
            prev = acct.get(a)
            acct[a] = {"nonce": nonce, "funded": bal > 0 or (prev or {}).get("funded", False)}
            if prev is None:
                self.state.touch()
                continue  # first look: just record it
            label = wallets[a]
            if not prev["funded"] and bal > 0:
                self.notify.send(
                    f"[{self.name}] {label} funded for the first time",
                    f"{a} now holds {bal / 1e18:.4f} native token. First sign of life on {self.name}.",
                    priority="high", tags=["moneybag"], click=self.link("address", a))
                self.state.touch()
            if nonce > prev["nonce"]:
                self.state.touch()
                if prev["nonce"] == 0:
                    self.notify.send(f"[{self.name}] {label} sent its first transaction",
                                     a, priority="high", tags=["zap"], click=self.link("address", a))
                self.check_deploys(a, label, prev["nonce"], nonce)

    def check_deploys(self, sender, label, old, new):
        cands = [create_address(sender, k) for k in range(old, min(new, old + 50))]
        codes = self.rpc.batch([("eth_getCode", [c, "latest"]) for c in cands])
        disc = self.st.setdefault("discovered_contracts", {})
        for c, code in zip(cands, codes):
            if code and code not in ("0x", "0x0"):
                self.notify.send(
                    f"[{self.name}] {label} deployed a contract",
                    f"New contract {c}. " + ("Now watching its view functions."
                                             if self.cfg.get("auto_watch_deployed_contracts", True) else ""),
                    priority="high", tags=["building_construction"], click=self.link("address", c))
                if self.cfg.get("auto_watch_deployed_contracts", True):
                    disc[c] = f"contract by {label}"
                self.state.touch()

    # 2b + 4. token transfers in and out of watched wallets, and transfer rules
    def check_logs(self):
        latest = int(self.rpc.call("eth_blockNumber", []), 16)
        last = self.st.get("last_block")
        if last is None:
            self.st["last_block"] = latest - int(self.cfg.get("backfill_blocks", 0))
            self.state.touch()
            return
        if latest <= last:
            return
        frm = last + 1
        to = min(latest, frm + self.max_range - 1)
        wallets = self.wallets
        queries = []
        if wallets:
            topics = [pad_topic(a) for a in wallets]
            queries.append(("wallet", [TRANSFER_TOPIC, topics]))
            queries.append(("wallet", [TRANSFER_TOPIC, None, topics]))
        for idx, rule in enumerate(self.rules):
            f, t = _addr_map(rule.get("from", [])), _addr_map(rule.get("to", []))
            if f or t:
                queries.append((idx, [TRANSFER_TOPIC,
                                      [pad_topic(a) for a in f] or None,
                                      [pad_topic(a) for a in t] or None]))
        calls = [("eth_getLogs", [{"fromBlock": hex(frm), "toBlock": hex(to), "topics": q}])
                 for _, q in queries]
        results = self.rpc.batch(calls)
        if any(r is None for r in results):
            raise RPCError(f"eth_getLogs failed for blocks {frm}-{to}; will retry")
        seen_tok = self.st.setdefault("tokens_seen", {})
        done = set()
        for (kind, _), logs in zip(queries, results):
            for lg in logs:
                if len(lg.get("topics", [])) < 3:
                    continue  # ERC-721 style or malformed
                tok = norm(lg["address"])
                src, dst = topic_to_addr(lg["topics"][1]), topic_to_addr(lg["topics"][2])
                tx = lg.get("transactionHash", "")
                if kind == "wallet":
                    if tok in seen_tok or tok in self.ignore_tokens or tok in done:
                        continue
                    done.add(tok)
                    seen_tok[tok] = int(time.time())
                    who = wallets.get(src) or wallets.get(dst)
                    direction = "received" if dst in wallets else "sent"
                    self.notify.send(
                        f"[{self.name}] {who} {direction} {self.label_token(tok)} (first time)",
                        f"Watched wallets touched token {tok} for the first time.\ntx {tx}",
                        priority="high", tags=["new"], click=self.link("tx", tx))
                else:
                    key = f"rule{kind}:{tx}:{lg.get('logIndex')}"
                    if key in done:
                        continue
                    done.add(key)
                    rule = self.rules[kind]
                    self.notify.send(
                        f"[{self.name}] {rule.get('name', 'Transfer rule')}: {self.label_token(tok)}",
                        f"{short(src)} → {short(dst)}\ntoken {tok}\ntx {tx}",
                        priority=rule.get("priority", "urgent"), tags=["rotating_light"],
                        click=self.link("tx", tx))
        self.st["last_block"] = to
        self.state.touch()

    # 3. view-function state (whitelists etc.)
    def check_views(self):
        contracts = self.contracts
        if not contracts:
            return
        views = self.st.setdefault("views", {})
        pairs = [(c, fn) for c in contracts for fn in self.view_fns
                 if views.get(f"{c}|{fn}", {}).get("unsupported_until", 0) < time.time()]
        res = self.rpc.batch([("eth_call", [{"to": c, "data": selector(fn)}, "latest"])
                              for c, fn in pairs])
        for (c, fn), out in zip(pairs, res):
            key = f"{c}|{fn}"
            prev = views.get(key)
            if out in (None, "0x"):
                # function doesn't exist / reverted - re-check in an hour
                views[key] = dict(prev or {}, unsupported_until=time.time() + 3600)
                self.state.touch()
                continue
            arr = decode_address_array(out)
            cur = {"raw": out, "list": arr}
            views[key] = cur
            if prev is None or "raw" not in prev:
                self.state.touch()
                continue  # baseline
            if prev["raw"] == out:
                continue
            self.state.touch()
            label = contracts[c]
            if arr is not None and prev.get("list") is not None:
                added = [a for a in arr if a not in prev["list"]]
                removed = [a for a in prev["list"] if a not in arr]
                for a in added:
                    self.notify.send(
                        f"[{self.name}] {label}: {fn.split('(')[0]} added {self.label_token(a)}",
                        f"Contract {c}\nnew entry {a}",
                        priority="urgent", tags=["rotating_light"], click=self.link("address", a))
                for a in removed:
                    self.notify.send(
                        f"[{self.name}] {label}: {fn.split('(')[0]} removed {self.label_token(a)}",
                        f"Contract {c}\nremoved {a}", priority="default", click=self.link("address", c))
            else:
                self.notify.send(f"[{self.name}] {label}: {fn} changed",
                                 f"Contract {c}\nnew value {out[:200]}", priority="high",
                                 click=self.link("address", c))


# --------------------------------------------------------------------------
# Main loop
# --------------------------------------------------------------------------


def build(cfg, state, notify):
    watchers = []
    gh = cfg.get("github", {})
    if gh.get("enabled", True):
        watchers.append(GitHubWatcher(gh, state, notify))
    for name, ccfg in cfg.get("chains", {}).items():
        if ccfg.get("enabled", True):
            watchers.append(ChainWatcher(name, ccfg, state, notify))
    return watchers


def run(cfg_path, state_path, once=False, max_runtime=0):
    with open(cfg_path) as f:
        cfg = json.load(f)
    state = State(state_path)
    notify = Notifier(cfg)
    if notify.dry:
        log("NTFY_TOPIC not set (or DRY_RUN=1): alerts will only be printed")
    watchers = build(cfg, state, notify)
    log("watching: " + ", ".join(getattr(w, "name", "?") for w in watchers))
    next_due = {id(w): 0 for w in watchers}
    failing_since = {}
    started = time.time()
    heartbeat_h = cfg.get("heartbeat_hours", 0)
    last_heartbeat = time.time()
    while True:
        for w in watchers:
            if time.time() < next_due[id(w)]:
                continue
            next_due[id(w)] = time.time() + w.interval
            try:
                w.poll()
                failing_since.pop(id(w), None)
            except Exception as e:
                log(f"{w.name}: error: {e}")
                if os.environ.get("DEBUG"):
                    traceback.print_exc()
                t0 = failing_since.setdefault(id(w), time.time())
                if t0 and time.time() - t0 > 600:
                    notify.send(f"Watcher problem: {w.name}",
                                f"Failing for 10+ minutes. Last error: {e}", priority="low")
                    failing_since[id(w)] = 0  # alert once per outage
            state.save()
        if once:
            break
        if heartbeat_h and time.time() - last_heartbeat > heartbeat_h * 3600:
            notify.send("Listing watcher is running", "Heartbeat", priority="min")
            last_heartbeat = time.time()
        if max_runtime and time.time() - started > max_runtime:
            log("max runtime reached, exiting cleanly")
            break
        time.sleep(0.5)
    state.save()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=os.environ.get("WATCHER_CONFIG", "config.json"))
    ap.add_argument("--state", default=os.environ.get("WATCHER_STATE", "state.json"))
    ap.add_argument("--once", action="store_true", help="one pass, then exit")
    ap.add_argument("--test-alert", action="store_true", help="send a test ntfy alert and exit")
    ap.add_argument("--max-runtime", type=int, default=int(os.environ.get("MAX_RUNTIME_SECONDS", 0)),
                    help="exit after this many seconds (for GitHub Actions)")
    a = ap.parse_args()
    if a.test_alert:
        with open(a.config) as f:
            Notifier(json.load(f)).send("Listing watcher test", "If you see this, alerts work.",
                                        priority="high", tags=["white_check_mark"])
        return
    try:
        run(a.config, a.state, once=a.once, max_runtime=a.max_runtime)
    except KeyboardInterrupt:
        log("stopped")


if __name__ == "__main__":
    main()
