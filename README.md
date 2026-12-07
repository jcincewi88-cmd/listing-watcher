# Listing-signal watcher

Sends an ntfy alert when one of the early signs of a Robinhood listing shows up. These are the same signs used in the @3i cashcat/PONS write-up.

| Check | What sets it off | Alert |
|---|---|---|
| **BitGo GitHub** | A new `hoodeth:<token>` (or testnet `thoodeth:<token>`) line in a BitGo/BitGoJS pull request or commit | urgent (testnet: high) |
| **BitGo PR titles** | A new PR whose title mentions "robinhood" or "hood" | normal |
| **Wallets** | A watched wallet is funded or sends a transaction for the first time | high |
| **Deployments** | A watched wallet deploys a contract. The watcher then starts watching that contract too | high |
| **First token** | Watched wallets send or receive a token they've never touched before | high |
| **Whitelists** | A watched contract's `getAllApprovedTokens()` (or another function you list) gains a token or pool | **urgent** |
| **Transfer rules** | A token moves from set A to set B, e.g. market maker → Robinhood hot wallet | urgent |

The first run records what already exists without alerting. After that you only hear about new things. Nothing to install: plain Python 3.9+.

## 1. Fill in what to watch (`config.json`)

The code is the easy part. The edge comes from **which addresses you put in here**, and the article's author spent weeks on that.

- **`watch_wallets`**: the market maker's wallets on Robinhood Chain. Arkham (intel.arkm.com) labels Wintermute's wallets. Look for ones active on Robinhood Chain, and for wallets they fund.
- **`watch_contracts`**: contracts those wallets deployed. Any new ones get added automatically when a watched wallet deploys with a normal transaction. Contracts deployed through a multisig or factory need adding by hand.
- **`view_functions`**: defaults to `getAllApprovedTokens()`. Add any other read function that returns a list, e.g. `getWhitelistedTokens()`.
- **`ignore_tokens`**: tokens to skip in "first token" alerts, like WETH or USDG once you've seen them.
- **`ethereum` → `transfer_rules`**: the original pattern of Wintermute sending tokens to Robinhood's hot wallet about an hour before a listing. Fill in both sides and set `"enabled": true`.

Addresses that aren't real `0x…` addresses (like the placeholders) are skipped.

## 2. Keys (environment variables)

| Variable | Needed? | Where to get it |
|---|---|---|
| `NTFY_TOPIC` | yes | Your ntfy topic name or full URL. You can use the same one as your other watcher. |
| `ALCHEMY_KEY` | strongly recommended | Free at alchemy.com (Robinhood Chain is supported). Without it the public RPC is used, which is rate-limited. |
| `GITHUB_TOKEN` | strongly recommended | A GitHub personal access token with no scopes. Without one, GitHub only allows 60 requests/hour. |

Test your alerts: `NTFY_TOPIC=yourtopic python3 watcher.py --test-alert`

## 3. Run it all the time

Speed matters, since the author got his signal 5 seconds after the PR. This needs to run nonstop, not every 5 minutes.

**Best: a small always-on server.** Oracle Cloud's free tier VM, or any ~$5/month VPS, works.
```
git clone <your repo> listing-watcher && cd listing-watcher
sudo cp listing-watcher.service /etc/systemd/system/   # then edit keys/paths in it
sudo systemctl daemon-reload && sudo systemctl enable --now listing-watcher
journalctl -u listing-watcher -f
```

**Fallback: GitHub Actions** (`.github/workflows/listing-watcher.yml`). It runs in ~6-hour stretches back to back. Add `NTFY_TOPIC` and `ALCHEMY_KEY` as repo secrets. Point a cron-job.org job at the workflow's dispatch URL hourly as backup. Limits: it's only free on a **public** repo, there's a ~30 s gap between runs, and GitHub's terms discourage running Actions as an always-on server.

**Or your own PC:** `python3 watcher.py`. It only works while the PC is on.

## Commands
```
python3 watcher.py               # run forever
python3 watcher.py --once        # one pass (good for checking config)
python3 watcher.py --test-alert  # send a test ntfy
DRY_RUN=1 python3 watcher.py     # print alerts instead of sending
python3 test_watcher.py          # offline tests
```
`state.json` holds what's already been seen. Delete it to start fresh (the first run is silent again).

## Limits
- Native ETH sent from a watched wallet to a brand-new wallet isn't detected; only token transfers are. Add new wallets you find by hand.
- Polling the public RPC every 3 s may get throttled. Use an Alchemy key.
- These are signals, not certainties. BitGo serves many exchanges, and the author waited for several signals to agree before sizing up.
