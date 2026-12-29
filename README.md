# rl-d: Rate Limit Detector

```text
██████╗     ██╗                   ██████╗
██╔══██╗    ██║                   ██╔══██╗
██████╔╝    ██║         █████╗    ██║  ██║
██╔══██╗    ██║         ╚════╝    ██║  ██║
██║  ██║    ███████╗              ██████╔╝
╚═╝  ╚═╝    ╚══════╝              ╚═════╝
  rate-limit · WAF · silent-block detector
```

`rl-d` is an async Python CLI for testing how a web app or API handles repeated traffic. Give it a URL or a raw HTTP request file from Burp/Caido, and it sends a controlled stream of requests to check for hard rate limits, WAF/Cloudflare challenges, silent blocks, and progressive throttling. Pass `--discover` if you also want to measure how many requests go through before the limit kicks in, along with allowed `req/s` and `req/min` rates.

> **Authorised testing only.** `rl-d` sends live requests to the target. Only run it against systems you own or have written permission to test.

## Features

- **Hard & ambiguous status detection**: catches HTTP `429` immediately, and only flags `503` if it repeats (unless a WAF signature is already present on the `503`).
- **WAF & CAPTCHA detection**: checks response headers (`cf-mitigated`, `x-sucuri-block`, `AkamaiGHost`, etc.), block page copy, and CAPTCHA widgets injected mid-run without false-positiving on login pages that load reCAPTCHA from the start.
- **Silent block detection**: compares decompressed body sizes against a baseline distribution (guarded with median/MAD so early outliers don't skew the stats) and looks for corroboration via status changes, latency shifts, repeated uniform stubs, or soft rate-limit messages inside HTTP `200` JSON/GraphQL responses.
- **Progressive throttling**: tracks response-time slope, span increase, and z-score against the warm baseline instead of a hardcoded latency floor, and reports `min` / `avg` / `p50` / `p90` / `p95` / `p99` / `max` latencies.
- **Login & brute-force endpoint support**: handles non-`200` baselines (`201`, `204`, `400`, `422`) out of the box, plus `--expected-status 401` when testing credential endpoints where `401` is the normal unthrottled response.
- **Raw HTTP request import (`-r / --request`)**: load method, URL, headers, cookies, and body straight from a request saved out of Burp Suite, Caido, or ZAP.
- **Allowance & rate calculation**: reports request allowance plus observed burst `req/s` and sustained `req/s` / `req/min` from `X-RateLimit-*`, IETF `RateLimit` / `RateLimit-Policy`, and `Retry-After` headers.
- **TLS/JA3 browser impersonation**: uses `curl_cffi` (Chrome/Safari profiles with upfront probing and automatic fallback).

## Install

Using the installer script (uses `pipx` if available, otherwise sets up a local venv and symlinks `~/.local/bin/rl-d`):

```bash
git clone https://github.com/Surya8j/rl-d.git
cd rl-d
./install.sh
```

If `rl-d` isn't found right away, open a new shell so `~/.local/bin` is picked up in your `PATH`.

Other ways to install or run:

```bash
pipx install git+https://github.com/Surya8j/rl-d.git
pip install .

# Or run directly without installing:
pip install -r requirements.txt
python3 ratelimit_detect.py --help
```

## Quick Examples

```bash
# Interactive setup wizard
rl-d

# Basic sequential scan against an API endpoint
rl-d -u https://api.example.com/v1/items -t api -y

# Load a saved Burp/Caido request and run a 20-concurrency burst scan
rl-d -r login.req -c 20 -y

# Measure actual request allowance over a 60s window at 10 req/s
rl-d -u https://api.example.com/v1/items -t api --discover --window 60 --rps 10 -y

# Test login rate limiting where invalid credentials normally return 401
rl-d -u https://api.example.com/login -t api -X POST \
  -d '{"email":"test@example.com","password":"wrong"}' \
  --expected-status 401 --discover -y

# Route through Burp and write a JSON report to stdout
rl-d -u https://app.example.com/search --proxy http://127.0.0.1:8080 --insecure -q --json - -y
```

## Options

| Flag | Description |
|------|-------------|
| `-u, --url` | Target URL (omit to launch the interactive wizard) |
| `-r, --request PATH` | Load URL, method, headers, cookies, and body from a raw HTTP request file |
| `-t, --type` | `webpage` (default) or `api` |
| `-X, --method` | `GET`, `POST`, `HEAD`, `PUT`, `PATCH`, `DELETE`, or `OPTIONS` |
| `-H, --header K:V` | Custom header, repeatable |
| `-b, --cookie` | Cookie string |
| `-d, --data` | Request body (auto-selects `POST` when `-X` is omitted; auto-sets JSON `Content-Type` on `-t api`) |
| `-c, --concurrency N` | Parallel requests per wave (`1` = sequential) |
| `-n, --max-requests N` | Max requests to send (default: `300`) |
| `--delay` | Preset delay between requests/waves: `burst` (`0s`), `steady` (`0.2s`), `slow` (`0.5s`) |
| `--rps RATE` | Pace requests at `RATE` req/s (overrides `--delay`) |
| `--discover` | Measure how many requests succeed before the first limit |
| `--window S` | Window length in seconds for `--discover` (default: `60`) |
| `--max-duration S` | Wall-clock time cap for the whole run to avoid getting your source IP banned |
| `--expected-status CODE` | Expected unthrottled HTTP status (e.g. `401` on login probes) |
| `--no-redirects` | Don't follow `3xx` redirects |
| `--proxy URL` | Upstream HTTP/HTTPS proxy (e.g. `http://127.0.0.1:8080`) |
| `--insecure` | Skip TLS certificate verification |
| `--json PATH` | Save full JSON report to `PATH` (use `-` for stdout) |
| `-q, --quiet` | Hide live progress and summary output (useful with `--json`) |
| `-y, --yes` | Skip the authorisation prompt (required in non-interactive shells) |

## Exit Codes

Each finding type uses a separate exit code so scripts and CI jobs can tell them apart:

| Code | Meaning |
|------|---------|
| `0` | No rate limit or block detected |
| `1` | Rate limit detected (`429`, repeated `503`, `Remaining: 0`, throttling trend, or mid-run connection drops) |
| `2` | CLI usage or validation error |
| `3` | WAF or CAPTCHA challenge triggered |
| `4` | Silent block (corroborated body shift or HTTP `200` rate-limit error body) |
| `5` | Blocked from the first 3 requests (IP reputation, geo-block, or missing auth) |
| `6` | Target unreachable |
| `7` | Status shifted to a block code (`401`/`403`/`406`/`418`/`444`) or redirected to a login/block page |

## Notes & Scope

- Measurements only reflect a single `(source IP + headers/credentials + route)` combination. If the backend keys its rate limit by user ID, API key, or route group, your results will reflect that bucket.
- If multiple backend servers show up for the same header (`X-Served-By`, `Via`, `X-Backend`, etc.), `rl-d` lowers the confidence rating and warns you since counters may not be shared across nodes.
- `rl-d` is strictly for testing and reporting. It does not do IP rotation or rate-limit bypass.

## Development

```bash
pip install -e ".[dev]"
python3 -m pytest -q
```

## License

MIT. See [LICENSE](LICENSE).
