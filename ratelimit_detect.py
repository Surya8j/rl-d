#!/usr/bin/env python3
"""
rl-d: Rate Limit Detector

An async CLI to detect AND measure rate limiting, WAF challenges, and silent
blocks on web applications you are authorised to test.

Cross-platform (macOS / Linux), no sudo required.

Quick start:
    python3 ratelimit_detect.py                      # interactive wizard
    python3 ratelimit_detect.py -u https://api.x/v1  # flags, sequential scan
    python3 ratelimit_detect.py -u https://api.x/v1 --concurrency 20
    python3 ratelimit_detect.py -u https://api.x/v1 --discover --json out.json

Dependencies:
    pip install curl_cffi
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import statistics
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

# ─── Dependency check ────────────────────────────────────────────────────────
try:
    from curl_cffi import Curl
    from curl_cffi.requests import AsyncSession
except ImportError:
    Curl = None          # type: ignore[assignment]
    AsyncSession = None  # type: ignore[assignment]  # Verified at runtime in RateLimitDetector.run()


# ─── Constants ───────────────────────────────────────────────────────────────
VERSION = "2.2.0"
DEFAULT_MAX_REQUESTS = 300
HTTP_METHODS = ("GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS")
TRUE_RATE_LIMIT_STATUS_CODES = {429}
AMBIGUOUS_STATUS_CODES = {503}
AMBIGUOUS_503_CORROBORATION = 2
RATE_LIMIT_STATUS_CODES = TRUE_RATE_LIMIT_STATUS_CODES | AMBIGUOUS_STATUS_CODES
BLOCK_STATUS_CODES = {401, 403, 406, 418, 444}
BROWSER_IMPERSONATIONS = ["chrome124", "chrome120", "safari17_0"]
MAX_BODY_BYTES = 262144  # 256 KB

BASELINE_SAMPLE_SIZE = 5
BASELINE_STDEV_K = 3.0
BASELINE_NOISY_RELATIVE_STDEV = 0.3
BASELINE_ABS_FLOOR_BYTES = 100.0
BASELINE_REL_FLOOR = 0.05          # 5% of the baseline mean
BASELINE_ABS_FLOOR_SECONDS = 0.05  # 50ms latency floor
BASELINE_REL_FLOOR_LATENCY = 0.25  # 25% of the baseline mean latency
SUSTAINED_BODY_SHIFT_STREAK = 5

CLOUDFLARE_SIGNATURES = [
    "managed challenge", "cf-chl-bypass", "challenge-platform", "just a moment",
    "checking your browser", "cf-browser-verification", "attention required",
    "_cf_chl_opt", "complete the turnstile", "cf-turnstile-response",
    "error 1015",
]

WAF_SIGNATURES = [
    "access denied", "request blocked", "web application firewall",
    "security check", "bot detection", "are you a robot",
    "complete the captcha", "solve the captcha", "captcha challenge",
    "verify you are human", "verify you are a human", "please verify you are",
    "human verification", "request rejected",
    "incident id", "reference #",
]

# Passive CAPTCHA widget markers often present on normal login/signup forms from
# request #1. Only flagged if absent in the clean baseline and injected mid-run.
PASSIVE_CAPTCHA_TOKENS = (
    "g-recaptcha", "recaptcha/api.js", "hcaptcha.com/1/api.js", "h-captcha",
    "challenges.cloudflare.com/turnstile", "cf-turnstile",
)

# Soft rate-limit phrases inside HTTP 200 JSON/GraphQL/HTML responses, checked
# differentially against the baseline body.
SOFT_RATE_LIMIT_SIGNATURES = (
    "too many requests",
    "rate limit exceeded",
    "rate_limit_exceeded",
    "ratelimit exceeded",
    "quota exceeded",
    "request limit exceeded",
    "api limit exceeded",
    "you are being rate limited",
    "slow down",
)

REDIRECT_BLOCK_PATH_KEYWORDS = (
    "/login", "/signin", "/sign-in", "/auth", "/challenge",
    "/captcha", "/blocked", "/rate-limit", "/ratelimit", "/error",
)

WAF_HEADER_SIGNATURES = (
    ("cf-mitigated", "Cloudflare"),
    ("x-sucuri-block", "Sucuri"),
    ("x-denied-reason", "Generic WAF"),
    ("x-waf-block-reason", "Generic WAF"),
    ("x-blocked-reason", "Generic WAF"),
)
WAF_SERVER_HEADER_SIGNATURES = (
    ("akamaighost", "Akamai"),
)
BACKEND_HEADER_KEYS = ("server", "x-served-by", "x-backend", "x-upstream", "via")

MEASUREMENT_SCOPE = (
    "measured for a single (source IP + supplied credentials/headers + this route) "
    "tuple only; the underlying limit may be keyed on a different dimension "
    "(API key, authenticated user, endpoint group, etc.)"
)

EXIT_CODE_BY_SIGNAL = {
    None: 0,
    "rate_limit": 1,
    "rate_limit_ambiguous": 1,
    "rate_limit_header": 1,
    "throttling_trend": 1,
    "connection_drop": 1,
    "waf_challenge": 3,
    "silent_block": 4,
    "ip_reputation": 5,
    "unreachable": 6,
    "block_status_shift": 7,
}

DELAY_MODES = {"burst": 0.0, "steady": 0.2, "slow": 0.5}

WEBPAGE_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Cache-Control": "max-age=0",
}

API_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
}


# ─── Colors ──────────────────────────────────────────────────────────────────
class C:
    BOLD = "\033[1m"; DIM = "\033[2m"; RED = "\033[91m"; GREEN = "\033[92m"
    YELLOW = "\033[93m"; BLUE = "\033[94m"; CYAN = "\033[96m"; MAGENTA = "\033[95m"
    RESET = "\033[0m"

    @classmethod
    def disable(cls):
        for name in ("BOLD", "DIM", "RED", "GREEN", "YELLOW", "BLUE", "CYAN", "MAGENTA", "RESET"):
            setattr(cls, name, "")


def eprint(*args, **kwargs):
    """Print to stderr so stdout can stay clean for --json piping."""
    print(*args, file=sys.stderr, **kwargs)


# ─── Result model ──────────────────────────────────────────────────────────
@dataclass
class RequestResult:
    request_num: int
    status: int = 0
    response_time: float = 0.0
    body_size: int = 0
    error: str | None = None
    rate_limit_headers: dict = field(default_factory=dict)
    waf_detected: bool = False
    waf_type: str = ""
    captcha_widget_present: bool = False
    soft_rl_sig: str = ""
    body_size_shifted: bool = False
    final_url: str = ""
    redirect_count: int = 0
    sent_at: float = 0.0
    backends: list[str] = field(default_factory=list)
    retry_after: float | None = None


# ─── Detection helpers (pure functions, easy to unit test) ───────────────────
def detect_waf(body: str) -> tuple[bool, str]:
    body_lower = body.lower() if body else ""
    for sig in CLOUDFLARE_SIGNATURES:
        if sig in body_lower:
            return True, "Cloudflare"
    for sig in WAF_SIGNATURES:
        if sig in body_lower:
            return True, "Generic WAF"
    return False, ""


def detect_captcha_widget(body: str) -> tuple[bool, str]:
    """Detect passive CAPTCHA embeds so we can spot widgets newly injected mid-run
    without false-positiving on forms that always include them from request #1."""
    body_lower = body.lower() if body else ""
    for tok in PASSIVE_CAPTCHA_TOKENS:
        if tok in body_lower:
            vendor = "Cloudflare" if "cloudflare" in tok or "turnstile" in tok else "Generic WAF"
            return True, vendor
    return False, ""


def detect_soft_rate_limit(body: str) -> str:
    """Return matched soft rate-limit phrase in body (e.g. HTTP 200 GraphQL/JSON errors), or ''."""
    body_lower = body.lower() if body else ""
    for sig in SOFT_RATE_LIMIT_SIGNATURES:
        if sig in body_lower:
            return sig
    return ""


def detect_waf_headers(resp_headers: dict) -> tuple[bool, str]:
    """Header-based WAF/CDN mitigation signal, higher-precision than body text."""
    headers_lower = {k.lower(): str(v) for k, v in (resp_headers or {}).items()}
    for key, vendor in WAF_HEADER_SIGNATURES:
        if key in headers_lower:
            return True, vendor
    server = headers_lower.get("server", "").lower()
    for needle, vendor in WAF_SERVER_HEADER_SIGNATURES:
        if needle in server:
            return True, vendor
    return False, ""


def extract_rate_limit_headers(resp_headers: dict) -> dict:
    keys = ("ratelimit", "rate-limit", "x-ratelimit", "retry-after",
            "x-retry-after", "x-rate-limit")
    return {k: v for k, v in (resp_headers or {}).items()
            if any(needle in k.lower() for needle in keys)}


_LEADING_NUM_RE = re.compile(r"^\s*(-?\d+(?:\.\d+)?)")


def parse_rate_limit_remaining(headers: dict) -> int | None:
    """Parse remaining quota from legacy (X-RateLimit-Remaining, multi-window, float)
    or IETF structured (RateLimit: "default";r=0;t=30 / remaining=0) headers."""
    candidates: list[int] = []
    for k, v in (headers or {}).items():
        kl = k.lower()
        val_str = str(v).strip()
        if "remaining" in kl:
            m = _LEADING_NUM_RE.match(val_str)
            if m:
                try:
                    candidates.append(int(float(m.group(1))))
                except (TypeError, ValueError):
                    pass
        elif kl in ("ratelimit", "x-ratelimit"):
            for part in val_str.replace(",", ";").split(";"):
                if "=" in part:
                    pk, pv = part.split("=", 1)
                    if pk.strip().lower() in ("r", "remaining"):
                        try:
                            candidates.append(int(float(pv.strip().strip('"'))))
                        except (TypeError, ValueError):
                            pass
    return min(candidates) if candidates else None


def parse_rate_limit_reset(headers: dict, now: float | None = None) -> float | None:
    """Parse reset window (delta-seconds or Unix epoch timestamp) from
    X-RateLimit-Reset / RateLimit-Reset or IETF RateLimit (...;t=30) headers."""
    now_ts = time.time() if now is None else now
    for k, v in (headers or {}).items():
        kl = k.lower()
        if "reset" in kl:
            try:
                val = float(str(v).strip())
                if val >= 1_000_000_000_000:  # epoch milliseconds
                    return max((val / 1000.0) - now_ts, 0.0)
                if val >= 1_000_000_000:      # epoch seconds
                    return max(val - now_ts, 0.0)
                if val >= 0:
                    return val
            except (TypeError, ValueError):
                pass
    for k, v in (headers or {}).items():
        if k.lower() in ("ratelimit", "x-ratelimit"):
            for part in str(v).replace(",", ";").split(";"):
                if "=" in part:
                    pk, pv = part.split("=", 1)
                    if pk.strip().lower() in ("t", "reset"):
                        try:
                            val = float(pv.strip().strip('"'))
                            if val >= 0:
                                return val
                        except (TypeError, ValueError):
                            pass
    return None


def parse_rate_limit_policy(headers: dict) -> tuple[int | None, float | None]:
    """Extract (limit_quota, window_seconds) from X-RateLimit-Limit / RateLimit-Limit /
    RateLimit-Policy headers when present."""
    quota: int | None = None
    window_s: float | None = None
    for k, v in (headers or {}).items():
        kl = k.lower()
        val_str = str(v).strip()
        if "policy" in kl or ("limit" in kl and "remaining" not in kl and "reset" not in kl):
            first_clause = val_str.split(",")[0].strip()
            parts = [p.strip() for p in first_clause.split(";") if p.strip()]
            if parts and "=" not in parts[0]:
                try:
                    q_val = int(float(parts[0].strip('"')))
                    if q_val > 0 and quota is None:
                        quota = q_val
                except (TypeError, ValueError):
                    pass
            for part in parts:
                if "=" in part:
                    pk, pv = part.split("=", 1)
                    pk_l = pk.strip().lower()
                    pv_c = pv.strip().strip('"')
                    if pk_l in ("q", "quota", "limit") and quota is None:
                        try:
                            q_val = int(float(pv_c))
                            if q_val > 0:
                                quota = q_val
                        except (TypeError, ValueError):
                            pass
                    elif pk_l in ("w", "window") and window_s is None:
                        try:
                            w_val = float(pv_c)
                            if w_val > 0:
                                window_s = w_val
                        except (TypeError, ValueError):
                            pass
    return quota, window_s


def body_deviates(current: int, baseline_mean: float | None, baseline_stdev: float = 0.0,
                   k: float = BASELINE_STDEV_K) -> bool:
    """Flag a body-size shift against a baseline DISTRIBUTION, not a single sample."""
    if baseline_mean is None:
        return False
    diff = abs(current - baseline_mean)
    if baseline_stdev > 0:
        floor = max(BASELINE_ABS_FLOOR_BYTES, BASELINE_REL_FLOOR * baseline_mean)
        return diff > k * baseline_stdev and diff > floor
    if baseline_mean == 0:
        return current > 500
    return diff / max(baseline_mean, 1) > 0.5


def parse_retry_after(headers: dict) -> float | None:
    """Parse a Retry-After value (delta-seconds or HTTP-date) from response headers."""
    value = None
    for k, v in (headers or {}).items():
        if k.lower() in ("retry-after", "x-retry-after"):
            value = v
            break
    if value is None:
        return None
    try:
        return max(float(value), 0.0)
    except (TypeError, ValueError):
        pass
    try:
        from email.utils import parsedate_to_datetime
        dt = parsedate_to_datetime(str(value))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(delta, 0.0)
    except (TypeError, ValueError, IndexError):
        return None


def linreg_slope(xs: list[float], ys: list[float]) -> float:
    """Ordinary-least-squares slope; used for throttling trend."""
    n = len(xs)
    if n < 2:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    denom = sum((x - mx) ** 2 for x in xs)
    if denom == 0:
        return 0.0
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / denom


def percentile(sorted_vals: list[float], pct: float) -> float:
    """Linear-interpolated percentile (0..100) over a pre-sorted list."""
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])


def select_impersonation(profiles: list[str] = BROWSER_IMPERSONATIONS) -> tuple[str | None, list[str]]:
    """Probe libcurl-impersonate up front to find a supported browser profile.

    AsyncSession(impersonate=...) does NOT validate the profile on creation;
    validation only happens inside set_curl_options() on the first request, where
    an unsupported profile would fail inside send_request() and misreport the
    target as unreachable.
    """
    notes: list[str] = []
    if Curl is None:
        return None, notes
    from curl_cffi.requests.utils import normalize_browser_type
    for imp in profiles:
        c = Curl()
        try:
            norm = normalize_browser_type(imp)
            ret = c.impersonate(norm, default_headers=True)
            if ret == 0:
                return imp, notes
            notes.append(f"impersonation '{imp}' unsupported (code {ret}); trying next")
        except Exception as e:  # noqa: BLE001
            notes.append(f"impersonation '{imp}' unavailable ({e}); trying next")
        finally:
            c.close()
    return None, notes


# ─── Config ─────────────────────────────────────────────────────────────────
@dataclass
class Config:
    url: str
    target_type: str = "webpage"
    method: str = "GET"
    custom_headers: dict = field(default_factory=dict)
    cookies: str = ""
    data: str | None = None
    delay_mode: str = "burst"
    delay_seconds: float = 0.0
    rps: float | None = None
    timeout: float = 10.0
    max_requests: int = DEFAULT_MAX_REQUESTS
    concurrency: int = 1
    proxy: str | None = None
    mode: str = "scan"          # scan | discover
    window: float = 60.0        # discover: window length in seconds
    verify: bool = True
    follow_redirects: bool = True
    expected_status: int | None = None
    max_duration: float | None = None

    def build_headers(self) -> dict:
        headers = dict(WEBPAGE_HEADERS if self.target_type == "webpage" else API_HEADERS)
        headers.update(self.custom_headers)
        if self.cookies:
            headers["Cookie"] = self.cookies
        if self.data is not None and not any(k.lower() == "content-type" for k in headers):
            stripped = self.data.lstrip()
            if self.target_type == "api" and stripped.startswith(("{", "[")):
                headers["Content-Type"] = "application/json"
        return headers


# ─── Detector ────────────────────────────────────────────────────────────────
class RateLimitDetector:
    def __init__(self, config: Config, quiet: bool = False):
        self.config = config
        self.quiet = quiet
        self.results: list[RequestResult] = []
        self.baseline_body_sizes: list[int] = []
        self.baseline_time_samples: list[float] = []
        self.baseline_body_mean: float | None = None
        self.baseline_body_stdev: float = 0.0
        self.baseline_time_mean: float | None = None
        self.baseline_time_stdev: float = 0.0
        self.baseline_noisy = False
        self.baseline_status: int | None = config.expected_status
        self.baseline_has_captcha_widget: bool | None = None
        self.baseline_soft_rl_sigs: set[str] = set()
        self.baseline_final_path: str | None = None
        self.ambiguous_503_count = 0
        self.retry_after_seconds: float | None = None
        self.backends_seen: set[str] = set()
        self.backends_by_header: dict[str, set[str]] = {}
        self.rate_limit_detected = False
        self.detection_reason = ""
        self.detection_request_num = 0
        self.signal_type: str | None = None
        self.stopped_early: str | None = None
        self.run_start: float = 0.0
        self.run_elapsed: float = 0.0
        self.waf_challenge_detected = False
        self.waf_type = ""
        self.ip_reputation_issue = False
        self.rate_limit_headers_found: dict = {}
        self.header_remaining_exhausted = False
        self.status_code_counts: dict = {}
        self.connection_errors = 0
        self.timeout_errors = 0
        self.body_size_shifts = 0
        self.consecutive_body_shifts = 0
        self.recent_shifted_sizes: list[int] = []
        self.shifted_latency_hits = 0
        self.redirect_shifts = 0
        self.ever_connected = False
        self.target_unreachable = False
        self.threshold_estimate: int | None = None
        self.started_at = ""
        self._sem: asyncio.Semaphore | None = None
        self._window_deadline: float | None = None

    def _effective_block_codes(self) -> set[int]:
        if self.config.expected_status is not None:
            return BLOCK_STATUS_CODES - {self.config.expected_status}
        return BLOCK_STATUS_CODES

    def _has_multiple_backends(self) -> bool:
        return any(len(vals) > 1 for vals in self.backends_by_header.values())

    def _effective_timeout(self) -> float:
        t = float(self.config.timeout)
        now = time.monotonic()
        if self.config.max_duration is not None and self.run_start > 0:
            rem = (self.run_start + self.config.max_duration) - now
            t = min(t, max(0.5, rem))
        if self._window_deadline is not None:
            rem = self._window_deadline - now
            t = min(t, max(0.5, rem))
        return t

    # ── networking ──
    async def send_request(self, session: AsyncSession, req_num: int) -> RequestResult:
        result = RequestResult(request_num=req_num)
        sem = self._sem
        if sem is not None:
            await sem.acquire()
        start = time.monotonic()
        result.sent_at = start
        try:
            kwargs = dict(
                headers=self.config.build_headers(),
                timeout=self._effective_timeout(),
                allow_redirects=self.config.follow_redirects,
                stream=True,
            )
            if self.config.data is not None and self.config.method != "HEAD":
                kwargs["data"] = self.config.data
            resp = await session.request(self.config.method, self.config.url, **kwargs)
            result.status = resp.status_code
            result.final_url = str(getattr(resp, "url", "") or "")
            result.redirect_count = int(getattr(resp, "redirect_count", 0) or 0)
            resp_headers = dict(resp.headers) if resp.headers else {}

            collected = bytearray()
            streamed = 0
            try:
                async for chunk in resp.aiter_content():
                    streamed += len(chunk)
                    if len(collected) < MAX_BODY_BYTES:
                        collected.extend(chunk[:MAX_BODY_BYTES - len(collected)])
            finally:
                await resp.aclose()
            elapsed = time.monotonic() - start

            body = collected.decode("utf-8", errors="replace")
            result.response_time = elapsed
            if self.config.method == "HEAD":
                content_length = None
                for hk, hv in resp_headers.items():
                    if hk.lower() == "content-length":
                        content_length = to_int(str(hv), -1)
                        break
                result.body_size = content_length if content_length is not None and content_length >= 0 else streamed
            else:
                result.body_size = streamed

            rl_headers = extract_rate_limit_headers(resp_headers)
            if rl_headers:
                result.rate_limit_headers = rl_headers

            result.waf_detected, result.waf_type = detect_waf(body)
            if not result.waf_detected:
                result.waf_detected, result.waf_type = detect_waf_headers(resp_headers)
            result.captcha_widget_present, widget_vendor = detect_captcha_widget(body)
            if not result.waf_type and widget_vendor:
                result.waf_type = widget_vendor
            result.soft_rl_sig = detect_soft_rate_limit(body)

            headers_lower = {k.lower(): str(v) for k, v in resp_headers.items()}
            for key in BACKEND_HEADER_KEYS:
                val = headers_lower.get(key, "").strip()
                if val:
                    result.backends.append(f"{key}: {val}")

            retry_after = parse_retry_after(resp_headers)
            if retry_after is None:
                retry_after = parse_rate_limit_reset(resp_headers)
            if retry_after is not None:
                result.retry_after = retry_after

        except Exception as e:  # noqa: BLE001 - report any transport failure
            result.response_time = time.monotonic() - start
            result.error = str(e)
        finally:
            if sem is not None:
                sem.release()
        return result

    # ── progress line ──
    def _is_clean_status(self, code: int) -> bool:
        if self.baseline_status is not None and code == self.baseline_status:
            return True
        return 200 <= code < 400

    def _progress(self, r: RequestResult, warning: str = ""):
        if self.quiet:
            return
        s = r.status
        block_codes = self._effective_block_codes()
        if s in RATE_LIMIT_STATUS_CODES or s in block_codes:
            sc = f"{C.RED}{s}{C.RESET}"
        elif s == 0:
            sc = f"{C.RED}ERR{C.RESET}"
        elif self._is_clean_status(s):
            sc = f"{C.GREEN}{s}{C.RESET}"
        else:
            sc = f"{C.YELLOW}{s}{C.RESET}"
        if r.response_time > 5.0:
            rt = f"{C.RED}{r.response_time:.2f}s{C.RESET}"
        elif r.response_time > 2.0:
            rt = f"{C.YELLOW}{r.response_time:.2f}s{C.RESET}"
        else:
            rt = f"{C.DIM}{r.response_time:.2f}s{C.RESET}"
        line = f"  {C.DIM}#{r.request_num:>4}{C.RESET}  status={sc}  time={rt}  size={r.body_size:>7}B"
        if warning:
            line += f"  {C.YELLOW}⚠ {warning}{C.RESET}"
        eprint(line)

    @staticmethod
    def _url_identity(url: str) -> str | None:
        if not url:
            return None
        p = urlparse(url)
        if not p.netloc and not p.path:
            return None
        return f"{p.netloc.lower()}{p.path.rstrip('/') or '/'}"

    def _recompute_baseline_stats(self):
        sizes = self.baseline_body_sizes
        times = self.baseline_time_samples
        if not sizes:
            return
        if len(sizes) >= 2:
            self.baseline_body_mean = statistics.mean(sizes)
            self.baseline_body_stdev = statistics.stdev(sizes)
            warm_times = times
            if self.config.concurrency <= 1 and len(times) >= 3:
                rest_med = statistics.median(times[1:])
                if rest_med > 0 and times[0] > max(rest_med * 2.0, rest_med + 0.05):
                    warm_times = times[1:]
            self.baseline_time_mean = statistics.mean(warm_times)
            self.baseline_time_stdev = statistics.stdev(warm_times) if len(warm_times) >= 2 else 0.0
        else:
            self.baseline_body_mean = float(sizes[0])
            self.baseline_time_mean = times[0]
        if len(sizes) >= BASELINE_SAMPLE_SIZE and self.baseline_body_mean:
            rel_stdev = self.baseline_body_stdev / self.baseline_body_mean
            self.baseline_noisy = rel_stdev > BASELINE_NOISY_RELATIVE_STDEV

    # ── baseline sampling & ordered state accounting ──
    def _record_baseline(self, r: RequestResult):
        """Fold a result into detector counters, the baseline distribution, and
        flag a body-size shift in strict request-number order."""
        if r.error is not None:
            if "timeout" in r.error.lower() or "timed out" in r.error.lower():
                self.timeout_errors += 1
            else:
                self.connection_errors += 1
            return

        assert r.status is not None
        block_codes = self._effective_block_codes()
        self.ever_connected = True
        self.status_code_counts[r.status] = self.status_code_counts.get(r.status, 0) + 1
        if r.rate_limit_headers:
            self.rate_limit_headers_found.update(r.rate_limit_headers)

        is_non_block = (
            r.status not in block_codes
            and r.status not in RATE_LIMIT_STATUS_CODES
            and not r.waf_detected
        )
        for b in r.backends:
            self.backends_seen.add(b)
            if is_non_block and ":" in b:
                bk, bv = b.split(":", 1)
                self.backends_by_header.setdefault(bk.strip().lower(), set()).add(bv.strip())

        rem = parse_rate_limit_remaining(r.rate_limit_headers) if r.rate_limit_headers else None
        if rem is not None and rem <= 0:
            self.header_remaining_exhausted = True
        retry_after = r.retry_after
        if retry_after is None and r.rate_limit_headers:
            retry_after = parse_retry_after(r.rate_limit_headers)
            if retry_after is None:
                retry_after = parse_rate_limit_reset(r.rate_limit_headers)
            if retry_after is not None:
                r.retry_after = retry_after
        if retry_after is not None and (
            r.status in TRUE_RATE_LIMIT_STATUS_CODES
            or r.status in AMBIGUOUS_STATUS_CODES
            or r.status in block_codes
            or r.waf_detected
            or (rem is not None and rem <= 0)
        ):
            self.retry_after_seconds = retry_after

        newly_injected_widget = (
            r.captcha_widget_present and self.baseline_has_captcha_widget is False
        )
        newly_injected_soft_rl = (
            bool(r.soft_rl_sig)
            and len(self.baseline_body_sizes) >= 1
            and r.soft_rl_sig not in self.baseline_soft_rl_sigs
        )
        can_anchor = (
            not r.waf_detected
            and not newly_injected_widget
            and not newly_injected_soft_rl
            and (
                (self.config.expected_status is not None and r.status == self.config.expected_status)
                or (
                    self.config.expected_status is None
                    and 200 <= r.status < 500
                    and r.status not in block_codes
                    and r.status not in RATE_LIMIT_STATUS_CODES
                )
            )
        )
        if can_anchor and self.baseline_status is None:
            self.baseline_status = r.status

        admitted_to_baseline = False
        if (
            can_anchor
            and self.baseline_status is not None
            and r.status == self.baseline_status
            and len(self.baseline_body_sizes) < BASELINE_SAMPLE_SIZE
        ):
            outlier_in_calibration = False
            if len(self.baseline_body_sizes) >= 3:
                med = statistics.median(self.baseline_body_sizes)
                mad = statistics.median([abs(x - med) for x in self.baseline_body_sizes])
                robust_sd = 1.4826 * mad
                outlier_in_calibration = body_deviates(r.body_size, med, robust_sd)
            if not outlier_in_calibration:
                if not self.baseline_body_sizes:
                    self.baseline_has_captcha_widget = r.captcha_widget_present
                    if r.soft_rl_sig:
                        self.baseline_soft_rl_sigs.add(r.soft_rl_sig)
                self.baseline_body_sizes.append(r.body_size)
                self.baseline_time_samples.append(r.response_time)
                ident = self._url_identity(r.final_url)
                if ident and self.baseline_final_path is None:
                    self.baseline_final_path = ident
                self._recompute_baseline_stats()
                admitted_to_baseline = True

        if not admitted_to_baseline and len(self.baseline_body_sizes) >= 3:
            r.body_size_shifted = body_deviates(
                r.body_size, self.baseline_body_mean, self.baseline_body_stdev)
            if r.body_size_shifted:
                self.body_size_shifts += 1
                self.consecutive_body_shifts += 1
                self.recent_shifted_sizes.append(r.body_size)
                if self._latency_deviates(r.response_time):
                    self.shifted_latency_hits += 1
            else:
                self.consecutive_body_shifts = 0
                self.recent_shifted_sizes.clear()

    def _is_prior_clean(self, rr: RequestResult) -> bool:
        block_codes = self._effective_block_codes()
        if rr.error is not None or rr.waf_detected or rr.status is None:
            return False
        if self.config.expected_status is not None:
            return rr.status == self.config.expected_status
        return (
            200 <= rr.status < 500
            and rr.status not in block_codes
            and rr.status not in RATE_LIMIT_STATUS_CODES
        )

    # ── per-result evaluation (order-tolerant) ──
    def _evaluate(self, r: RequestResult) -> tuple[bool, str, str | None]:
        n = r.request_num
        block_codes = self._effective_block_codes()
        prior_clean = any(
            rr.request_num < n and self._is_prior_clean(rr)
            for rr in self.results
        )
        if not prior_clean and r.error is None and (r.status in block_codes or r.waf_detected):
            self._progress(r, "early block/challenge — possible pre-existing block / auth / IP reputation")
            early_blocks = sum(
                1 for rr in self.results
                if rr.request_num <= n and rr.error is None and (rr.status in block_codes or rr.waf_detected)
            )
            if early_blocks >= 3:
                self.ip_reputation_issue = True
                if r.waf_detected:
                    self.waf_challenge_detected = True
                    self.waf_type = r.waf_type
                auth_hint = (
                    " (tip: pass --expected-status 401 if probing a login endpoint whose normal failure is 401)"
                    if all(rr.status == 401 for rr in self.results if rr.request_num <= n and rr.error is None)
                    else ""
                )
                return (
                    True,
                    "Blocked/challenged on the first requests with no clean response in "
                    "between — pre-existing block (IP reputation, geo-block, or authentication "
                    f"required), not a rate limit{auth_hint}",
                    "ip_reputation",
                )
            return False, "", None

        if r.waf_detected:
            self.waf_challenge_detected = True
            self.waf_type = r.waf_type
            if r.status in TRUE_RATE_LIMIT_STATUS_CODES:
                self._progress(r, f"RATE LIMIT STATUS CODE ({r.waf_type})")
                return (
                    True,
                    self._with_retry_after(f"HTTP {r.status} ({r.waf_type}) returned at request #{n}"),
                    "rate_limit",
                )
            self._progress(r, f"{r.waf_type} challenge detected")
            return (
                True,
                self._with_retry_after(
                    f"{r.waf_type} challenge/captcha triggered (HTTP {r.status}) at request #{n}"
                ),
                "waf_challenge",
            )

        if r.status in TRUE_RATE_LIMIT_STATUS_CODES:
            self._progress(r, "RATE LIMIT STATUS CODE")
            return (True, self._with_retry_after(f"HTTP {r.status} returned at request #{n}"),
                    "rate_limit")

        if r.status in AMBIGUOUS_STATUS_CODES:
            self.ambiguous_503_count += 1
            if self.ambiguous_503_count < AMBIGUOUS_503_CORROBORATION:
                self._progress(r, "503 service unavailable (possible limit or outage)")
                return False, "", None
            self._progress(r, "repeated 503 — possible limit (not a confirmed 429)")
            return (True, self._with_retry_after(
                f"HTTP 503 returned {self.ambiguous_503_count}x (latest at request #{n}) "
                f"— service unavailable / possible rate limit, not a confirmed 429"),
                "rate_limit_ambiguous")

        if r.status in block_codes and self.baseline_status is not None and self.baseline_status != r.status:
            self._progress(r, "status code shifted to block")
            return (True, self._with_retry_after(
                f"Status shifted from {self.baseline_status} to {r.status} at request #{n}"),
                "block_status_shift")

        # Passive CAPTCHA widget newly injected mid-run (was absent on clean baseline).
        if (
            r.captcha_widget_present
            and self.baseline_has_captcha_widget is False
            and not self.waf_challenge_detected
        ):
            self.waf_challenge_detected = True
            self.waf_type = r.waf_type or "Generic WAF"
            self._progress(r, f"{self.waf_type} CAPTCHA widget injected")
            return True, f"{self.waf_type} CAPTCHA widget injected into response at request #{n}", "waf_challenge"

        # Redirect shift to a login/challenge/block destination after a stable baseline URL.
        cur_ident = self._url_identity(r.final_url)
        if (
            cur_ident
            and self.baseline_final_path
            and cur_ident != self.baseline_final_path
            and (
                r.redirect_count > 0
                or any(kw in cur_ident for kw in REDIRECT_BLOCK_PATH_KEYWORDS)
            )
        ):
            self.redirect_shifts += 1
            if any(kw in cur_ident for kw in REDIRECT_BLOCK_PATH_KEYWORDS) or self.redirect_shifts >= 2:
                self._progress(r, f"redirected to {cur_ident}")
                return (
                    True,
                    f"Redirected away from baseline URL to '{r.final_url}' at request #{n}",
                    "block_status_shift",
                )

        # Differential soft rate-limit message inside an HTTP 200/clean status body.
        if (
            r.soft_rl_sig
            and len(self.baseline_body_sizes) >= 1
            and r.soft_rl_sig not in self.baseline_soft_rl_sigs
        ):
            self._progress(r, f"soft rate-limit body ('{r.soft_rl_sig}')")
            return (
                True,
                self._with_retry_after(
                    f"Soft rate-limit message ({r.soft_rl_sig!r}) appeared in HTTP {r.status} "
                    f"body at request #{n}"
                ),
                "silent_block" if r.status == self.baseline_status else "rate_limit",
            )

        if r.body_size_shifted and len(self.baseline_body_sizes) >= 3 and self.body_size_shifts >= 3:
            status_corroborates = self.baseline_status is not None and r.status != self.baseline_status
            latency_corroborates = self._latency_deviates(r.response_time) or self.shifted_latency_hits >= 2
            sustained_stub = False
            if self.consecutive_body_shifts >= SUSTAINED_BODY_SHIFT_STREAK:
                tail = self.recent_shifted_sizes[-SUSTAINED_BODY_SHIFT_STREAK:]
                tail_mean = statistics.mean(tail)
                tail_sd = statistics.stdev(tail) if len(tail) > 1 else 0.0
                if tail_mean == 0 or (tail_sd / max(tail_mean, 1.0)) < 0.15:
                    sustained_stub = True
            if status_corroborates or latency_corroborates or sustained_stub:
                corroboration = (
                    "status" if status_corroborates
                    else "latency" if latency_corroborates
                    else f"{self.consecutive_body_shifts}x consistent stub"
                )
                self._progress(r, f"response body changed significantly ({corroboration}-corroborated)")
                return (True, (f"Response body size shifted significantly at request #{n}, "
                               f"corroborated by {corroboration} (possible silent block)"),
                        "silent_block")
            self._progress(r, "body size shifted (uncorroborated — possibly dynamic content)")
            return False, "", None

        if r.error:
            self._progress(r, f"connection error: {r.error[:50]}")
            if not self.ever_connected and self.connection_errors + self.timeout_errors >= 3:
                self.target_unreachable = True
                return (True, "Target appears unreachable (no successful connection). Check URL, network, or firewall.",
                        "unreachable")
            if self.ever_connected and self.connection_errors + self.timeout_errors >= 5 and n > 5:
                return (True, (f"Connection drops after successful requests "
                              f"({self.connection_errors} errors, {self.timeout_errors} timeouts) "
                              f"by request #{n} — likely rate limiting"),
                        "connection_drop")
            return False, "", None

        if r.rate_limit_headers:
            rem = parse_rate_limit_remaining(r.rate_limit_headers)
            if rem is not None and rem <= 0:
                self.header_remaining_exhausted = True
                self._progress(r, "rate limit remaining = 0")
                return (True, self._with_retry_after(
                    f"Rate limit header shows 0 remaining at request #{n}"),
                    "rate_limit_header")

        warning = "body size shifted" if r.body_size_shifted else ""
        self._progress(r, warning)
        return False, "", None

    def _counts_toward_allowance(self, r: RequestResult) -> bool:
        if r.error is not None or r.waf_detected or r.body_size_shifted or r.status is None:
            return False
        if r.soft_rl_sig and r.soft_rl_sig not in self.baseline_soft_rl_sigs:
            return False
        cur_ident = self._url_identity(r.final_url)
        if (
            cur_ident
            and self.baseline_final_path
            and cur_ident != self.baseline_final_path
            and (r.redirect_count > 0 or any(kw in cur_ident for kw in REDIRECT_BLOCK_PATH_KEYWORDS))
        ):
            return False
        if self.baseline_status is not None:
            return r.status == self.baseline_status
        block_codes = self._effective_block_codes()
        return (
            200 <= r.status < 500
            and r.status not in block_codes
            and r.status not in RATE_LIMIT_STATUS_CODES
        )

    def _mark_detected(self, reason: str, req_num: int, signal_type: str | None = None):
        self.detection_reason = reason
        self.detection_request_num = req_num
        self.signal_type = signal_type
        self.rate_limit_detected = signal_type not in ("unreachable", "ip_reputation")
        if self.threshold_estimate is None and self.rate_limit_detected:
            inclusive = signal_type in ("rate_limit_header", "throttling_trend")
            self.threshold_estimate = sum(
                1 for rr in self.results
                if (rr.request_num <= req_num if inclusive else rr.request_num < req_num)
                and self._counts_toward_allowance(rr)
            )

    def _with_retry_after(self, reason: str) -> str:
        if self.retry_after_seconds is not None and "Retry-After" not in reason:
            return f"{reason} (server requested Retry-After: {self.retry_after_seconds:.0f}s)"
        return reason

    def _threshold_confidence(self) -> str | None:
        if self.threshold_estimate is None:
            return None
        if self._has_multiple_backends():
            return "low — distributed backends detected, single-source-IP allowance may not generalise"
        if self.baseline_noisy:
            return "medium — noisy baseline (high response variance)"
        return "high"

    def _latency_deviates(self, response_time: float) -> bool:
        if self.baseline_time_mean is None:
            return False
        diff = abs(response_time - self.baseline_time_mean)
        if self.baseline_time_stdev > 0:
            floor = max(BASELINE_ABS_FLOOR_SECONDS, BASELINE_REL_FLOOR_LATENCY * self.baseline_time_mean)
            return diff > BASELINE_STDEV_K * self.baseline_time_stdev and diff > floor
        return response_time > max(self.baseline_time_mean * 2, self.baseline_time_mean + BASELINE_ABS_FLOOR_SECONDS)

    def _corroborating_signal_count(self) -> int:
        """How many independent signals agree a limit/block exists."""
        signals = 0
        if any(rr.status in TRUE_RATE_LIMIT_STATUS_CODES for rr in self.results):
            signals += 1
        if self.ambiguous_503_count >= AMBIGUOUS_503_CORROBORATION:
            signals += 1
        if self.waf_challenge_detected:
            signals += 1
        if self.ip_reputation_issue:
            signals += 1
        if self.body_size_shifts >= 3:
            signals += 1
        if self.header_remaining_exhausted or self.retry_after_seconds is not None:
            signals += 1
        return signals

    def _detection_confidence(self) -> str | None:
        if not self.rate_limit_detected and not self.target_unreachable and not self.ip_reputation_issue:
            return None
        if self.target_unreachable:
            return "low — target never confirmed reachable, can't rule out a network/firewall issue"
        if self.ip_reputation_issue:
            return "high" if not self._has_multiple_backends() else "medium"
        score = 0
        score += 1 if len(self.results) >= 10 else 0
        score += 1 if not self.baseline_noisy else 0
        score += 1 if not self._has_multiple_backends() else 0
        score += 1 if self._corroborating_signal_count() >= 2 else 0
        if score >= 3:
            return "high"
        if score >= 2:
            return "medium"
        return "low"

    def _duration_cap_exceeded(self) -> bool:
        if self.config.max_duration is None:
            return False
        return (time.monotonic() - self.run_start) >= self.config.max_duration

    def _stop_for_duration_cap(self):
        self.stopped_early = (
            f"max-duration cap ({self.config.max_duration:.0f}s) reached — stopping to avoid "
            f"over-scanning the target and risking this source IP getting blocked for "
            f"follow-up manual testing"
        )
        if not self.quiet:
            eprint(f"  {C.YELLOW}⚠ {self.stopped_early}{C.RESET}")

    async def _pace(self, sent_count: int, stream_start: float):
        cfg = self.config
        if cfg.rps is not None and cfg.rps > 0:
            target_time = stream_start + (sent_count / cfg.rps)
            wait = target_time - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
        elif cfg.delay_seconds > 0:
            await asyncio.sleep(cfg.delay_seconds)

    # ── throttling trend via regression slope, normalised against the baseline ──
    def _throttling_trend(self) -> tuple[bool, str]:
        pts = [(r.request_num, r.response_time) for r in self.results if r.error is None]
        if len(pts) < 20:
            return False, ""
        # 3-point rolling median filter rejects isolated 1-request network jitter
        # spikes without clipping genuine monotonic ramps at the tail of the run.
        xs = [float(p[0]) for p in pts]
        raw_ys = [p[1] for p in pts]
        ys = [raw_ys[0]] + [
            statistics.median((raw_ys[i - 1], raw_ys[i], raw_ys[i + 1]))
            for i in range(1, len(raw_ys) - 1)
        ] + [raw_ys[-1]]

        slope = linreg_slope(xs, ys)
        early = statistics.median(ys[:10])
        late = statistics.median(ys[-10:])

        baseline_mean = self.baseline_time_mean if self.baseline_time_mean else early
        baseline_stdev = self.baseline_time_stdev if self.baseline_time_mean else 0.0
        if baseline_mean <= 0:
            return False, ""

        span = max(int(xs[-1] - xs[0]), 1)
        relative_slope = slope / baseline_mean
        total_relative_change = (slope * span) / baseline_mean
        if baseline_stdev > 0:
            late_deviation = (late - baseline_mean) / baseline_stdev
            deviation_sig = late_deviation > 3
            deviation_desc = f"{late_deviation:.1f}σ above baseline"
        else:
            late_deviation = (late - baseline_mean) / baseline_mean
            deviation_sig = late_deviation > 0.5
            deviation_desc = f"{late_deviation * 100:.0f}% above baseline"

        latency_floor = max(BASELINE_ABS_FLOOR_SECONDS, BASELINE_REL_FLOOR_LATENCY * baseline_mean)
        if (
            (relative_slope > 0.03 or total_relative_change > 0.5)
            and deviation_sig
            and (late - baseline_mean) > latency_floor
        ):
            return True, (
                f"Response time trending up: {early:.3f}s → {late:.3f}s "
                f"(baseline {baseline_mean:.3f}s, slope {relative_slope * 100:.1f}%/req, "
                f"+{total_relative_change * 100:.0f}% over {span} reqs, "
                f"{deviation_desc}) — possible progressive throttling"
            )
        return False, ""

    # ── SCAN strategy: sequential or concurrent waves ──
    async def run_scan(self, session: AsyncSession):
        cfg = self.config
        counter = 0
        stop = False
        stream_start = time.monotonic()
        self._sem = asyncio.Semaphore(max(1, cfg.concurrency))
        self._window_deadline = None

        async def one(req_num: int):
            return await self.send_request(session, req_num)

        try:
            if cfg.concurrency <= 1:
                for req_num in range(1, cfg.max_requests + 1):
                    if self._duration_cap_exceeded():
                        self._stop_for_duration_cap()
                        return
                    r = await one(req_num)
                    self.results.append(r)
                    self._record_baseline(r)
                    detected, reason, signal_type = self._evaluate(r)
                    if detected:
                        self._mark_detected(reason, req_num, signal_type)
                        return
                    if req_num >= 20 and req_num % 10 == 0:
                        t, why = self._throttling_trend()
                        if t:
                            self._mark_detected(why, req_num, "throttling_trend")
                            return
                    if self._duration_cap_exceeded():
                        self._stop_for_duration_cap()
                        return
                    if req_num < cfg.max_requests:
                        await self._pace(req_num, stream_start)
            else:
                while counter < cfg.max_requests and not stop:
                    if self._duration_cap_exceeded():
                        self._stop_for_duration_cap()
                        return
                    wave = min(cfg.concurrency, cfg.max_requests - counter)
                    nums = list(range(counter + 1, counter + wave + 1))
                    counter += wave
                    batch = await asyncio.gather(*(one(n) for n in nums))
                    batch.sort(key=lambda r: r.request_num)
                    for r in batch:
                        self.results.append(r)
                        self._record_baseline(r)
                        detected, reason, signal_type = self._evaluate(r)
                        if detected and self.signal_type is None:
                            self._mark_detected(reason, r.request_num, signal_type)
                            stop = True
                            break
                    if stop:
                        return
                    t, why = self._throttling_trend()
                    if t:
                        self._mark_detected(why, len(self.results), "throttling_trend")
                        return
                    if self._duration_cap_exceeded():
                        self._stop_for_duration_cap()
                        return
                    if counter < cfg.max_requests:
                        await self._pace(counter, stream_start)

            if self.signal_type is None:
                t, why = self._throttling_trend()
                if t:
                    self._mark_detected(why, len(self.results), "throttling_trend")
        finally:
            self._sem = None

    # ── DISCOVER strategy: measure the actual allowance per window ──
    async def run_discover(self, session: AsyncSession):
        """Send a steady stream and record how many requests succeed before the
        first limit signal within the window. Reports an allowance estimate."""
        cfg = self.config
        if not self.quiet:
            eprint(f"  {C.DIM}discover mode: measuring allowance over a "
                   f"{cfg.window:.0f}s window (max {cfg.max_requests} requests){C.RESET}")
        window_start = time.monotonic()
        self._window_deadline = window_start + cfg.window
        self._sem = asyncio.Semaphore(max(1, cfg.concurrency))
        ok_before_limit = 0
        limited_at: int | None = None
        block_codes = self._effective_block_codes()

        def process(r: RequestResult) -> bool:
            """Fold one result in; return True once the first limit signal is seen."""
            nonlocal ok_before_limit, limited_at
            self.results.append(r)
            self._record_baseline(r)
            detected, reason, signal_type = self._evaluate(r)

            is_clean_success = self._counts_toward_allowance(r)
            if is_clean_success and signal_type == "rate_limit_header":
                ok_before_limit += 1

            is_limit_signal = (
                r.status in TRUE_RATE_LIMIT_STATUS_CODES
                or (r.status in AMBIGUOUS_STATUS_CODES
                    and self.ambiguous_503_count >= AMBIGUOUS_503_CORROBORATION)
                or (r.status in block_codes and self.baseline_status is not None and r.status != self.baseline_status)
                or (r.waf_detected and self.baseline_status is not None)
            )
            if (detected or is_limit_signal) and limited_at is None:
                limited_at = r.request_num
                if signal_type is None:
                    if r.waf_detected:
                        signal_type = "waf_challenge"
                    elif r.status in TRUE_RATE_LIMIT_STATUS_CODES:
                        signal_type = "rate_limit"
                    elif r.status in AMBIGUOUS_STATUS_CODES:
                        signal_type = "rate_limit_ambiguous"
                    elif r.status in block_codes:
                        signal_type = "block_status_shift"
                self._mark_detected(
                    self._with_retry_after(reason or f"first limit signal at request #{r.request_num}"),
                    r.request_num,
                    signal_type,
                )
                if signal_type in ("unreachable", "ip_reputation"):
                    self.threshold_estimate = None
                else:
                    self.threshold_estimate = ok_before_limit
                return True
            if is_clean_success:
                ok_before_limit += 1
            return False

        try:
            counter = 0
            stop = False
            while counter < cfg.max_requests and not stop:
                if time.monotonic() >= self._window_deadline:
                    break
                if self._duration_cap_exceeded():
                    self._stop_for_duration_cap()
                    break
                wave = min(max(cfg.concurrency, 1), cfg.max_requests - counter)
                nums = list(range(counter + 1, counter + wave + 1))
                counter += wave
                batch = await asyncio.gather(*(self.send_request(session, n) for n in nums))
                batch.sort(key=lambda r: r.request_num)
                for r in batch:
                    if process(r):
                        stop = True
                        break
                if stop:
                    break
                if counter >= 20 and (counter % 10 == 0 or cfg.concurrency > 1):
                    t, why = self._throttling_trend()
                    if t:
                        limited_at = len(self.results)
                        self._mark_detected(why, limited_at, "throttling_trend")
                        self.threshold_estimate = ok_before_limit
                        break
                if time.monotonic() >= self._window_deadline:
                    break
                if self._duration_cap_exceeded():
                    self._stop_for_duration_cap()
                    break
                if counter < cfg.max_requests:
                    await self._pace(counter, window_start)

            elapsed = time.monotonic() - window_start
            if limited_at is None and self.signal_type is None:
                t, why = self._throttling_trend()
                if t:
                    limited_at = len(self.results)
                    self._mark_detected(why, limited_at, "throttling_trend")
                    self.threshold_estimate = ok_before_limit
                elif not self.quiet:
                    eprint(f"  {C.GREEN}No limit hit{C.RESET} — {ok_before_limit} requests "
                           f"succeeded in {elapsed:.1f}s with no throttling.")
        finally:
            self._sem = None
            self._window_deadline = None

    async def run(self):
        if AsyncSession is None:
            sys.stderr.write(
                "\n  ✖  Missing dependency: curl_cffi\n"
                "     Install it with:  pip install curl_cffi\n\n"
            )
            sys.exit(2)
        cfg = self.config
        self.run_start = time.monotonic()
        self.started_at = datetime.now(timezone.utc).isoformat()
        if not self.quiet:
            pacing_desc = (
                f"{cfg.rps:g} req/s" if cfg.rps
                else f"{cfg.delay_mode} ({cfg.delay_seconds}s)"
            )
            eprint(f"  {C.BOLD}Target:{C.RESET}      {cfg.url}")
            eprint(f"  {C.BOLD}Type:{C.RESET}        {cfg.target_type}   "
                   f"{C.BOLD}Method:{C.RESET} {cfg.method}")
            eprint(f"  {C.BOLD}Mode:{C.RESET}        {cfg.mode}   "
                   f"{C.BOLD}Concurrency:{C.RESET} {cfg.concurrency}   "
                   f"{C.BOLD}Pacing:{C.RESET} {pacing_desc}")
            if cfg.proxy:
                eprint(f"  {C.BOLD}Proxy:{C.RESET}       {cfg.proxy}")
            if cfg.expected_status is not None:
                eprint(f"  {C.BOLD}Baseline:{C.RESET}    expecting HTTP {cfg.expected_status}")
            eprint(f"  {C.BOLD}Max:{C.RESET}         {cfg.max_requests} requests"
                   + (f"   {C.BOLD}Max duration:{C.RESET} {cfg.max_duration:.0f}s" if cfg.max_duration else ""))
            eprint(f"\n{'─' * 64}")
            eprint(f"  {C.DIM}{'#':>5}  {'status':>8}  {'time':>10}  {'size':>10}  notes{C.RESET}")
            eprint(f"{'─' * 64}")

        base_kwargs: dict = {"max_clients": max(10, cfg.concurrency)}
        if cfg.proxy:
            base_kwargs["proxies"] = {"http": cfg.proxy, "https": cfg.proxy}
        if not cfg.verify:
            base_kwargs["verify"] = False

        imp, imp_notes = select_impersonation(BROWSER_IMPERSONATIONS)
        if not self.quiet:
            for note in imp_notes:
                eprint(f"  {C.DIM}{note}{C.RESET}")
        if imp is not None:
            session = AsyncSession(impersonate=imp, **base_kwargs)
        else:
            if not self.quiet:
                eprint(f"  {C.YELLOW}⚠ No browser impersonation profile available — "
                       f"continuing without one.{C.RESET}")
            session = AsyncSession(**base_kwargs)

        async with session:
            t0 = time.monotonic()
            try:
                if cfg.mode == "discover":
                    await self.run_discover(session)
                else:
                    await self.run_scan(session)
            finally:
                self.run_elapsed = max(time.monotonic() - t0, 0.0)

    # ── reporting ──
    def rate_metrics(self) -> dict:
        """Compute per-second (RPS) and per-minute (RPM) rate-limit metrics."""
        cutoff = self.detection_request_num if self.rate_limit_detected and self.detection_request_num else len(self.results)
        inclusive = self.signal_type in ("rate_limit_header", "throttling_trend") or not self.rate_limit_detected
        clean_reqs = sum(
            1 for r in self.results
            if (r.request_num <= cutoff if inclusive else r.request_num < cutoff)
            and self._counts_toward_allowance(r)
        )
        allowance = self.threshold_estimate if self.threshold_estimate is not None else (
            clean_reqs if self.rate_limit_detected and self.signal_type not in ("unreachable", "ip_reputation") else None
        )

        relevant = [
            r for r in self.results
            if (r.request_num <= cutoff if inclusive else r.request_num < cutoff)
        ] or [r for r in self.results if r.request_num <= cutoff]
        sent_times = [r.sent_at for r in relevant if r.sent_at > 0]
        end_times = [r.sent_at + r.response_time for r in relevant if r.sent_at > 0]
        if sent_times and end_times and max(end_times) > min(sent_times):
            elapsed = max(end_times) - min(sent_times)
        elif getattr(self, "run_elapsed", 0.0) > 0:
            elapsed = self.run_elapsed
        else:
            total_rt = sum(r.response_time for r in relevant if r.response_time > 0)
            elapsed = total_rt / max(self.config.concurrency, 1)

        active_count = allowance if allowance is not None else clean_reqs
        observed_rps = round(active_count / elapsed, 2) if elapsed > 0 and active_count > 0 else None
        observed_rpm = round((active_count / elapsed) * 60.0, 1) if elapsed > 0 and active_count > 0 else None

        header_limit, header_window = parse_rate_limit_policy(self.rate_limit_headers_found)
        effective_quota = allowance if allowance is not None else header_limit

        window_s: float | None = None
        window_source: str | None = None
        if header_window and header_window > 0:
            window_s = header_window
            window_source = "header_policy"
        elif self.retry_after_seconds and self.retry_after_seconds > 0:
            window_s = self.retry_after_seconds
            window_source = "retry_after"
        elif self.config.mode == "discover" and self.config.window > 0 and effective_quota is not None:
            window_s = self.config.window
            window_source = "discover_window"
        elif elapsed > 0 and effective_quota is not None:
            window_s = round(elapsed, 4)
            window_source = "elapsed"

        allowed_rps = (
            round(effective_quota / window_s, 2)
            if effective_quota is not None and window_s and window_s > 0
            else None
        )
        allowed_rpm = (
            round((effective_quota / window_s) * 60.0, 1)
            if effective_quota is not None and window_s and window_s > 0
            else None
        )

        return {
            "clean_requests": clean_reqs,
            "elapsed_seconds": round(elapsed, 3) if elapsed > 0 else 0.0,
            "observed_rps": observed_rps,
            "observed_rpm": observed_rpm,
            "allowed_requests": effective_quota,
            "window_seconds": round(window_s, 2) if window_s is not None else None,
            "window_source": window_source,
            "allowed_rps": allowed_rps,
            "allowed_rpm": allowed_rpm,
            "header_limit": header_limit,
        }

    def report_dict(self) -> dict:
        times = [r.response_time for r in self.results if r.error is None]
        stats = {}
        if times:
            sorted_times = sorted(times)
            stats = {
                "count": len(times),
                "avg": round(statistics.mean(times), 4),
                "min": round(sorted_times[0], 4),
                "max": round(sorted_times[-1], 4),
                "stdev": round(statistics.stdev(times), 4) if len(times) > 1 else 0.0,
                "p50": round(percentile(sorted_times, 50), 4),
                "p90": round(percentile(sorted_times, 90), 4),
                "p95": round(percentile(sorted_times, 95), 4),
                "p99": round(percentile(sorted_times, 99), 4),
            }
        rate_info = self.rate_metrics()
        return {
            "tool": "rl-d",
            "version": VERSION,
            "started_at": self.started_at,
            "target": self.config.url,
            "target_type": self.config.target_type,
            "method": self.config.method,
            "mode": self.config.mode,
            "concurrency": self.config.concurrency,
            "rps": self.config.rps,
            "requests_sent": len(self.results),
            "rate_limit_detected": self.rate_limit_detected,
            "detection_reason": self.detection_reason or None,
            "detection_request_num": self.detection_request_num or None,
            "signal_type": self.signal_type,
            "detection_confidence": self._detection_confidence(),
            "measurement_scope": MEASUREMENT_SCOPE,
            "stopped_early": self.stopped_early,
            "threshold_estimate": self.threshold_estimate,
            "threshold_confidence": self._threshold_confidence(),
            "allowed_rps": rate_info["allowed_rps"],
            "allowed_rpm": rate_info["allowed_rpm"],
            "observed_rps": rate_info["observed_rps"],
            "rate_calculation": rate_info,
            "retry_after_seconds": self.retry_after_seconds,
            "waf_challenge_detected": self.waf_challenge_detected,
            "waf_type": self.waf_type or None,
            "ip_reputation_issue": self.ip_reputation_issue,
            "target_unreachable": self.target_unreachable,
            "rate_limit_headers": self.rate_limit_headers_found,
            "status_code_counts": self.status_code_counts,
            "backends_seen": sorted(self.backends_seen),
            "multiple_backends": self._has_multiple_backends(),
            "connection_errors": self.connection_errors,
            "timeout_errors": self.timeout_errors,
            "response_time": stats,
            "baseline": {
                "status": self.baseline_status,
                "sample_count": len(self.baseline_body_sizes),
                "body_mean": round(self.baseline_body_mean, 1) if self.baseline_body_mean is not None else None,
                "body_stdev": round(self.baseline_body_stdev, 1),
                "time_mean": round(self.baseline_time_mean, 4) if self.baseline_time_mean is not None else None,
                "time_stdev": round(self.baseline_time_stdev, 4),
                "noisy": self.baseline_noisy,
            },
        }

    def print_report(self):
        if self.quiet:
            return
        rate_info = self.rate_metrics()
        eprint(f"\n{'═' * 64}")
        eprint(f"  {C.BOLD}{C.CYAN}DETECTION REPORT{C.RESET}")
        eprint(f"{'═' * 64}\n")

        if self.target_unreachable:
            eprint(f"  {C.BOLD}Rate Limit:{C.RESET}   {C.YELLOW}INCONCLUSIVE{C.RESET}  "
                   f"(target unreachable — not a rate limit)")
        elif self.ip_reputation_issue:
            eprint(f"  {C.BOLD}Rate Limit:{C.RESET}   {C.YELLOW}INCONCLUSIVE{C.RESET}  "
                   f"(blocked/auth-gated from request #1 — not a rate limit)")
            eprint(f"  {C.BOLD}Signal type:{C.RESET}  {self.signal_type}")
            eprint(f"  {C.BOLD}Reason:{C.RESET}       {self.detection_reason}")
        elif self.rate_limit_detected:
            eprint(f"  {C.BOLD}Rate Limit:{C.RESET}   {C.RED}YES{C.RESET}  "
                   f"@ request #{self.detection_request_num}")
            eprint(f"  {C.BOLD}Signal type:{C.RESET}  {self.signal_type}")
            eprint(f"  {C.BOLD}Reason:{C.RESET}       {self.detection_reason}")
            eprint(f"  {C.BOLD}Confidence:{C.RESET}   {self._detection_confidence()}")
            if self.threshold_estimate is not None:
                eprint(f"  {C.BOLD}Allowance:{C.RESET}    ~{C.MAGENTA}{self.threshold_estimate}{C.RESET} "
                       f"successful requests before the first limit signal  "
                       f"{C.DIM}confidence: {self._threshold_confidence()}{C.RESET}")
            if rate_info["allowed_rps"] is not None or rate_info["observed_rps"] is not None:
                parts = []
                if rate_info["observed_rps"] is not None and rate_info["elapsed_seconds"] > 0:
                    parts.append(
                        f"~{C.CYAN}{rate_info['observed_rps']:.2f} req/s{C.RESET} burst "
                        f"({rate_info['clean_requests']} ok in {rate_info['elapsed_seconds']:.2f}s)"
                    )
                if (
                    rate_info["allowed_rps"] is not None
                    and rate_info["window_source"] in ("header_policy", "retry_after", "discover_window")
                ):
                    src_label = {
                        "header_policy": "policy window",
                        "retry_after": "reset window",
                        "discover_window": "discover window",
                    }[rate_info["window_source"]]
                    parts.append(
                        f"~{C.MAGENTA}{rate_info['allowed_rps']:.2f} req/s{C.RESET} sustained "
                        f"({rate_info['allowed_rpm']:.1f} req/min over {rate_info['window_seconds']:.0f}s {src_label})"
                    )
                if parts:
                    eprint(f"  {C.BOLD}Allowed Rate:{C.RESET} {'  ·  '.join(parts)}")
        else:
            eprint(f"  {C.BOLD}Rate Limit:{C.RESET}   {C.GREEN}NO{C.RESET}  "
                   f"({len(self.results)} requests sent, no limit within cap)")
            if rate_info["observed_rps"] is not None and rate_info["elapsed_seconds"] > 0:
                eprint(
                    f"  {C.BOLD}Allowed Rate:{C.RESET} >= {C.GREEN}{rate_info['observed_rps']:.2f} req/s{C.RESET} "
                    f"({rate_info['observed_rpm']:.1f} req/min — {rate_info['clean_requests']} clean requests "
                    f"in {rate_info['elapsed_seconds']:.2f}s without triggering a limit)"
                )
            if rate_info["header_limit"] is not None and rate_info["allowed_rps"] is not None:
                eprint(
                    f"  {C.BOLD}Header Quota:{C.RESET} {C.MAGENTA}{rate_info['header_limit']} req{C.RESET}"
                    + (f" / {rate_info['window_seconds']:.0f}s (~{rate_info['allowed_rps']:.2f} req/s)"
                       if rate_info["window_seconds"] else "")
                )

        eprint(f"  {C.DIM}Scope: {MEASUREMENT_SCOPE}{C.RESET}")

        if self.retry_after_seconds is not None:
            eprint(f"  {C.BOLD}Retry-After:{C.RESET}  {C.YELLOW}{self.retry_after_seconds:.0f}s{C.RESET} "
                   f"advertised by target — scan stopped rather than waiting/retrying")

        if self.baseline_noisy:
            eprint(f"  {C.YELLOW}⚠ Baseline is noisy (high response variance) — "
                   f"body/latency shift detections have lower confidence.{C.RESET}")

        if self.stopped_early:
            eprint(f"  {C.YELLOW}⚠ Stopped early: {self.stopped_early}{C.RESET}")

        times = [r.response_time for r in self.results if r.error is None]
        if times:
            sorted_times = sorted(times)
            eprint(f"\n  {C.BOLD}Response Time:{C.RESET}")
            if self.baseline_time_mean is not None:
                eprint(f"    baseline({len(self.baseline_time_samples)}): {self.baseline_time_mean:.3f}s")
            eprint(f"    avg {statistics.mean(times):.3f}s   min {sorted_times[0]:.3f}s   max {sorted_times[-1]:.3f}s"
                   + (f"   stdev {statistics.stdev(times):.3f}s" if len(times) > 1 else ""))
            eprint(f"    p50 {percentile(sorted_times, 50):.3f}s   "
                   f"p90 {percentile(sorted_times, 90):.3f}s   "
                   f"p95 {percentile(sorted_times, 95):.3f}s   "
                   f"p99 {percentile(sorted_times, 99):.3f}s")

        if self.status_code_counts:
            block_codes = self._effective_block_codes()
            eprint(f"\n  {C.BOLD}Status Codes:{C.RESET}")
            for code, count in sorted(self.status_code_counts.items()):
                bar = "█" * min(count, 40)
                if code in RATE_LIMIT_STATUS_CODES or code in block_codes:
                    color = C.RED
                elif self._is_clean_status(code):
                    color = C.GREEN
                else:
                    color = C.YELLOW
                eprint(f"    {color}{code}{C.RESET}: {count:>4}  {C.DIM}{bar}{C.RESET}")

        if self.rate_limit_headers_found:
            eprint(f"\n  {C.BOLD}Rate Limit Headers:{C.RESET}")
            for k, v in self.rate_limit_headers_found.items():
                eprint(f"    {C.MAGENTA}{k}{C.RESET}: {v}")

        eprint(f"\n  {C.BOLD}WAF/Challenge:{C.RESET}  "
               + (f"{C.RED}YES ({self.waf_type}){C.RESET}" if self.waf_challenge_detected else f"{C.GREEN}NO{C.RESET}"))
        eprint(f"  {C.BOLD}IP Reputation:{C.RESET}  "
               + (f"{C.RED}YES{C.RESET}" if self.ip_reputation_issue else f"{C.GREEN}NO{C.RESET}"))

        if self._has_multiple_backends():
            eprint(f"\n  {C.YELLOW}⚠ Multiple backends detected — "
                   f"limit counts may be distributed (false-negative risk){C.RESET}")
            for b in sorted(self.backends_seen):
                eprint(f"    {C.DIM}{b}{C.RESET}")

        if self.connection_errors or self.timeout_errors:
            eprint(f"\n  {C.BOLD}Errors:{C.RESET}  "
                   f"connection={self.connection_errors}  timeouts={self.timeout_errors}")
        eprint(f"\n{'═' * 64}\n")


BANNER = r"""
  ██████╗     ██╗                   ██████╗
  ██╔══██╗    ██║                   ██╔══██╗
  ██████╔╝    ██║         █████╗    ██║  ██║
  ██╔══██╗    ██║         ╚════╝    ██║  ██║
  ██║  ██║    ███████╗              ██████╔╝
  ╚═╝  ╚═╝    ╚══════╝              ╚═════╝
"""


def print_banner():
    """Amber startup banner (stderr). Callers decide when to suppress it."""
    eprint(f"{C.BOLD}{C.YELLOW}{BANNER.strip(chr(10))}{C.RESET}")
    eprint(f"  {C.CYAN}rate-limit · WAF · silent-block detector{C.RESET}"
           f"  {C.DIM}·  v{VERSION}{C.RESET}")
    eprint(f"  {C.DIM}authorised testing only · github.com/Surya8j/rl-d{C.RESET}\n")


# ─── Interactive wizard (fallback when no -u / -r given) ─────────────────────
def prompt_input(question: str, default: str = "", required: bool = False) -> str:
    suffix = f" [default: {default}]" if default else (" [Enter to skip]" if not required else "")
    while True:
        try:
            answer = input(f"\n  {C.CYAN}?{C.RESET} {question}{C.DIM}{suffix}{C.RESET}: ").strip()
        except EOFError as e:
            raise ValueError("Interactive input requires a TTY (pass -u/--url or -r/--request for non-interactive runs).") from e
        if answer:
            return answer
        if default:
            return default
        if required:
            eprint(f"  {C.RED}✖{C.RESET} This field is required.")
        else:
            return ""


def gather_inputs_interactive() -> Config:
    if not sys.stdin.isatty():
        raise ValueError("No --url/--request supplied and stdin is not a TTY. Pass -u/--url and -y/--yes.")
    eprint(f"  {C.BOLD}Interactive setup{C.RESET} {C.DIM}— press Enter to accept defaults{C.RESET}")
    eprint(f"{C.DIM}{'─' * 60}{C.RESET}")

    while True:
        try:
            url = normalise_url(prompt_input("Target URL", required=True))
            break
        except ValueError as e:
            eprint(f"  {C.RED}✖{C.RESET} {e} — try again.")
    target_type = prompt_input("Target type? (api / webpage)", default="webpage").lower()
    if target_type not in ("api", "webpage"):
        target_type = "webpage"
    method = prompt_input(
        f"HTTP method? ({' / '.join(HTTP_METHODS)})", default="GET"
    ).upper()
    if method not in HTTP_METHODS:
        method = "GET"

    headers = {}
    while True:
        h = prompt_input("Add a custom header? (Key: Value, blank to finish)")
        if not h:
            break
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
        else:
            eprint(f"  {C.RED}✖{C.RESET} Expected 'Key: Value'.")

    data = None
    if method not in ("GET", "HEAD"):
        data = prompt_input("Request body / data? (blank for none)") or None

    cookies = prompt_input("Cookie string?")
    rps_raw = prompt_input("Target rate in requests/sec? (blank to use delay presets)")
    rps = to_float(rps_raw, None)
    delay = "burst"
    if rps is None or rps <= 0:
        rps = None
        delay = prompt_input("Delay mode? (burst / steady / slow)", default="burst").lower()
        if delay not in DELAY_MODES:
            delay = "burst"
    conc = to_int(prompt_input("Concurrency (parallel requests)?", default="1"), 1)
    mode = prompt_input("Mode? (scan / discover)", default="scan").lower()
    if mode not in ("scan", "discover"):
        mode = "scan"
    window = 60.0
    if mode == "discover":
        window = to_float(prompt_input("Measurement window in seconds?", default="60"), 60.0) or 60.0
    max_requests = to_int(prompt_input("Max requests?", default=str(DEFAULT_MAX_REQUESTS)),
                          DEFAULT_MAX_REQUESTS)
    timeout = to_float(prompt_input("Request timeout (seconds)?", default="10"), 10.0) or 10.0
    proxy = prompt_input("Upstream proxy URL? (e.g. http://127.0.0.1:8080, blank for none)") or None
    insecure = prompt_input("Skip TLS certificate verification? (y/N)", default="n").lower()
    verify = insecure not in ("y", "yes")
    max_duration_raw = prompt_input("Max duration cap in seconds? (blank = no cap, "
                                     "protects your own IP on long scans)")
    max_duration = to_float(max_duration_raw, None)

    eprint(f"\n{C.GREEN}✔{C.RESET} Configuration complete. Starting...\n")
    return Config(
        url=url, target_type=target_type, method=method, custom_headers=headers,
        cookies=cookies, data=data, delay_mode=delay, delay_seconds=DELAY_MODES[delay],
        rps=rps, timeout=max(0.5, timeout), max_requests=max(1, max_requests),
        concurrency=max(1, conc), proxy=proxy, mode=mode, window=max(1.0, window),
        verify=verify, max_duration=max_duration if (max_duration and max_duration > 0) else None,
    )


# ─── helpers ──
def normalise_url(url: str) -> str:
    """Return a normalised URL, or raise ValueError if it can't be parsed."""
    url = (url or "").strip()
    if not url:
        raise ValueError("URL cannot be empty")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    if not parsed.netloc or " " in parsed.netloc:
        raise ValueError(f"Invalid URL: {url}")
    return url


def parse_raw_request(raw: str, default_scheme: str = "https") -> dict:
    """Parse a Burp Suite / Caido / ZAP raw HTTP request (string or file path) into components.

    Returns dict with keys: url, method, headers, cookies, data, target_type.
    """
    if raw and "\n" not in raw and "\r" not in raw and os.path.isfile(raw):
        with open(raw, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    cleaned = (raw or "").lstrip("\r\n")
    if not cleaned.strip():
        raise ValueError("Empty raw HTTP request file")
    if "\r\n\r\n" in cleaned:
        head_block, body = cleaned.split("\r\n\r\n", 1)
    elif "\n\n" in cleaned:
        head_block, body = cleaned.split("\n\n", 1)
    else:
        head_block, body = cleaned, ""

    lines = head_block.splitlines()
    req_parts = lines[0].strip().split()
    if len(req_parts) < 2:
        raise ValueError(f"Invalid HTTP request line: {lines[0]!r}")
    method = req_parts[0].upper()
    target = req_parts[1]
    if method not in HTTP_METHODS:
        raise ValueError(f"Unsupported HTTP method in request file: {method}")

    headers: dict[str, str] = {}
    cookies_list: list[str] = []
    host = ""
    for line in lines[1:]:
        if not line.strip():
            continue
        if ":" not in line:
            raise ValueError(f"Malformed header in request file: {line!r}")
        k, v = line.split(":", 1)
        k_clean, v_clean = k.strip(), v.strip()
        if not k_clean:
            raise ValueError(f"Malformed header in request file: {line!r}")
        kl = k_clean.lower()
        if kl == "host":
            host = v_clean
        elif kl == "cookie":
            if v_clean:
                cookies_list.append(v_clean)
        elif kl in ("content-length", "transfer-encoding", "connection"):
            continue
        else:
            headers[k_clean] = v_clean

    if target.startswith(("http://", "https://")):
        url = normalise_url(target)
    else:
        if not host:
            raise ValueError("Raw HTTP request is missing a Host header")
        path = target if target.startswith("/") else f"/{target}"
        url = normalise_url(f"{default_scheme}://{host}{path}")

    ct_accept = f"{headers.get('Content-Type', '')} {headers.get('Accept', '')}".lower()
    inferred_type = "api" if ("json" in ct_accept or "/api/" in url.lower()) else "webpage"

    return {
        "url": url,
        "method": method,
        "headers": headers,
        "cookies": "; ".join(cookies_list),
        "data": body if body != "" else None,
        "target_type": inferred_type,
    }


def to_int(s: str, default: int) -> int:
    try:
        return int(s)
    except (ValueError, TypeError):
        return default


def to_float(s: str, default: float | None) -> float | None:
    try:
        return float(s)
    except (ValueError, TypeError):
        return default


def validate_json_output_path(json_out: str | None):
    """Fail fast before sending live traffic if the output path isn't writable."""
    if not json_out or json_out == "-":
        return
    parent = os.path.dirname(os.path.abspath(json_out)) or "."
    if not os.path.isdir(parent):
        raise ValueError(f"Output directory does not exist: {parent}")
    if not os.access(parent, os.W_OK):
        raise ValueError(f"Output directory is not writable: {parent}")
    if os.path.exists(json_out) and (os.path.isdir(json_out) or not os.access(json_out, os.W_OK)):
        raise ValueError(f"Output file path is not writable: {json_out}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="rl-d",
        description="Detect and measure rate limiting, WAF challenges, and silent "
                    "blocks on web apps you are authorised to test.",
        epilog="Run with no --url / --request to launch the interactive wizard.",
    )
    p.add_argument("-u", "--url", help="target URL")
    p.add_argument("-r", "--request", dest="request_file", default=None, metavar="PATH",
                   help="load URL, method, headers, cookies, and body from a raw HTTP request file (Burp / Caido)")
    p.add_argument("-t", "--type", dest="target_type", choices=["api", "webpage"],
                   default="webpage", help="target type (default: webpage)")
    p.add_argument("-X", "--method", default="GET",
                   choices=list(HTTP_METHODS), help="HTTP method")
    p.add_argument("-H", "--header", action="append", default=[], metavar="K:V",
                   help="custom header (repeatable)")
    p.add_argument("-b", "--cookie", default="", help="cookie string")
    p.add_argument("-d", "--data", default=None, help="request body (auto-selects POST when -X is omitted)")
    p.add_argument("-c", "--concurrency", type=int, default=1,
                   help="parallel requests per wave (default: 1 = sequential)")
    p.add_argument("-n", "--max-requests", type=int, default=DEFAULT_MAX_REQUESTS,
                   help=f"max requests (default: {DEFAULT_MAX_REQUESTS})")
    p.add_argument("--delay", choices=list(DELAY_MODES), default="burst",
                   help="delay preset between requests/waves (default: burst)")
    p.add_argument("--rps", type=float, default=None, metavar="RATE",
                   help="pace traffic at RATE requests/sec (overrides --delay)")
    p.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds (default: 10)")
    p.add_argument("--discover", action="store_true",
                   help="measure the allowance (requests before first limit) instead of just detecting it")
    p.add_argument("--window", type=float, default=60.0,
                   help="discover mode: measurement window in seconds (default: 60)")
    p.add_argument("--max-duration", type=float, default=None, metavar="SECONDS",
                   help="hard wall-clock cap for the whole run — stop cleanly instead of "
                        "risking your own source IP getting blocked on a long/aggressive scan")
    p.add_argument("--expected-status", type=int, default=None, metavar="CODE",
                   help="expected unthrottled HTTP status (e.g. 401 when probing a login endpoint)")
    p.add_argument("--no-redirects", action="store_true",
                   help="do not follow 3xx redirects (inspect raw redirect responses directly)")
    p.add_argument("--proxy", default=None,
                   help="route through an upstream proxy, e.g. http://127.0.0.1:8080 (Burp)")
    p.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")
    p.add_argument("--json", dest="json_out", default=None, metavar="PATH",
                   help="write full report as JSON ('-' for stdout)")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress live output (use with --json)")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("--no-banner", action="store_true", help="suppress the startup banner")
    p.add_argument("-y", "--yes", action="store_true",
                   help="skip the authorisation confirmation prompt (required for non-TTY runs)")
    p.add_argument("-V", "--version", action="version", version=f"rl-d {VERSION}")
    ns = p.parse_args(argv)
    ns._explicit_method = any(
        arg in ("-X", "--method") or arg.startswith(("-X", "--method=")) for arg in argv
    )
    ns._explicit_type = any(
        arg in ("-t", "--type") or arg.startswith(("-t", "--type=")) for arg in argv
    )
    return ns


def config_from_args(a: argparse.Namespace) -> Config:
    if a.max_requests < 1:
        raise ValueError(f"--max-requests must be >= 1 (got {a.max_requests})")
    if a.concurrency < 1:
        raise ValueError(f"--concurrency must be >= 1 (got {a.concurrency})")
    if a.timeout <= 0:
        raise ValueError(f"--timeout must be > 0 (got {a.timeout})")
    if a.window <= 0:
        raise ValueError(f"--window must be > 0 (got {a.window})")
    if a.max_duration is not None and a.max_duration <= 0:
        raise ValueError(f"--max-duration must be > 0 (got {a.max_duration})")
    if getattr(a, "rps", None) is not None and a.rps <= 0:
        raise ValueError(f"--rps must be > 0 (got {a.rps})")
    if getattr(a, "expected_status", None) is not None and not (100 <= a.expected_status <= 599):
        raise ValueError("--expected-status must be a valid HTTP status code (100-599)")

    req_file = getattr(a, "request_file", None)
    if req_file:
        try:
            with open(req_file, "r", encoding="utf-8", errors="replace") as f:
                raw_content = f.read()
        except OSError as e:
            raise ValueError(f"Cannot read request file {req_file!r}: {e}") from e
        parsed = parse_raw_request(raw_content)
        url = normalise_url(a.url) if a.url else parsed["url"]
        method = a.method if getattr(a, "_explicit_method", False) else parsed["method"]
        target_type = a.target_type if getattr(a, "_explicit_type", False) else parsed["target_type"]
        headers = dict(parsed["headers"])
        cookies = a.cookie if a.cookie else parsed["cookies"]
        data = a.data if a.data is not None else parsed["data"]
    else:
        if not a.url:
            raise ValueError("Target URL (-u/--url) or raw request file (-r/--request) is required")
        url = normalise_url(a.url)
        method = a.method
        if a.data is not None and not getattr(a, "_explicit_method", False) and method == "GET":
            method = "POST"
        target_type = a.target_type
        headers = {}
        cookies = a.cookie
        data = a.data

    for h in a.header:
        if ":" not in h:
            raise ValueError(f"Invalid header {h!r} — expected 'Key: Value' format")
        k, v = h.split(":", 1)
        if not k.strip():
            raise ValueError(f"Invalid header {h!r} — header name cannot be empty")
        headers[k.strip()] = v.strip()

    return Config(
        url=url,
        target_type=target_type,
        method=method,
        custom_headers=headers,
        cookies=cookies,
        data=data,
        delay_mode=a.delay,
        delay_seconds=DELAY_MODES[a.delay],
        rps=getattr(a, "rps", None),
        timeout=a.timeout,
        max_requests=a.max_requests,
        concurrency=a.concurrency,
        proxy=a.proxy,
        mode="discover" if a.discover else "scan",
        window=a.window,
        verify=not a.insecure,
        follow_redirects=not getattr(a, "no_redirects", False),
        expected_status=getattr(a, "expected_status", None),
        max_duration=a.max_duration,
    )


def confirm_authorisation(url: str, assume_yes: bool):
    """Rate-limit probing generates real traffic against the target. Confirm the
    operator is authorised to test it before sending anything."""
    if assume_yes:
        return
    if not sys.stdin.isatty():
        raise ValueError(
            "Non-interactive run requires -y/--yes to confirm target authorisation."
        )
    host = urlparse(url).netloc
    eprint(f"\n  {C.YELLOW}This will send live requests to {C.BOLD}{host}{C.RESET}{C.YELLOW}.{C.RESET}")
    eprint(f"  {C.YELLOW}Only test systems you own or are explicitly authorised to assess.{C.RESET}")
    try:
        answer = input(f"  {C.CYAN}?{C.RESET} Proceed? (y/N): ").strip().lower()
    except EOFError:
        answer = ""
    if answer not in ("y", "yes"):
        eprint(f"  {C.DIM}Aborted.{C.RESET}")
        sys.exit(0)


def main(argv: list[str] | None = None):
    argv = sys.argv[1:] if argv is None else argv
    args = parse_args(argv)
    if args.no_color or not sys.stderr.isatty():
        C.disable()

    if not args.quiet and not args.no_banner and sys.stderr.isatty():
        print_banner()

    try:
        validate_json_output_path(args.json_out)

        if args.url or getattr(args, "request_file", None):
            config = config_from_args(args)
        else:
            config = gather_inputs_interactive()

        confirm_authorisation(config.url, args.yes)

        detector = RateLimitDetector(config, quiet=args.quiet)
        asyncio.run(detector.run())
        detector.print_report()

        if args.json_out:
            payload = json.dumps(detector.report_dict(), indent=2)
            if args.json_out == "-":
                print(payload)
            else:
                with open(args.json_out, "w", encoding="utf-8") as f:
                    f.write(payload)
                if not args.quiet:
                    eprint(f"  {C.GREEN}✔{C.RESET} Report written to {args.json_out}")

        exit_code = EXIT_CODE_BY_SIGNAL.get(detector.signal_type,
                                             1 if detector.rate_limit_detected else 0)
        sys.exit(exit_code)

    except ValueError as e:
        eprint(f"  {C.RED}✖{C.RESET} {e}")
        sys.exit(2)
    except KeyboardInterrupt:
        eprint(f"\n\n  {C.YELLOW}⚠ Interrupted by user.{C.RESET}\n")
        sys.exit(130)


if __name__ == "__main__":
    main()
