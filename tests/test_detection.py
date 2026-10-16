"""Unit and async integration tests for rl-d's detection engine and helpers.

Run with pytest:
    python3 -m pytest -q
Or with stdlib unittest (no external dependencies required):
    python3 -m unittest discover -s tests -v
"""
import asyncio
import contextlib
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import pytest
    raises = pytest.raises
except ImportError:
    @contextlib.contextmanager
    def raises(exc_type):
        try:
            yield
        except exc_type:
            return
        raise AssertionError(f"Expected {exc_type.__name__} to be raised")

from ratelimit_detect import (  # noqa: E402
    VERSION,
    EXIT_CODE_BY_SIGNAL,
    HTTP_METHODS,
    Config,
    RequestResult,
    RateLimitDetector,
    detect_waf,
    detect_waf_headers,
    extract_rate_limit_headers,
    body_deviates,
    linreg_slope,
    percentile,
    normalise_url,
    to_int,
    to_float,
    parse_retry_after,
    parse_rate_limit_remaining,
    parse_rate_limit_reset,
    parse_raw_request,
    parse_args,
)


def test_detect_cloudflare():
    assert detect_waf("<title>Just a moment...</title>") == (True, "Cloudflare")
    assert detect_waf("please complete the Turnstile") == (True, "Cloudflare")


def test_detect_generic_waf():
    assert detect_waf("Access Denied") == (True, "Generic WAF")
    assert detect_waf("Please verify you are human") == (True, "Generic WAF")


def test_detect_waf_clean():
    assert detect_waf('{"ok": true}') == (False, "")
    assert detect_waf("") == (False, "")


def test_detect_waf_headers_block_signals():
    assert detect_waf_headers({"cf-mitigated": "challenge"}) == (True, "Cloudflare")
    assert detect_waf_headers({"X-Sucuri-Block": "1"}) == (True, "Sucuri")
    assert detect_waf_headers({"Server": "AkamaiGHost"}) == (True, "Akamai")
    assert detect_waf_headers({"X-Denied-Reason": "bot"}) == (True, "Generic WAF")


def test_detect_waf_headers_ignores_generic_cdn_presence():
    # A bare CDN-presence header (not a block/challenge signal) must NOT trigger —
    # otherwise every normal page load through that CDN would false-positive.
    assert detect_waf_headers({"cf-ray": "abcd1234-DFW"}) == (False, "")
    assert detect_waf_headers({"Server": "cloudflare"}) == (False, "")
    assert detect_waf_headers({}) == (False, "")


def test_extract_rate_limit_headers():
    h = {"X-RateLimit-Remaining": "0", "Retry-After": "60", "Content-Type": "json"}
    out = extract_rate_limit_headers(h)
    assert "X-RateLimit-Remaining" in out
    assert "Retry-After" in out
    assert "Content-Type" not in out


def test_body_deviates():
    assert body_deviates(2000, 1000, 0) is True      # +100%, no stdev -> flat % rule
    assert body_deviates(1100, 1000, 0) is False     # +10%, no stdev -> flat % rule
    assert body_deviates(500, None) is False         # no baseline
    assert body_deviates(600, 0, 0) is True          # baseline empty, now large
    assert body_deviates(1300, 1000, 50) is True     # 6 stdev above mean -> deviates
    assert body_deviates(1140, 1000, 50) is False    # under k*stdev -> within noise


def test_body_deviates_noisy_page():
    # a page that legitimately swings body size >50% between clean 200s
    # (ads/CSRF/timestamps) should NOT be flagged once stdev captures that noise
    assert body_deviates(1600, 1000, 250) is False   # 2.4 stdev, under k=3
    assert body_deviates(2600, 1000, 250) is True     # 6.4 stdev, beyond k=3


def test_body_deviates_floor_absorbs_tiny_jitter():
    # Near-uniform baseline: mean 10000, stdev 0.4 -> k*stdev ~= 1.2 bytes.
    # A 2-byte change must NOT flag (it clears k*stdev but not the 5%/100B floor).
    assert body_deviates(10002, 10000, 0.4) is False
    # A change that clears both k*stdev and the floor still flags.
    assert body_deviates(11000, 10000, 0.4) is True


def test_normalise_url_raises_on_invalid():
    with raises(ValueError):
        normalise_url("http://")
    with raises(ValueError):
        normalise_url("")


def test_baseline_status_and_exit_codes():
    # block_status_shift must not collide with the CLI/usage exit code 2.
    assert EXIT_CODE_BY_SIGNAL["block_status_shift"] != 2
    assert EXIT_CODE_BY_SIGNAL["block_status_shift"] == 7


def test_config_data_and_max_requests_roundtrip():
    cfg = Config(url="https://x", data="a=1", max_requests=42, verify=False)
    assert cfg.data == "a=1"
    assert cfg.max_requests == 42
    assert cfg.verify is False


def _drive(items):
    """Feed a sequence of statuses or RequestResults through record_baseline + evaluate."""
    det = RateLimitDetector(Config(url="https://x"), quiet=True)
    verdicts = []
    for i, item in enumerate(items, 1):
        if isinstance(item, RequestResult):
            r = item
            r.request_num = i
        else:
            r = RequestResult(request_num=i, status=item, body_size=1000, response_time=0.1)
        det.results.append(r)
        det._record_baseline(r)
        verdicts.append(det._evaluate(r))
    return det, verdicts


def test_baseline_anchors_on_non_200_success():
    # An API whose clean response is 201 must still establish a baseline (A4).
    det, _ = _drive([201] * 6)
    assert det.baseline_status == 201
    assert len(det.baseline_body_sizes) == 5


def test_baseline_ignores_200_waf_challenge():
    # A 200 status carrying a WAF interstitial must NOT anchor or pollute baseline sizes.
    det, _ = _drive([
        RequestResult(request_num=1, status=200, body_size=8500, response_time=0.1,
                      waf_detected=True, waf_type="Cloudflare"),
        RequestResult(request_num=2, status=200, body_size=1200, response_time=0.1),
    ])
    assert det.baseline_status == 200
    assert det.baseline_body_sizes == [1200]


def test_ip_reputation_persistent_block():
    det, v = _drive([403, 403, 403])
    assert v[2][2] == "ip_reputation"
    assert det.ip_reputation_issue is True


def test_ip_reputation_with_transient_error_then_persistent_blocks():
    # [ERR, 403, 403, 403] or [500, 403, 403, 403] has no clean responses and 3 blocks -> ip_reputation
    det, v = _drive([
        RequestResult(request_num=1, status=None, error="ReadTimeout", response_time=1.0),
        RequestResult(request_num=2, status=403, body_size=500, response_time=0.1),
        RequestResult(request_num=3, status=403, body_size=500, response_time=0.1),
        RequestResult(request_num=4, status=403, body_size=500, response_time=0.1),
    ])
    assert v[3] == (True, v[3][1], "ip_reputation")
    assert det.ip_reputation_issue is True


def test_ip_reputation_not_triggered_by_fast_limit():
    # 200, 200 then a block at #3 is a fast limit / shift, NOT a pre-existing ban,
    # and must immediately trigger block_status_shift on request #3!
    det, v = _drive([200, 200, 403])
    assert v[2][0] is True
    assert v[2][2] == "block_status_shift"
    assert det.ip_reputation_issue is False


def test_fast_limit_at_request_2_detected():
    # Even a 1-request allowance ([200, 403]) must immediately trigger block_status_shift at #2.
    det, v = _drive([200, 403])
    assert v[1][0] is True
    assert v[1][2] == "block_status_shift"
    assert det.ip_reputation_issue is False


def test_ip_reputation_flag_does_not_linger_after_recovery():
    # Blocked at #1 but recovers — the flag must not be left set.
    det, _ = _drive([403, 200, 200])
    assert det.ip_reputation_issue is False


def test_waf_403_and_503_classify_as_waf_challenge():
    # Cloudflare/Akamai/AWS WAF returning 403 or 503 with WAF signatures after clean
    # traffic must classify as waf_challenge (exit code 3) and record waf_type.
    det403, v403 = _drive([
        RequestResult(request_num=1, status=200, body_size=1000, response_time=0.1),
        RequestResult(request_num=2, status=403, body_size=4500, response_time=0.1,
                      waf_detected=True, waf_type="Cloudflare"),
    ])
    assert v403[1][0] is True
    assert v403[1][2] == "waf_challenge"
    assert det403.waf_challenge_detected is True
    assert det403.waf_type == "Cloudflare"

    # A single 503 carrying a Cloudflare JS challenge is a WAF challenge, NOT an ambiguous 503 outage!
    det503, v503 = _drive([
        RequestResult(request_num=1, status=200, body_size=1000, response_time=0.1),
        RequestResult(request_num=2, status=503, body_size=4500, response_time=0.1,
                      waf_detected=True, waf_type="Cloudflare"),
    ])
    assert v503[1][0] is True
    assert v503[1][2] == "waf_challenge"
    assert det503.waf_challenge_detected is True
    assert det503.waf_type == "Cloudflare"


def test_waf_429_preserves_waf_attribution():
    # A 429 from Cloudflare is a hard rate_limit, and must also record waf_type.
    det, v = _drive([
        RequestResult(request_num=1, status=200, body_size=1000, response_time=0.1),
        RequestResult(request_num=2, status=429, body_size=500, response_time=0.1,
                      waf_detected=True, waf_type="Cloudflare"),
    ])
    assert v[1][0] is True
    assert v[1][2] == "rate_limit"
    assert det.waf_challenge_detected is True
    assert det.waf_type == "Cloudflare"
    assert "Cloudflare" in v[1][1]


def test_parse_retry_after_seconds():
    assert parse_retry_after({"Retry-After": "30"}) == 30.0
    assert parse_retry_after({"retry-after": "5"}) == 5.0
    assert parse_retry_after({}) is None
    assert parse_retry_after({"Content-Type": "json"}) is None


def test_parse_retry_after_http_date():
    from datetime import datetime, timedelta, timezone
    future = datetime.now(timezone.utc) + timedelta(seconds=60)
    http_date = future.strftime("%a, %d %b %Y %H:%M:%S GMT")
    seconds = parse_retry_after({"Retry-After": http_date})
    assert seconds is not None
    assert 50 <= seconds <= 65


def test_parse_ietf_and_legacy_rate_limit_headers():
    # Legacy X-RateLimit-Remaining
    assert parse_rate_limit_remaining({"X-RateLimit-Remaining": "0"}) == 0
    assert parse_rate_limit_remaining({"X-RateLimit-Remaining": "12"}) == 12
    # IETF structured RateLimit header
    assert parse_rate_limit_remaining({"RateLimit": '"default";r=0;t=30'}) == 0
    assert parse_rate_limit_remaining({"RateLimit": "remaining=0, reset=45"}) == 0
    assert parse_rate_limit_remaining({"RateLimit": '"default";r=7;t=30'}) == 7

    # Reset parsing: delta seconds, IETF t=, and Unix epoch seconds
    assert parse_rate_limit_reset({"RateLimit-Reset": "45"}) == 45.0
    assert parse_rate_limit_reset({"RateLimit": '"default";r=0;t=25'}) == 25.0
    now = 1_700_000_000.0
    assert parse_rate_limit_reset({"X-RateLimit-Reset": str(int(now + 90))}, now=now) == 90.0
    assert parse_rate_limit_reset({"X-RateLimit-Reset": str(int((now + 60) * 1000))}, now=now) == 60.0


def test_ietf_ratelimit_exhaustion_triggers_evaluate():
    det, v = _drive([
        RequestResult(request_num=1, status=200, body_size=1000, response_time=0.1),
        RequestResult(
            request_num=2,
            status=200,
            body_size=1000,
            response_time=0.1,
            rate_limit_headers={"RateLimit": '"default";r=0;t=40'},
        ),
    ])
    assert v[1][0] is True
    assert v[1][2] == "rate_limit_header"
    assert det.retry_after_seconds == 40.0


def test_throttling_trend_short_and_long_runs():
    # Gradual progressive throttling over 100 requests (e.g. +2.5ms per request on a 100ms baseline)
    # should still trigger when total span increase > 50% and recent responses exceed z-score + floor.
    det = RateLimitDetector(Config(url="https://x"), quiet=True)
    for i in range(1, 101):
        rt = 0.10 if i <= 5 else 0.10 + (i - 5) * 0.0025
        r = RequestResult(request_num=i, status=200, body_size=1000, response_time=rt)
        det.results.append(r)
        det._record_baseline(r)
    throttling, detail = det._throttling_trend()
    assert throttling is True
    assert "progressive throttling" in detail.lower()


def test_discover_mode_allowance_and_concurrent_accounting():
    # Verify:
    # 1. In --discover mode, when request #5 returns 200 OK with X-RateLimit-Remaining: 0,
    #    threshold_estimate is 5 (not 4).
    # 2. In concurrent scan mode, stopping mid-wave keeps requests_sent and status_code_counts
    #    perfectly aligned with det.results.
    class FakeDetector(RateLimitDetector):
        def __init__(self, cfg, scripted):
            super().__init__(cfg, quiet=True)
            self._scripted = list(scripted)

        async def send_request(self, session, num):
            return self._scripted[num - 1]

    scripted_discover = [
        RequestResult(request_num=i, status=200, body_size=500, response_time=0.05,
                      rate_limit_headers={"X-RateLimit-Remaining": str(5 - i)})
        for i in range(1, 6)
    ]
    det_disc = FakeDetector(Config(url="https://x", mode="discover", delay_mode="burst"), scripted_discover)
    asyncio.run(det_disc.run_discover(session=None))
    assert det_disc.rate_limit_detected is True
    assert det_disc.signal_type == "rate_limit_header"
    assert det_disc.threshold_estimate == 5
    assert det_disc.report_dict()["requests_sent"] == 5
    assert sum(det_disc.status_code_counts.values()) == len(det_disc.results)

    # Concurrent wave where request #2 in a wave of 4 triggers 429:
    # requests #3 and #4 must not pollute status_code_counts after stop!
    scripted_scan = [
        RequestResult(request_num=1, status=200, body_size=500, response_time=0.05),
        RequestResult(request_num=2, status=429, body_size=200, response_time=0.05),
        RequestResult(request_num=3, status=200, body_size=500, response_time=0.05),
        RequestResult(request_num=4, status=200, body_size=500, response_time=0.05),
    ]
    det_scan = FakeDetector(
        Config(url="https://x", concurrency=4, max_requests=4, delay_mode="burst"),
        scripted_scan,
    )
    asyncio.run(det_scan.run_scan(session=None))
    assert det_scan.rate_limit_detected is True
    assert det_scan.report_dict()["requests_sent"] == 2
    assert len(det_scan.results) == 2
    assert sum(det_scan.status_code_counts.values()) == 2


def test_discover_mode_ip_reputation_has_null_threshold():
    class FakeDetector(RateLimitDetector):
        async def send_request(self, session, num):
            return RequestResult(request_num=num, status=403, body_size=300, response_time=0.05)

    det = FakeDetector(Config(url="https://x", mode="discover", delay_mode="burst"), quiet=True)
    asyncio.run(det.run_discover(session=None))
    assert det.signal_type == "ip_reputation"
    assert det.threshold_estimate is None
    assert det._threshold_confidence() is None


def test_linreg_slope():
    assert linreg_slope([1, 2, 3], [2, 4, 6]) == 2.0        # perfect line
    assert linreg_slope([1, 2, 3], [5, 5, 5]) == 0.0        # flat
    assert linreg_slope([1], [1]) == 0.0                    # degenerate


def test_percentile_and_report_percentiles():
    vals = [10.0, 20.0, 30.0, 40.0, 50.0]
    assert percentile(vals, 50) == 30.0
    assert percentile(vals, 0) == 10.0
    assert percentile(vals, 100) == 50.0
    assert percentile([], 95) == 0.0

    det, _ = _drive([200, 200, 200, 200])
    rep = det.report_dict()
    for key in ("p50", "p90", "p95", "p99"):
        assert key in rep["response_time"]


def test_normalise_url_adds_scheme():
    assert normalise_url("example.com").startswith("https://")
    assert normalise_url("http://example.com") == "http://example.com"


def test_to_int():
    assert to_int("15", 10) == 15
    assert to_int("nope", 10) == 10
    assert to_int("", 10) == 10


def test_to_float():
    assert to_float("15.5", None) == 15.5
    assert to_float("nope", None) is None
    assert to_float("", 30.0) == 30.0


def test_config_build_headers():
    cfg = Config(url="https://x", target_type="api",
                 custom_headers={"Authorization": "Bearer t"}, cookies="a=b")
    h = cfg.build_headers()
    assert h["Authorization"] == "Bearer t"
    assert h["Cookie"] == "a=b"
    assert "Accept" in h


def test_config_max_duration_defaults_to_none():
    cfg = Config(url="https://x")
    assert cfg.max_duration is None
    cfg2 = Config(url="https://x", max_duration=120.0)
    assert cfg2.max_duration == 120.0


def test_parse_args_max_duration_and_methods():
    from ratelimit_detect import config_from_args
    args = parse_args(["-u", "https://x", "--max-duration", "90"])
    assert args.max_duration == 90.0
    args_default = parse_args(["-u", "https://x"])
    assert args_default.max_duration is None
    assert args_default.method == "GET"

    for method in HTTP_METHODS:
        parsed = parse_args(["-u", "https://x", "-X", method])
        assert parsed.method == method

    # Auto-POST when -d/--data is supplied without -X
    cfg_post = config_from_args(parse_args(["-u", "https://x", "-d", '{"a":1}']))
    assert cfg_post.method == "POST"

    # Invalid header or non-positive numeric flags raise ValueError
    with raises(ValueError):
        config_from_args(parse_args(["-u", "https://x", "-H", "MalformedHeader"]))
    with raises(ValueError):
        config_from_args(parse_args(["-u", "https://x", "-n", "0"]))
    with raises(ValueError):
        config_from_args(parse_args(["-u", "https://x", "-c", "0"]))


def test_parse_raw_request_burp_file():
    from ratelimit_detect import config_from_args
    raw = (
        "POST /api/v1/login HTTP/1.1\r\n"
        "Host: target.example.com\r\n"
        "Content-Type: application/json\r\n"
        "Cookie: session=xyz\r\n"
        "Authorization: Bearer secret\r\n"
        "\r\n"
        '{"username":"admin","password":"pw"}'
    )
    with tempfile.NamedTemporaryFile("w", suffix=".req", delete=False) as f:
        f.write(raw)
        path = f.name
    try:
        parsed = parse_raw_request(path)
        assert parsed["method"] == "POST"
        assert parsed["url"] == "https://target.example.com/api/v1/login"
        assert parsed["headers"]["Content-Type"] == "application/json"
        assert parsed["headers"]["Authorization"] == "Bearer secret"
        assert parsed["cookies"] == "session=xyz"
        assert parsed["data"] == '{"username":"admin","password":"pw"}'

        cfg = config_from_args(parse_args(["-r", path]))
        assert cfg.method == "POST"
        assert cfg.url == "https://target.example.com/api/v1/login"
        assert cfg.target_type == "api"
        assert cfg.cookies == "session=xyz"
        assert cfg.data == '{"username":"admin","password":"pw"}'
    finally:
        os.remove(path)


def test_send_request_with_mock_session():
    class FakeResp:
        def __init__(self, status_code, headers, chunks):
            self.status_code = status_code
            self.headers = headers
            self._chunks = chunks
            self.closed = False

        async def aiter_content(self):
            for c in self._chunks:
                yield c

        async def aclose(self):
            self.closed = True

    class FakeSession:
        def __init__(self, resp):
            self.resp = resp
            self.calls = []

        async def request(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            return self.resp

    # Simulate a gzipped response where Content-Length is 120 (compressed)
    # but decompressed streamed payload is 600 bytes, with mixed-case Server header.
    resp = FakeResp(
        status_code=200,
        headers={
            "Content-Length": "120",
            "Server": "nginx/1.25",
            "X-Served-By": "cache-iad",
            "RateLimit": '"default";r=0;t=35',
        },
        chunks=[b"A" * 300, b"B" * 300],
    )
    sess = FakeSession(resp)
    cfg = Config(url="https://api.example.com/v1/items", method="PATCH", data='{"op":"replace"}')
    det = RateLimitDetector(cfg, quiet=True)
    res = asyncio.run(det.send_request(sess, 1))

    assert resp.closed is True
    assert sess.calls[0][0] == "PATCH"
    assert sess.calls[0][2]["data"] == '{"op":"replace"}'
    assert res.body_size == 600  # Uses decompressed streamed length, not compressed Content-Length
    assert "server: nginx/1.25" in res.backends
    assert "x-served-by: cache-iad" in res.backends
    assert res.retry_after == 35.0


def test_rate_metrics_and_allowed_rps():
    from ratelimit_detect import parse_rate_limit_policy
    assert parse_rate_limit_policy({"X-RateLimit-Limit": "120"}) == (120, None)
    assert parse_rate_limit_policy({"RateLimit-Policy": "60;w=30"}) == (60, 30.0)
    assert parse_rate_limit_policy({"RateLimit-Policy": '"default";q=100;w=60'}) == (100, 60.0)

    # 10 clean responses (0.1s each = 1.0s elapsed) followed by 429 with Retry-After: 20s
    items = [RequestResult(request_num=i, status=200, body_size=500, response_time=0.1) for i in range(1, 11)]
    items.append(
        RequestResult(
            request_num=11,
            status=429,
            body_size=200,
            response_time=0.1,
            retry_after=20.0,
            rate_limit_headers={"Retry-After": "20"},
        )
    )
    det = RateLimitDetector(Config(url="https://x"), quiet=True)
    for r in items:
        det.results.append(r)
        det._record_baseline(r)
        detected, reason, sig = det._evaluate(r)
        if detected:
            det._mark_detected(reason, r.request_num, sig)
            break

    rep = det.report_dict()
    assert rep["threshold_estimate"] == 10
    assert rep["observed_rps"] == 10.0  # 10 clean requests over 1.0s
    assert rep["allowed_rps"] == 0.5    # 10 requests / 20s retry-after window
    assert rep["allowed_rpm"] == 30.0   # 0.5 req/s * 60s
    assert rep["rate_calculation"]["window_source"] == "retry_after"


def test_version_matches_pyproject():
    pyproject = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "pyproject.toml",
    )
    with open(pyproject, "r", encoding="utf-8") as fh:
        content = fh.read()
    assert f'version = "{VERSION}"' in content


class _FunctionTestCase(unittest.TestCase):
    """Unittest discovery bridge so `python3 -m unittest` runs all `test_*` functions."""


def _attach_unittest_methods():
    for name, obj in list(globals().items()):
        if name.startswith("test_") and callable(obj):
            setattr(_FunctionTestCase, name, staticmethod(obj))


_attach_unittest_methods()


if __name__ == "__main__":
    unittest.main(verbosity=2)
