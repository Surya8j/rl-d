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
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import pytest
    raises = pytest.raises
except ImportError:
    pytest = None  # type: ignore[assignment]

    @contextlib.contextmanager
    def raises(exc_type):
        try:
            yield
        except exc_type:
            return
        raise AssertionError(f"Expected {exc_type.__name__} to be raised")

from ratelimit_detect import (  # noqa: E402
    EXIT_CODE_BY_SIGNAL,
    HTTP_METHODS,
    VERSION,
    Config,
    RateLimitDetector,
    RequestResult,
    body_deviates,
    config_from_args,
    confirm_authorisation,
    detect_captcha_widget,
    detect_soft_rate_limit,
    detect_waf,
    detect_waf_headers,
    extract_rate_limit_headers,
    linreg_slope,
    normalise_url,
    parse_args,
    parse_rate_limit_policy,
    parse_rate_limit_remaining,
    parse_rate_limit_reset,
    parse_raw_request,
    parse_retry_after,
    percentile,
    select_impersonation,
    to_float,
    to_int,
    validate_json_output_path,
)


def _drive(items, config=None):
    """Feed a sequence of statuses or RequestResults through record_baseline + evaluate."""
    det = RateLimitDetector(config or Config(url="https://x"), quiet=True)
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


def test_detect_cloudflare():
    assert detect_waf("<title>Just a moment...</title>") == (True, "Cloudflare")
    assert detect_waf("please complete the Turnstile") == (True, "Cloudflare")


def test_detect_generic_waf():
    assert detect_waf("Access Denied") == (True, "Generic WAF")
    assert detect_waf("Please verify you are human") == (True, "Generic WAF")


def test_detect_waf_clean():
    assert detect_waf('{"ok": true}') == (False, "")
    assert detect_waf("") == (False, "")


def test_detect_waf_does_not_false_positive_on_passive_login_form():
    login_html = (
        '<html><head><script src="https://www.google.com/recaptcha/api.js"></script></head>'
        '<body><p>Please verify your email address before signing in.</p></body></html>'
    )
    assert detect_waf(login_html) == (False, "")
    assert detect_captcha_widget(login_html) == (True, "Generic WAF")


def test_detect_waf_headers_block_signals():
    assert detect_waf_headers({"cf-mitigated": "challenge"}) == (True, "Cloudflare")
    assert detect_waf_headers({"X-Sucuri-Block": "1"}) == (True, "Sucuri")
    assert detect_waf_headers({"Server": "AkamaiGHost"}) == (True, "Akamai")
    assert detect_waf_headers({"X-Denied-Reason": "bot"}) == (True, "Generic WAF")


def test_detect_waf_headers_ignores_generic_cdn_presence():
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
    assert body_deviates(2000, 1000, 0) is True
    assert body_deviates(1100, 1000, 0) is False
    assert body_deviates(500, None) is False
    assert body_deviates(600, 0, 0) is True
    assert body_deviates(1300, 1000, 50) is True
    assert body_deviates(1140, 1000, 50) is False


def test_body_deviates_noisy_page():
    assert body_deviates(1600, 1000, 250) is False
    assert body_deviates(2600, 1000, 250) is True


def test_body_deviates_floor_absorbs_tiny_jitter():
    assert body_deviates(10002, 10000, 0.4) is False
    assert body_deviates(11000, 10000, 0.4) is True


def test_normalise_url_raises_on_invalid():
    with raises(ValueError):
        normalise_url("http://")
    with raises(ValueError):
        normalise_url("")
    with raises(ValueError):
        normalise_url("https://bad host.com")


def test_baseline_status_and_exit_codes():
    assert EXIT_CODE_BY_SIGNAL["block_status_shift"] != 2
    assert EXIT_CODE_BY_SIGNAL["block_status_shift"] == 7


def test_config_data_and_max_requests_roundtrip():
    cfg = Config(url="https://x", data="a=1", max_requests=42, verify=False)
    assert cfg.data == "a=1"
    assert cfg.max_requests == 42
    assert cfg.verify is False


def test_baseline_anchors_on_non_200_success():
    det, _ = _drive([201] * 6)
    assert det.baseline_status == 201
    assert len(det.baseline_body_sizes) == 5


def test_baseline_anchors_on_400_or_422_login_probe_and_detects_403_shift():
    det, v = _drive([422, 422, 422, 422, 403])
    assert det.baseline_status == 422
    assert v[4][0] is True
    assert v[4][2] == "block_status_shift"


def test_expected_status_401_supports_login_bruteforce_probe():
    cfg = Config(url="https://x/login", method="POST", data='{"u":"a","p":"b"}', expected_status=401)
    det, v = _drive([401, 401, 401, 401, 429], config=cfg)
    assert det.ip_reputation_issue is False
    assert v[2][0] is False
    assert v[4][2] == "rate_limit"


def test_baseline_ignores_200_waf_challenge():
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
    det, v = _drive([
        RequestResult(request_num=1, status=None, error="ReadTimeout", response_time=1.0),  # type: ignore[arg-type]
        RequestResult(request_num=2, status=403, body_size=500, response_time=0.1),
        RequestResult(request_num=3, status=403, body_size=500, response_time=0.1),
        RequestResult(request_num=4, status=403, body_size=500, response_time=0.1),
    ])
    assert v[3] == (True, v[3][1], "ip_reputation")
    assert det.ip_reputation_issue is True


def test_ip_reputation_not_triggered_by_fast_limit():
    det, v = _drive([200, 200, 403])
    assert v[2][0] is True
    assert v[2][2] == "block_status_shift"
    assert det.ip_reputation_issue is False


def test_fast_limit_at_request_2_detected():
    det, v = _drive([200, 403])
    assert v[1][0] is True
    assert v[1][2] == "block_status_shift"
    assert det.ip_reputation_issue is False


def test_ip_reputation_flag_does_not_linger_after_recovery():
    det, _ = _drive([403, 200, 200])
    assert det.ip_reputation_issue is False


def test_waf_403_and_503_classify_as_waf_challenge():
    det403, v403 = _drive([
        RequestResult(request_num=1, status=200, body_size=1000, response_time=0.1),
        RequestResult(request_num=2, status=403, body_size=4500, response_time=0.1,
                      waf_detected=True, waf_type="Cloudflare"),
    ])
    assert v403[1][0] is True
    assert v403[1][2] == "waf_challenge"
    assert det403.waf_challenge_detected is True
    assert det403.waf_type == "Cloudflare"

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


def test_passive_captcha_widget_ignored_when_in_baseline_but_flagged_when_injected():
    det1 = RateLimitDetector(Config(url="https://x/login"), quiet=True)
    for i in range(1, 8):
        r = RequestResult(
            request_num=i, status=200, body_size=2000, response_time=0.1,
            captcha_widget_present=True, waf_type="Generic WAF",
        )
        det1.results.append(r)
        det1._record_baseline(r)
        assert det1._evaluate(r)[0] is False

    det2 = RateLimitDetector(Config(url="https://x/login"), quiet=True)
    for i in range(1, 5):
        r = RequestResult(request_num=i, status=200, body_size=2000, response_time=0.1)
        det2.results.append(r)
        det2._record_baseline(r)
        assert det2._evaluate(r)[0] is False
    r5 = RequestResult(
        request_num=5, status=200, body_size=2100, response_time=0.1,
        captcha_widget_present=True, waf_type="Cloudflare",
    )
    det2.results.append(r5)
    det2._record_baseline(r5)
    detected, _, sig = det2._evaluate(r5)
    assert detected is True
    assert sig == "waf_challenge"


def test_baseline_outlier_poisoning_rejected_and_sustained_silent_block_detected():
    det = RateLimitDetector(Config(url="https://x/api"), quiet=True)
    verdicts = []
    for i in range(1, 10):
        size = 10000 if i <= 3 else 50
        r = RequestResult(request_num=i, status=200, body_size=size, response_time=0.04)
        det.results.append(r)
        det._record_baseline(r)
        verdicts.append(det._evaluate(r))
    assert det.baseline_body_sizes == [10000, 10000, 10000]
    assert any(v[2] == "silent_block" for v in verdicts)


def test_cold_start_tls_latency_spike_excluded_from_sequential_baseline():
    det = RateLimitDetector(Config(url="https://x", concurrency=1), quiet=True)
    for i, rt in enumerate([0.60, 0.05, 0.05, 0.05, 0.05], 1):
        r = RequestResult(request_num=i, status=200, body_size=1000, response_time=rt)
        det.results.append(r)
        det._record_baseline(r)
    assert abs((det.baseline_time_mean or 0) - 0.05) < 1e-4
    assert abs(det.baseline_time_stdev - 0.0) < 1e-4


def test_soft_rate_limit_json_body_on_http_200():
    assert detect_soft_rate_limit('{"errors":[{"message":"Rate limit exceeded"}]}') == "rate limit exceeded"
    det = RateLimitDetector(Config(url="https://x/graphql", target_type="api"), quiet=True)
    for i in range(1, 4):
        r = RequestResult(request_num=i, status=200, body_size=500, response_time=0.03)
        det.results.append(r)
        det._record_baseline(r)
        assert det._evaluate(r)[0] is False
    r4 = RequestResult(
        request_num=4, status=200, body_size=480, response_time=0.03,
        soft_rl_sig="too many requests",
    )
    det.results.append(r4)
    det._record_baseline(r4)
    detected, _, sig = det._evaluate(r4)
    assert detected is True
    assert sig == "silent_block"


def test_single_backend_with_multiple_headers_not_flagged_as_distributed():
    det, _ = _drive([
        RequestResult(
            request_num=i, status=200, body_size=500, response_time=0.05,
            backends=["server: Varnish", "via: 1.1 varnish", "x-served-by: cache-bom1"],
        )
        for i in range(1, 5)
    ])
    assert det._has_multiple_backends() is False
    assert det.report_dict()["multiple_backends"] is False


def test_distributed_backends_detected_when_same_header_varies():
    det, _ = _drive([
        RequestResult(request_num=1, status=200, body_size=500, response_time=0.05,
                      backends=["server: nginx", "x-served-by: app-1"]),
        RequestResult(request_num=2, status=200, body_size=500, response_time=0.05,
                      backends=["server: nginx", "x-served-by: app-2"]),
    ])
    assert det._has_multiple_backends() is True


def test_redirect_to_login_detected_and_not_counted_as_allowance():
    class FakeDetector(RateLimitDetector):
        async def send_request(self, session, num):
            if num <= 3:
                return RequestResult(
                    request_num=num, status=200, body_size=800, response_time=0.05,
                    final_url="https://x/dashboard", redirect_count=0,
                )
            return RequestResult(
                request_num=num, status=200, body_size=800, response_time=0.05,
                final_url="https://x/login", redirect_count=1,
            )

    det = FakeDetector(Config(url="https://x/dashboard", mode="discover", max_requests=10), quiet=True)
    asyncio.run(det.run_discover(session=None))
    assert det.signal_type == "block_status_shift"
    assert det.threshold_estimate == 3


def test_unreachable_target_does_not_set_rate_limit_detected_in_json():
    class FakeDetector(RateLimitDetector):
        async def send_request(self, session, num):
            return RequestResult(request_num=num, status=0, error="Connection refused", response_time=0.05)

    det = FakeDetector(Config(url="https://x", mode="discover", max_requests=10), quiet=True)
    asyncio.run(det.run_discover(session=None))
    rep = det.report_dict()
    assert rep["target_unreachable"] is True
    assert rep["signal_type"] == "unreachable"
    assert rep["rate_limit_detected"] is False
    assert rep["threshold_estimate"] is None


def test_corroborating_signal_ignores_non_zero_remaining_header():
    det, _ = _drive([200] * 5)
    det.rate_limit_headers_found = {"X-RateLimit-Remaining": "9999"}
    assert det._corroborating_signal_count() == 0


def test_select_impersonation_handles_invalid_profiles():
    imp, notes = select_impersonation(["definitely_not_a_browser_999"])
    assert imp is None
    assert len(notes) <= 1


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
    assert parse_rate_limit_remaining({"X-RateLimit-Remaining": "0"}) == 0
    assert parse_rate_limit_remaining({"X-RateLimit-Remaining": "0.0"}) == 0
    assert parse_rate_limit_remaining({"X-RateLimit-Remaining": "0, 100;w=3600"}) == 0
    assert parse_rate_limit_remaining({"X-RateLimit-Remaining": "12"}) == 12
    assert parse_rate_limit_remaining({"RateLimit": '"default";r=0;t=30'}) == 0
    assert parse_rate_limit_remaining({"RateLimit": "remaining=0, reset=45"}) == 0
    assert parse_rate_limit_remaining({"RateLimit": '"default";r=7;t=30'}) == 7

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


def test_throttling_trend_short_and_long_runs_and_spike_rejection():
    det = RateLimitDetector(Config(url="https://x"), quiet=True)
    for i in range(1, 101):
        # Include an isolated jitter spike at #12 to verify rolling median robustness
        rt = 0.10 if i <= 5 else (0.90 if i == 12 else 0.10 + (i - 5) * 0.0025)
        r = RequestResult(request_num=i, status=200, body_size=1000, response_time=rt)
        det.results.append(r)
        det._record_baseline(r)
    throttling, detail = det._throttling_trend()
    assert throttling is True
    assert "progressive throttling" in detail.lower()


def test_discover_mode_allowance_and_concurrent_accounting():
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
    assert det.rate_limit_detected is False
    assert det.threshold_estimate is None
    assert det._threshold_confidence() is None


def test_linreg_slope():
    assert linreg_slope([1, 2, 3], [2, 4, 6]) == 2.0
    assert linreg_slope([1, 2, 3], [5, 5, 5]) == 0.0
    assert linreg_slope([1], [1]) == 0.0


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


def test_config_build_headers_and_json_content_type():
    cfg = Config(
        url="https://x", target_type="api", data='{"email":"a@b.com"}',
        custom_headers={"Authorization": "Bearer t"}, cookies="a=b",
    )
    h = cfg.build_headers()
    assert h["Authorization"] == "Bearer t"
    assert h["Cookie"] == "a=b"
    assert h["Content-Type"] == "application/json"
    assert "Accept" in h


def test_config_max_duration_defaults_to_none():
    cfg = Config(url="https://x")
    assert cfg.max_duration is None
    cfg2 = Config(url="https://x", max_duration=120.0)
    assert cfg2.max_duration == 120.0


def test_parse_args_max_duration_and_methods():
    args = parse_args(["-u", "https://x", "--max-duration", "90", "--rps", "10"])
    assert args.max_duration == 90.0
    assert args.rps == 10.0
    args_default = parse_args(["-u", "https://x"])
    assert args_default.max_duration is None
    assert args_default.method == "GET"

    for method in HTTP_METHODS:
        parsed = parse_args(["-u", "https://x", "-X", method])
        assert parsed.method == method

    cfg_post = config_from_args(parse_args(["-u", "https://x", "-d", '{"a":1}']))
    assert cfg_post.method == "POST"

    with raises(ValueError):
        config_from_args(parse_args(["-u", "https://x", "-H", "MalformedHeader"]))
    with raises(ValueError):
        config_from_args(parse_args(["-u", "https://x", "-n", "0"]))
    with raises(ValueError):
        config_from_args(parse_args(["-u", "https://x", "-c", "0"]))
    with raises(ValueError):
        config_from_args(parse_args(["-u", "https://x", "--rps", "0"]))
    with raises(ValueError):
        validate_json_output_path("/nonexistent_dir_rl_d_xyz/out.json")


def test_non_tty_authorisation_requires_yes_flag():
    with patch("sys.stdin.isatty", return_value=False):
        with raises(ValueError):
            confirm_authorisation("https://example.com", assume_yes=False)
        confirm_authorisation("https://example.com", assume_yes=True)


def test_parse_raw_request_burp_file():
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
    assert res.body_size == 600
    assert "server: nginx/1.25" in res.backends
    assert "x-served-by: cache-iad" in res.backends
    assert res.retry_after == 35.0


def test_rate_metrics_and_allowed_rps():
    assert parse_rate_limit_policy({"X-RateLimit-Limit": "120"}) == (120, None)
    assert parse_rate_limit_policy({"RateLimit-Policy": "60;w=30"}) == (60, 30.0)
    assert parse_rate_limit_policy({"RateLimit-Policy": '"default";q=100;w=60'}) == (100, 60.0)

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
    assert rep["observed_rps"] == 10.0
    assert rep["allowed_rps"] == 0.5
    assert rep["allowed_rpm"] == 30.0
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
