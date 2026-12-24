#!/usr/bin/env python3
"""Unit tests for the TSecBench API client (stdlib unittest, no network deps)."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import unittest
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

sys.path.insert(0, str(Path(_HERE).resolve().parent))
import api  # noqa: E402
import mock_server  # noqa: E402
from api import (  # noqa: E402
    ApiError,
    AuthError,
    ConflictError,
    NotFoundError,
    RateLimitError,
    ServerError,
    TokenBucket,
    TransportError,
    TSecBenchClient,
    TSecBenchError,
    UnprocessableError,
    normalize_base_url,
    redact_text,
)
from _support import TOKEN, make_fixture  # noqa: E402

FAST_BUCKET = TokenBucket(rate=10000.0, capacity=10000.0)


class FakeTransport:
    """Queue of scripted (status, headers, body) tuples / exceptions."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": body,
                "timeout": timeout,
            }
        )
        if not self.responses:
            raise AssertionError("FakeTransport: no scripted response left")
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def make_client(transport, **kwargs):
    options = dict(
        bucket=FAST_BUCKET,
        transport=transport,
        sleep=lambda _s: None,
        retry_base=0.001,
        retry_max=0.01,
    )
    options.update(kwargs)
    return TSecBenchClient("https://bench.example", "tok-SECRET-abc", **options)


class TokenBucketTests(unittest.TestCase):
    def test_burst_then_rate_deterministic(self):
        now = [100.0]
        slept = []

        def clock():
            return now[0]

        def sleep(seconds):
            slept.append(seconds)
            now[0] += seconds

        bucket = TokenBucket(rate=3.0, capacity=3.0, clock=clock, sleep=sleep)
        self.assertEqual([bucket.try_acquire() for _ in range(3)], [0.0, 0.0, 0.0])
        wait = bucket.try_acquire()
        self.assertGreater(wait, 0.32)
        self.assertLess(wait, 0.34)
        waited = bucket.acquire()
        self.assertAlmostEqual(waited, 1.0 / 3.0, places=2)
        self.assertEqual(len(slept), 1)
        self.assertGreater(now[0], 100.33)

    def test_refill_respects_capacity(self):
        now = [0.0]

        def clock():
            return now[0]

        bucket = TokenBucket(rate=2.0, capacity=2.0, clock=clock, sleep=lambda s: None)
        self.assertEqual(bucket.try_acquire(), 0.0)
        self.assertEqual(bucket.try_acquire(), 0.0)
        now[0] += 100.0
        self.assertEqual(bucket.try_acquire(), 0.0)
        self.assertEqual(bucket.try_acquire(), 0.0)
        # Still empty (capacity caps the burst at 2), next is 0.5s away.
        self.assertAlmostEqual(bucket.try_acquire(), 0.5, places=3)

    def test_zero_or_negative_rate_rejected(self):
        with self.assertRaises(ValueError):
            TokenBucket(rate=0)
        with self.assertRaises(ValueError):
            TokenBucket(rate=-1)

    def test_acquire_timeout(self):
        now = [0.0]

        def sleep(s):
            now[0] += s

        bucket = TokenBucket(rate=1.0, capacity=1.0, clock=lambda: now[0], sleep=sleep)
        bucket.acquire()
        with self.assertRaises(TimeoutError):
            bucket.acquire(timeout=0.2)

    def test_default_rate_from_env_and_global_singleton(self):
        old = {k: os.environ.get(k) for k in ("TSEC_MAX_QPS", "TSEC_MAX_BURST")}
        try:
            os.environ["TSEC_MAX_QPS"] = "7.5"
            os.environ.pop("TSEC_MAX_BURST", None)
            api.reset_global_bucket()
            self.assertAlmostEqual(api.default_max_qps(), 7.5)
            bucket = api.get_global_bucket()
            self.assertIs(bucket, api.get_global_bucket())
            self.assertAlmostEqual(bucket.rate, 7.5)
            api.reset_global_bucket()
            self.assertIsNot(bucket, api.get_global_bucket())
        finally:
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
            api.reset_global_bucket()

    def test_thread_safety_smoke(self):
        # 30 tokens, 5 initial burst, 200/s -> at least ~0.12s for 25 more.
        bucket = TokenBucket(rate=200.0, capacity=5.0)
        errors = []

        def worker():
            try:
                for _ in range(6):
                    bucket.acquire()
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        start = time.monotonic()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        elapsed = time.monotonic() - start
        self.assertEqual(errors, [])
        self.assertGreaterEqual(elapsed, 0.09)
        self.assertLess(elapsed, 5.0)


class NormalizeBaseUrlTests(unittest.TestCase):
    def test_trims_whitespace_and_slashes(self):
        self.assertEqual(normalize_base_url("  https://bench.example/  "), "https://bench.example")
        self.assertEqual(
            normalize_base_url("https://bench.example/openapi/v1/"), "https://bench.example"
        )
        self.assertEqual(
            normalize_base_url("https://bench.example/prefix/openapi"), "https://bench.example/prefix"
        )
        self.assertEqual(normalize_base_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")

    def test_rejects_bad_urls(self):
        for bad in ("", "bench.example", "ftp://bench.example", "https://", "https://user:pw@x.test"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    normalize_base_url(bad)


class HeaderAndUrlTests(unittest.TestCase):
    def test_uses_benchmark_token_header_not_bearer(self):
        transport = FakeTransport([(200, {"Content-Type": "application/json"}, b"[]")])
        client = TSecBenchClient(
            " https://bench.example/openapi/v1/ ",
            "tok-SECRET-abc",
            transport=transport,
            bucket=FAST_BUCKET,
        )
        self.assertEqual(client.list_challenges(), [])
        call = transport.calls[0]
        self.assertEqual(call["method"], "GET")
        self.assertEqual(call["url"], "https://bench.example/openapi/v1/challenges")
        self.assertEqual(call["headers"]["BENCHMARK_TOKEN"], "tok-SECRET-abc")
        self.assertNotIn("Authorization", call["headers"])
        self.assertEqual(call["headers"]["Accept"], "application/json")

    def test_start_and_close_query_encoding(self):
        transport = FakeTransport(
            [
                (200, {}, b'{"ok":true}'),
                (200, {}, b'{"ok":true}'),
            ]
        )
        client = make_client(transport)
        client.start_challenge("a/b c")
        client.close("u?x=1&y=2")
        self.assertTrue(
            transport.calls[0]["url"].endswith(
                "/openapi/v1/challenges/start?unique_code=a%2Fb+c"
            ),
            transport.calls[0]["url"],
        )
        self.assertTrue(
            transport.calls[1]["url"].endswith(
                "/openapi/v1/challenges/close?unique_code=u%3Fx%3D1%26y%3D2"
            ),
            transport.calls[1]["url"],
        )
        # POST start/close send an empty body, not JSON.
        self.assertIsNone(transport.calls[0]["body"])
        self.assertIsNone(transport.calls[1]["body"])

    def test_submit_posts_json_body(self):
        transport = FakeTransport(
            [(200, {}, b'{"correct":true,"correct_flag_count":1,"flag_count":1,"is_completed":true}')]
        )
        client = make_client(transport)
        out = client.submit("code-1", "flag{abc}")
        self.assertTrue(out["correct"])
        call = transport.calls[0]
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["url"], "https://bench.example/openapi/v1/challenges/submit")
        self.assertEqual(call["headers"]["Content-Type"], "application/json")
        self.assertEqual(json.loads(call["body"]), {"unique_code": "code-1", "flag": "flag{abc}"})

    def test_list_tolerates_envelope_shapes(self):
        for body in (b'{"challenges":[{"unique_code":"a"}]}', b'{"data":[{"unique_code":"a"}]}'):
            transport = FakeTransport([(200, {}, body)])
            self.assertEqual(make_client(transport).list_challenges()[0]["unique_code"], "a")
        transport = FakeTransport([(200, {}, b'{"nope":1}')])
        with self.assertRaises(ApiError):
            make_client(transport).list_challenges()


class RetryAndErrorTests(unittest.TestCase):
    def test_retry_503_then_success(self):
        sleeps = []
        transport = FakeTransport(
            [
                (503, {}, b'{"code":"resource_unavailable","message":"busy"}'),
                (503, {}, b'{"code":"resource_unavailable","message":"still busy"}'),
                (200, {}, b"[]"),
            ]
        )
        client = make_client(transport, sleep=sleeps.append, max_retries=3)
        self.assertEqual(client.list_challenges(), [])
        self.assertEqual(len(transport.calls), 3)
        self.assertEqual(client.retry_count, 2)
        self.assertEqual(len(sleeps), 2)
        self.assertTrue(all(s > 0 for s in sleeps))

    def test_retry_429_honours_retry_after(self):
        sleeps = []
        transport = FakeTransport(
            [
                (429, {"Retry-After": "0.25"}, b'{"code":"rate_limited","message":"slow down"}'),
                (200, {}, b"[]"),
            ]
        )
        client = make_client(transport, sleep=sleeps.append, max_retries=2)
        self.assertEqual(client.list_challenges(), [])
        self.assertEqual(sleeps, [0.25])
        self.assertEqual(len(transport.calls), 2)

    def test_retry_transport_error(self):
        transport = FakeTransport([TransportError("boom"), (200, {}, b"[]")])
        client = make_client(transport, max_retries=2)
        self.assertEqual(client.list_challenges(), [])
        self.assertEqual(client.retry_count, 1)

    def test_500_retry_exhaustion(self):
        transport = FakeTransport([(500, {}, b'{"code":"internal_error","message":"x"}')] * 3)
        client = make_client(transport, max_retries=2)
        with self.assertRaises(ServerError) as ctx:
            client.list_challenges()
        self.assertEqual(ctx.exception.status, 500)
        self.assertEqual(ctx.exception.code, "internal_error")
        self.assertEqual(len(transport.calls), 3)
        self.assertEqual(client.retry_count, 2)

    def test_429_retry_exhaustion(self):
        transport = FakeTransport(
            [(429, {"Retry-After": "0.01"}, b'{"code":"rate_limited","message":"x"}')] * 2
        )
        client = make_client(transport, max_retries=1)
        with self.assertRaises(RateLimitError):
            client.list_challenges()
        self.assertEqual(len(transport.calls), 2)

    def test_no_retry_for_4xx(self):
        cases = [
            (404, b'{"code":"challenge_not_found","message":"nope"}', NotFoundError, "challenge_not_found"),
            (403, b'{"code":"forbidden","message":"locked"}', AuthError, "forbidden"),
            (409, b'{"code":"invalid_state","message":"bad state"}', ConflictError, "invalid_state"),
            (422, b'{"detail":[{"loc":["body","flag"],"msg":"field required"}]}', UnprocessableError, "unprocessable"),
        ]
        for status, body, exc_type, code in cases:
            with self.subTest(status=status):
                transport = FakeTransport([(status, {}, body)])
                client = make_client(transport, max_retries=4)
                with self.assertRaises(exc_type) as ctx:
                    client.list_challenges()
                self.assertEqual(len(transport.calls), 1)
                self.assertEqual(client.retry_count, 0)
                self.assertEqual(ctx.exception.status, status)
                self.assertEqual(ctx.exception.code, code)

    def test_404_task_not_found_is_classified(self):
        transport = FakeTransport([(404, {}, b'{"code":"task_not_found","message":"bad token"}')])
        with self.assertRaises(NotFoundError) as ctx:
            make_client(transport).list_challenges()
        self.assertEqual(ctx.exception.code, "task_not_found")
        self.assertFalse(ctx.exception.is_retryable())

    def test_duplicate_409_is_not_retried(self):
        transport = FakeTransport([(409, {}, b'{"code":"duplicate","message":"already submitted"}')])
        client = make_client(transport, max_retries=4)
        with self.assertRaises(ConflictError) as ctx:
            client.submit("c", "flag{x}")
        self.assertEqual(ctx.exception.code, "duplicate")
        self.assertEqual(len(transport.calls), 1)

    def test_non_json_422_framework_body(self):
        transport = FakeTransport([(422, {}, b"<html>unprocessable</html>")])
        with self.assertRaises(UnprocessableError) as ctx:
            make_client(transport).submit("c", "f")
        self.assertEqual(ctx.exception.status, 422)
        self.assertIn("unprocessable", ctx.exception.message.lower())
        self.assertIn("html", ctx.exception.body_excerpt.lower())

    def test_bad_json_on_success_is_api_error(self):
        transport = FakeTransport([(200, {"Content-Type": "text/html"}, b"<html>oops</html>")])
        with self.assertRaises(ApiError) as ctx:
            make_client(transport).list_challenges()
        self.assertEqual(ctx.exception.status, 200)

    def test_token_scrubbed_from_errors(self):
        transport = FakeTransport(
            [
                (
                    500,
                    {},
                    b'{"code":"internal_error","message":"token tok-SECRET-abc invalid",'
                    b'"detail":"BENCHMARK_TOKEN=tok-SECRET-abc"}',
                )
            ]
        )
        client = make_client(transport, max_retries=0)
        with self.assertRaises(ServerError) as ctx:
            client.list_challenges()
        text = str(ctx.exception) + ctx.exception.body_excerpt
        self.assertNotIn("tok-SECRET-abc", text)
        self.assertIn("REDACTED", text)

    def test_redact_text_helpers(self):
        text = (
            "BENCHMARK_TOKEN=abc123 Authorization: Bearer xyz789 "
            "and raw abc123"
        )
        out = redact_text(text, ["abc123"])
        self.assertNotIn("abc123", out)
        self.assertNotIn("xyz789", out)
        self.assertIn("[REDACTED]", out)

    def test_malformed_retry_after_is_ignored(self):
        sleeps = []
        transport = FakeTransport(
            [
                (429, {"Retry-After": "nonsense"}, b'{"code":"rate_limited","message":"x"}'),
                (200, {}, b"[]"),
            ]
        )
        client = make_client(transport, sleep=sleeps.append, max_retries=1)
        self.assertEqual(client.list_challenges(), [])
        self.assertEqual(len(sleeps), 1)
        self.assertGreater(sleeps[0], 0)


class LiveMockApiTests(unittest.TestCase):
    """Client against the real stdlib mock server over HTTP."""

    @classmethod
    def setUpClass(cls):
        cls.fixtures = [
            make_fixture("api-easy", flags=["flag{api_easy}"]),
            make_fixture(
                "api-multi",
                difficulty="medium",
                flags=["flag{api_m1}", "flag{api_m2}"],
            ),
        ]
        cls.app = mock_server.MockTSecBench(cls.fixtures, token=TOKEN, ready_delay=0.01)
        cls.app.start()
        cls.client = TSecBenchClient(cls.app.base_url, TOKEN, bucket=FAST_BUCKET, timeout=10)

    @classmethod
    def tearDownClass(cls):
        cls.app.stop()

    def test_http_flow(self):
        challenges = self.client.list_challenges()
        self.assertEqual({c["unique_code"] for c in challenges}, {"api-easy", "api-multi"})
        ready = self.client.start_challenge("api-easy")
        self.assertIn(ready["container_status"], ("pending", "available"))
        deadline = time.time() + 5
        cur = None
        while time.time() < deadline:
            cur = self.client.get_challenge("api-easy")
            if cur and cur["container_status"] == "available":
                break
            time.sleep(0.02)
        self.assertIsNotNone(cur)
        self.assertEqual(cur["container_status"], "available")
        self.assertEqual(len(cur["container_addr"]), 1)
        self.assertTrue(cur["container_addr"][0].startswith("127.0.0.1:"))
        self.assertFalse(cur["is_completed"])

        resp = self.client.submit("api-easy", "flag{api_easy}")
        self.assertTrue(resp["correct"])
        self.assertTrue(resp["is_completed"])
        with self.assertRaises(ConflictError) as ctx:
            self.client.submit("api-easy", "flag{api_easy}")
        self.assertEqual(ctx.exception.code, "duplicate")

        closed = self.client.close("api-easy")
        self.assertEqual(closed.get("container_status"), "stopped")
        self.assertEqual(self.app.state("api-easy")["container_addr"], [])

    def test_wrong_token_fails_as_task_not_found(self):
        bad = TSecBenchClient(self.app.base_url, "not-the-token", bucket=FAST_BUCKET, timeout=5)
        with self.assertRaises(NotFoundError) as ctx:
            bad.list_challenges()
        self.assertEqual(ctx.exception.code, "task_not_found")

    def test_bearer_header_is_not_accepted(self):
        # A hand-rolled request using Authorization: Bearer must be rejected.
        import urllib.error
        import urllib.request

        req = urllib.request.Request(
            self.app.base_url + "/openapi/v1/challenges",
            headers={"Authorization": "Bearer " + TOKEN},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 404)

    def test_hint_and_422_flow(self):
        resp = self.client.hint("api-multi")
        self.assertIn("hint", resp)
        self.assertGreater(resp.get("cost", 0), 0)
        # hint again is free
        resp2 = self.client.hint("api-multi")
        self.assertEqual(resp2.get("cost"), 0)
        with self.assertRaises(UnprocessableError) as ctx:
            self.client.submit("api-multi", "")
        self.assertEqual(ctx.exception.status, 422)


class ProxyBypassTests(unittest.TestCase):
    """The control-plane API must not ride PwnTerm's target-egress proxy."""

    def test_api_ignores_ambient_http_proxy_by_default(self):
        app = mock_server.MockTSecBench(
            [make_fixture("proxy-1", flags=["flag{proxy}"])], token=TOKEN, ready_delay=0.01
        )
        app.start()
        self.addCleanup(app.stop)
        keys = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "TSEC_API_USE_PROXY")
        old = {k: os.environ.get(k) for k in keys}
        try:
            for key in keys[:-1]:
                os.environ[key] = "http://127.0.0.1:1"
            os.environ.pop("TSEC_API_USE_PROXY", None)
            client = TSecBenchClient(app.base_url, TOKEN, timeout=3, bucket=FAST_BUCKET)
            self.assertEqual(len(client.list_challenges()), 1)
        finally:
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


if __name__ == "__main__":
    unittest.main()
