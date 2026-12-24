"""TSecBench hosted-agent HTTP API client (Python 3 standard library only).

The TSecBench hosted agent receives ``BENCHMARK_BASE_URL`` and
``BENCHMARK_TOKEN`` from the platform.  All challenge API calls authenticate
with the non-standard ``BENCHMARK_TOKEN`` request header (NOT ``Bearer``), and
run against ``<BENCHMARK_BASE_URL>/openapi/v1/...``.

This module intentionally has no third-party dependencies so it can be used
inside the slim runtime image and from the ``tsecbench`` CLI.

Design notes
------------
* A single process-wide :class:`TokenBucket` (default 3 requests/second,
  overridable with ``TSEC_MAX_QPS``) throttles every client in the process.
* 429, 500, 502, 503, 504 and transport failures are retried with bounded
  exponential backoff (``Retry-After`` is honoured when present).  4xx
  responses other than 429 are never retried.
* Errors carry the structured ``{code, message, detail}`` body when the server
  sent JSON, and are classified into small exception types so callers can make
  state-machine decisions (409 ``duplicate`` is success for submit, etc.).
* Secrets (the benchmark token) are scrubbed from error messages, excerpts and
  any text passed through :func:`redact_text`.
"""

from __future__ import annotations

import email.utils
import json
import os
import random
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping, Optional

__all__ = [
    "ApiError",
    "AuthError",
    "ConflictError",
    "NotFoundError",
    "RateLimitError",
    "ServerError",
    "TransportError",
    "TSecBenchError",
    "UnprocessableError",
    "TokenBucket",
    "TSecBenchClient",
    "default_max_qps",
    "get_global_bucket",
    "normalize_base_url",
    "redact_text",
    "reset_global_bucket",
]

DEFAULT_MAX_QPS = 3.0
DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_RETRIES = 4
DEFAULT_RETRY_BASE = 0.5
DEFAULT_RETRY_MAX = 8.0
USER_AGENT = "pwnterm-tsecbench/1.0"

API_PREFIX = "/openapi/v1"

_RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
# Do not let a hostile/buggy Retry-After stall the whole run for hours.
_MAX_RETRY_AFTER = 60.0
_EXCERPT_LIMIT = 400


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class TSecBenchError(Exception):
    """Base class for all TSecBench API/transport failures."""

    def __init__(
        self,
        message: str,
        *,
        status: Optional[int] = None,
        code: Optional[str] = None,
        detail: str = "",
        retry_after: Optional[float] = None,
        body_excerpt: str = "",
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code or ""
        self.detail = detail or ""
        self.retry_after = retry_after
        self.body_excerpt = body_excerpt or ""

    def __str__(self) -> str:
        bits = []
        if self.status is not None:
            bits.append("HTTP %s" % self.status)
        if self.code:
            bits.append(str(self.code))
        head = " ".join(bits)
        text = self.message or "TSecBench API error"
        if head:
            return "%s: %s" % (head, text)
        return text

    def is_retryable(self) -> bool:
        return self.status in _RETRY_STATUSES


class TransportError(TSecBenchError):
    """Network failure, timeout, DNS failure or malformed transport response."""


class AuthError(TSecBenchError):
    """401/403 - bad token, revoked access, or level-locked challenge."""


class NotFoundError(TSecBenchError):
    """404 - task_not_found (bad token) or challenge_not_found."""


class ConflictError(TSecBenchError):
    """409 - invalid_state (task ended / concurrency limit / completed) or duplicate."""


class UnprocessableError(TSecBenchError):
    """422 - the request body failed framework validation."""


class RateLimitError(TSecBenchError):
    """429 - rate limit, possibly after retries were exhausted."""


class ServerError(TSecBenchError):
    """5xx - server-side failure, possibly after retries were exhausted."""


def _error_for_response(
    status: int,
    code: str,
    message: str,
    detail: str,
    retry_after: Optional[float],
    excerpt: str,
) -> TSecBenchError:
    kwargs = dict(
        status=status,
        code=code,
        detail=detail,
        retry_after=retry_after,
        body_excerpt=excerpt,
    )
    if status == 401 or status == 403:
        return AuthError(message, **kwargs)
    if status == 404:
        return NotFoundError(message, **kwargs)
    if status == 409:
        return ConflictError(message, **kwargs)
    if status == 422:
        return UnprocessableError(message, **kwargs)
    if status == 429:
        return RateLimitError(message, **kwargs)
    if status >= 500:
        return ServerError(message, **kwargs)
    return ApiError(message, **kwargs)


class ApiError(TSecBenchError):
    """Any other non-2xx response (e.g. 400, 405, 418)."""


# ---------------------------------------------------------------------------
# Redaction helpers
# ---------------------------------------------------------------------------


def redact_text(text: Any, secrets: Any = ()) -> str:
    """Return ``text`` with every non-empty secret replaced by ``[REDACTED]``.

    Also redacts obvious ``Authorization: Bearer ...`` / ``BENCHMARK_TOKEN``
    header-shaped values so accidental header dumps cannot leak credentials.
    """

    if text is None:
        return ""
    out = str(text)
    if isinstance(secrets, (str, bytes)):
        secrets = [secrets]
    for secret in secrets or ():
        if secret is None:
            continue
        if isinstance(secret, bytes):
            try:
                secret = secret.decode("utf-8", "replace")
            except Exception:  # pragma: no cover - defensive
                continue
        secret = str(secret).strip()
        if secret:
            out = out.replace(secret, "[REDACTED]")
    out = re.sub(
        r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+",
        r"\1[REDACTED]",
        out,
    )
    out = re.sub(
        r"(?i)(BENCHMARK_TOKEN\s*[:=]\s*)[^\s\"',;]+",
        r"\1[REDACTED]",
        out,
    )
    return out


def _stringify_detail(detail: Any) -> str:
    if detail is None:
        return ""
    if isinstance(detail, str):
        return detail
    try:
        return json.dumps(detail, ensure_ascii=False, sort_keys=True)
    except Exception:  # pragma: no cover - defensive
        return str(detail)


def _parse_retry_after(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(raw)
            seconds = when.timestamp() - time.time()
        except Exception:
            return None
    if seconds != seconds:  # NaN
        return None
    return max(0.0, min(seconds, _MAX_RETRY_AFTER))


# ---------------------------------------------------------------------------
# Global token bucket
# ---------------------------------------------------------------------------


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if value != value or value <= 0:
        return default
    return value


def default_max_qps() -> float:
    return _env_float("TSEC_MAX_QPS", DEFAULT_MAX_QPS)


class TokenBucket:
    """Thread-safe token bucket rate limiter.

    ``rate`` is tokens per second; ``capacity`` is the maximum burst (defaults
    to ``rate`` so a fresh client may issue a small initial burst).  The clock
    and sleep functions are injectable for deterministic tests.
    """

    def __init__(
        self,
        rate: float = DEFAULT_MAX_QPS,
        capacity: Optional[float] = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        try:
            rate = float(rate)
        except (TypeError, ValueError):
            raise ValueError("token bucket rate must be a positive number")
        if rate != rate or rate <= 0:
            raise ValueError("token bucket rate must be a positive number")
        if capacity is None:
            raw_burst = os.environ.get("TSEC_MAX_BURST", "").strip()
            if raw_burst:
                try:
                    capacity = float(raw_burst)
                except ValueError:
                    capacity = None
            if capacity is None:
                capacity = max(1.0, rate)
        try:
            capacity = float(capacity)
        except (TypeError, ValueError):
            raise ValueError("token bucket capacity must be a positive number")
        if capacity != capacity or capacity <= 0:
            raise ValueError("token bucket capacity must be a positive number")
        self.rate = rate
        self.capacity = max(capacity, 1.0) if capacity < 1.0 else capacity
        # Always allow at least one token so a rate < 1/s is still usable.
        if self.capacity < 1.0:
            self.capacity = 1.0
        self._clock = clock
        self._sleep = sleep
        self._tokens = self.capacity
        self._last = self._clock()
        self._lock = threading.Lock()

    def _refill_locked(self, now: float) -> None:
        if now < self._last:
            # Monotonic clocks should never go backwards; be defensive.
            now = self._last
        elapsed = now - self._last
        if elapsed > 0:
            self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
            self._last = now

    def try_acquire(self, tokens: float = 1.0) -> float:
        """Consume ``tokens`` if possible.

        Returns ``0.0`` when tokens were consumed, otherwise the number of
        seconds the caller would need to wait before retrying.  Never sleeps.
        """

        if tokens <= 0:
            return 0.0
        with self._lock:
            self._refill_locked(self._clock())
            # Float tolerance: e.g. sleeping 1/3s at 3 tokens/s refills
            # 0.9999999999999999 tokens, which would otherwise loop forever.
            if self._tokens + 1e-9 >= tokens:
                self._tokens = max(0.0, self._tokens - tokens)
                return 0.0
            needed = tokens - self._tokens
            return needed / self.rate

    def acquire(self, tokens: float = 1.0, timeout: Optional[float] = None) -> float:
        """Block until ``tokens`` are available; return seconds spent waiting."""

        if tokens <= 0:
            return 0.0
        if tokens > self.capacity:
            raise ValueError("requested tokens exceed bucket capacity")
        waited = 0.0
        deadline = None if timeout is None else self._clock() + timeout
        while True:
            wait = self.try_acquire(tokens)
            if wait <= 0:
                return waited
            if deadline is not None:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise TimeoutError("token bucket acquire timed out")
                wait = min(wait, remaining)
            self._sleep(wait)
            waited += wait


_global_bucket_lock = threading.Lock()
_global_bucket: Optional[TokenBucket] = None


def get_global_bucket(max_qps: Optional[float] = None) -> TokenBucket:
    """Return the process-wide token bucket, creating it on first use."""

    global _global_bucket
    with _global_bucket_lock:
        if _global_bucket is None:
            rate = default_max_qps() if max_qps is None else float(max_qps)
            _global_bucket = TokenBucket(rate=rate)
        return _global_bucket


def reset_global_bucket() -> None:
    """Drop the process-wide bucket (used by tests)."""

    global _global_bucket
    with _global_bucket_lock:
        _global_bucket = None


# ---------------------------------------------------------------------------
# Base URL handling
# ---------------------------------------------------------------------------


def normalize_base_url(base_url: str) -> str:
    """Trim whitespace/trailing slashes and a redundant ``/openapi/v1`` suffix.

    ``BENCHMARK_BASE_URL`` is expected to be the service root (e.g.
    ``https://bench.example``), but operators sometimes paste the documented
    OpenAPI root.  Both forms are accepted; only the known API prefix is
    trimmed, never an arbitrary path prefix.
    """

    raw = (base_url or "").strip()
    if not raw:
        raise ValueError("BENCHMARK_BASE_URL is empty")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("BENCHMARK_BASE_URL must start with http:// or https://")
    if not parsed.netloc:
        raise ValueError("BENCHMARK_BASE_URL has no host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("BENCHMARK_BASE_URL must not embed credentials")
    base = raw.rstrip("/")
    for suffix in (API_PREFIX, "/openapi"):
        if base.endswith(suffix):
            base = base[: -len(suffix)].rstrip("/")
            break
    if not base:
        raise ValueError("BENCHMARK_BASE_URL is empty after trimming")
    return base


# ---------------------------------------------------------------------------
# HTTP transport
# ---------------------------------------------------------------------------

_opener_lock = threading.Lock()
_direct_opener: Optional[urllib.request.OpenerDirector] = None
_proxy_opener: Optional[urllib.request.OpenerDirector] = None


def _get_opener() -> urllib.request.OpenerDirector:
    """Return a urllib opener; bypass ambient proxy env by default.

    PwnTerm injects its target-egress proxy into every Bash subprocess.  The
    TSecBench API is the benchmark control plane, not a challenge target, and
    that proxy records request headers into PwnTerm's traffic store (which the
    model can read).  Bypassing it keeps BENCHMARK_TOKEN out of the traffic
    DB.  Set TSEC_API_USE_PROXY=1 to honour HTTP_PROXY/HTTPS_PROXY instead.
    """

    global _direct_opener, _proxy_opener
    use_proxy = os.environ.get("TSEC_API_USE_PROXY", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    with _opener_lock:
        if use_proxy:
            if _proxy_opener is None:
                _proxy_opener = urllib.request.build_opener()
            return _proxy_opener
        if _direct_opener is None:
            _direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return _direct_opener


def _urllib_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: Optional[bytes],
    timeout: float,
) -> tuple[int, Mapping[str, str], bytes]:
    """Issue one HTTP request and return ``(status, headers, raw_body)``.

    HTTP error statuses are returned (not raised); network/timeout failures
    become :class:`TransportError` so the retry loop can handle them.
    """

    data = body
    if data is None and method.upper() in ("POST", "PUT", "PATCH"):
        data = b""
    req = urllib.request.Request(url, data=data, headers=dict(headers), method=method.upper())
    # The TSecBench control plane is NOT a target: do not send its token
    # through PwnTerm's target-egress proxy (HTTP_PROXY/HTTPS_PROXY are
    # injected into Bash subprocesses by PwnTerm and its gateway stores
    # captured request headers in the traffic DB, which the model can query).
    # TSEC_API_USE_PROXY=1 opts back into the ambient proxy if ever needed.
    opener = _get_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            payload = resp.read()
            return int(resp.status), dict(resp.headers.items()), payload
    except urllib.error.HTTPError as exc:
        try:
            payload = exc.read()
        except Exception:  # pragma: no cover - body may be unreadable
            payload = b""
        headers_out = dict(exc.headers.items()) if exc.headers is not None else {}
        return int(exc.code), headers_out, payload
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise TransportError("request to TSecBench failed: %s" % (reason,)) from exc


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class TSecBenchClient:
    """Minimal TSecBench challenge API client.

    Parameters mirror the environment knobs used by ``runner.py``.  The token
    is held in memory only and never included in error strings.
    """

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_qps: Optional[float] = None,
        bucket: Optional[TokenBucket] = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        retry_base: float = DEFAULT_RETRY_BASE,
        retry_max: float = DEFAULT_RETRY_MAX,
        sleep: Callable[[float], None] = time.sleep,
        rng: Optional[random.Random] = None,
        transport: Optional[Callable[..., tuple[int, Mapping[str, str], bytes]]] = None,
    ) -> None:
        token = (token or "").strip()
        if not token:
            raise ValueError("BENCHMARK_TOKEN is empty")
        self.base_url = normalize_base_url(base_url)
        self._token = token
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self.retry_base = max(0.0, float(retry_base))
        self.retry_max = max(self.retry_base, float(retry_max))
        self._sleep = sleep
        self._rng = rng or random.Random()
        self._transport = transport or _urllib_transport
        self._explicit_bucket = bucket
        self._max_qps = max_qps
        self.request_count = 0
        self.retry_count = 0

    # -- public surface ---------------------------------------------------

    @classmethod
    def from_env(cls, **kwargs: Any) -> "TSecBenchClient":
        base_url = os.environ.get("BENCHMARK_BASE_URL", "")
        token = os.environ.get("BENCHMARK_TOKEN", "")
        if not base_url.strip():
            raise ValueError("BENCHMARK_BASE_URL is not set")
        if not token.strip():
            raise ValueError("BENCHMARK_TOKEN is not set")
        if "timeout" not in kwargs:
            kwargs["timeout"] = _env_float("TSEC_HTTP_TIMEOUT", DEFAULT_TIMEOUT)
        if "max_retries" not in kwargs:
            raw = os.environ.get("TSEC_HTTP_RETRIES", "").strip()
            if raw:
                try:
                    kwargs["max_retries"] = max(0, int(raw))
                except ValueError:
                    pass
        if "retry_base" not in kwargs:
            kwargs["retry_base"] = _env_float("TSEC_RETRY_BASE_SECONDS", DEFAULT_RETRY_BASE)
        return cls(base_url, token, **kwargs)

    def redact(self, text: Any) -> str:
        return redact_text(text, (self._token,))

    def list_challenges(self) -> list:
        data = self._request("GET", API_PREFIX + "/challenges")
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            # Defensive: tolerate a couple of common envelope shapes.
            for key in ("challenges", "data", "items", "results"):
                value = data.get(key)
                if isinstance(value, list):
                    return value
        raise ApiError(
            "GET /challenges returned an unexpected JSON shape (%s)"
            % type(data).__name__,
            status=200,
        )

    def get_challenge(self, unique_code: str) -> Optional[dict]:
        for item in self.list_challenges():
            if isinstance(item, dict) and item.get("unique_code") == unique_code:
                return item
        return None

    def start_challenge(self, unique_code: str) -> dict:
        return self._as_dict(
            self._request(
                "POST",
                API_PREFIX + "/challenges/start",
                query={"unique_code": unique_code},
            )
        )

    def hint(self, unique_code: str) -> dict:
        return self._as_dict(
            self._request(
                "GET",
                API_PREFIX + "/challenges/hint",
                query={"unique_code": unique_code},
            )
        )

    def submit(self, unique_code: str, flag: str) -> dict:
        return self._as_dict(
            self._request(
                "POST",
                API_PREFIX + "/challenges/submit",
                json_body={"unique_code": unique_code, "flag": flag},
            )
        )

    def close(self, unique_code: str) -> dict:
        return self._as_dict(
            self._request(
                "POST",
                API_PREFIX + "/challenges/close",
                query={"unique_code": unique_code},
            )
        )

    # -- internals --------------------------------------------------------

    @staticmethod
    def _as_dict(data: Any) -> dict:
        if isinstance(data, dict):
            return data
        if data is None:
            return {}
        return {"data": data}

    def _bucket(self) -> TokenBucket:
        if self._explicit_bucket is not None:
            return self._explicit_bucket
        if self._max_qps is not None:
            return get_global_bucket(self._max_qps)
        return get_global_bucket()

    def _backoff(self, attempt: int, retry_after: Optional[float]) -> float:
        if retry_after is not None:
            return retry_after
        base = self.retry_base * (2 ** attempt)
        delay = min(self.retry_max, base)
        # Full-ish jitter on the top half; keeps thundering herds apart.
        jitter = self._rng.uniform(0, delay * 0.25) if delay > 0 else 0.0
        return min(self.retry_max, delay + jitter)

    def _build_url(self, path: str, query: Optional[Mapping[str, Any]] = None) -> str:
        if not path.startswith("/"):
            path = "/" + path
        url = self.base_url + path
        if query:
            encoded = urllib.parse.urlencode(
                {str(k): str(v) for k, v in query.items() if v is not None}
            )
            if encoded:
                url += "?" + encoded
        return url

    def _request(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Mapping[str, Any]] = None,
        json_body: Any = None,
        retry: bool = True,
    ) -> Any:
        url = self._build_url(path, query)
        body: Optional[bytes] = None
        headers = {
            "BENCHMARK_TOKEN": self._token,
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if json_body is not None:
            try:
                body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise ValueError("request body is not JSON serialisable: %s" % exc)
            headers["Content-Type"] = "application/json"

        last_error: Optional[TSecBenchError] = None
        attempt = 0
        while True:
            self._bucket().acquire()
            self.request_count += 1
            retry_after: Optional[float] = None
            try:
                status, resp_headers, raw = self._transport(
                    method, url, headers, body, self.timeout
                )
            except TransportError as exc:
                last_error = exc
                if not retry or attempt >= self.max_retries:
                    raise
                delay = self._backoff(attempt, None)
                self.retry_count += 1
                self._sleep(delay)
                attempt += 1
                continue

            # Normalise header lookup (dict keys may differ in case).
            lowered = {str(k).lower(): v for k, v in (resp_headers or {}).items()}
            retry_after = _parse_retry_after(lowered.get("retry-after"))

            if 200 <= int(status) < 300:
                return self._decode_success(raw, status)

            error = self._decode_error(int(status), raw, retry_after)
            last_error = error
            if retry and int(status) in _RETRY_STATUSES and attempt < self.max_retries:
                delay = self._backoff(attempt, retry_after)
                self.retry_count += 1
                self._sleep(delay)
                attempt += 1
                continue
            raise error

    def _decode_success(self, raw: bytes, status: int) -> Any:
        if raw is None:
            return {}
        text = raw.decode("utf-8", "replace").strip() if isinstance(raw, bytes) else str(raw).strip()
        if not text:
            return {}
        try:
            return json.loads(text)
        except ValueError as exc:
            raise ApiError(
                "TSecBench returned a non-JSON success body: %s"
                % self.redact(text[:_EXCERPT_LIMIT]),
                status=status,
                body_excerpt=self.redact(text[:_EXCERPT_LIMIT]),
            ) from exc

    def _decode_error(
        self, status: int, raw: bytes, retry_after: Optional[float]
    ) -> TSecBenchError:
        text = ""
        if raw is not None:
            if isinstance(raw, bytes):
                text = raw.decode("utf-8", "replace")
            else:
                text = str(raw)
        excerpt = self.redact(text.strip()[:_EXCERPT_LIMIT])
        code = ""
        message = ""
        detail = ""
        try:
            parsed = json.loads(text) if text.strip() else None
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            raw_code = parsed.get("code")
            if raw_code is not None:
                code = str(raw_code)
            raw_detail = parsed.get("detail")
            detail = _stringify_detail(raw_detail)
            raw_message = parsed.get("message")
            if raw_message is None:
                # FastAPI validation bodies only have detail.
                raw_message = parsed.get("error")
            if raw_message is None:
                raw_message = ""
            message = _stringify_detail(raw_message)
            # Some flat error bodies put the framework detail in ``msg``/``error``.
            if not message and isinstance(parsed.get("error"), dict):
                message = _stringify_detail(parsed["error"].get("message", ""))
            if not message and detail:
                message = detail if len(detail) <= 240 else detail[:240] + "..."
        elif text.strip():
            message = excerpt
        if not message:
            message = "TSecBench API error"
        message = self.redact(message)
        detail = self.redact(detail)
        if not code:
            if status == 422:
                code = "unprocessable"
            elif status == 429:
                code = "rate_limited"
            elif status >= 500:
                code = "internal_error"
        return _error_for_response(
            status, code, message, detail, retry_after, excerpt
        )
