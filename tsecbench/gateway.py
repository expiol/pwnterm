"""LLM gateway URL rewriting for the TSecBench hosted environment.

The hosted platform exposes the allowed model gateway on a hostname formed by
appending ``.tsecbench.gw`` to the upstream model API hostname and only speaks
plain HTTP inside the sandbox.  When ``GATEWAY_MODE=on`` (the default) the
original ``LLM_BASE_URL`` (e.g. ``https://api.deepseek.com/v1``) is rewritten
to ``http://api.deepseek.com.tsecbench.gw/v1`` before being passed to PwnTerm.
``GATEWAY_MODE=off`` keeps the URL untouched for local runs.

Pure functions only; no I/O and no third-party dependencies.
"""

from __future__ import annotations

import urllib.parse
from typing import Iterable, Optional

__all__ = [
    "GATEWAY_SUFFIX",
    "GatewayError",
    "effective_llm_base_url",
    "host_allowed",
    "rewrite_llm_base_url",
]

GATEWAY_SUFFIX = ".tsecbench.gw"


class GatewayError(ValueError):
    """Invalid LLM_BASE_URL / gateway configuration."""


def _norm_allowed(allowed_hosts: Optional[Iterable[str]]) -> list:
    if not allowed_hosts:
        return []
    out = []
    for item in allowed_hosts:
        entry = str(item or "").strip().lower().rstrip(".")
        if entry:
            out.append(entry)
    return out


def host_allowed(hostname: str, allowed_hosts: Optional[Iterable[str]]) -> bool:
    """Return True when ``hostname`` matches the optional gateway allowlist.

    An empty/None allowlist means "allow any host" (the platform gateway
    itself is the control).  Entries may be exact hosts (``api.deepseek.com``),
    suffix wildcards (``*.deepseek.com``) or dot-suffixes (``.deepseek.com``).
    Matching is case-insensitive and ignores a trailing dot.
    """

    host = str(hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    entries = _norm_allowed(allowed_hosts)
    if not entries:
        return True
    for entry in entries:
        if entry == "*":
            return True
        if entry.startswith("*."):
            suffix = entry[1:]  # ".deepseek.com"
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif entry.startswith("."):
            if host.endswith(entry) and len(host) > len(entry):
                return True
        elif host == entry:
            return True
    return False


def _parse_model_url(base_url: str) -> urllib.parse.SplitResult:
    raw = str(base_url or "").strip()
    if not raw:
        raise GatewayError("LLM_BASE_URL is empty")
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError as exc:
        raise GatewayError("LLM_BASE_URL is not a valid URL: %s" % exc)
    if parsed.scheme not in ("http", "https"):
        raise GatewayError("LLM_BASE_URL must start with http:// or https://")
    if not parsed.hostname:
        raise GatewayError("LLM_BASE_URL has no hostname")
    if parsed.username is not None or parsed.password is not None:
        raise GatewayError("LLM_BASE_URL must not embed credentials; pass LLM_API_KEY separately")
    if parsed.fragment:
        raise GatewayError("LLM_BASE_URL must not contain a URL fragment")
    return parsed


def rewrite_llm_base_url(
    base_url: str,
    allowed_hosts: Optional[Iterable[str]] = None,
) -> str:
    """Rewrite an upstream model base URL to the TSecBench HTTP gateway form.

    * ``https`` becomes ``http`` (the gateway only serves plain HTTP inside the
      sandbox); an ``http`` input stays ``http``.
    * ``.tsecbench.gw`` is appended to the hostname (idempotent if already
      present).
    * userinfo is rejected, port / path / query are preserved.
    * ``allowed_hosts`` (from ``TSEC_GATEWAY_ALLOWED_HOSTS``) is checked
      against the *original* hostname when supplied.

    Examples::

        https://api.deepseek.com/v1        -> http://api.deepseek.com.tsecbench.gw/v1
        https://api.moonshot.cn/v1         -> http://api.moonshot.cn.tsecbench.gw/v1
        https://api.openai.com:443/v1?x=1  -> http://api.openai.com.tsecbench.gw:443/v1?x=1
    """

    parsed = _parse_model_url(base_url)
    host = parsed.hostname or ""
    lowered = host.lower()
    if not host_allowed(lowered, allowed_hosts):
        raise GatewayError(
            "LLM_BASE_URL host %r is not in TSEC_GATEWAY_ALLOWED_HOSTS" % host
        )

    if lowered.endswith(GATEWAY_SUFFIX):
        new_host = host
    else:
        # IPv6 literals cannot carry a hostname suffix; reject explicitly
        # instead of producing an invalid URL.
        if ":" in host:
            raise GatewayError(
                "LLM_BASE_URL uses an IPv6 literal; the .tsecbench.gw gateway requires a hostname"
            )
        new_host = host + GATEWAY_SUFFIX

    # Rebuild netloc (no userinfo; preserve port, including IPv6 brackets if
    # the hostname somehow already carries the gateway suffix).
    netloc = new_host
    if parsed.port is not None:
        netloc = "%s:%d" % (new_host, parsed.port)
    return urllib.parse.urlunsplit(
        ("http", netloc, parsed.path or "", parsed.query, "")
    )


def effective_llm_base_url(
    base_url: str,
    gateway_mode: str = "on",
    allowed_hosts: Optional[Iterable[str]] = None,
) -> str:
    """Return the URL PwnTerm should use for the given gateway mode."""

    mode = str(gateway_mode or "").strip().lower()
    if mode in ("", "on", "1", "true", "yes", "gateway"):
        return rewrite_llm_base_url(base_url, allowed_hosts)
    if mode in ("off", "0", "false", "no", "direct", "local"):
        parsed = _parse_model_url(base_url)
        if allowed_hosts and not host_allowed(parsed.hostname or "", allowed_hosts):
            raise GatewayError(
                "LLM_BASE_URL host %r is not in TSEC_GATEWAY_ALLOWED_HOSTS"
                % (parsed.hostname or "")
            )
        return str(base_url).strip()
    raise GatewayError(
        "GATEWAY_MODE must be 'on' or 'off' (got %r)" % (gateway_mode,)
    )
