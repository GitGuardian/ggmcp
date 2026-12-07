"""Request identity, downstream timing, and failure fields for logs."""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

from gg_api_core.caller_failure import CallerLookupError
from gg_api_core.scopes import MissingScopesError
from gg_api_core.sentry_integration import is_expected_tool_failure

__all__ = [
    "DownstreamStats",
    "classify_failure",
    "derive_caller_identity",
    "derive_client_identity",
    "record_downstream_call",
    "record_downstream_wait",
    "record_truncation",
    "scopes_fingerprint",
    "track_downstream_calls",
]

logger = logging.getLogger(__name__)


def scopes_fingerprint(scopes: Iterable[str]) -> str:
    """Return an order-independent digest of a scope set."""
    canonical = ",".join(sorted(set(scopes)))
    return hashlib.sha256(canonical.encode()).hexdigest()[:12]


def derive_caller_identity(token_info: dict[str, Any], *, api_url: str | None = None) -> dict[str, Any]:
    """Map a ``/api_tokens/self`` payload to loggable caller fields."""
    identity: dict[str, Any] = {}

    for source, target in (
        # GitGuardian's API calls the customer identifier `workspace_id`;
        # `account_id` is the shared observability field used by other services.
        ("workspace_id", "account_id"),
        ("workspace_id", "workspace_id"),
        ("member_id", "member_id"),
        ("id", "token_id"),
        ("type", "token_type"),
    ):
        value = token_info.get(source)
        if value is not None:
            identity[target] = value

    scopes = token_info.get("scopes")
    if scopes:
        identity["token_scopes_hash"] = scopes_fingerprint(scopes)

    if api_url:
        host = urlparse(api_url).hostname
        if host:
            identity["gg_host"] = host

    return identity


@dataclass
class DownstreamStats:
    """GitGuardian API statistics for one MCP message."""

    calls: int = 0
    total_ms: float = 0.0
    wait_ms: float = 0.0
    retries: int = 0
    truncated: bool = False
    statuses: set[int] = field(default_factory=set)

    def as_log_fields(self) -> dict[str, Any]:
        """Render counters, including falsey values, as log fields."""
        fields: dict[str, Any] = {
            "downstream_calls": self.calls,
            "downstream_ms": round(self.total_ms),
            "downstream_retries": self.retries,
            "truncated": self.truncated,
        }
        if self.wait_ms:
            fields["downstream_wait_ms"] = round(self.wait_ms)
        if self.statuses:
            fields["downstream_statuses"] = sorted(self.statuses)
        return fields


_downstream_stats: ContextVar[DownstreamStats | None] = ContextVar("gg_downstream_stats", default=None)


@contextmanager
def track_downstream_calls() -> Iterator[DownstreamStats]:
    """Collect downstream API accounting for the duration of the block."""
    stats = DownstreamStats()
    token = _downstream_stats.set(stats)
    try:
        yield stats
    finally:
        _downstream_stats.reset(token)


def record_downstream_call(*, duration_ms: float, status: int | None = None, retried: bool = False) -> None:
    """Add an API call to the active accumulator, if any."""
    stats = _downstream_stats.get()
    if stats is None:
        return
    stats.calls += 1
    stats.total_ms += duration_ms
    if retried:
        stats.retries += 1
    if status is not None:
        stats.statuses.add(status)


def record_downstream_wait(*, duration_ms: float) -> None:
    """Add retry backoff without counting another API call."""
    stats = _downstream_stats.get()
    if stats is not None:
        stats.total_ms += duration_ms
        stats.wait_ms += duration_ms


def record_truncation() -> None:
    """Flag that a response was clipped before reaching the caller."""
    stats = _downstream_stats.get()
    if stats is not None:
        stats.truncated = True


_SERVER_FAULT_CLIENT_CODES = frozenset({408, 429})


def _qualified_name(exc: BaseException) -> str:
    cls = type(exc)
    module = getattr(cls, "__module__", "")
    return cls.__name__ if module in ("builtins", "") else f"{module}.{cls.__name__}"


def _find_status_error(
    exc: BaseException, _seen: set[int] | None = None
) -> httpx.HTTPStatusError | CallerLookupError | None:
    """Find a downstream status through causes and exception groups."""
    seen = _seen if _seen is not None else set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, httpx.HTTPStatusError) or (
            isinstance(current, CallerLookupError) and current.status_code is not None
        ):
            return current
        seen.add(id(current))

        if isinstance(current, BaseExceptionGroup):
            for nested in current.exceptions:
                found = _find_status_error(nested, seen)
                if found is not None:
                    return found

        if current.__cause__ is not None:
            current = current.__cause__
        elif current.__suppress_context__:
            current = None
        else:
            current = current.__context__
    return None


_GG_ERROR_CODE_MAX_LENGTH = 64


def _gg_error_code(response: httpx.Response) -> str | None:
    """Read a bounded machine error code without logging ``detail`` prose."""
    try:
        body = response.json()
    except Exception:
        return None
    if not isinstance(body, dict):
        return None
    for key in ("code", "error"):
        value = body.get(key)
        if isinstance(value, str) and value and len(value) <= _GG_ERROR_CODE_MAX_LENGTH:
            return value
    return None


def classify_failure(exc: BaseException, *, method: str | None = None) -> dict[str, Any]:
    """Turn an exception and its request operation into status and ownership fields."""
    failure: dict[str, Any] = {"error_class": _qualified_name(exc)}
    if isinstance(exc, MissingScopesError):
        failure["missing_scopes"] = exc.missing_scopes

    status_error = _find_status_error(exc)
    if status_error is None:
        # No HTTP status anywhere in the chain. Invalid arguments, a deliberate refusal
        # and missing scopes are the caller's to fix, the same failures Sentry counts as
        # expected; a bug in our code, a timeout or a refused redirect is ours.
        failure["fault"] = "client" if is_expected_tool_failure(exc, method=method) else "server"
        return failure

    if isinstance(status_error, httpx.HTTPStatusError):
        status = status_error.response.status_code
        if code := _gg_error_code(status_error.response):
            failure["gg_error_code"] = code
    else:
        status = status_error.status_code
        assert status is not None
    failure["upstream_status"] = status
    failure["fault"] = "client" if 400 <= status < 500 and status not in _SERVER_FAULT_CLIENT_CODES else "server"

    return failure


def derive_client_identity(client_info: Any, protocol_version: Any = None) -> dict[str, Any]:
    """Map optional MCP initialization metadata to log fields."""
    identity: dict[str, Any] = {}

    name = getattr(client_info, "name", None)
    if name:
        identity["client_name"] = name
    version = getattr(client_info, "version", None)
    if version:
        identity["client_version"] = version
    if protocol_version:
        identity["protocol_version"] = str(protocol_version)

    return identity
