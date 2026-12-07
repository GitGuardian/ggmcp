"""Resolve the caller once per MCP message, with a bounded cache across messages."""

import asyncio
import hashlib
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from gg_api_core.caller_failure import CallerFailure, CallerLookupError
from gg_api_core.client import caused_by_downstream_401

FRESH_SECONDS = 300.0
RETRY_AFTER_FAILURE_SECONDS = 30.0
STALE_MAX_AGE_SECONDS = 1800.0
MAX_ENTRIES = 512

# Local OAuth holds its token inside the client.
_PROCESS_KEY = "__process__"

TokenLookup = Callable[[], Awaitable[dict[str, Any]]]


@dataclass(frozen=True)
class Caller:
    """The caller's token info and how the cache served it."""

    token_info: dict[str, Any]
    cache_outcome: Literal["hit", "miss", "stale"]

    @property
    def scopes(self) -> frozenset[str]:
        """The token's scopes."""
        return frozenset(self.token_info.get("scopes") or ())


CallerResult = Caller | CallerFailure
_request_caller: ContextVar[CallerResult | None] = ContextVar("gg_request_caller", default=None)


@contextmanager
def bind_caller(caller: CallerResult) -> Generator[None]:
    """Share a lookup result with dispatch, scope checks, and tools for one message."""
    token = _request_caller.set(caller)
    try:
        yield
    finally:
        _request_caller.reset(token)


def current_caller() -> CallerResult | None:
    """Return the message's caller result, if a message is in progress."""
    return _request_caller.get()


def require_caller(result: CallerResult) -> Caller:
    """Return the caller or raise a fresh error for the dispatch that needs it."""
    if isinstance(result, CallerFailure):
        raise CallerLookupError(result)
    return result


async def request_token_info(fetch: TokenLookup) -> dict[str, Any]:
    """Read the message's token info; look it up directly when used outside MCP."""
    caller = current_caller()
    return require_caller(caller).token_info if caller is not None else await fetch()


@dataclass(frozen=True)
class _Value:
    token_info: dict[str, Any]
    fetched_at: float


@dataclass(frozen=True)
class _Backoff:
    failure: CallerFailure
    retry_at: float
    previous: _Value | None

    def result(self, now: float) -> CallerResult:
        if self.previous is not None and now - self.previous.fetched_at <= STALE_MAX_AGE_SECONDS:
            return Caller(self.previous.token_info, "stale")
        return self.failure


class CallerCache:
    """Cache token info under hashed keys and coalesce concurrent refreshes per key.

    A 401 or other non-transient failure discards the old value. A 429, 5xx, or
    timeout can serve a recent value during backoff. Failures carry safe metadata.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._entries: OrderedDict[str, _Value | _Backoff] = OrderedDict()
        self._pending: dict[str, asyncio.Future[CallerResult | None]] = {}

    async def resolve(self, token: str | None, fetch: TokenLookup) -> CallerResult:
        """Return token info or a failure; None as a token identifies local OAuth."""
        key = _PROCESS_KEY if token is None else hashlib.sha256(token.encode()).hexdigest()
        while (pending := self._pending.get(key)) is not None:
            # A cancelled waiter leaves the owner and other waiters alone. If
            # the owner is cancelled, a waiter can take over the refresh.
            shared = await asyncio.shield(pending)
            if isinstance(shared, Caller) and shared.cache_outcome == "miss":
                return Caller(shared.token_info, "hit")
            if shared is not None:
                return shared

        now = self._clock()
        entry = self._entries.get(key)
        if isinstance(entry, _Value) and now - entry.fetched_at < FRESH_SECONDS:
            return Caller(entry.token_info, "hit")
        if isinstance(entry, _Backoff) and now < entry.retry_at:
            return entry.result(now)

        pending = asyncio.get_running_loop().create_future()
        self._pending[key] = pending
        result = None
        try:
            previous = entry.previous if isinstance(entry, _Backoff) else entry
            result = await self._refresh(key, previous, fetch)
            return result
        finally:
            del self._pending[key]
            pending.set_result(result)

    async def _refresh(self, key: str, previous: _Value | None, fetch: TokenLookup) -> CallerResult:
        try:
            token_info = await fetch()
            scopes = token_info.get("scopes") if isinstance(token_info, dict) else None
            if not isinstance(token_info, dict) or (
                scopes is not None and (not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes))
            ):
                raise ValueError("Invalid token info from GitGuardian")
        except Exception as exc:
            now = self._clock()
            failure = _lookup_failure(exc)
            backoff = _Backoff(failure, now + RETRY_AFTER_FAILURE_SECONDS, previous if failure.transient else None)
            self._store(key, backoff)
            return backoff.result(now)

        self._store(key, _Value(token_info, self._clock()))
        return Caller(token_info, "miss")

    def _store(self, key: str, entry: _Value | _Backoff) -> None:
        self._entries[key] = entry
        self._entries.move_to_end(key)
        if len(self._entries) > MAX_ENTRIES:
            self._entries.popitem(last=False)


def _lookup_failure(exc: Exception) -> CallerFailure:
    error_class = type(exc).__name__
    if caused_by_downstream_401(exc):
        return CallerFailure(error_class, status_code=401)
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return CallerFailure(error_class, status, transient=status == 429 or 500 <= status < 600)
    return CallerFailure(error_class, transient=isinstance(exc, httpx.TimeoutException))
