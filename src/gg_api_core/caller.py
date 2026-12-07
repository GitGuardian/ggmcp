"""Resolve the caller once per MCP message, with a bounded cache across messages."""

import asyncio
import hashlib
import logging
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from gg_api_core.caller_failure import CallerFailure, CallerLookupError
from gg_api_core.downstream_errors import downstream_status, find_downstream_rejection
from gg_api_core.sentry_integration import capture_unexpected_error

logger = logging.getLogger(__name__)

FRESH_SECONDS = 300.0
RETRY_AFTER_FAILURE_SECONDS = 30.0
STALE_MAX_AGE_SECONDS = 1800.0
MAX_ENTRIES = 512

# No answer from the API: the request may succeed when repeated.
_TRANSIENT_TRANSPORT_ERRORS = (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError)

# Local OAuth holds its token inside the client, which replaces it when the API rejects it.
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


def _serve(entry: _Value | _Backoff, now: float) -> CallerResult | None:
    """Answer a request from a stored entry at its own time, or None when the entry needs a refresh.

    The one place the cache deadlines are applied, for requests that read the
    cache and for requests that waited on another request's refresh alike.
    """
    if isinstance(entry, _Value):
        return Caller(entry.token_info, "hit") if now - entry.fetched_at < FRESH_SECONDS else None
    return entry.result(now) if now < entry.retry_at else None


class CallerCache:
    """Cache token info under hashed keys and coalesce concurrent refreshes per key.

    A 401 or other non-transient failure discards the old value. A 429, 5xx,
    timeout, or network error can serve a recent value during backoff. Failures
    carry safe metadata. The lookup attempt that fails reports the failure, when
    it needs reporting, and the requests refused from the cached failure do not.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._entries: OrderedDict[str, _Value | _Backoff] = OrderedDict()
        self._pending: dict[str, asyncio.Future[_Value | _Backoff | None]] = {}

    async def resolve(self, token: str | None, fetch: TokenLookup, *, generation: int = 0) -> CallerResult:
        """Return token info or a failure.

        None as a token identifies local OAuth, whose client holds the token. Its
        generation counts the times the client replaced it: each replacement is
        a new caller, looked up on its first message. A lookup still running for
        an earlier generation stores its result under that generation, where no
        later message reads it.
        """
        key = f"{_PROCESS_KEY}:{generation}" if token is None else hashlib.sha256(token.encode()).hexdigest()
        while (pending := self._pending.get(key)) is not None:
            # A refresh is in flight: wait for the entry it stores, then read it
            # at this request's time, like any other read. A cancelled waiter
            # leaves the owner and other waiters alone. If the owner is
            # cancelled, or the entry has already expired, a waiter refreshes.
            shared = await asyncio.shield(pending)
            if shared is not None and (served := _serve(shared, self._clock())) is not None:
                return served

        entry = self._entries.get(key)
        if entry is not None and (served := _serve(entry, self._clock())) is not None:
            return served

        pending = asyncio.get_running_loop().create_future()
        self._pending[key] = pending
        stored = None
        try:
            previous = entry.previous if isinstance(entry, _Backoff) else entry
            stored = await self._refresh(key, previous, fetch)
        finally:
            del self._pending[key]
            pending.set_result(stored)
        if isinstance(stored, _Value):
            return Caller(stored.token_info, "miss")
        return stored.result(self._clock())

    async def _refresh(self, key: str, previous: _Value | None, fetch: TokenLookup) -> _Value | _Backoff:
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
            if not failure.client_fault:
                report_lookup_failure(exc, failure)
            backoff = _Backoff(failure, now + RETRY_AFTER_FAILURE_SECONDS, previous if failure.transient else None)
            self._store(key, backoff)
            return backoff

        value = _Value(token_info, self._clock())
        self._store(key, value)
        return value

    def _store(self, key: str, entry: _Value | _Backoff) -> None:
        self._entries[key] = entry
        self._entries.move_to_end(key)
        if len(self._entries) > MAX_ENTRIES:
            self._entries.popitem(last=False)


def _lookup_failure(exc: Exception) -> CallerFailure:
    status = find_downstream_rejection(exc) or downstream_status(exc)
    if status is not None:
        transient = status.code == 429 or 500 <= status.code < 600
    else:
        transient = isinstance(exc, _TRANSIENT_TRANSPORT_ERRORS)
    return CallerFailure(type(exc).__name__, status, transient=transient)


def report_lookup_failure(exc: BaseException, failure: CallerFailure) -> None:
    """Report a lookup failure the caller cannot act on, once, from the attempt that hit it.

    A defect, a 429, a 5xx, a timeout or a network error: the failures Sentry
    counts as unexpected in a tool. The cache keeps only safe metadata, so this
    is the one place the original traceback exists, and this attempt owns the
    failure's one traceback and Sentry event, even when a recent value is served
    instead. Every request refused from the cached failure logs it and fails its
    span, without either. A failure the caller can act on, such as a rejected
    token, is only logged by each refusal.
    """
    status = {"upstream_status": failure.status.code} if failure.status is not None else {}
    logger.error("caller_lookup_failed", exc_info=exc, extra={"error_class": failure.error_class, **status})
    capture_unexpected_error(exc)
