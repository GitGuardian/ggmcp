"""The caller of an MCP request: one answer to "who is this token?".

The token info from ``GET /api_tokens/self`` feeds the scope filter, the
logged caller identity and the tools. They all read it through
:class:`CallerCache`, so every method gets the same answer for the same
token, and a request looks a token up at most once.
"""

import hashlib
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal

from gg_api_core.client import DownstreamUnauthorizedError, caused_by_downstream_401

__all__ = [
    "Caller",
    "CallerCache",
    "CallerLookupError",
]

# A value this recent is served without asking the API. Scope changes and
# revocations reach the server within this delay.
FRESH_SECONDS = 300.0
# A failed lookup is not repeated for this long.
RETRY_AFTER_FAILURE_SECONDS = 30.0
# Unless the token was rejected, a failed lookup serves the last good value
# while it is at most this old.
STALE_MAX_AGE_SECONDS = 1800.0
MAX_ENTRIES = 512

# Stdio holds one token for the whole process, inside the client.
_PROCESS_KEY = "__process__"

CacheOutcome = Literal["hit", "miss", "stale"]


class CallerLookupError(Exception):
    """A lookup of this token failed moments ago; that failure is the cause."""


@dataclass(frozen=True)
class Caller:
    """The token info of the current request's caller, and how the cache served it."""

    token_info: dict[str, Any]
    cache_outcome: CacheOutcome

    @property
    def scopes(self) -> frozenset[str]:
        """The token's scopes."""
        return frozenset(self.token_info.get("scopes") or ())

    @property
    def member_id(self) -> int | None:
        """The member the token belongs to; None for a service token."""
        return self.token_info.get("member_id")


@dataclass
class _Entry:
    token_info: dict[str, Any] | None = None
    fetched_at: float = 0.0
    failure: Exception | None = None
    retry_at: float = 0.0


class CallerCache:
    """Token info per token, with one rule for every failure.

    * A value younger than ``FRESH_SECONDS`` is served without a lookup.
    * A failed lookup is not repeated for ``RETRY_AFTER_FAILURE_SECONDS``.
    * A 401 drops the stored value: the token is rejected until a lookup
      succeeds, so the client is asked to authenticate again.
    * Any other failure (throttling, a 5xx, a timeout) serves the last good
      value while it is at most ``STALE_MAX_AGE_SECONDS`` old, and raises
      otherwise.

    Entries are keyed by a SHA-256 of the token; the token itself is never stored.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._entries: OrderedDict[str, _Entry] = OrderedDict()

    def clear(self) -> None:
        """Forget every token."""
        self._entries.clear()

    async def resolve(self, token: str | None, fetch: Callable[[], Awaitable[dict[str, Any]]]) -> Caller:
        """Return the caller holding ``token``, looked up with ``fetch`` when the cache can't answer.

        ``token`` is None when the process holds a single token (stdio).
        """
        key = _PROCESS_KEY if token is None else hashlib.sha256(token.encode()).hexdigest()
        now = self._clock()
        entry = self._entries.get(key)

        if entry is not None and entry.failure is not None and now < entry.retry_at:
            if (stale := _stale_caller(entry, now)) is not None:
                return stale
            raise _remembered(entry.failure)
        if entry is not None and entry.failure is None and now - entry.fetched_at < FRESH_SECONDS:
            return Caller(entry.token_info or {}, "hit")

        try:
            token_info = await fetch()
        except Exception as exc:
            entry = self._entries.get(key) or _Entry()
            entry.failure = exc
            entry.retry_at = now + RETRY_AFTER_FAILURE_SECONDS
            if caused_by_downstream_401(exc):
                entry.token_info = None
            self._store(key, entry)
            if (stale := _stale_caller(entry, now)) is not None:
                return stale
            raise

        self._store(key, _Entry(token_info=token_info, fetched_at=now))
        return Caller(token_info, "miss")

    def _store(self, key: str, entry: _Entry) -> None:
        self._entries.pop(key, None)
        while len(self._entries) >= MAX_ENTRIES:
            self._entries.popitem(last=False)
        self._entries[key] = entry


def _stale_caller(entry: _Entry, now: float) -> Caller | None:
    """The last good value, if a failed lookup may still serve it."""
    if entry.token_info is None or now - entry.fetched_at > STALE_MAX_AGE_SECONDS:
        return None
    return Caller(entry.token_info, "stale")


def _remembered(failure: Exception) -> Exception:
    """A new exception for a failure raised again, so its traceback doesn't grow on each request."""
    if caused_by_downstream_401(failure):
        rejected = DownstreamUnauthorizedError(str(failure))
        rejected.__cause__ = failure
        return rejected
    remembered = CallerLookupError(f"Looking up this token failed moments ago: {failure}")
    remembered.__cause__ = failure
    return remembered
