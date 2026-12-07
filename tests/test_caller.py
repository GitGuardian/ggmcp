"""The rules CallerCache applies to every token lookup."""

import httpx
import pytest

from gg_api_core import caller as caller_module
from gg_api_core.caller import CallerCache, CallerLookupError
from gg_api_core.client import DownstreamUnauthorizedError

TOKEN_INFO = {"id": "tok-uuid", "scopes": ["scan", "incidents:read"], "member_id": 480870, "workspace_id": 8}


def _throttled() -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://api.gitguardian.com/v1/api_tokens/self")
    return httpx.HTTPStatusError("429", request=request, response=httpx.Response(429, request=request))


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class FakeLookup:
    """Answers the queued results in order, the last one forever, and counts the lookups."""

    def __init__(self, *results) -> None:
        self.results = list(results)
        self.calls = 0

    async def __call__(self) -> dict:
        self.calls += 1
        result = self.results.pop(0) if len(self.results) > 1 else self.results[0]
        if isinstance(result, Exception):
            raise result
        return result


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def cache(clock) -> CallerCache:
    return CallerCache(clock=clock)


class TestCallerCache:
    async def test_a_fresh_value_is_served_without_a_lookup(self, cache, clock):
        """
        GIVEN a token looked up once
        WHEN it is resolved again before its value expires, then after
        THEN the second resolve is a hit, and the third looks it up again
        """
        lookup = FakeLookup(TOKEN_INFO)

        outcomes = [(await cache.resolve("tok", lookup)).cache_outcome]
        outcomes.append((await cache.resolve("tok", lookup)).cache_outcome)
        clock.now += caller_module.FRESH_SECONDS
        outcomes.append((await cache.resolve("tok", lookup)).cache_outcome)

        assert outcomes == ["miss", "hit", "miss"]
        assert lookup.calls == 2

    async def test_tokens_never_share_an_entry(self, cache):
        """
        GIVEN two tokens of different callers
        WHEN each is resolved
        THEN each gets its own token info
        """
        first = await cache.resolve("tok-a", FakeLookup({"member_id": 1}))
        second = await cache.resolve("tok-b", FakeLookup({"member_id": 2}))

        assert (first.member_id, second.member_id) == (1, 2)

    async def test_a_rejected_token_stays_rejected_until_a_lookup_succeeds(self, cache, clock):
        """
        GIVEN a token whose cached value expired, and that the API now rejects with 401
        WHEN it is resolved, again within the retry delay, then after it
        THEN every resolve raises the 401 instead of serving the old value, and only the last one looks it up
        """
        lookup = FakeLookup(TOKEN_INFO, DownstreamUnauthorizedError("401"))
        await cache.resolve("tok", lookup)
        clock.now += caller_module.FRESH_SECONDS

        with pytest.raises(DownstreamUnauthorizedError):
            await cache.resolve("tok", lookup)
        with pytest.raises(DownstreamUnauthorizedError):
            await cache.resolve("tok", lookup)
        lookups_while_remembered = lookup.calls
        clock.now += caller_module.RETRY_AFTER_FAILURE_SECONDS
        with pytest.raises(DownstreamUnauthorizedError):
            await cache.resolve("tok", lookup)

        assert (lookups_while_remembered, lookup.calls) == (2, 3)

    async def test_a_throttled_lookup_serves_the_last_good_value_without_asking_again(self, cache, clock):
        """
        GIVEN a token whose cached value expired, and that the API now throttles
        WHEN it is resolved twice within the retry delay
        THEN both resolves serve the last good value as stale, and the API is asked once
        """
        lookup = FakeLookup(TOKEN_INFO, _throttled())
        await cache.resolve("tok", lookup)
        clock.now += caller_module.FRESH_SECONDS

        first = await cache.resolve("tok", lookup)
        second = await cache.resolve("tok", lookup)

        assert (first.cache_outcome, second.cache_outcome) == ("stale", "stale")
        assert first.scopes == {"scan", "incidents:read"}
        assert lookup.calls == 2

    async def test_a_value_too_old_to_serve_stale_is_not_served(self, cache, clock):
        """
        GIVEN a token last looked up longer ago than the stale limit, and that the API now throttles
        WHEN it is resolved
        THEN the throttling error is raised
        """
        lookup = FakeLookup(TOKEN_INFO, _throttled())
        await cache.resolve("tok", lookup)
        clock.now += caller_module.STALE_MAX_AGE_SECONDS + 1

        with pytest.raises(httpx.HTTPStatusError):
            await cache.resolve("tok", lookup)

    async def test_a_failure_with_nothing_cached_is_raised_again_without_asking_again(self, cache):
        """
        GIVEN a token never looked up, and that the API throttles
        WHEN it is resolved twice within the retry delay
        THEN the first resolve raises the throttling error, the second a lookup error caused by it,
             and the API is asked once
        """
        throttled = _throttled()
        lookup = FakeLookup(throttled)

        with pytest.raises(httpx.HTTPStatusError):
            await cache.resolve("tok", lookup)
        with pytest.raises(CallerLookupError) as remembered:
            await cache.resolve("tok", lookup)

        assert remembered.value.__cause__ is throttled
        assert lookup.calls == 1

    async def test_the_cache_holds_a_bounded_number_of_tokens(self, cache, monkeypatch):
        """
        GIVEN a cache that holds two tokens at most
        WHEN a third token is resolved
        THEN the oldest token is evicted and looked up again on its next resolve
        """
        monkeypatch.setattr(caller_module, "MAX_ENTRIES", 2)
        lookup = FakeLookup(TOKEN_INFO)

        for token in ("tok-1", "tok-2", "tok-3", "tok-1"):
            await cache.resolve(token, lookup)

        assert lookup.calls == 4
