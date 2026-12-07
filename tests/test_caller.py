"""The rules CallerCache applies to every token lookup."""

import asyncio
import logging
import traceback

import httpx
import pytest
from fastmcp.exceptions import ToolError

from gg_api_core import caller as caller_module
from gg_api_core.caller import Caller, CallerCache, bind_caller, require_caller
from gg_api_core.caller_boundary import tool_token_info
from gg_api_core.caller_failure import CallerFailure, CallerLookupError
from gg_api_core.client import DownstreamUnauthorizedError
from gg_api_core.downstream_errors import DownstreamStatus, downstream_status
from gg_api_core.mcp_server import get_mcp_server

TOKEN_INFO = {"id": "tok-uuid", "scopes": ["scan", "incidents:read"], "member_id": 480870, "workspace_id": 8}


def _status_error(status: int = 429) -> httpx.HTTPStatusError:
    request = httpx.Request(
        "GET", "https://api.gitguardian.com/v1/api_tokens/self", headers={"Authorization": "Token fake"}
    )
    return httpx.HTTPStatusError(
        "details from upstream", request=request, response=httpx.Response(status, request=request)
    )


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

        assert require_caller(first).token_info["member_id"] == 1
        assert require_caller(second).token_info["member_id"] == 2

    async def test_a_rejected_token_stays_rejected_until_a_lookup_succeeds(self, cache, clock):
        """
        GIVEN a token whose cached value expired, and that the API now rejects with 401
        WHEN it is resolved, again within the retry delay, then after it
        THEN every resolve raises the 401 instead of serving the old value, and only the last one looks it up
        """
        lookup = FakeLookup(TOKEN_INFO, DownstreamUnauthorizedError("401"))
        await cache.resolve("tok", lookup)
        clock.now += caller_module.FRESH_SECONDS

        first = await cache.resolve("tok", lookup)
        second = await cache.resolve("tok", lookup)
        lookups_while_remembered = lookup.calls
        clock.now += caller_module.RETRY_AFTER_FAILURE_SECONDS
        after_backoff = await cache.resolve("tok", lookup)

        assert first.cache_outcome == second.cache_outcome == after_backoff.cache_outcome == "rejected"
        assert (lookups_while_remembered, lookup.calls) == (2, 3)

    @pytest.mark.parametrize(
        "failure",
        [
            _status_error(429),
            _status_error(503),
            httpx.ReadTimeout("timeout"),
            httpx.ConnectError("connection refused"),
            httpx.ReadError("connection reset"),
            httpx.RemoteProtocolError("server disconnected"),
        ],
    )
    async def test_a_transient_failure_serves_the_last_good_value_without_asking_again(self, cache, clock, failure):
        """
        GIVEN a token whose cached value expired, and that the API now throttles
        WHEN it is resolved twice within the retry delay
        THEN both resolves serve the last good value as stale, and the API is asked once
        """
        lookup = FakeLookup(TOKEN_INFO, failure)
        await cache.resolve("tok", lookup)
        clock.now += caller_module.FRESH_SECONDS

        first = await cache.resolve("tok", lookup)
        second = await cache.resolve("tok", lookup)

        assert (first.cache_outcome, second.cache_outcome) == ("stale", "stale")
        assert require_caller(first).scopes == {"scan", "incidents:read"}
        assert lookup.calls == 2

    @pytest.mark.parametrize("failure", [_status_error(403), RuntimeError("bug"), {"scopes": [1]}])
    async def test_a_permanent_failure_never_serves_the_last_good_value(self, cache, clock, failure):
        lookup = FakeLookup(TOKEN_INFO, failure)
        await cache.resolve("tok", lookup)
        clock.now += caller_module.FRESH_SECONDS

        result = await cache.resolve("tok", lookup)

        assert isinstance(result, CallerFailure)
        assert not result.transient

    async def test_age_and_backoff_are_measured_at_refresh_completion(self, cache, clock):
        await cache.resolve("tok", FakeLookup(TOKEN_INFO))
        clock.now += caller_module.STALE_MAX_AGE_SECONDS - 1
        calls = 0

        async def slow_lookup():
            nonlocal calls
            calls += 1
            clock.now += caller_module.RETRY_AFTER_FAILURE_SECONDS + 1
            raise httpx.ReadTimeout("timeout")

        first = await cache.resolve("tok", slow_lookup)
        second = await cache.resolve("tok", slow_lookup)

        assert first == second == CallerFailure("ReadTimeout", transient=True)
        assert calls == 1

    async def test_a_failure_replays_safe_metadata_without_asking_again(self, cache):
        lookup = FakeLookup(_status_error())
        first = await cache.resolve("tok", lookup)
        second = await cache.resolve("tok", lookup)

        assert first == second == CallerFailure("HTTPStatusError", DownstreamStatus(429), transient=True)
        with pytest.raises(CallerLookupError) as error:
            require_caller(second)
        assert downstream_status(error.value) == DownstreamStatus(429)
        assert error.value.__cause__ is None
        assert error.value.__context__ is None
        assert "details from upstream" not in str(error.value)
        assert lookup.calls == 1

    async def test_an_unexpected_failure_is_reported_once_with_its_origin(self, cache, caplog, monkeypatch):
        """
        GIVEN a lookup that fails inside the server, with neither an API status nor a network error
        WHEN the token is resolved, then resolved again during the backoff
        THEN the first lookup logs and reports the original error with its traceback, the replay
             reports nothing, and the refusal it causes carries none of the original error
        """
        reported: list[BaseException] = []
        monkeypatch.setattr(caller_module, "capture_unexpected_error", reported.append)
        caplog.set_level(logging.INFO, logger="gg_api_core.caller")

        def _lookup_bug_origin() -> dict:
            raise RuntimeError("origin detail")

        async def lookup() -> dict:
            return _lookup_bug_origin()

        first = await cache.resolve("tok", lookup)
        second = await cache.resolve("tok", lookup)

        assert first == second == CallerFailure("RuntimeError")
        (record,) = [r for r in caplog.records if r.getMessage() == "caller_lookup_failed"]
        assert record.levelno == logging.ERROR
        assert "_lookup_bug_origin" in "".join(traceback.format_exception(*record.exc_info))
        assert [str(error) for error in reported] == ["origin detail"]
        with pytest.raises(CallerLookupError) as replayed:
            require_caller(second)
        assert "origin detail" not in str(replayed.value)
        assert replayed.value.__cause__ is None

    @pytest.mark.parametrize(
        ("failure", "upstream_status"),
        [
            pytest.param(_status_error(429), 429, id="rate-limited"),
            pytest.param(_status_error(503), 503, id="api-503"),
            pytest.param(httpx.ReadTimeout("timeout"), None, id="timeout"),
            pytest.param(httpx.ConnectError("refused"), None, id="network"),
            pytest.param(RuntimeError("bug"), None, id="defect"),
        ],
    )
    async def test_a_failure_no_caller_can_act_on_is_reported_once_by_its_lookup(
        self, cache, clock, caplog, monkeypatch, failure, upstream_status
    ):
        """
        GIVEN a token whose cached value expired, and a lookup that now fails in a way no caller can act on
        WHEN it is resolved, then resolved again during the backoff
        THEN the failed lookup is reported once, with its traceback, whether or not the last good value
             is served instead, and the replay reports nothing
        """
        reported: list[BaseException] = []
        monkeypatch.setattr(caller_module, "capture_unexpected_error", reported.append)
        caplog.set_level(logging.INFO, logger="gg_api_core.caller")
        lookup = FakeLookup(TOKEN_INFO, failure)
        await cache.resolve("tok", lookup)
        clock.now += caller_module.FRESH_SECONDS

        await cache.resolve("tok", lookup)
        await cache.resolve("tok", lookup)

        assert reported == [failure]
        (record,) = [r for r in caplog.records if r.getMessage() == "caller_lookup_failed"]
        assert record.exc_info[1] is failure
        assert getattr(record, "upstream_status", None) == upstream_status
        assert lookup.calls == 2

    @pytest.mark.parametrize("failure", [_status_error(401), _status_error(403)], ids=["rejected", "forbidden"])
    async def test_a_failure_the_caller_can_act_on_is_not_reported(self, cache, caplog, monkeypatch, failure):
        """
        GIVEN a lookup the API refuses for a reason the caller can act on
        WHEN the token is resolved
        THEN nothing is reported, and the upstream response appears nowhere: each refusal logs the failure
        """
        reported: list[BaseException] = []
        monkeypatch.setattr(caller_module, "capture_unexpected_error", reported.append)
        caplog.set_level(logging.DEBUG)

        result = await cache.resolve("tok", FakeLookup(failure))

        assert reported == []
        assert isinstance(result, CallerFailure) and result.client_fault
        assert not [r for r in caplog.records if r.getMessage() == "caller_lookup_failed"]
        assert "details from upstream" not in caplog.text

    async def test_each_generation_of_the_process_token_is_a_new_caller(self, cache):
        """
        GIVEN local OAuth, whose client replaced its token after the first lookup
        WHEN the process token is resolved for the old generation, then twice for the new one
        THEN the new generation is looked up on its first resolve and served from the cache after
        """
        old, new = {"scopes": ["scan"]}, {"scopes": ["scan", "incidents:read"]}

        first = await cache.resolve(None, FakeLookup(old), generation=0)
        replaced = await cache.resolve(None, FakeLookup(new), generation=1)
        again = await cache.resolve(None, FakeLookup(old), generation=1)

        assert first == Caller(old, "miss")
        assert replaced == Caller(new, "miss")
        assert again == Caller(new, "hit")

    async def test_a_lookup_for_an_earlier_generation_cannot_replace_the_current_caller(self, cache):
        """
        GIVEN a lookup of the process token still running when the client replaces the token
        WHEN the new generation is resolved, and the earlier lookup then finishes with the old token's info
        THEN the new generation does not wait for the earlier lookup, and keeps its own value
        """
        old, new = {"scopes": ["scan"]}, {"scopes": ["scan", "incidents:read"]}
        release = asyncio.Event()

        async def slow_old_lookup() -> dict:
            await release.wait()
            return old

        earlier = asyncio.create_task(cache.resolve(None, slow_old_lookup, generation=0))
        await asyncio.sleep(0)
        replaced = await cache.resolve(None, FakeLookup(new), generation=1)
        release.set()

        assert await earlier == Caller(old, "miss")
        assert replaced == Caller(new, "miss")
        assert await cache.resolve(None, FakeLookup(old), generation=1) == Caller(new, "hit")

    async def test_concurrent_resolves_share_one_refresh(self, cache):
        started = asyncio.Event()
        release = asyncio.Event()
        waiter_started = asyncio.Event()
        fetches = 0

        async def fetch():
            nonlocal fetches
            fetches += 1
            started.set()
            await release.wait()
            return TOKEN_INFO

        async def wait_for_caller():
            waiter_started.set()
            return await cache.resolve("tok", fetch)

        owner = asyncio.create_task(cache.resolve("tok", fetch))
        await started.wait()
        waiter = asyncio.create_task(wait_for_caller())
        await waiter_started.wait()
        release.set()

        assert await asyncio.gather(owner, waiter) == [Caller(TOKEN_INFO, "miss"), Caller(TOKEN_INFO, "hit")]
        assert fetches == 1

    async def test_a_waiter_reads_the_shared_entry_at_its_own_time(self, cache, clock):
        """
        GIVEN a value near its stale limit, and a refresh that fails transiently while another request waits on it
        WHEN the stale limit passes between the refresh storing its failure and the waiter reading it
        THEN the waiter gets what any request gets at that time: the failure, not the stale value
        """
        lookup = FakeLookup(TOKEN_INFO)
        await cache.resolve("tok", lookup)
        clock.now += caller_module.STALE_MAX_AGE_SECONDS - 1
        started = asyncio.Event()
        release = asyncio.Event()

        async def slow_failing_lookup():
            started.set()
            await release.wait()
            raise httpx.ReadTimeout("slow")

        async def refresh_then_pass_the_stale_limit():
            result = await cache.resolve("tok", slow_failing_lookup)
            clock.now += 2  # before the waiter, woken by the refresh, reads the entry
            return result

        owner = asyncio.create_task(refresh_then_pass_the_stale_limit())
        await started.wait()
        waiter = asyncio.create_task(cache.resolve("tok", lookup))
        await asyncio.sleep(0)
        release.set()

        owner_result, waiter_result = await asyncio.gather(owner, waiter)
        assert owner_result == Caller(TOKEN_INFO, "stale")
        assert waiter_result == await cache.resolve("tok", lookup) == CallerFailure("ReadTimeout", transient=True)
        assert lookup.calls == 1

    async def test_waiter_takes_over_when_refresh_owner_is_cancelled(self, cache):
        started = asyncio.Event()
        waiter_started = asyncio.Event()
        lookup = FakeLookup(TOKEN_INFO)

        async def cancelled_fetch():
            started.set()
            await asyncio.Event().wait()

        async def wait_for_caller():
            waiter_started.set()
            return await cache.resolve("tok", lookup)

        owner = asyncio.create_task(cache.resolve("tok", cancelled_fetch))
        await started.wait()
        waiter = asyncio.create_task(wait_for_caller())
        await waiter_started.wait()
        owner.cancel()

        with pytest.raises(asyncio.CancelledError):
            await owner
        assert await asyncio.wait_for(waiter, 1) == Caller(TOKEN_INFO, "miss")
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


class TestToolTokenInfo:
    async def test_a_tool_reads_the_caller_of_its_message_without_a_lookup(self):
        lookup = FakeLookup(RuntimeError("a bound caller needs no lookup"))

        with bind_caller(Caller(TOKEN_INFO, "hit")):
            assert await tool_token_info(lookup) == TOKEN_INFO
        assert lookup.calls == 0

    async def test_a_tool_refused_by_its_message_caller_does_not_look_the_token_up(self):
        """
        GIVEN a message whose caller lookup failed
        WHEN a tool reads the token info
        THEN it fails with the lookup's failure, and nothing is looked up or signed in again
        """
        lookup = FakeLookup(TOKEN_INFO)

        with bind_caller(CallerFailure("RuntimeError")), pytest.raises(ToolError) as refused:
            await tool_token_info(lookup)

        assert str(refused.value) == "The caller lookup failed (RuntimeError)."
        assert isinstance(refused.value.__cause__, CallerLookupError)
        assert lookup.calls == 0

    async def test_outside_a_message_a_tool_looks_the_token_up(self):
        lookup = FakeLookup(TOKEN_INFO)

        assert await tool_token_info(lookup) == TOKEN_INFO
        assert lookup.calls == 1

    async def test_the_server_reads_token_info_through_its_cache_outside_a_message(self):
        """
        GIVEN a server used outside an MCP message
        WHEN its token info is read twice, then after its lookup fails
        THEN the first two reads share one lookup, and the failure is the tool failure a tool would raise
        """
        server = get_mcp_server("token info outside a message")
        server.get_personal_access_token = lambda: "tok-standalone"
        lookup = FakeLookup(TOKEN_INFO)
        server._fetch_token_info_from_api = lookup

        assert await server.get_token_info() == await server.get_token_info() == TOKEN_INFO
        assert lookup.calls == 1

        server.get_personal_access_token = lambda: "tok-failing"
        server._fetch_token_info_from_api = FakeLookup(_status_error(401))
        with pytest.raises(ToolError, match="Authenticate again"):
            await server.get_token_info()
