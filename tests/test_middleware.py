import json
import logging
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import structlog
from fastmcp import Client
from fastmcp.tools import ToolResult
from mcp.shared.exceptions import MCPError
from mcp.types import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    CallToolRequestParams,
    ClientCapabilities,
    Implementation,
    InitializeRequestParams,
    TextContent,
)

from gg_api_core.caller import Caller, current_caller
from gg_api_core.caller_failure import CallerFailure, CallerLookupError
from gg_api_core.downstream_errors import DownstreamStatus
from gg_api_core.log_context import record_downstream_call, record_truncation
from gg_api_core.logging_config import configure_logging
from gg_api_core.mcp_server import get_mcp_server
from gg_api_core.middleware import (
    DownstreamUnauthorizedMiddleware,
    RequestContextMiddleware,
    RequestLoggingMiddleware,
    ScopeFilteringMiddleware,
    ToolCallLoggingMiddleware,
)

TOKEN_INFO = {
    "id": "tok-uuid",
    "type": "personal_access_token",
    "scopes": ["scan", "incidents:read"],
    "member_id": 480870,
    "workspace_id": 8,
}


def _ctx(name, arguments=None):
    return SimpleNamespace(message=SimpleNamespace(name=name, arguments=arguments))


def _message_ctx(message=None, session_id=None, method="tools/list", message_type="request", client_params=None):
    """A middleware context shaped like the fields the middleware reads."""
    fastmcp_context = None
    if session_id or client_params:
        session = SimpleNamespace(client_params=client_params)
        fastmcp_context = SimpleNamespace(session_id=session_id, request_context=SimpleNamespace(session=session))
    return SimpleNamespace(message=message, fastmcp_context=fastmcp_context, method=method, type=message_type)


def _client_params(name="claude-code", version="3.0.0", protocol_version="2026-07-28"):
    """The client declaration the MCP SDK exposes on a request's session."""
    return InitializeRequestParams(
        protocol_version=protocol_version,
        capabilities=ClientCapabilities(),
        client_info=Implementation(name=name, version=version),
    )


class FakeServer:
    """Stands in for AbstractGitGuardianFastMCP's identity-resolution surface."""

    authentication_mode = SimpleNamespace(value="TEST")

    def __init__(self, caller=None):
        self.caller = Caller(TOKEN_INFO, "miss") if caller is None else caller
        self.token_info_calls = 0

    async def get_caller(self):
        self.token_info_calls += 1
        return self.caller


async def _handle(server, context, call_next):
    """Run a message through the request-context boundary, then request logging, in the server's order."""
    request_logging = RequestLoggingMiddleware()
    return await RequestContextMiddleware(server).on_message(
        context, lambda inner: request_logging.on_message(inner, call_next)
    )


class TestToolCallLoggingMiddleware:
    async def test_logs_successful_call(self, caplog):
        """
        GIVEN a tool call that succeeds
        WHEN the call is handled
        THEN a tool_call record carries the tool, status and elapsed time
        """

        async def call_next(ctx):
            return "result"

        with caplog.at_level(logging.INFO, logger="gg_api_core.middleware"):
            result = await ToolCallLoggingMiddleware().on_call_tool(
                _ctx("get_internal_incident", {"incident_id": "123"}), call_next
            )

        assert result == "result"
        rec = next(r for r in caplog.records if r.getMessage() == "tool_call")
        assert rec.tool == "get_internal_incident"
        assert rec.status == "ok"
        assert isinstance(rec.duration_ms, int)

    async def test_logs_and_reraises_on_failure(self, caplog):
        """
        GIVEN a tool call that raises
        WHEN the call is handled
        THEN a tool_call_failed record is emitted and the error propagates
        """

        async def call_next(ctx):
            raise ValueError("boom")

        with caplog.at_level(logging.ERROR, logger="gg_api_core.middleware"):
            with pytest.raises(ValueError, match="boom"):
                await ToolCallLoggingMiddleware().on_call_tool(_ctx("scan_secrets"), call_next)

        rec = next(r for r in caplog.records if r.getMessage() == "tool_call_failed")
        assert rec.tool == "scan_secrets"
        assert rec.exc_info is not None

    async def test_records_the_size_of_what_the_model_receives(self, caplog):
        """
        GIVEN a tool returning text content and a list of rows
        WHEN the call is logged
        THEN response size and item count are reported
        """

        async def call_next(ctx):
            return ToolResult(
                content=[TextContent(type="text", text='{"data": [1, 2, 3]}')],
                structured_content={"data": [1, 2, 3]},
            )

        with caplog.at_level(logging.INFO, logger="gg_api_core.middleware"):
            await ToolCallLoggingMiddleware().on_call_tool(_ctx("list_internal_incidents"), call_next)

        rec = next(r for r in caplog.records if r.getMessage() == "tool_call")
        assert rec.result_bytes == len('{"data": [1, 2, 3]}')
        assert rec.result_items == 3
        assert rec.result_blocks == 1

    async def test_splits_downstream_time_out_of_elapsed(self, caplog):
        """
        GIVEN a tool that makes two GitGuardian API calls
        WHEN the call is logged
        THEN downstream call count and time are reported separately
        """

        async def call_next(ctx):
            record_downstream_call(duration_ms=30.0, status=200)
            record_downstream_call(duration_ms=12.0, status=200)
            return ToolResult(content=[])

        with caplog.at_level(logging.INFO, logger="gg_api_core.middleware"):
            await ToolCallLoggingMiddleware().on_call_tool(_ctx("get_internal_incident"), call_next)

        rec = next(r for r in caplog.records if r.getMessage() == "tool_call")
        assert rec.downstream_calls == 2
        assert rec.downstream_ms == 42
        assert rec.downstream_statuses == [200]

    async def test_flags_a_clipped_response(self, caplog):
        """
        GIVEN a tool whose pagination hit the byte cap
        WHEN the call is logged
        THEN the line is flagged as truncated
        """

        async def call_next(ctx):
            record_truncation()
            return ToolResult(content=[])

        with caplog.at_level(logging.INFO, logger="gg_api_core.middleware"):
            await ToolCallLoggingMiddleware().on_call_tool(_ctx("list_internal_incidents"), call_next)

        rec = next(r for r in caplog.records if r.getMessage() == "tool_call")
        assert rec.truncated is True

    async def test_grades_the_failure_on_the_failed_line(self, caplog):
        """
        GIVEN a tool failing with a wrapped GitGuardian 400
        WHEN the failure is logged
        THEN status, fault and error class are fields on that same line, a warning without a traceback
        """
        request = httpx.Request("GET", "https://api.gitguardian.com/v1/incidents/secrets")
        response = httpx.Response(400, json={"code": "invalid_severity"}, request=request)

        async def call_next(ctx):
            raise httpx.HTTPStatusError("bad request", request=request, response=response)

        with caplog.at_level(logging.WARNING, logger="gg_api_core.middleware"):
            with pytest.raises(httpx.HTTPStatusError):
                await ToolCallLoggingMiddleware().on_call_tool(_ctx("list_internal_incidents"), call_next)

        rec = next(r for r in caplog.records if r.getMessage() == "tool_call_failed")
        assert rec.upstream_status == 400
        assert rec.fault == "client"
        assert rec.gg_error_code == "invalid_severity"
        assert rec.error_class == "httpx.HTTPStatusError"
        assert rec.levelno == logging.WARNING
        assert rec.failure_kind == "expected"
        assert not rec.exc_info

    async def test_an_unexpected_failure_is_an_error_with_its_traceback(self, caplog):
        """
        GIVEN a tool failing because of a bug
        WHEN the failure is logged
        THEN it is one error line carrying the traceback
        """

        async def call_next(ctx):
            raise KeyError("results")

        with caplog.at_level(logging.WARNING, logger="gg_api_core.middleware"):
            with pytest.raises(KeyError):
                await ToolCallLoggingMiddleware().on_call_tool(_ctx("list_internal_incidents"), call_next)

        (rec,) = [r for r in caplog.records if r.getMessage() == "tool_call_failed"]
        assert rec.levelno == logging.ERROR
        assert rec.failure_kind == "unexpected"
        assert rec.exc_info

    async def test_downstream_stats_do_not_leak_between_calls(self, caplog):
        """
        GIVEN one tool call that made a downstream request
        WHEN a second call makes none
        THEN the second line reports zero downstream calls
        """

        async def call_next_with_downstream(ctx):
            record_downstream_call(duration_ms=10.0, status=200)
            return ToolResult(content=[])

        async def call_next_without(ctx):
            return ToolResult(content=[])

        middleware = ToolCallLoggingMiddleware()
        with caplog.at_level(logging.INFO, logger="gg_api_core.middleware"):
            await middleware.on_call_tool(_ctx("get_internal_incident"), call_next_with_downstream)
            await middleware.on_call_tool(_ctx("list_detectors"), call_next_without)

        first, second = (r for r in caplog.records if r.getMessage() == "tool_call")
        assert first.downstream_calls == 1
        assert second.downstream_calls == 0


class TestRequestContextMiddleware:
    @pytest.mark.parametrize("inbound", ["trace 123", "trace\nforged", "x" * 65, ""])
    async def test_rejects_unsafe_inbound_request_id(self, monkeypatch, inbound):
        """
        GIVEN an X-Request-ID that is unsafe to stamp on every log line
        WHEN the message is handled
        THEN a fresh id is minted instead of adopting it
        """
        seen: dict = {}

        async def call_next(ctx):
            seen.update(structlog.contextvars.get_contextvars())
            return "ok"

        monkeypatch.setattr("gg_api_core.middleware.get_http_headers", lambda: {"x-request-id": inbound})
        await RequestContextMiddleware(FakeServer()).on_message(_message_ctx(), call_next)

        assert seen["request_id"] != inbound
        uuid.UUID(seen["request_id"])

    async def test_binds_caller_identity_and_session_and_user_agent(self, monkeypatch):
        """
        GIVEN a message from an authenticated caller over HTTP
        WHEN the message is handled
        THEN account, workspace, member, token, session, user-agent and cache outcome fields are all bound
        """
        seen: dict = {}

        async def call_next(ctx):
            seen.update(structlog.contextvars.get_contextvars())
            return "ok"

        monkeypatch.setattr("gg_api_core.middleware.get_http_headers", lambda: {"user-agent": "cursor/1.4.0"})
        await RequestContextMiddleware(FakeServer()).on_message(_message_ctx(session_id="sess-1"), call_next)

        assert seen["authentication_mode"] == "TEST"
        assert seen["account_id"] == 8
        assert seen["workspace_id"] == 8
        assert seen["member_id"] == 480870
        assert seen["token_id"] == "tok-uuid"
        assert seen["mcp_session_id"] == "sess-1"
        assert seen["user_agent"] == "cursor/1.4.0"
        assert seen["token_scopes_hash"]
        assert seen["caller_cache"] == "miss"

    async def test_all_bound_fields_are_released_after_the_message(self, monkeypatch):
        """
        GIVEN a message that binds caller identity
        WHEN the message completes
        THEN none of the bound fields remain in the context
        """

        async def call_next(ctx):
            assert current_caller() == Caller(TOKEN_INFO, "miss")
            return "ok"

        monkeypatch.setattr("gg_api_core.middleware.get_http_headers", lambda: {"user-agent": "cursor/1.4.0"})
        await RequestContextMiddleware(FakeServer()).on_message(_message_ctx(session_id="sess-1"), call_next)

        assert structlog.contextvars.get_contextvars() == {}
        assert current_caller() is None

    async def test_transient_identity_failure_still_allows_scope_free_discovery(self):
        seen: dict = {}

        async def call_next(ctx):
            seen.update(structlog.contextvars.get_contextvars())
            return "ok"

        server = FakeServer(CallerFailure("ReadTimeout", transient=True))
        result = await RequestContextMiddleware(server).on_message(_message_ctx(method="prompts/list"), call_next)

        assert result == "ok"
        assert seen["request_id"]
        assert "account_id" not in seen
        assert seen["caller_cache"] == "error"

    async def test_rejection_stops_dispatch_and_flags_the_request_once(self, monkeypatch, caplog):
        flags: list[bool] = []
        monkeypatch.setattr("gg_api_core.middleware.mark_downstream_unauthorized", lambda: flags.append(True))
        handler = AsyncMock()
        server = FakeServer(CallerFailure("HTTPStatusError", DownstreamStatus(401)))
        auth = DownstreamUnauthorizedMiddleware()
        gate = ScopeFilteringMiddleware(server)

        async def authorize(ctx):
            return await auth.on_message(ctx, lambda inner: gate.on_message(inner, handler))

        with pytest.raises(MCPError) as refused:
            await _handle(server, _message_ctx(method="initialize"), authorize)

        assert isinstance(refused.value.__cause__, CallerLookupError)
        assert refused.value.code == INTERNAL_ERROR
        assert refused.value.message == str(refused.value.__cause__)

        handler.assert_not_called()
        assert flags == [True]
        (failure,) = [record for record in caplog.records if record.getMessage() == "mcp_request_failed"]
        assert failure.upstream_status == 401
        assert failure.fault == "client"
        assert current_caller() is None

    @pytest.mark.parametrize("method", ["tools/call", "tools/list", "initialize", "prompts/get"])
    async def test_every_request_but_ping_is_bound_to_one_caller_whether_or_not_it_is_logged(self, caplog, method):
        """
        GIVEN any request other than ping, including a parsed tools/call, which RequestLoggingMiddleware does not log
        WHEN the message is handled
        THEN the caller is looked up once and bound for the handlers, whatever the logging middleware records
        """
        bound: list = []

        async def call_next(ctx):
            bound.append(current_caller())
            return "ok"

        server = FakeServer()
        with caplog.at_level(logging.INFO, logger="gg_api_core.middleware"):
            message = CallToolRequestParams(name="ping_tool", arguments={}) if method == "tools/call" else None
            await _handle(server, _message_ctx(message=message, method=method), call_next)

        assert bound == [server.caller]
        assert server.token_info_calls == 1
        logged = [r.mcp_method for r in caplog.records if r.getMessage() == "mcp_request"]
        assert logged == ([] if method == "tools/call" else [method])

    async def test_a_tool_call_the_sdk_could_not_parse_gets_a_protocol_failure_event(self, caplog):
        """
        GIVEN a tools/call whose parameters the SDK rejected, so the tool hooks never run
        WHEN it fails
        THEN one mcp_request_failed event records it, with the caller's cache outcome
        """
        invalid = MCPError(INVALID_PARAMS, "Invalid request parameters")

        async def call_next(ctx):
            raise invalid

        with caplog.at_level(logging.INFO, logger="gg_api_core.middleware"):
            with pytest.raises(MCPError):
                await _handle(FakeServer(), _message_ctx(message={"arguments": {}}, method="tools/call"), call_next)

        (failure,) = [r for r in caplog.records if r.getMessage().startswith("mcp_request")]
        assert failure.getMessage() == "mcp_request_failed"
        assert failure.mcp_method == "tools/call"

    async def test_binds_the_client_a_request_declares(self):
        """
        GIVEN a sessionless request whose _meta declares the client and protocol revision
        WHEN the message is handled
        THEN the client name, version and protocol revision are bound
        """
        seen: dict = {}

        async def call_next(ctx):
            seen.update(structlog.contextvars.get_contextvars())
            return "ok"

        await RequestContextMiddleware(FakeServer()).on_message(_message_ctx(client_params=_client_params()), call_next)

        assert seen["client_name"] == "claude-code"
        assert seen["client_version"] == "3.0.0"
        assert seen["protocol_version"] == "2026-07-28"

    @pytest.mark.parametrize(
        ("method", "message_type"),
        [
            ("ping", "request"),
        ],
    )
    async def test_protocol_plumbing_is_passed_through_untouched(self, caplog, method, message_type):
        """
        GIVEN a notification or a ping, which reach on_message in FastMCP 4
        WHEN the message is handled
        THEN it is dispatched with no bound fields, no identity lookup and no mcp_request line
        """
        seen: dict = {}

        async def call_next(ctx):
            seen.update(structlog.contextvars.get_contextvars())
            return "ok"

        server = FakeServer()
        with caplog.at_level(logging.INFO, logger="gg_api_core.middleware"):
            result = await _handle(server, _message_ctx(method=method, message_type=message_type), call_next)

        assert result == "ok"
        assert seen == {}
        assert server.token_info_calls == 0
        assert not [r for r in caplog.records if r.getMessage() == "mcp_request"]

    async def test_every_middleware_log_carries_request_identity_through_the_real_stack(self, capsys):
        """
        GIVEN a server built by get_mcp_server
        WHEN a tool is listed and called through the full middleware stack
        THEN rendered lines from downstream middleware carry the request identity
        """
        mcp = get_mcp_server("Test Server")
        mcp.get_caller = AsyncMock(return_value=Caller(TOKEN_INFO, "miss"))

        @mcp.tool(name="ping_tool", description="Tool used to drive the middleware stack")
        async def ping_tool():
            return "pong"

        @mcp.tool(name="filtered_tool", description="Tool the token cannot satisfy", required_scopes=["nope:write"])
        async def filtered_tool():
            return "unreachable"

        configure_logging(log_level="INFO", log_format="json")
        async with Client(mcp) as client:
            await client.list_tools()
            await client.call_tool("ping_tool", {})

        rendered = [json.loads(line) for line in capsys.readouterr().err.strip().splitlines() if line.startswith("{")]

        tool_call = next(payload for payload in rendered if payload["event"] == "tool_call")
        assert tool_call["tool"] == "ping_tool"
        assert tool_call["authentication_mode"] == mcp.authentication_mode.value
        assert tool_call["request_id"]
        assert tool_call["account_id"] == TOKEN_INFO["workspace_id"]
        assert tool_call["token_id"] == TOKEN_INFO["id"]

        list_tools = next(payload for payload in rendered if payload["event"] == "list_tools")
        assert list_tools["request_id"]
        assert list_tools["account_id"] == TOKEN_INFO["workspace_id"]
        assert list_tools["token_id"] == TOKEN_INFO["id"]


class TestScopeFilteringNeedsTheBoundCaller:
    """The scope hooks read the caller RequestContextMiddleware bound; they never look one up."""

    async def test_the_rejection_check_without_a_bound_caller_fails_loudly(self):
        server = FakeServer()
        handler = AsyncMock()

        with pytest.raises(RuntimeError, match="RequestContextMiddleware must run first"):
            await ScopeFilteringMiddleware(server).on_message(_message_ctx(method="tools/list"), handler)

        handler.assert_not_called()
        assert server.token_info_calls == 0

    async def test_the_tool_list_without_a_bound_caller_fails_loudly(self):
        server = FakeServer()
        server._tool_scopes = {}

        with pytest.raises(RuntimeError, match="RequestContextMiddleware must run first"):
            await ScopeFilteringMiddleware(server).on_list_tools(_message_ctx(method="tools/list"), AsyncMock())

        assert server.token_info_calls == 0

    async def test_a_tool_call_without_a_bound_caller_fails_loudly(self):
        server = FakeServer()
        server._tool_scopes = {"scoped_tool": {"scan"}}
        handler = AsyncMock()

        with pytest.raises(RuntimeError, match="RequestContextMiddleware must run first"):
            await ScopeFilteringMiddleware(server).on_call_tool(_ctx("scoped_tool"), handler)

        handler.assert_not_called()
        assert server.token_info_calls == 0

    async def test_the_real_stack_looks_up_the_caller_once_per_request(self):
        """
        GIVEN a server built by get_mcp_server, whose scope checks run on tools/list and tools/call
        WHEN a client lists the tools and calls one
        THEN each request makes exactly one caller lookup
        """
        mcp = get_mcp_server("Test Server")
        mcp.get_caller = AsyncMock(return_value=Caller(TOKEN_INFO, "miss"))

        @mcp.tool(name="scoped_tool", description="Tool the token can call", required_scopes=["scan"])
        async def scoped_tool():
            return "done"

        async with Client(mcp) as client:
            mcp.get_caller.reset_mock()
            await client.list_tools()
            assert mcp.get_caller.await_count == 1
            await client.call_tool("scoped_tool", {})
            assert mcp.get_caller.await_count == 2
