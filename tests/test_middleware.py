import json
import logging
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import structlog
from fastmcp import Client
from fastmcp.exceptions import ToolError
from fastmcp.tools import ToolResult
from mcp.types import ClientCapabilities, Implementation, InitializeRequestParams, TextContent

from gg_api_core.log_context import clear_caller_identity_cache, record_downstream_call, record_truncation
from gg_api_core.logging_config import configure_logging
from gg_api_core.mcp_server import get_mcp_server
from gg_api_core.middleware import RequestLoggingContextMiddleware, ToolCallLoggingMiddleware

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

    def __init__(self, token="tok-a", token_info=None):
        self._token = token
        self._token_info = TOKEN_INFO if token_info is None else token_info
        self.token_info_calls = 0

    def get_personal_access_token(self):
        return self._token

    async def get_token_info(self):
        self.token_info_calls += 1
        if isinstance(self._token_info, Exception):
            raise self._token_info
        return self._token_info


@pytest.fixture(autouse=True)
def _clean_identity_cache():
    clear_caller_identity_cache(all_tokens=True)
    yield
    clear_caller_identity_cache(all_tokens=True)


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
        response = httpx.Response(400, request=request)

        async def call_next(ctx):
            raise httpx.HTTPStatusError("bad request", request=request, response=response)

        with caplog.at_level(logging.WARNING, logger="gg_api_core.middleware"):
            with pytest.raises(httpx.HTTPStatusError):
                await ToolCallLoggingMiddleware().on_call_tool(_ctx("list_internal_incidents"), call_next)

        rec = next(r for r in caplog.records if r.getMessage() == "tool_call_failed")
        assert rec.upstream_status == 400
        assert rec.fault == "client"
        assert rec.error_class == "httpx.HTTPStatusError"
        assert rec.levelno == logging.WARNING
        assert rec.failure_kind == "expected"
        assert not rec.exc_info

    async def test_the_failed_line_does_not_attribute_a_suppressed_context(self, caplog):
        request = httpx.Request("POST", "https://api.gitguardian.com/v1/multiscan")
        response = httpx.Response(404, request=request)

        async def call_next(ctx):
            try:
                response.raise_for_status()
            except httpx.HTTPStatusError:
                raise ToolError("Local refusal") from None

        with pytest.raises(ToolError, match="Local refusal"):
            await ToolCallLoggingMiddleware().on_call_tool(_ctx("scan_secrets"), call_next)

        (rec,) = [r for r in caplog.records if r.getMessage() == "tool_call_failed"]
        assert rec.error == "Local refusal"
        assert not hasattr(rec, "upstream_status")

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


class TestRequestLoggingContextMiddleware:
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
        await RequestLoggingContextMiddleware(FakeServer()).on_message(_message_ctx(), call_next)

        assert seen["request_id"] != inbound
        uuid.UUID(seen["request_id"])

    async def test_binds_caller_identity_and_session_and_user_agent(self, monkeypatch):
        """
        GIVEN a message from an authenticated caller over HTTP
        WHEN the message is handled
        THEN account, workspace, member, token, session and user-agent fields are all bound
        """
        seen: dict = {}

        async def call_next(ctx):
            seen.update(structlog.contextvars.get_contextvars())
            return "ok"

        monkeypatch.setattr("gg_api_core.middleware.get_http_headers", lambda: {"user-agent": "cursor/1.4.0"})
        await RequestLoggingContextMiddleware(FakeServer()).on_message(_message_ctx(session_id="sess-1"), call_next)

        assert seen["authentication_mode"] == "TEST"
        assert seen["account_id"] == 8
        assert seen["workspace_id"] == 8
        assert seen["member_id"] == 480870
        assert seen["token_id"] == "tok-uuid"
        assert seen["mcp_session_id"] == "sess-1"
        assert seen["user_agent"] == "cursor/1.4.0"
        assert seen["token_scopes_hash"]

    async def test_all_bound_fields_are_released_after_the_message(self, monkeypatch):
        """
        GIVEN a message that binds caller identity
        WHEN the message completes
        THEN none of the bound fields remain in the context
        """

        async def call_next(ctx):
            return "ok"

        monkeypatch.setattr("gg_api_core.middleware.get_http_headers", lambda: {"user-agent": "cursor/1.4.0"})
        await RequestLoggingContextMiddleware(FakeServer()).on_message(_message_ctx(session_id="sess-1"), call_next)

        assert structlog.contextvars.get_contextvars() == {}

    async def test_unresolvable_caller_identity_does_not_fail_the_message(self):
        """
        GIVEN a token the API rejects
        WHEN the message is handled
        THEN the message still runs, without the identity fields
        """
        seen: dict = {}

        async def call_next(ctx):
            seen.update(structlog.contextvars.get_contextvars())
            return "ok"

        server = FakeServer(token_info=RuntimeError("401 Unauthorized"))
        result = await RequestLoggingContextMiddleware(server).on_message(_message_ctx(), call_next)

        assert result == "ok"
        assert seen["request_id"]
        assert "account_id" not in seen
        assert "workspace_id" not in seen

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

        await RequestLoggingContextMiddleware(FakeServer()).on_message(
            _message_ctx(client_params=_client_params()), call_next
        )

        assert seen["client_name"] == "claude-code"
        assert seen["client_version"] == "3.0.0"
        assert seen["protocol_version"] == "2026-07-28"

    async def test_a_failed_request_keeps_the_site_of_an_upstream_server_fault(self, caplog):
        """
        GIVEN a non-tool request that fails on an upstream 500
        WHEN the middleware logs the failure
        THEN mcp_request_failed carries the upstream status and the frame sites of the failure
        """
        request = httpx.Request("GET", "https://api.gitguardian.com/v1/sources")
        upstream = httpx.HTTPStatusError("error", request=request, response=httpx.Response(500, request=request))

        async def call_next(ctx):
            raise upstream

        with caplog.at_level(logging.WARNING, logger="gg_api_core.middleware"), pytest.raises(httpx.HTTPStatusError):
            await RequestLoggingContextMiddleware(FakeServer()).on_message(
                _message_ctx(method="resources/list"), call_next
            )

        (rec,) = [r for r in caplog.records if r.getMessage() == "mcp_request_failed"]
        assert (rec.upstream_status, rec.fault) == (500, "server")
        assert any(frame.endswith(" in call_next") for frame in rec.exception_frames)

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
            result = await RequestLoggingContextMiddleware(server).on_message(
                _message_ctx(method=method, message_type=message_type), call_next
            )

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
        mcp._fetch_token_scopes_from_api = AsyncMock(return_value={"scan"})
        mcp.get_token_info = AsyncMock(return_value=TOKEN_INFO)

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
