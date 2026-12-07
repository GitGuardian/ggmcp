"""FastMCP middleware for GitGuardian MCP servers."""

import logging
import re
import time
import uuid
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

import mcp.types as mt
import structlog
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import Tool, ToolResult
from typing_extensions import override

from gg_api_core.caller import Caller, CallerResult, bind_caller, current_caller, require_caller
from gg_api_core.caller_boundary import protocol_error
from gg_api_core.caller_failure import CallerFailure, CallerLookupError
from gg_api_core.downstream_errors import find_downstream_rejection
from gg_api_core.log_context import (
    classify_failure,
    derive_caller_identity,
    derive_client_identity,
    track_downstream_calls,
)
from gg_api_core.oauth_proxy_auth import mark_downstream_unauthorized
from gg_api_core.request_headers import track_tool_call
from gg_api_core.scopes import MissingScopesError
from gg_api_core.sentry_integration import (
    capture_tool_failure,
    is_expected_tool_failure,
    is_reported_defect,
    set_sentry_request_id,
)
from gg_api_core.settings import get_settings
from gg_api_core.urls import derive_public_api_url

if TYPE_CHECKING:
    from gg_api_core.mcp_server import AbstractGitGuardianFastMCP

logger = logging.getLogger(__name__)

# Shape of an X-Request-ID we are willing to adopt from the caller.
_SAFE_REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")

# Handled by ToolCallLoggingMiddleware, which emits a richer line for it.
_TOOL_CALL_METHOD = "tools/call"

# Keep-alive traffic, not usage: no log line and no identity lookup.
_PING_METHOD = "ping"


def _resolve_request_id() -> str:
    """Return the inbound X-Request-ID or create one for this MCP message."""
    inbound = get_http_headers().get("x-request-id", "")
    return inbound if _SAFE_REQUEST_ID.fullmatch(inbound) else str(uuid.uuid4())


def _resolve_session_id(context: MiddlewareContext[Any]) -> str | None:
    """Return FastMCP's session ID when available."""
    fastmcp_context = context.fastmcp_context
    if fastmcp_context is None:
        return None
    try:
        return fastmcp_context.session_id
    except RuntimeError:
        # Raised when no session exists, e.g. a server-initiated message.
        return None


def _session_client_identity(context: MiddlewareContext[Any]) -> dict[str, Any]:
    """Return the client and protocol revision the client declared, if any.

    Sessionless (2026-07-28) requests declare both in every request's
    ``_meta``. Handshake-era requests know them only on a session that kept
    its ``initialize`` params, which stateless HTTP does not, so those rely
    on the ``mcp_initialize`` event instead. ``session.protocol_version`` is
    deliberately not used: without a declaration it holds an SDK default.
    """
    request_context = getattr(context.fastmcp_context, "request_context", None)
    client_params = getattr(getattr(request_context, "session", None), "client_params", None)
    if client_params is None:
        return {}
    return derive_client_identity(client_params.client_info, client_params.protocol_version)


def _carries_caller(context: MiddlewareContext[Any]) -> bool:
    """Whether a message is checked against its caller: every request except ping.

    Notifications carry no work and a ping only keeps the connection alive.
    This alone decides which messages get a caller, so excluding a method
    from the logs never changes which requests are authorized.
    """
    return context.type == "request" and context.method != _PING_METHOD


def _parsed_tool_call(context: MiddlewareContext[Any]) -> str | None:
    """The tool a tools/call names, when the SDK parsed its parameters; None for any other message.

    A tools/call whose parameters the SDK rejected runs only the outer
    middleware phase, with the raw message: the tool hooks never see it.
    """
    if context.method == _TOOL_CALL_METHOD and isinstance(context.message, mt.CallToolRequestParams):
        return context.message.name
    return None


def _bound_caller() -> CallerResult:
    """The caller RequestContextMiddleware bound for this message; never a second lookup."""
    caller = current_caller()
    if caller is None:
        raise RuntimeError("No caller is bound for this message: RequestContextMiddleware must run first.")
    return caller


class RequestContextMiddleware(Middleware):
    """Look up the caller once per request and bind it with the request's correlation fields.

    Logging, the rejection check and the scope checks all read this snapshot.
    A caller failure that reaches this boundary leaves as a protocol error.
    """

    def __init__(self, mcp_server: "AbstractGitGuardianFastMCP"):
        self._mcp_server = mcp_server

    @override
    async def on_message(self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]) -> Any:
        if not _carries_caller(context):
            return await call_next(context)

        request_id = _resolve_request_id()
        bindings: dict[str, Any] = {
            "authentication_mode": self._mcp_server.authentication_mode.value,
            "request_id": request_id,
        }
        set_sentry_request_id(request_id)

        session_id = _resolve_session_id(context)
        if session_id:
            bindings["mcp_session_id"] = session_id

        user_agent = get_http_headers().get("user-agent")
        if user_agent:
            bindings["user_agent"] = user_agent

        bindings.update(_session_client_identity(context))

        with structlog.contextvars.bound_contextvars(**bindings):
            caller = await self._mcp_server.get_caller()
            identity = (
                derive_caller_identity(caller.token_info, api_url=derive_public_api_url(get_settings().gitguardian_url))
                if isinstance(caller, Caller)
                else {}
            )
            with (
                bind_caller(caller),
                structlog.contextvars.bound_contextvars(**identity, caller_cache=caller.cache_outcome),
            ):
                try:
                    return await call_next(context)
                except CallerLookupError as exc:
                    raise protocol_error(exc) from exc


class RequestLoggingMiddleware(Middleware):
    """Emit one protocol event per MCP request.

    ToolCallLoggingMiddleware records each tool call the SDK parsed; a tools/call
    it rejected never reaches the tool hooks, so it is logged here.
    """

    @override
    async def on_message(self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]) -> Any:
        method = context.method
        if context.type != "request" or method == _PING_METHOD or _parsed_tool_call(context) is not None:
            # Notifications and pings are protocol plumbing, not usage.
            return await call_next(context)

        start = time.perf_counter()
        try:
            result = await call_next(context)
        except Exception as exc:
            logger.warning(
                "mcp_request_failed",
                extra={
                    "mcp_method": method,
                    "status": "error",
                    "duration_ms": round((time.perf_counter() - start) * 1000),
                    **classify_failure(exc, method=method),
                },
            )
            raise

        logger.info(
            "mcp_request",
            extra={
                "mcp_method": method,
                "status": "ok",
                "duration_ms": round((time.perf_counter() - start) * 1000),
            },
        )
        return result

    @override
    async def on_initialize(
        self,
        context: MiddlewareContext[mt.InitializeRequest],
        call_next: CallNext[mt.InitializeRequest, mt.InitializeResult | None],
    ) -> mt.InitializeResult | None:
        """Record client and protocol metadata from initialization."""
        params = getattr(context.message, "params", context.message)
        client_identity = derive_client_identity(
            getattr(params, "client_info", None),
            getattr(params, "protocol_version", None),
        )
        with structlog.contextvars.bound_contextvars(**client_identity):
            logger.info("mcp_initialize", extra=client_identity)
            return await call_next(context)


class DownstreamUnauthorizedMiddleware(Middleware):
    """Signal the HTTP layer to answer 401 when a GitGuardian rejection surfaces.

    The exception still propagates, so clients that ignore the HTTP status
    still get the usual error body.
    """

    @override
    async def on_message(self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]) -> Any:
        try:
            return await call_next(context)
        except Exception as exc:
            if find_downstream_rejection(exc) is not None:
                mark_downstream_unauthorized()
            raise


class ScopeFilteringMiddleware(Middleware):
    """Refuse requests from a rejected token, and hide or refuse the tools its scopes do not allow."""

    def __init__(self, mcp_server: "AbstractGitGuardianFastMCP"):
        self._mcp_server = mcp_server

    @override
    async def on_message(self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]) -> Any:
        """Refuse every request from a token the API rejected, before any handler runs.

        This runs for each request, including a tools/call whose parameters the
        SDK rejected before the tool hooks, where the message is not parsed. A
        tool call that names its tool is refused as a failed tool call, inside
        the tool logging middleware, so the refusal is logged with the tool name;
        any other request gets a protocol error.
        """
        if not _carries_caller(context):
            return await call_next(context)
        caller = _bound_caller()
        if isinstance(caller, CallerFailure) and caller.rejected:
            tool_name = _parsed_tool_call(context)
            if tool_name is None:
                raise CallerLookupError(caller)
            raise ToolError(
                f"Tool '{tool_name}' was not run: the GitGuardian API rejected this token as expired, "
                "revoked, or invalid. Authenticate again."
            ) from CallerLookupError(caller)
        return await call_next(context)

    @override
    async def on_list_tools(
        self,
        context: MiddlewareContext[mt.ListToolsRequest],
        call_next: CallNext[mt.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        """Filter tools based on the user's API token scopes."""
        scopes = require_caller(_bound_caller()).scopes
        filtered_tools: list[Tool] = []
        hidden: list[str] = []
        for tool in await call_next(context):
            if self._mcp_server._tool_scopes.get(tool.name, set()) - scopes:
                hidden.append(tool.name)
            else:
                filtered_tools.append(tool)

        logger.log(
            logging.INFO if hidden else logging.DEBUG,
            "list_tools",
            extra={
                "tools_exposed": len(filtered_tools),
                "tools_hidden": len(hidden),
                "hidden_tools": sorted(hidden),
            },
        )
        return filtered_tools

    @override
    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        """Refuse a call to a tool the token's scopes hide, before it runs or reaches the API.

        Every refusal is a ToolError, so it reaches the client as a failed tool
        call and is logged and classified like one.
        """
        tool_name = context.message.name
        required = self._mcp_server._tool_scopes.get(tool_name, set())
        caller = _bound_caller()
        if isinstance(caller, CallerFailure):
            if required:
                raise ToolError(
                    f"Tool '{tool_name}' was not run: this token's scopes could not be checked."
                ) from CallerLookupError(caller)
        elif missing := sorted(required - caller.scopes):
            raise MissingScopesError(tool_name, missing)
        return await call_next(context)


def _result_shape(result: Any) -> dict[str, Any]:
    """Return the result's text size, block count, and list length."""
    content = getattr(result, "content", None) or []
    result_bytes = 0
    for block in content:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            result_bytes += len(text.encode("utf-8"))

    shape: dict[str, Any] = {"result_blocks": len(content), "result_bytes": result_bytes}

    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict):
        for key in ("data", "result"):
            value = structured.get(key)
            if isinstance(value, list):
                shape["result_items"] = len(value)
                break

    return shape


class ToolCallLoggingMiddleware(Middleware):
    """Log one structured event per tool invocation."""

    @override
    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        tool = context.message.name

        start = time.perf_counter()
        with track_tool_call(tool), track_downstream_calls() as downstream:
            try:
                result = await call_next(context)
            except Exception as exc:
                # The one record of a failed call. An expected failure (a refusal the
                # caller can act on) is a warning without a traceback; an unexpected one
                # is an error and carries the traceback, logged nowhere else.
                expected = is_expected_tool_failure(exc, method=_TOOL_CALL_METHOD)
                logger.log(
                    logging.WARNING if expected else logging.ERROR,
                    "tool_call_failed",
                    # A replayed lookup defect was logged with its traceback once, where it happened.
                    exc_info=not expected and not is_reported_defect(exc),
                    extra={
                        "tool": tool,
                        "status": "error",
                        "failure_kind": "expected" if expected else "unexpected",
                        "error": str(exc),
                        "duration_ms": round((time.perf_counter() - start) * 1000),
                        **classify_failure(exc, method=_TOOL_CALL_METHOD),
                        **downstream.as_log_fields(),
                    },
                )
                capture_tool_failure(exc)
                raise

            logger.info(
                "tool_call",
                extra={
                    "tool": tool,
                    "status": "ok",
                    "duration_ms": round((time.perf_counter() - start) * 1000),
                    **_result_shape(result),
                    **downstream.as_log_fields(),
                },
            )
        return result
