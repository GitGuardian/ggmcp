"""Present a cached caller failure as the error its MCP boundary expects.

The cache stays independent of the SDK and raises CallerLookupError. Left as is,
that error is logged with a traceback by FastMCP when it escapes a tool body, and
by the MCP SDK when it escapes a protocol handler, on every replay of a cached
failure. Those tracebacks show only where the replay surfaced: a lookup defect
was already logged once, with its own traceback, by the lookup that hit it.
Both translations keep the CallerLookupError as the cause, so failure logging,
Sentry and the 401 challenge read the same failure.
"""

from typing import Any

from fastmcp.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from mcp.types import INTERNAL_ERROR

from gg_api_core.caller import TokenLookup, request_token_info
from gg_api_core.caller_failure import CallerLookupError
from gg_api_core.request_headers import current_tool


def tool_error(exc: CallerLookupError) -> ToolError:
    """The failure a tool body raises: the message FastMCP gives any failed call, without its traceback."""
    tool = current_tool()
    return ToolError(f"Error calling tool {tool!r}: {exc}" if tool else str(exc))


def protocol_error(exc: CallerLookupError) -> MCPError:
    """The failure a protocol handler raises: the same answer on every transport, without a traceback."""
    return MCPError(INTERNAL_ERROR, str(exc))


async def tool_token_info(fetch: TokenLookup) -> dict[str, Any]:
    """Read the caller's token info from a tool body."""
    try:
        return await request_token_info(fetch)
    except CallerLookupError as exc:
        raise tool_error(exc) from exc
