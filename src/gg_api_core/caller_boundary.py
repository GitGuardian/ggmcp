"""Present a cached caller failure as the error its MCP boundary expects.

The cache stays independent of the SDK and raises CallerLookupError. Left as is,
that error is logged with a traceback by FastMCP when it escapes a tool body, and
by the MCP SDK when it escapes a protocol handler, on every replay of a cached
failure. Those tracebacks show only where the replay surfaced: the lookup that
failed already logged it, with its own traceback, when it needed reporting.
Both translations keep the CallerLookupError as the cause, so failure logging,
Sentry and the 401 challenge read the same failure.
"""

from collections.abc import Awaitable, Callable
from typing import Any

from fastmcp.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from mcp.types import INTERNAL_ERROR

from gg_api_core.caller import current_caller, require_caller
from gg_api_core.caller_failure import CallerLookupError
from gg_api_core.request_headers import current_tool
from gg_api_core.utils import get_client

# Looks up the token info of a tool called outside an MCP message.
StandaloneLookup = Callable[[], Awaitable[dict[str, Any]]]


def tool_error(exc: CallerLookupError) -> ToolError:
    """The failure a tool body raises: the message FastMCP gives any failed call, without its traceback."""
    tool = current_tool()
    return ToolError(f"Error calling tool {tool!r}: {exc}" if tool else str(exc))


def protocol_error(exc: CallerLookupError) -> MCPError:
    """The failure a protocol handler raises: the same answer on every transport, without a traceback."""
    return MCPError(INTERNAL_ERROR, str(exc))


async def tool_token_info(standalone_lookup: StandaloneLookup | None = None) -> dict[str, Any]:
    """Read the caller's token info from a tool body, before the tool needs a client.

    Inside an MCP message this is the message's caller: a cached failure refuses
    the call without signing in or looking the token up again. Outside a message,
    such as a tool called from Python, the token is looked up with
    standalone_lookup, through a client by default.
    """
    caller = current_caller()
    try:
        if caller is not None:
            return require_caller(caller).token_info
        return await (standalone_lookup or _token_info_through_client)()
    except CallerLookupError as exc:
        raise tool_error(exc) from exc


async def _token_info_through_client() -> dict[str, Any]:
    client = await get_client()
    return await client.get_current_token_info()
