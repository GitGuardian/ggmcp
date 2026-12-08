"""GitGuardian MCP server (unified developer + SecOps surface).

Permissions are governed by the access token's OAuth scopes; tools the
current token cannot satisfy are filtered out at list-tools time.
"""

import logging
from functools import cache

import fastmcp
from fastmcp.server.http import create_streamable_http_app
from starlette.applications import Starlette

from gg_api_core.logging_config import configure_logging_from_settings
from gg_api_core.mcp_server import AbstractGitGuardianFastMCP, AuthenticationMode, get_mcp_server
from gg_api_core.sentry_integration import init_sentry
from gg_api_core.settings import get_settings
from gg_mcp_server.add_health_check import add_health_check
from gg_mcp_server.register_tools import GITGUARDIAN_INSTRUCTIONS, register_tools

# Persistent listen responses prevent request-limit worker recycling from draining.
# Keep live change subscriptions disabled for both HTTP and stdio servers.
# Older FastMCP versions allowed by our dependency range lack this setting.
if hasattr(fastmcp.settings, "enable_subscriptions_listen"):
    fastmcp.settings.enable_subscriptions_listen = False

logger = logging.getLogger(__name__)

# Auth modes where every request runs under the token it carries.
PER_REQUEST_AUTHENTICATION_MODES = frozenset({AuthenticationMode.OAUTH_PROXY, AuthenticationMode.AUTHORIZATION_HEADER})


def build_server() -> AbstractGitGuardianFastMCP:
    """Compose the GitGuardian MCP server: auth mode, tools, health check.

    Pure composition, no process-level side effects (Sentry, logging), so
    tests can build fresh instances of the exact production server.
    """
    mcp = get_mcp_server(
        "GitGuardian",
        instructions=GITGUARDIAN_INSTRUCTIONS,
    )
    register_tools(mcp)
    add_health_check(mcp)
    return mcp


def require_per_request_tokens() -> None:
    """Refuse to serve HTTP unless every request runs under the token it carries.

    Without multi-tenancy, tool calls use one process-wide token (an env PAT
    or a local OAuth login) whatever bearer the caller sends, so every HTTP
    caller would act as the server's own identity.

    Raises:
        RuntimeError: MULTI_TENANCY_ENABLED is not true.
    """
    if not get_settings().is_multi_tenant:
        raise RuntimeError(
            "Refusing to serve MCP over HTTP without MULTI_TENANCY_ENABLED=true: tool calls would run "
            "under one server-wide GitGuardian token instead of each caller's own token. Set "
            "MULTI_TENANCY_ENABLED=true (with MCP_PORT) so every request uses the token it carries."
        )


def require_per_request_authentication_mode(mcp: AbstractGitGuardianFastMCP) -> None:
    """Refuse to serve HTTP unless the resolved auth mode reads the token from each request.

    MULTI_TENANCY_ENABLED=true alone is not enough: a server-side PAT or local
    OAuth still resolves to a single-identity mode, which reports the server's
    own identity to every caller.

    Raises:
        RuntimeError: the server resolved a single-identity auth mode.
    """
    if mcp.authentication_mode not in PER_REQUEST_AUTHENTICATION_MODES:
        raise RuntimeError(
            f"Refusing to serve MCP over HTTP in {mcp.authentication_mode.value} mode: every caller would "
            "see the server's own GitGuardian identity. Unset GITGUARDIAN_PERSONAL_ACCESS_TOKEN and set "
            "ENABLE_LOCAL_OAUTH=false, so each request uses the token it carries."
        )


def build_http_app(mcp: AbstractGitGuardianFastMCP) -> Starlette:
    """Wrap the server in its production StreamableHTTP ASGI app.

    json_response=True and stateless_http=True allow horizontal scaling
    without sticky sessions since no session state is maintained between
    requests.

    Raises:
        RuntimeError: the server may not serve HTTP, see :func:`get_http_server`.
    """
    get_http_server(mcp)
    return create_streamable_http_app(
        server=mcp,
        streamable_http_path="/mcp",
        auth=mcp.auth,
        json_response=True,
        stateless_http=True,
    )


@cache
def get_server() -> AbstractGitGuardianFastMCP:
    """Build (once) and return the configured GitGuardian MCP server.

    Sentry is initialized here, before the server is constructed, and that
    order is load-bearing: Sentry's ``MCPIntegration`` instruments tool calls
    by patching the lowlevel ``Server`` decorators when ``sentry_sdk.init()``
    runs, and FastMCP consumes those decorators in its constructor. A server
    built before Sentry init never emits ``mcp.server`` spans.
    """
    init_sentry()
    configure_logging_from_settings(get_settings())
    mcp = build_server()
    logger.info("GitGuardian MCP server instance created and configured")
    return mcp


def __getattr__(name: str) -> AbstractGitGuardianFastMCP:
    # Backward compatibility: ``from gg_mcp_server.server import mcp`` still
    # works, but builds the server lazily on first access (PEP 562).
    if name == "mcp":
        return get_server()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def get_http_server(mcp: AbstractGitGuardianFastMCP | None = None) -> AbstractGitGuardianFastMCP:
    """Return a server that may serve HTTP: the configured one unless ``mcp`` is given.

    Multi-tenancy is checked before the server is built, so a misconfigured
    process exits before any server construction; the resolved auth mode is
    checked after.

    Raises:
        RuntimeError: multi-tenancy is off, see :func:`require_per_request_tokens`, or the server
            resolved a single-identity auth mode, see :func:`require_per_request_authentication_mode`.
    """
    require_per_request_tokens()
    if mcp is None:
        mcp = get_server()
    require_per_request_authentication_mode(mcp)
    return mcp
