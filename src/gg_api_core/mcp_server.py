"""Simplified GitGuardian MCP Server with scope-based tool filtering."""

import logging
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from enum import Enum
from typing import Any

from fastmcp import FastMCP
from fastmcp.exceptions import ValidationError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.lifespan import ContextManagerLifespan, Lifespan, LifespanContextManagerFn, lifespan
from fastmcp.tools import Tool
from typing_extensions import override

from gg_api_core.caller import CallerCache, CallerResult, lookup_failure, report_lookup_failure, require_caller
from gg_api_core.caller_boundary import tool_token_info
from gg_api_core.caller_failure import CallerFailure
from gg_api_core.client import GitGuardianClient, SignInBackoffError
from gg_api_core.icons import get_gitguardian_icons
from gg_api_core.middleware import (
    DownstreamUnauthorizedMiddleware,
    RequestContextMiddleware,
    RequestLoggingMiddleware,
    ScopeFilteringMiddleware,
    ToolCallLoggingMiddleware,
)
from gg_api_core.model_arguments import ModelArgumentsTool, arguments_model
from gg_api_core.oauth_proxy_auth import (
    PassThroughTokenVerifier,
    create_oauth_proxy,
)
from gg_api_core.settings import get_settings
from gg_api_core.utils import get_client
from gg_api_core.version import APP_VERSION

# Configure logger
logger = logging.getLogger(__name__)


class AuthenticationMode(Enum):
    """Available authentication modes for the MCP server."""

    # Trigger a local OAuth flow to obtain a Personal Access Token
    LOCAL_OAUTH_FLOW = "LOCAL_OAUTH_FLOW"
    # Read Access Token from environment variable
    PERSONAL_ACCESS_TOKEN_ENV_VAR = "PERSONAL_ACCESS_TOKEN_ENV_VAR"
    # Use per-request Authorization header
    AUTHORIZATION_HEADER = "AUTHORIZATION_HEADER"
    # Use FastMCP OAuthProxy : declares the MCP server as a Protected Resource (RFC 9728)
    # whose Authorization Server is api.gitguardian.com
    OAUTH_PROXY = "OAUTH_PROXY"


class AbstractGitGuardianFastMCP(FastMCP, ABC):
    """Abstract base class for GitGuardian MCP servers with scope-based tool filtering.

    This class contains the core functionality shared by all authentication modes.
    Subclasses implement authentication-specific behavior.
    """

    authentication_mode: AuthenticationMode

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """
        Initialize the GitGuardian MCP server.
        """
        # Initialize the parent class FIRST (required for FastMCP attributes)
        super().__init__(*args, **kwargs)

        # Map each tool to its required scopes (instance attribute)
        self._tool_scopes: dict[str, set[str]] = {}
        self._caller_cache = CallerCache()

        # Look up the caller once per request, before anything logs or checks it.
        self.add_middleware(RequestContextMiddleware(self))
        self.add_middleware(RequestLoggingMiddleware())
        # Outside ScopeFilteringMiddleware, so its refusal of a rejected token is flagged too.
        self.add_middleware(DownstreamUnauthorizedMiddleware())
        # Outside ScopeFilteringMiddleware, so a call it refuses is logged and recorded on its
        # span like any other failed call.
        self.add_middleware(ToolCallLoggingMiddleware())
        self.add_middleware(ScopeFilteringMiddleware(self))

    @abstractmethod
    def get_personal_access_token(self) -> str | None:
        """Get the personal access token for the current request"""
        pass

    async def get_caller(self) -> CallerResult:
        """Resolve the caller of the request's token through the per-token cache."""
        try:
            token = self.get_personal_access_token()
        except ValidationError as exc:
            failure = CallerFailure(type(exc).__name__)
            report_lookup_failure(exc, failure)
            return failure
        if token is None:
            raise RuntimeError(f"{type(self).__name__} has no token to look up and must resolve its caller itself")
        return await self._resolve_token(token)

    async def _resolve_token(self, token: str) -> CallerResult:
        return await self._caller_cache.resolve(token, self._lookup_token_info)

    async def get_token_info(self) -> dict[str, Any]:
        """Read the caller's token info from a tool body; outside a message, through this server's cache."""
        return await tool_token_info(self._cached_token_info)

    async def _cached_token_info(self) -> dict[str, Any]:
        return require_caller(await self.get_caller()).token_info

    async def get_client(self) -> GitGuardianClient:
        return await get_client(
            personal_access_token=self.get_personal_access_token(),
        )

    @override
    def tool(self, *args: Any, required_scopes: list[str] | None = None, **kwargs: Any) -> Any:
        """
        Extended tool decorator that tracks required scopes.

        Usage:
            @mcp.tool(required_scopes=["scan"])
            def my_tool():
                pass

            # Or with function passed directly
            mcp.tool(my_func, required_scopes=["scan"])
        """
        # @mcp.tool() returns the original function, not a Tool object.
        # Derive the tool name from the explicit kwarg or from the function itself.

        if args and callable(args[0]):
            # Direct call: mcp.tool(fn, required_scopes=...)
            fn = args[0]
            name: str = kwargs.get("name") or fn.__name__
            result = self._register_tool(fn, *args[1:], **kwargs)
            if required_scopes:
                self._tool_scopes[name] = set(required_scopes)
            return result
        else:
            # Decorator usage: @mcp.tool(required_scopes=...)

            def wrapper(fn: Any) -> Any:
                name: str = kwargs.get("name") or fn.__name__
                result = self._register_tool(fn, *args, **kwargs)
                if required_scopes:
                    self._tool_scopes[name] = set(required_scopes)
                return result

            return wrapper

    def _register_tool(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        """Register ``fn``; a function taking one pydantic model gets that model's fields as its arguments."""
        model = arguments_model(fn)
        if model is None:
            return super().tool(fn, *args, **kwargs)
        self.add_tool(ModelArgumentsTool.from_function_tool(Tool.from_function(fn, *args, **kwargs), model))
        return fn

    async def _lookup_token_info(self, token: str) -> dict[str, Any]:
        """Look the token up through a client that sends it and never replaces it."""
        client = await get_client(personal_access_token=token)
        return await client.get_current_token_info()


@lifespan
async def _warm_caller_cache(server: FastMCP[Any]) -> AsyncIterator[None]:
    """Warm the stdio caller cache before accepting messages."""
    assert isinstance(server, AbstractGitGuardianFastMCP)
    caller = await server.get_caller()
    if isinstance(caller, CallerFailure):
        logger.warning("Caller lookup failed during startup (%s); some tools may be unavailable", caller.error_class)
    yield


def _stdio_lifespan(original: Lifespan | LifespanContextManagerFn | None) -> Lifespan:
    if original is None:
        return _warm_caller_cache
    if not isinstance(original, Lifespan):
        original = ContextManagerLifespan(original)
    return original | _warm_caller_cache


# Concrete implementations for different authentication modes


class GitGuardianLocalOAuthMCP(AbstractGitGuardianFastMCP):
    """GitGuardian MCP server using local OAuth flow (stdio mode)."""

    authentication_mode = AuthenticationMode.LOCAL_OAUTH_FLOW

    @override
    def get_personal_access_token(self) -> str | None:
        # It will be actually provided within the client by the OAuth flow, or from the filesystem storage
        return None

    @override
    async def get_caller(self) -> CallerResult:
        """Resolve the caller of the token the process signed in with.

        Each token is looked up with that token alone and cached under its own
        key. When the API rejects it, the client's sign-in replaces it, once for
        every request that sent it, tool calls included, and the replacement is
        resolved in turn: no value, failure or fallback passes from one token to
        the next.
        """
        try:
            client = await get_client()
            token = await client.sign_in()
        except Exception as exc:
            return _sign_in_failure(exc)
        caller = await self._resolve_token(token)
        if isinstance(caller, CallerFailure) and caller.rejected:
            try:
                replacement = await client.sign_in(rejected=token)
            except Exception as exc:
                return _sign_in_failure(exc)
            # A token from the environment comes back unchanged: the cache answers with its rejection.
            caller = await self._resolve_token(replacement)
        return caller


def _sign_in_failure(exc: Exception) -> CallerFailure:
    """The caller failure of a failed sign-in, which the sign-in reported, or of the failure its backoff replays."""
    return lookup_failure(exc.failure if isinstance(exc, SignInBackoffError) else exc)


class GitGuardianPATEnvMCP(AbstractGitGuardianFastMCP):
    """GitGuardian MCP server using Personal Access Token from environment variable."""

    authentication_mode = AuthenticationMode.PERSONAL_ACCESS_TOKEN_ENV_VAR

    def __init__(self, *args: Any, personal_access_token: str, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.personal_access_token = personal_access_token

    @override
    def get_personal_access_token(self) -> str:
        return self.personal_access_token


class _BearerTokenMCP(AbstractGitGuardianFastMCP):
    """Base for modes where the bearer token is installed in the request scope.

    Requires an ``auth=`` provider that populates an ``AccessToken`` on the
    request — :class:`PassThroughTokenVerifier` for raw header mode, or
    :class:`GitGuardianOAuthThinProxy` for OAuth proxy mode. Both classes
    below differ only in :attr:`authentication_mode`.
    """

    @override
    def get_personal_access_token(self) -> str:
        access_token = get_access_token()
        if not access_token:
            raise ValidationError("No access token available - bearer authentication required")
        return access_token.token


class GitGuardianAuthorizationHeaderMCP(_BearerTokenMCP):
    """GitGuardian MCP server using per-request Authorization header (HTTP/SSE mode)."""

    authentication_mode = AuthenticationMode.AUTHORIZATION_HEADER


class GitGuardianOAuthProxyMCP(_BearerTokenMCP):
    """GitGuardian MCP server with thin OAuth proxy to the GG dashboard.

    Same-origin OAuth endpoints proxy auth requests to the GG dashboard.
    The MCP client gets the real GG PAT directly as Bearer token.
    """

    authentication_mode = AuthenticationMode.OAUTH_PROXY


def get_mcp_server(*args: Any, **kwargs: Any) -> AbstractGitGuardianFastMCP:
    kwargs.setdefault("icons", get_gitguardian_icons())
    # FastMCP reports its own version in serverInfo unless the server names one.
    kwargs.setdefault("version", APP_VERSION or "unknown")

    settings = get_settings()

    if settings.is_oauth_proxy_enabled:
        logger.info(
            "Starting GitGuardian MCP server in %s mode",
            GitGuardianOAuthProxyMCP.authentication_mode.value,
        )
        oauth_proxy = create_oauth_proxy(
            base_url=settings.mcp_base_url,
            gg_url=settings.gitguardian_url,
            gg_api_url=settings.gitguardian_api_url,
            advertised_scopes=settings.effective_scopes,
        )
        return GitGuardianOAuthProxyMCP(*args, auth=oauth_proxy, **kwargs)

    if settings.is_oauth_enabled:
        logger.info(
            "Starting GitGuardian MCP server in %s mode",
            GitGuardianLocalOAuthMCP.authentication_mode.value,
        )
        kwargs["lifespan"] = _stdio_lifespan(kwargs.get("lifespan"))
        return GitGuardianLocalOAuthMCP(*args, **kwargs)

    if personal_access_token := settings.gitguardian_personal_access_token:
        logger.info(
            "Starting GitGuardian MCP server in %s mode",
            GitGuardianPATEnvMCP.authentication_mode.value,
        )
        kwargs["lifespan"] = _stdio_lifespan(kwargs.get("lifespan"))
        return GitGuardianPATEnvMCP(*args, personal_access_token=personal_access_token, **kwargs)

    logger.info(
        "Starting GitGuardian MCP server in %s mode",
        GitGuardianAuthorizationHeaderMCP.authentication_mode.value,
    )
    return GitGuardianAuthorizationHeaderMCP(*args, auth=PassThroughTokenVerifier(), **kwargs)
