"""Simplified GitGuardian MCP Server with scope-based tool filtering."""

import logging
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from enum import Enum
from typing import Any

from fastmcp import FastMCP
from fastmcp.exceptions import ValidationError
from fastmcp.server.dependencies import get_access_token
from fastmcp.tools import Tool
from typing_extensions import override

from gg_api_core.caller import Caller, CallerCache
from gg_api_core.client import GitGuardianClient
from gg_api_core.icons import get_gitguardian_icons
from gg_api_core.middleware import (
    DownstreamUnauthorizedMiddleware,
    RequestLoggingContextMiddleware,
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


class StartupCallerLookupMixin:
    """For servers that hold one token for the whole process (stdio).

    Looks the caller up at startup, so the first tools/list is served from the cache.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        original_lifespan = kwargs.get("lifespan")
        kwargs["lifespan"] = self._create_caller_lookup_lifespan(original_lifespan)
        # Call parent __init__ in the MRO chain
        super().__init__(*args, **kwargs)

    def _create_caller_lookup_lifespan(self, original_lifespan: Any = None) -> Any:
        """Create a lifespan context manager that looks the caller up."""

        @asynccontextmanager
        async def caller_lookup_lifespan(fastmcp: FastMCP) -> AsyncIterator[dict[str, Any]]:
            """Lifespan context manager that looks the caller up on startup."""
            context_result: dict[str, Any] = {}

            # Call the original lifespan if provided
            if original_lifespan:
                async with original_lifespan(fastmcp) as original_context:
                    context_result = original_context

            try:
                await self.get_caller()  # type: ignore[attr-defined]
            except Exception as e:
                logger.warning(f"Failed to fetch token scopes during startup: {str(e)}")
                logger.warning("Some tools may not be available if scope detection fails")
                # Continue with startup even if scope fetching fails

            # Yield the context (from original lifespan if provided)
            yield context_result

        return caller_lookup_lifespan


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

        # Bind request context before downstream middleware emits logs.
        self.add_middleware(RequestLoggingContextMiddleware(self))
        # Outside ScopeFilteringMiddleware, so a 401 from the tools/list scope fetch is flagged too.
        self.add_middleware(DownstreamUnauthorizedMiddleware())
        # Outside ScopeFilteringMiddleware, so a call it refuses is logged and recorded on its
        # span like any other failed call.
        self.add_middleware(ToolCallLoggingMiddleware())
        self.add_middleware(ScopeFilteringMiddleware(self))

    @abstractmethod
    def get_personal_access_token(self) -> str | None:
        """Get the personal access token for the current request"""
        pass

    async def get_caller(self) -> Caller:
        """The caller of the current request, from the per-token cache."""
        return await self._caller_cache.resolve(self.get_personal_access_token(), self._fetch_token_info_from_api)

    async def get_token_info(self) -> dict[str, Any]:
        """Return the token info dictionary."""
        return (await self.get_caller()).token_info

    async def get_scopes(self) -> set[str]:
        """Return the scopes of the current request's token."""
        return set((await self.get_caller()).scopes)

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

    async def _fetch_token_info_from_api(self) -> dict[str, Any]:
        client = await self.get_client()
        return await client.get_current_token_info()


# Concrete implementations for different authentication modes


class GitGuardianLocalOAuthMCP(StartupCallerLookupMixin, AbstractGitGuardianFastMCP):
    """GitGuardian MCP server using local OAuth flow (stdio mode)."""

    authentication_mode = AuthenticationMode.LOCAL_OAUTH_FLOW

    @override
    def get_personal_access_token(self) -> str | None:
        # It will be actually provided within the client by the OAuth flow, or from the filesystem storage
        return None


class GitGuardianPATEnvMCP(StartupCallerLookupMixin, AbstractGitGuardianFastMCP):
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
        return GitGuardianLocalOAuthMCP(*args, **kwargs)

    if personal_access_token := settings.gitguardian_personal_access_token:
        logger.info(
            "Starting GitGuardian MCP server in %s mode",
            GitGuardianPATEnvMCP.authentication_mode.value,
        )
        return GitGuardianPATEnvMCP(*args, personal_access_token=personal_access_token, **kwargs)

    logger.info(
        "Starting GitGuardian MCP server in %s mode",
        GitGuardianAuthorizationHeaderMCP.authentication_mode.value,
    )
    return GitGuardianAuthorizationHeaderMCP(*args, auth=PassThroughTokenVerifier(), **kwargs)
