"""Simplified GitGuardian MCP Server with scope-based tool filtering."""

import asyncio
import hashlib
import logging
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from enum import Enum
from typing import Any

import httpx
from fastmcp import FastMCP
from fastmcp.exceptions import ValidationError
from fastmcp.server.dependencies import get_access_token
from fastmcp.tools import Tool
from typing_extensions import override

from gg_api_core.client import (
    GitGuardianClient,
    TokenInfoUnavailableError,
    retry_after_seconds,
    transient_failure_reason,
)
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

# Scope changes and revocations reach tools/list within this delay. A revoked token
# can still list tools until its entry expires, but every tool call it makes is rejected.
_TOKEN_INFO_TTL_SECONDS = 300.0
_TOKEN_INFO_CACHE_MAX_ENTRIES = 512
# A lookup the API throttled or failed is not repeated for this long, so a burst of
# calls from a throttled token makes one lookup, not one each. A longer Retry-After
# from the API extends it, up to the maximum.
_TOKEN_INFO_FAILURE_TTL_SECONDS = 10.0
_MAX_TOKEN_INFO_FAILURE_TTL_SECONDS = 60.0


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


class CachedTokenInfoMixin:
    """Mixin for MCP servers that are mono-tenant (only one authenticated identity from startup to close of the server)

    Note: This mixin expects to be used with AbstractGitGuardianFastMCP which provides
    _fetch_token_scopes_from_api() and _fetch_token_info_from_api() methods.
    """

    _token_scopes: set[str] = set()
    _token_info: dict[str, Any] | None = None

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        # Add a custom lifespan contextmanager that fetches and cache token scopes and infos
        original_lifespan = kwargs.get("lifespan")
        kwargs["lifespan"] = self._create_token_scope_lifespan(original_lifespan)
        # Call parent __init__ in the MRO chain
        super().__init__(*args, **kwargs)

    def _create_token_scope_lifespan(self, original_lifespan: Any = None) -> Any:
        """Create a lifespan context manager that fetches token scopes."""

        @asynccontextmanager
        async def token_scope_lifespan(fastmcp: FastMCP) -> AsyncIterator[dict[str, Any]]:
            """Lifespan context manager that fetches token scopes on startup."""
            context_result: dict[str, Any] = {}

            # Call the original lifespan if provided
            if original_lifespan:
                async with original_lifespan(fastmcp) as original_context:
                    context_result = original_context

            # Cache scopes at startup (single token throughout lifespan)
            try:
                self._token_scopes = await self._fetch_token_scopes_from_api()  # type: ignore[attr-defined]
            except Exception as e:
                logger.warning(f"Failed to fetch token scopes during startup: {str(e)}")
                logger.warning("Some tools may not be available if scope detection fails")
                # Continue with startup even if scope fetching fails

            # Yield the context (from original lifespan if provided)
            yield context_result

        return token_scope_lifespan

    async def get_token_info(self) -> dict[str, Any]:
        """Return the token info dictionary."""
        if self._token_info is not None:
            return self._token_info

        self._token_info = await self._fetch_token_info_from_api()  # type: ignore[attr-defined]
        return self._token_info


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

    @abstractmethod
    async def get_token_info(self) -> dict[str, Any]:
        """Return the token info dictionary."""
        pass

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

    async def _fetch_token_scopes_from_api(self, client: GitGuardianClient | None = None) -> set[str]:
        """Fetch token scopes from the GitGuardian API.

        Args:
            client: Optional GitGuardianClient to use. If None, uses self.client.
                    In HTTP mode, a per-request client should be passed.

        Returns:
            set: The fetched scopes, or empty set on error
        """
        client_to_use = await self.get_client()

        # Fetch the complete token info
        token_info = await client_to_use.get_current_token_info()

        # Extract scopes
        scopes = token_info.get("scopes", [])

        return set(scopes)

    async def _fetch_token_info_from_api(self) -> dict[str, Any]:
        client = await self.get_client()
        return await client.get_current_token_info()

    async def get_scopes(self) -> set[str]:
        cached_scopes: set[str] | None = getattr(self, "_token_scopes", None)
        if cached_scopes:
            return cached_scopes

        scopes = await self._fetch_token_scopes_from_api()
        return scopes


# Concrete implementations for different authentication modes


class GitGuardianLocalOAuthMCP(CachedTokenInfoMixin, AbstractGitGuardianFastMCP):
    """GitGuardian MCP server using local OAuth flow (stdio mode)."""

    authentication_mode = AuthenticationMode.LOCAL_OAUTH_FLOW

    @override
    def get_personal_access_token(self) -> str | None:
        # It will be actually provided within the client by the OAuth flow, or from the filesystem storage
        return None


class GitGuardianPATEnvMCP(CachedTokenInfoMixin, AbstractGitGuardianFastMCP):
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

    Token info, scopes included, is cached per token for
    ``_TOKEN_INFO_TTL_SECONDS``, so a client that repeats ``tools/list`` does
    not cost one ``/api_tokens/self`` call each time. Concurrent requests for
    one token share a single lookup. A lookup the API throttled or failed
    (429, 5xx, network) is remembered for ``_TOKEN_INFO_FAILURE_TTL_SECONDS``.
    A token the API rejects is not remembered: it is checked again on the next
    request, so it still triggers re-authentication.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # All keyed by a hash of the token; the token itself is never stored.
        self._token_info_cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._token_info_lookups: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._token_info_failures: OrderedDict[str, tuple[float, str]] = OrderedDict()

    @override
    def get_personal_access_token(self) -> str:
        access_token = get_access_token()
        if not access_token:
            raise ValidationError("No access token available - bearer authentication required")
        return access_token.token

    @override
    async def get_token_info(self) -> dict[str, Any]:
        key = hashlib.sha256(self.get_personal_access_token().encode()).hexdigest()
        now = time.monotonic()
        cached = self._token_info_cache.get(key)
        if cached is not None and cached[0] > now:
            return cached[1]
        failure = self._token_info_failures.get(key)
        if failure is not None and failure[0] > now:
            raise TokenInfoUnavailableError(failure[1], retry_in_seconds=failure[0] - now)

        lookup = self._token_info_lookups.get(key)
        if lookup is None:
            lookup = asyncio.ensure_future(self._look_up_token_info(key))
            self._token_info_lookups[key] = lookup
        try:
            # Shielded: a request that is cancelled does not cancel the lookup others wait for.
            return await asyncio.shield(lookup)
        except Exception as exc:
            failure = self._token_info_failures.get(key)
            if transient_failure_reason(exc) is None or failure is None:
                raise
            raise TokenInfoUnavailableError(failure[1], retry_in_seconds=failure[0] - time.monotonic()) from exc

    async def _look_up_token_info(self, key: str) -> dict[str, Any]:
        try:
            token_info = await self._fetch_token_info_from_api()
        except Exception as exc:
            if (reason := transient_failure_reason(exc)) is not None:
                _remember(self._token_info_failures, key, (time.monotonic() + _failure_ttl_seconds(exc), reason))
            raise
        finally:
            self._token_info_lookups.pop(key, None)
        self._token_info_failures.pop(key, None)
        _remember(self._token_info_cache, key, (time.monotonic() + _TOKEN_INFO_TTL_SECONDS, token_info))
        return token_info

    @override
    async def get_scopes(self) -> set[str]:
        return set((await self.get_token_info()).get("scopes", []))


def _failure_ttl_seconds(exc: BaseException) -> float:
    """How long a failed lookup is remembered: the default, or the API's longer Retry-After."""
    retry_after = retry_after_seconds(exc.response) if isinstance(exc, httpx.HTTPStatusError) else None
    return min(max(_TOKEN_INFO_FAILURE_TTL_SECONDS, retry_after or 0), _MAX_TOKEN_INFO_FAILURE_TTL_SECONDS)


def _remember(cache: OrderedDict[str, Any], key: str, entry: Any) -> None:
    """Store an entry, evicting the oldest ones beyond the cache's size limit."""
    cache.pop(key, None)
    while len(cache) >= _TOKEN_INFO_CACHE_MAX_ENTRIES:
        cache.popitem(last=False)
    cache[key] = entry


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
