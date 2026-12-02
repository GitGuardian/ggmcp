"""Tests for get_client() to ensure proper tenant isolation and token acquisition."""

import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastmcp.exceptions import ValidationError

from gg_api_core.utils import get_client


class TestGetClientMultiTenantMode:
    """HTTP modes always use per-request tokens."""

    async def test_multi_tenant_requires_mcp_port(self):
        """
        GIVEN MCP_AUTH_MODE=header but MCP_PORT is not set
        WHEN get_client is called
        THEN it rejects the invalid HTTP configuration
        """
        with patch.dict(os.environ, {"MCP_AUTH_MODE": "header"}, clear=True):
            with pytest.raises(ValueError) as exc_info:
                await get_client()

        assert "MCP_PORT" in str(exc_info.value)
        assert "MCP_AUTH_MODE" in str(exc_info.value)

    @patch("gg_api_core.utils.get_http_headers")
    @patch("gg_api_core.utils.GitGuardianClient")
    async def test_multi_tenant_defers_user_agent_to_outgoing_requests(self, mock_client_class, mock_get_headers):
        """
        GIVEN MCP_AUTH_MODE=header and MCP_PORT is set
        AND request has both Authorization and User-Agent headers
        WHEN get_client is called
        THEN the API client receives no fixed User-Agent, so it reads live context
        """
        mock_get_headers.return_value = {
            "authorization": "Bearer request-token",
            "user-agent": "GitGuardian-In-App-Agent",
        }
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        with patch.dict(os.environ, {"MCP_AUTH_MODE": "header", "MCP_PORT": "8080"}, clear=True):
            result = await get_client()

        mock_client_class.assert_called_once_with(
            personal_access_token="request-token",
            user_agent=None,
        )
        assert result == mock_client

    @patch("gg_api_core.utils.get_http_headers")
    async def test_multi_tenant_raises_on_missing_auth_header(self, mock_get_headers):
        """
        GIVEN multi-tenant mode is enabled
        AND Authorization header is missing
        WHEN get_client is called
        THEN it raises ValidationError
        """
        mock_get_headers.return_value = {"content-type": "application/json"}

        with patch.dict(os.environ, {"MCP_AUTH_MODE": "header", "MCP_PORT": "8080"}, clear=True):
            with pytest.raises(ValidationError) as exc_info:
                await get_client()

        assert "Missing Authorization header" in str(exc_info.value)


class TestGetClientSingleTenantMode:
    """Tests for get_client() in single-tenant mode (the default)."""

    @patch("gg_api_core.client._run_oauth_flow", new_callable=AsyncMock)
    @patch("gg_api_core.client._get_stored_oauth_token")
    @patch("gg_api_core.utils.GitGuardianClient")
    async def test_single_tenant_triggers_oauth_when_enabled(self, mock_client_class, mock_get_stored, mock_oauth):
        """
        GIVEN local-oauth mode without an env PAT or stored token
        WHEN get_client is called
        THEN it triggers the OAuth flow and enables token refresh
        """
        mock_get_stored.return_value = None
        # Mock needs to be an async function since _run_oauth_flow is now async
        mock_oauth.return_value = "oauth-token"
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client

        # Reset singleton
        import gg_api_core.utils

        gg_api_core.utils._client_singleton = None

        with patch.dict(os.environ, {"MCP_AUTH_MODE": "local-oauth"}, clear=True):
            result = await get_client()

        mock_oauth.assert_called_once()
        mock_client_class.assert_called_once()
        call_kwargs = mock_client_class.call_args.kwargs
        assert call_kwargs["personal_access_token"] == "oauth-token"
        assert call_kwargs["allow_token_refresh"] is True  # Token refresh enabled for single-tenant
        assert result == mock_client

    @patch("gg_api_core.client._get_stored_oauth_token")
    async def test_single_tenant_raises_when_no_token_source(self, mock_get_stored):
        """
        GIVEN env-pat mode without an env PAT
        WHEN get_client is called
        THEN validation refuses to fall back to another identity
        """
        mock_get_stored.return_value = None

        # Reset singleton
        import gg_api_core.utils

        gg_api_core.utils._client_singleton = None

        with patch.dict(os.environ, {"MCP_AUTH_MODE": "env-pat"}, clear=True):
            with pytest.raises(ValueError) as exc_info:
                await get_client()

        assert "GITGUARDIAN_PERSONAL_ACCESS_TOKEN" in str(exc_info.value)
        assert "MCP_AUTH_MODE" in str(exc_info.value)
        mock_get_stored.assert_not_called()


class TestAccountIsolation:
    """Tests specifically verifying account isolation guarantees."""

    @patch("gg_api_core.utils.get_http_headers")
    @patch("gg_api_core.utils.GitGuardianClient")
    async def test_multi_tenant_never_uses_singleton(self, mock_client_class, mock_get_headers):
        """
        GIVEN multi-tenant mode is enabled
        WHEN get_client is called multiple times
        THEN it NEVER uses the singleton (account isolation)
        """
        # Reset singleton to ensure clean state
        import gg_api_core.utils

        gg_api_core.utils._client_singleton = None

        mock_get_headers.return_value = {"authorization": "Bearer token"}
        mock_client_class.return_value = MagicMock()

        with patch.dict(os.environ, {"MCP_AUTH_MODE": "header", "MCP_PORT": "8080"}, clear=True):
            await get_client()
            await get_client()
            await get_client()

        # Should create a new client for each call
        assert mock_client_class.call_count == 3
        # Singleton should remain None
        assert gg_api_core.utils._client_singleton is None

    @pytest.mark.parametrize("mode", ["oauth-proxy", "header"])
    async def test_http_ignores_a_cached_local_identity_and_never_acquires_a_local_token(self, mode):
        import gg_api_core.utils as utils

        env = {"MCP_AUTH_MODE": mode, "MCP_PORT": "8000"}
        with patch.dict(os.environ, env, clear=True):
            with (
                patch.object(utils, "_client_singleton", object()),
                patch.object(utils, "acquire_single_tenant_token", new_callable=AsyncMock) as acquire,
                patch.object(utils, "get_http_headers", return_value={"authorization": "Bearer caller-pat"}),
            ):
                client = await get_client()
        assert client._oauth_token == "caller-pat"
        acquire.assert_not_called()

    @pytest.mark.parametrize("mode", ["oauth-proxy", "header"])
    async def test_http_with_no_request_token_refuses_a_local_token_fallback(self, mode):
        import gg_api_core.utils as utils

        env = {"MCP_AUTH_MODE": mode, "MCP_PORT": "8000"}
        with patch.dict(os.environ, env, clear=True):
            with (
                patch.object(utils, "_client_singleton", object()),
                patch.object(utils, "acquire_single_tenant_token", new_callable=AsyncMock) as acquire,
                patch.object(utils, "get_http_headers", return_value={}),
            ):
                with pytest.raises(ValidationError, match="No HTTP headers"):
                    await get_client()
        acquire.assert_not_called()

    @pytest.mark.parametrize("mode", ["oauth-proxy", "header"])
    async def test_explicit_token_does_not_bypass_invalid_http_configuration(self, mode):
        env = {"MCP_AUTH_MODE": mode, "MCP_PORT": "8000", "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "server-pat"}
        with patch.dict(os.environ, env, clear=True):
            with pytest.raises(ValueError, match="server-side"):
                await get_client(personal_access_token="caller-pat")
