import contextlib
import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import respx

from gg_api_core import client as client_module
from gg_api_core import oauth
from gg_api_core.client import DownstreamUnauthorizedError, GitGuardianClient
from gg_api_core.host import SAAS_DOMAIN_SUFFIXES

HONEYTOKEN_ID = "00000000-0000-4000-8000-000000000001"


@pytest.fixture
def client():
    """Fixture to create a client instance with OAuth authentication."""
    with patch.dict(os.environ, {"GITGUARDIAN_URL": "https://gitguardian.mycompany.com"}):
        client = GitGuardianClient()
        # Mock the OAuth token to prevent OAuth flow during tests
        client._oauth_token = "test_oauth_token"
        client._token_info = {"member_id": "test_user", "scopes": ["scan"]}
        # Mock the OAuth token ensuring method to prevent OAuth flow
        client._ensure_api_token = AsyncMock()
        return client


@pytest.fixture
def mock_response():
    """Fixture to create a mock response."""
    mock = MagicMock()
    mock.status_code = 200
    mock.json.return_value = {"data": "test_data"}
    return mock


@pytest.fixture
def mock_httpx_client():
    """Fixture to create a mock httpx client."""
    mock_client = AsyncMock()
    mock_client.request = AsyncMock()
    return mock_client


class TestGitGuardianClient:
    """Tests for the GitGuardian API client."""

    @pytest.mark.asyncio
    async def test_request_no_content(self, client, mock_httpx_client):
        """Test API request with no content response."""
        # Create a mock response with 204 status
        mock_response = MagicMock()
        mock_response.next_request = None
        mock_response.status_code = 204
        # Use regular MagicMock for raise_for_status since it's not an async method
        mock_response.raise_for_status = MagicMock()

        # Mock the httpx.AsyncClient context manager
        async_client_instance = AsyncMock()
        async_client_instance.__aenter__.return_value = mock_httpx_client
        mock_httpx_client.request = AsyncMock(return_value=mock_response)

        with patch("httpx.AsyncClient", return_value=async_client_instance):
            result = await client._request_get("/test")

            # Should return empty dict for 204 responses
            assert result == {}

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status_code", [401, 403])
    async def test_request_auth_errors_logged_as_warning_not_error(
        self, client, mock_httpx_client, caplog, status_code
    ):
        """Auth failures (401/403) are expected client conditions and must NOT be
        logged at ERROR level, otherwise they surface as Sentry noise (GIM-MCP-SERVER-3)."""
        import logging

        from gg_api_core.client import DownstreamUnauthorizedError

        mock_request = MagicMock()
        mock_response = MagicMock()
        mock_response.next_request = None
        mock_response.status_code = status_code
        mock_response.reason_phrase = "Unauthorized" if status_code == 401 else "Forbidden"
        mock_response.text = "auth error"
        mock_response.json.return_value = {"detail": "Invalid API key."}
        mock_response.raise_for_status.side_effect = httpx.HTTPStatusError(
            str(status_code), request=mock_request, response=mock_response
        )

        async_client_instance = AsyncMock()
        async_client_instance.__aenter__.return_value = mock_httpx_client
        mock_httpx_client.request = AsyncMock(return_value=mock_response)

        # 401 is translated to DownstreamUnauthorizedError; 403 re-raises the original.
        expected_exc = DownstreamUnauthorizedError if status_code == 401 else httpx.HTTPStatusError
        with patch("httpx.AsyncClient", return_value=async_client_instance):
            with caplog.at_level(logging.WARNING, logger="gg_api_core.client"):
                with pytest.raises(expected_exc):
                    await client._request_get("/test")

        errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
        assert not errors, f"auth {status_code} should not be logged at ERROR level: {errors}"
        assert any(r.levelno == logging.WARNING and str(status_code) in r.getMessage() for r in caplog.records), (
            "expected a WARNING log mentioning the auth status code"
        )

    def _mock_400(self, mock_httpx_client):
        """Wire the mocked httpx client to raise a 400 on the next request."""
        mock_request = MagicMock()
        mock_response = MagicMock()
        mock_response.next_request = None
        mock_response.status_code = 400
        mock_response.reason_phrase = "Bad Request"
        mock_response.text = "client error"
        mock_response.json.return_value = {"detail": "rejected"}
        mock_response.raise_for_status.side_effect = httpx.HTTPStatusError(
            "400", request=mock_request, response=mock_response
        )
        async_client_instance = AsyncMock()
        async_client_instance.__aenter__.return_value = mock_httpx_client
        mock_httpx_client.request = AsyncMock(return_value=mock_response)
        return async_client_instance

    async def test_an_api_refusal_is_logged_once_without_a_traceback(self, client, mock_httpx_client, caplog):
        """
        GIVEN the API refusing a request with a 400
        WHEN the client raises it
        THEN it logs one warning naming the status, with no traceback: tool_call_failed owns the
        failure's record, at the tool boundary
        """
        import logging

        async_client_instance = self._mock_400(mock_httpx_client)
        with patch("httpx.AsyncClient", return_value=async_client_instance):
            with caplog.at_level(logging.DEBUG, logger="gg_api_core.client"):
                with pytest.raises(httpx.HTTPStatusError):
                    await client._request("GET", "/test")

        records = [r for r in caplog.records if r.levelno >= logging.WARNING]
        assert [r.levelno for r in records] == [logging.WARNING]
        assert "400" in records[0].getMessage()
        assert not records[0].exc_info

    @pytest.mark.parametrize(
        ("status_code", "body"),
        [
            (200, b'[{"policy_breaks":[{"matches":[{"type":"password","match":"CANARY-5ecret"}]}]}]'),
            (200, b"not json CANARY-5ecret"),
            (400, b'{"detail":"rejected CANARY-5ecret"}'),
        ],
        ids=["scan-response", "non-json", "http-error"],
    )
    async def test_response_bodies_are_never_logged(self, client, mock_httpx_client, caplog, status_code, body):
        """
        GIVEN an API response whose body holds a detected secret
        WHEN the client handles it with DEBUG logging on
        THEN no log record contains the body, and the status is still logged
        """
        import logging

        mock_response = MagicMock()
        mock_response.next_request = None
        mock_response.status_code = status_code
        mock_response.reason_phrase = "Bad Request"
        mock_response.content = body
        mock_response.text = body.decode()
        mock_response.json.side_effect = lambda: json.loads(body)
        if status_code >= 400:
            mock_response.raise_for_status.side_effect = httpx.HTTPStatusError(
                str(status_code), request=MagicMock(), response=mock_response
            )
        async_client_instance = AsyncMock()
        async_client_instance.__aenter__.return_value = mock_httpx_client
        mock_httpx_client.request = AsyncMock(return_value=mock_response)

        with patch("httpx.AsyncClient", return_value=async_client_instance):
            with caplog.at_level(logging.DEBUG, logger="gg_api_core.client"):
                with contextlib.suppress(httpx.HTTPStatusError, json.JSONDecodeError):
                    await client._request("POST", "/multiscan")

        messages = [r.getMessage() for r in caplog.records]
        assert not [m for m in messages if "CANARY-5ecret" in m]
        assert any(str(status_code) in m for m in messages)

    @pytest.mark.asyncio
    async def test_create_honeytoken(self, client):
        """Test create_honeytoken method."""
        expected_response = {
            "id": "test_id",
            "name": "Test Token",
            "token": "AKIAXXXXXXXXXXXXXXXX",
            "type": "AWS",
            "status": "ACTIVE",
            "created_at": "2023-01-01T00:00:00Z",
        }

        with patch.object(client, "_request", AsyncMock(return_value=expected_response)) as mock_request:
            result = await client.create_honeytoken(
                name="Test Token", description="Test description", custom_tags=[{"key": "test", "value": "value"}]
            )

            # Assert _request was called with correct parameters
            mock_request.assert_called_once_with(
                "POST",
                "/honeytokens",
                json={
                    "name": "Test Token",
                    "description": "Test description",
                    "type": "AWS",
                    "custom_tags": [{"key": "test", "value": "value"}],
                },
                privacy_mode=False,
            )

            # Assert response
            assert result == expected_response
            assert result["id"] == "test_id"
            assert result["name"] == "Test Token"
            assert result["token"] == "AKIAXXXXXXXXXXXXXXXX"

    @pytest.mark.asyncio
    async def test_get_honeytoken_rejects_non_uuid_id(self, client):
        """A path-shaped ID must not escape /honeytokens/{id} on an unmasked request."""
        with patch.object(client, "_request", AsyncMock()) as mock_request:
            with pytest.raises(ValueError):
                await client.get_honeytoken("../api_tokens/self")
            mock_request.assert_not_called()

    @pytest.mark.asyncio
    async def test_get_honeytoken(self, client):
        """Test get_honeytoken method."""
        expected_response = {
            "id": "test_id",
            "name": "Test Token",
            "token": "AKIAXXXXXXXXXXXXXXXX" if True else None,
            "type": "AWS",
            "status": "ACTIVE",
            "created_at": "2023-01-01T00:00:00Z",
        }

        with patch.object(client, "_request", AsyncMock(return_value=expected_response)) as mock_request:
            result = await client.get_honeytoken(HONEYTOKEN_ID, show_token=True)

            # Assert _request was called with correct parameters
            mock_request.assert_called_once_with(
                "GET", f"/honeytokens/{HONEYTOKEN_ID}?show_token=true", privacy_mode=False
            )

            # Assert response
            assert result == expected_response
            assert result["id"] == "test_id"
            assert result["token"] == "AKIAXXXXXXXXXXXXXXXX"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("call_kind", "extra_kwargs", "expected_custom", "expected_privacy"),
        [
            pytest.param("get", {}, None, "true", id="get-default-headers"),
            pytest.param("get", {"headers": None}, None, "true", id="get-none-headers"),
            pytest.param("get", {"headers": {"X-Custom": "keep-me"}}, "keep-me", "true", id="get-custom-headers"),
            pytest.param("post", {"privacy_mode": False, "json": {"name": "decoy"}}, None, "false", id="post-write"),
            pytest.param("list", {}, None, "true", id="list-endpoint"),
        ],
    )
    async def test_401_refresh_rebuilds_authorization_header_on_retry(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        call_kind: str,
        extra_kwargs: dict[str, Any],
        expected_custom: str | None,
        expected_privacy: str,
    ):
        """
        GIVEN a single-tenant client with token refresh enabled and a revoked stored token
        WHEN an API call gets 401 Invalid API key and refresh issues a new token
        THEN the retry sends the refreshed Authorization header, keeps caller/privacy headers,
        and leaves the newly saved token intact on disk
        """
        dashboard_url = "https://dashboard.gitguardian.com"
        storage_cls = oauth.FileTokenStorage
        token_file = tmp_path / "mcp_oauth_tokens.json"
        monkeypatch.setattr(oauth, "FileTokenStorage", lambda: storage_cls(token_file=token_file))

        old_token = "old_revoked_token"
        new_token = "fresh_valid_token"
        oauth.FileTokenStorage().save_token(dashboard_url, {"access_token": old_token})

        async def fake_acquire(*, dashboard_url: str | None = None, public_api_url: str | None = None) -> str:
            assert dashboard_url is not None
            oauth.FileTokenStorage().save_token(dashboard_url, {"access_token": new_token})
            return new_token

        monkeypatch.setattr(client_module, "acquire_single_tenant_token", fake_acquire)

        gg_client = GitGuardianClient(
            gitguardian_url=dashboard_url,
            personal_access_token=old_token,
            allow_token_refresh=True,
        )

        seen_headers: list[httpx.Headers] = []

        def handle(request: httpx.Request) -> httpx.Response:
            seen_headers.append(request.headers)
            if request.headers["Authorization"] != f"Token {new_token}":
                return httpx.Response(401, json={"detail": "Invalid API key."})
            if call_kind == "list":
                return httpx.Response(200, json=[{"id": 1}])
            return httpx.Response(200, json={"ok": True})

        with respx.mock(base_url="https://api.gitguardian.com/v1") as router:
            method = "POST" if call_kind == "post" else "GET"
            router.request(method, "/test").mock(side_effect=handle)

            if call_kind == "get":
                result: Any = await gg_client._request_get("/test", **extra_kwargs)
                assert result == {"ok": True}
            elif call_kind == "post":
                result = await gg_client._request_post("/test", **extra_kwargs)
                assert result == {"ok": True}
            else:
                result = await gg_client._request_list("/test", **extra_kwargs)
                assert result == {"data": [{"id": 1}], "cursor": None, "has_more": False}

        assert [h["Authorization"] for h in seen_headers] == [f"Token {old_token}", f"Token {new_token}"]
        assert [h["X-Privacy-Mode"] for h in seen_headers] == [expected_privacy, expected_privacy]
        if expected_custom is not None:
            assert [h.get("X-Custom") for h in seen_headers] == [expected_custom, expected_custom]
        assert gg_client._oauth_token == new_token
        assert oauth.FileTokenStorage().get_token(dashboard_url) == new_token

    @pytest.mark.asyncio
    async def test_401_refresh_stops_after_one_retry_when_refreshed_token_is_also_rejected(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ):
        """
        GIVEN a single-tenant client whose refreshed token is also rejected with 401
        WHEN an API call fails twice with Invalid API key
        THEN the retry sends the refreshed token once, clears it, and raises DownstreamUnauthorizedError
        """
        dashboard_url = "https://dashboard.gitguardian.com"
        storage_cls = oauth.FileTokenStorage
        token_file = tmp_path / "mcp_oauth_tokens.json"
        monkeypatch.setattr(oauth, "FileTokenStorage", lambda: storage_cls(token_file=token_file))

        old_token = "old_revoked_token"
        new_token = "still_invalid_token"
        oauth.FileTokenStorage().save_token(dashboard_url, {"access_token": old_token})

        acquire_calls = 0

        async def fake_acquire(*, dashboard_url: str | None = None, public_api_url: str | None = None) -> str:
            nonlocal acquire_calls
            acquire_calls += 1
            assert dashboard_url is not None
            oauth.FileTokenStorage().save_token(dashboard_url, {"access_token": new_token})
            return new_token

        monkeypatch.setattr(client_module, "acquire_single_tenant_token", fake_acquire)

        gg_client = GitGuardianClient(
            gitguardian_url=dashboard_url,
            personal_access_token=old_token,
            allow_token_refresh=True,
        )

        seen_authorization: list[str] = []

        def always_unauthorized(request: httpx.Request) -> httpx.Response:
            seen_authorization.append(request.headers["Authorization"])
            return httpx.Response(401, json={"detail": "Invalid API key."})

        with respx.mock(base_url="https://api.gitguardian.com/v1") as router:
            router.get("/test").mock(side_effect=always_unauthorized)
            with pytest.raises(DownstreamUnauthorizedError):
                await gg_client._request_get("/test")

        assert acquire_calls == 1
        assert seen_authorization == [f"Token {old_token}", f"Token {new_token}"]
        assert gg_client._oauth_token is None
        assert oauth.FileTokenStorage().get_token(dashboard_url) is None


class TestGitGuardianClientURLs:
    """Tests for GitGuardianClient URL computation."""

    @pytest.mark.parametrize(
        "url,expected",
        [
            (
                "https://dashboard.gitguardian.com/",
                {
                    "dashboard_url": "https://dashboard.gitguardian.com",
                    "public_api_url": "https://api.gitguardian.com/v1",
                    "private_api_url": "https://dashboard.gitguardian.com/api/v1",
                },
            ),
            (
                "https://self-hosted.acme.com/",
                {
                    "dashboard_url": "https://self-hosted.acme.com",
                    "public_api_url": "https://self-hosted.acme.com/exposed/v1",
                    "private_api_url": "https://self-hosted.acme.com/api/v1",
                },
            ),
            (
                "https://api.eu1.gitguardian.com/",
                {
                    "dashboard_url": "https://dashboard.eu1.gitguardian.com",
                    "public_api_url": "https://api.eu1.gitguardian.com/v1",
                    "private_api_url": "https://dashboard.eu1.gitguardian.com/api/v1",
                },
            ),
            (
                "https://dashboard.preview.example.test/",
                {
                    "dashboard_url": "https://dashboard.preview.example.test",
                    "public_api_url": "https://api.preview.example.test/v1",
                    "private_api_url": "https://dashboard.preview.example.test/api/v1",
                },
            ),
            (
                "http://localhost:3000",
                {
                    "dashboard_url": "http://localhost:3000",
                    "public_api_url": "http://localhost:3000/exposed/v1",
                    "private_api_url": "http://localhost:3000/api/v1",
                },
            ),
            (
                "http://127.0.0.1:3000",
                {
                    "dashboard_url": "http://127.0.0.1:3000",
                    "public_api_url": "http://127.0.0.1:3000/exposed/v1",
                    "private_api_url": "http://127.0.0.1:3000/api/v1",
                },
            ),
        ],
    )
    def test_computed_urls(self, url, expected):
        """Test client initialization with URLs containing paths."""
        with (
            patch("gg_api_core.host.SAAS_DOMAIN_SUFFIXES", SAAS_DOMAIN_SUFFIXES + [".example.test"]),
            patch.dict(os.environ, {"GITGUARDIAN_URL": url}),
        ):
            client = GitGuardianClient()

            assert client.public_api_url == expected["public_api_url"]
            assert client.dashboard_url == expected["dashboard_url"]
            assert client.private_api_url == expected["private_api_url"]


class TestCursorPagination:
    """Tests for cursor pagination functionality."""

    @pytest.mark.asyncio
    async def test_list_honeytokens_returns_list_response(self, client):
        """
        GIVEN the list_honeytokens method
        WHEN called without get_all
        THEN it should return a ListResponse structure
        """
        mock_response = MagicMock()
        mock_response.next_request = None
        mock_response.status_code = 200
        mock_response.json.return_value = [
            {"id": 1, "name": "token1"},
            {"id": 2, "name": "token2"},
        ]
        mock_response.headers = {"link": '<https://api.gitguardian.com/v1/honeytokens?cursor=xyz789>; rel="next"'}
        mock_response.raise_for_status = MagicMock()

        mock_httpx_client = AsyncMock()
        mock_httpx_client.request = AsyncMock(return_value=mock_response)

        async_client_instance = AsyncMock()
        async_client_instance.__aenter__.return_value = mock_httpx_client

        with patch("httpx.AsyncClient", return_value=async_client_instance) as httpx_async_client:
            result = await client.list_honeytokens(get_all=False)

            # Honeytokens must come back unmasked so they can be planted, without following redirects
            assert mock_httpx_client.request.call_args.kwargs["headers"]["X-Privacy-Mode"] == "false"
            assert httpx_async_client.call_args.kwargs["follow_redirects"] is False
            assert "data" in result
            assert "cursor" in result
            assert "has_more" in result
            assert len(result["data"]) == 2
            assert result["cursor"] == "xyz789"

    @pytest.mark.asyncio
    async def test_paginate_all_uses_request_list(self, client):
        """
        GIVEN the paginate_all method
        WHEN it follows pagination cursors
        THEN it should accumulate all items from all pages
        """
        # Mock three pages of results
        page1_response = MagicMock()
        page1_response.next_request = None
        page1_response.status_code = 200
        page1_response.json.return_value = [{"id": 1}, {"id": 2}]
        page1_response.headers = {"link": '<https://api.gitguardian.com/v1/test?cursor=page2>; rel="next"'}
        page1_response.raise_for_status = MagicMock()

        page2_response = MagicMock()

        page2_response.next_request = None
        page2_response.status_code = 200
        page2_response.json.return_value = [{"id": 3}, {"id": 4}]
        page2_response.headers = {"link": '<https://api.gitguardian.com/v1/test?cursor=page3>; rel="next"'}
        page2_response.raise_for_status = MagicMock()

        page3_response = MagicMock()

        page3_response.next_request = None
        page3_response.status_code = 200
        page3_response.json.return_value = [{"id": 5}]
        page3_response.headers = {}  # Last page
        page3_response.raise_for_status = MagicMock()

        mock_httpx_client = AsyncMock()
        mock_httpx_client.request = AsyncMock(side_effect=[page1_response, page2_response, page3_response])

        async_client_instance = AsyncMock()
        async_client_instance.__aenter__.return_value = mock_httpx_client

        with patch("httpx.AsyncClient", return_value=async_client_instance):
            result = await client.paginate_all("/test")

            # Should have collected all items from all pages
            assert len(result["data"]) == 5
            assert result["data"] == [{"id": 1}, {"id": 2}, {"id": 3}, {"id": 4}, {"id": 5}]
            assert result["has_more"] is False
