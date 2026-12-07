"""Behavior of the local (stdio) server: PAT-from-env auth, startup scope
caching, 401 self-healing, and local git introspection.

The server is exercised through an in-memory FastMCP client, which runs the
same lifespan, middleware and tools as a stdio session; the raw stdio framing
itself is covered by test_stdio_transport.py. As in the remote suite, only
the outbound GitGuardian API is faked with respx.
"""

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Iterator

import httpx
import pytest
from fastmcp import Client
from mcp.shared.exceptions import MCPError

from gg_api_core import caller as caller_module
from gg_api_core import client as client_module
from gg_api_core import oauth, utils
from gg_api_core.caller import CallerCache
from gg_api_core.mcp_server import get_mcp_server
from gg_mcp_server.server import build_http_app, build_server
from tests.e2e.conftest import _run_lifespan
from tests.e2e.harness import (
    EXPECTED_FULL_TOOL_CATALOG,
    EXPECTED_SCAN_ONLY_TOOL_CATALOG,
    MCP_BASE_URL,
    assert_authenticated_request,
    rpc,
    rpc_result,
    token_info,
)

# Token the local server reads from GITGUARDIAN_PERSONAL_ACCESS_TOKEN.
STDIO_PAT = "stdio-env-pat"

INCIDENT = {"id": 77, "status": "TRIGGERED"}


@pytest.fixture
def stdio_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Environment of a local stdio run authenticated by the PAT env var.

    FileTokenStorage is redirected explicitly because its macOS path does not
    honor XDG_CONFIG_HOME. A 401 self-healing test must never touch the
    developer's real token file.
    """
    storage_class = oauth.FileTokenStorage
    token_file = tmp_path / "tokens" / "mcp_oauth_tokens.json"

    def isolated_token_storage() -> Any:
        return storage_class(token_file=token_file)

    monkeypatch.setattr(oauth, "FileTokenStorage", isolated_token_storage)
    monkeypatch.delenv("MCP_PORT", raising=False)
    monkeypatch.delenv("MULTI_TENANCY_ENABLED", raising=False)
    monkeypatch.delenv("MCP_OAUTH_PROXY_ENABLED", raising=False)
    monkeypatch.delenv("GITGUARDIAN_API_URL", raising=False)
    monkeypatch.setenv("GITGUARDIAN_URL", "https://dashboard.gitguardian.com")
    monkeypatch.setenv("GITGUARDIAN_PERSONAL_ACCESS_TOKEN", STDIO_PAT)
    monkeypatch.setenv("ENABLE_LOCAL_OAUTH", "false")


@pytest.fixture(autouse=True)
def reset_client_singleton() -> Iterator[None]:
    """Single-tenant mode caches one client per process; isolate each test."""
    utils._client_singleton = None
    yield
    utils._client_singleton = None


class TestPatEnvAuthentication:
    """Authentication-source and identity behavior for local stdio sessions."""

    async def test_default_oauth_mode_still_uses_the_env_token_without_a_browser_flow(
        self,
        stdio_env: None,
        monkeypatch: pytest.MonkeyPatch,
        gg_api: Any,
        mock_token_scopes: Any,
    ) -> None:
        """
        GIVEN the default local setup (ENABLE_LOCAL_OAUTH unset) with a PAT env var
        WHEN a tool is called
        THEN the server runs in LOCAL_OAUTH_FLOW mode but the client picks the
             env token, so no interactive flow is ever needed
        """

        async def unexpected_oauth_flow(*_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("interactive OAuth must not start while an env PAT exists")

        monkeypatch.delenv("ENABLE_LOCAL_OAUTH")
        monkeypatch.setattr(client_module, "_run_oauth_flow", unexpected_oauth_flow)
        route = gg_api.get("/incidents/secrets/77").respond(200, json=INCIDENT)

        server = build_server()
        assert server.authentication_mode.value == "LOCAL_OAUTH_FLOW"
        async with Client(server) as client:
            result = await client.call_tool("get_internal_incident", {"incident_id": 77})

        assert result.structured_content == {"incident": INCIDENT}
        assert route.calls.last.request.headers["Authorization"] == f"Token {STDIO_PAT}"

    async def test_stored_oauth_token_is_used_without_starting_a_browser_flow(
        self,
        stdio_env: None,
        monkeypatch: pytest.MonkeyPatch,
        gg_api: Any,
        mock_token_scopes: Any,
    ) -> None:
        """
        GIVEN no PAT environment variable but a stored OAuth token
        WHEN a local OAuth-mode stdio session starts
        THEN it reuses the stored token without opening an interactive flow
        """
        stored_pat = "stdio-stored-oauth-pat"
        monkeypatch.delenv("GITGUARDIAN_PERSONAL_ACCESS_TOKEN")
        monkeypatch.delenv("ENABLE_LOCAL_OAUTH")
        oauth.FileTokenStorage().save_token(
            "https://dashboard.gitguardian.com",
            {"access_token": stored_pat},
        )

        async def unexpected_oauth_flow(*_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("interactive OAuth must not start when a stored token exists")

        monkeypatch.setattr(client_module, "_run_oauth_flow", unexpected_oauth_flow)
        scope_route = mock_token_scopes()
        incident_route = gg_api.get("/incidents/secrets/77").respond(200, json=INCIDENT)

        server = build_server()
        assert server.authentication_mode.value == "LOCAL_OAUTH_FLOW"
        async with Client(server) as client:
            result = await client.call_tool("get_internal_incident", {"incident_id": 77})

        assert result.structured_content == {"incident": INCIDENT}
        assert_authenticated_request(scope_route, stored_pat)
        assert_authenticated_request(incident_route, stored_pat)


class TestStartupScopeCache:
    """Startup scope discovery, caching, catalog pruning, and recovery."""

    async def test_scopes_are_fetched_once_at_startup_and_reused(
        self,
        stdio_env: None,
        gg_api: Any,
        mock_token_scopes: Any,
    ) -> None:
        """
        GIVEN a stdio server (single token for its whole lifetime)
        WHEN the session starts and tools/list is requested twice
        THEN the scopes are fetched from the API exactly once, at startup
        """
        scope_route = mock_token_scopes()

        async with Client(build_server()) as client:
            await client.list_tools()
            calls_after_first_list = scope_route.call_count
            await client.list_tools()
            await client.list_tools()

        assert scope_route.call_count == calls_after_first_list == 1
        assert_authenticated_request(scope_route, STDIO_PAT)
        assert "transport=stdio" in scope_route.calls.last.request.headers["User-Agent"]

    async def test_startup_composes_with_a_supplied_lifespan(self, stdio_env, mock_token_scopes):
        token_route = mock_token_scopes()
        events = []

        @asynccontextmanager
        async def original_lifespan(server):
            assert token_route.call_count == 0
            events.append("open")
            try:
                yield {"ready": True}
            finally:
                events.append("close")

        async with Client(get_mcp_server("stdio", lifespan=original_lifespan)):
            assert token_route.call_count == 1
            assert events == ["open"]

        assert events == ["open", "close"]

    async def test_a_scope_hidden_tool_is_refused_before_reaching_the_api(
        self,
        stdio_env: None,
        gg_api: Any,
        mock_token_scopes: Any,
    ) -> None:
        """
        GIVEN a stdio server whose token only has the scan scope
        WHEN the client calls an incident write tool that tools/list hides
        THEN the call fails naming the missing scope, and the API is never asked to act
        """
        mock_token_scopes(["scan"])
        write_route = gg_api.post("/incidents/secrets/77/reopen").respond(200, json=INCIDENT)

        async with Client(build_server()) as client:
            result = await client.call_tool(
                "reopen_internal_incident",
                {"incident_id": 77},
                raise_on_error=False,
            )

        assert result.is_error
        assert "incidents:write" in result.content[0].text
        assert not write_route.called


class TestSingleTenantSelfHealing:
    """Retry boundaries for authentication failures in single-tenant stdio."""

    async def test_an_invalid_token_response_is_retried_once_and_succeeds(
        self,
        stdio_env: None,
        gg_api: Any,
        mock_token_scopes: Any,
    ) -> None:
        """
        GIVEN the API rejecting the token once with GitGuardian's invalid-key 401
        WHEN a tool is called
        THEN the stdio client retries once and the tool call succeeds
        """
        seen_authorization: list[str] = []

        def invalid_then_success(request: httpx.Request) -> httpx.Response:
            seen_authorization.append(request.headers["Authorization"])
            if len(seen_authorization) == 1:
                return httpx.Response(401, json={"detail": "Invalid API key."})
            return httpx.Response(200, json=INCIDENT)

        route = gg_api.get("/incidents/secrets/77").mock(side_effect=invalid_then_success)

        async with Client(build_server()) as client:
            result = await client.call_tool("get_internal_incident", {"incident_id": 77})

        assert route.call_count == 2
        assert seen_authorization == [f"Token {STDIO_PAT}", f"Token {STDIO_PAT}"]
        assert result.structured_content == {"incident": INCIDENT}

    async def test_a_rejected_stored_token_is_replaced_before_the_client_connects(
        self,
        stdio_env: None,
        gg_api: Any,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        GIVEN a stored sign-in token the API rejects, and a new sign-in that yields another token
        WHEN a stdio client connects and lists tools
        THEN the startup signs in again and looks the new token up once, and the client connects with every tool
        """
        monkeypatch.delenv("GITGUARDIAN_PERSONAL_ACCESS_TOKEN")
        monkeypatch.setenv("ENABLE_LOCAL_OAUTH", "true")
        sign_ins = iter(["stored-token", "new-token"])

        async def sign_in(*_args: Any, **_kwargs: Any) -> str:
            return next(sign_ins)

        monkeypatch.setattr(utils, "acquire_single_tenant_token", sign_in)
        monkeypatch.setattr(client_module, "acquire_single_tenant_token", sign_in)
        seen_authorization: list[str] = []

        def accept_only_the_new_token(request: httpx.Request) -> httpx.Response:
            seen_authorization.append(request.headers["Authorization"])
            if request.headers["Authorization"] != "Token new-token":
                return httpx.Response(401, json={"detail": "Invalid API key."})
            return httpx.Response(200, json=token_info())

        gg_api.get("/api_tokens/self").mock(side_effect=accept_only_the_new_token)

        async with Client(build_server()) as client:
            tools = await client.list_tools()

        assert seen_authorization == ["Token stored-token", "Token new-token"]
        assert {tool.name for tool in tools} == EXPECTED_FULL_TOOL_CATALOG

    async def test_a_token_replaced_during_a_tool_call_is_the_caller_of_the_next_message(
        self,
        stdio_env: None,
        gg_api: Any,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        GIVEN a stdio session signed in with a token that can only read incidents
        WHEN the API rejects it during a tool call, and the client signs in again with a token that has every scope
        THEN that call completes with the new token and the caller it was admitted with, and the next
             messages are resolved for the new token: every tool is listed and get_my_identity shows its scopes
        """
        monkeypatch.delenv("GITGUARDIAN_PERSONAL_ACCESS_TOKEN")
        monkeypatch.setenv("ENABLE_LOCAL_OAUTH", "true")
        sign_ins = iter(["old-token", "new-token"])

        async def sign_in(*_args: Any, **_kwargs: Any) -> str:
            return next(sign_ins)

        monkeypatch.setattr(utils, "acquire_single_tenant_token", sign_in)
        monkeypatch.setattr(client_module, "acquire_single_tenant_token", sign_in)
        scopes_by_token = {"Token old-token": ["incidents:read"], "Token new-token": None}
        token_route = gg_api.get("/api_tokens/self").mock(
            side_effect=lambda request: httpx.Response(
                200, json=token_info(scopes_by_token[request.headers["Authorization"]], member_id=None)
            )
        )

        def reject_the_old_token(request: httpx.Request) -> httpx.Response:
            if request.headers["Authorization"] == "Token old-token":
                return httpx.Response(401, json={"detail": "Invalid API key."})
            return httpx.Response(200, json=INCIDENT)

        incident_route = gg_api.get("/incidents/secrets/77").mock(side_effect=reject_the_old_token)

        async with Client(build_server()) as client:
            old_tools = {tool.name for tool in await client.list_tools()}
            result = await client.call_tool("get_internal_incident", {"incident_id": 77})
            lookups_during_the_call = token_route.call_count
            new_tools = {tool.name for tool in await client.list_tools()}
            identity = await client.call_tool("get_my_identity", {})

        assert old_tools < new_tools == EXPECTED_FULL_TOOL_CATALOG
        assert result.structured_content == {"incident": INCIDENT}
        assert [call.request.headers["Authorization"] for call in incident_route.calls] == [
            "Token old-token",
            "Token new-token",
        ]
        assert lookups_during_the_call == 1
        assert [call.request.headers["Authorization"] for call in token_route.calls] == [
            "Token old-token",
            "Token new-token",
        ]
        assert identity.structured_content["token"]["scopes"] == token_info()["scopes"]

    async def test_a_replacement_token_never_falls_back_to_the_rejected_tokens_caller(
        self,
        stdio_env: None,
        gg_api: Any,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        GIVEN a stdio session whose token can only read incidents, cached and then expired
        WHEN the API rejects that token on its next lookup, and the new sign-in's token cannot be looked up yet
        THEN the message fails with the new token's failure instead of serving the old token's tools,
             and once the new token's backoff ends, every tool is listed
        """
        monkeypatch.delenv("GITGUARDIAN_PERSONAL_ACCESS_TOKEN")
        monkeypatch.setenv("ENABLE_LOCAL_OAUTH", "true")
        sign_ins = iter(["old-token", "new-token"])

        async def sign_in(*_args: Any, **_kwargs: Any) -> str:
            return next(sign_ins)

        monkeypatch.setattr(utils, "acquire_single_tenant_token", sign_in)
        monkeypatch.setattr(client_module, "acquire_single_tenant_token", sign_in)
        clock = [1000.0]
        answers = {
            "Token old-token": [httpx.Response(200, json=token_info(["incidents:read"]))],
            "Token new-token": [httpx.ConnectError("unreachable")],
        }

        def answer(request: httpx.Request) -> httpx.Response:
            queue = answers[request.headers["Authorization"]]
            result = queue.pop(0) if len(queue) > 1 else queue[0]
            if isinstance(result, Exception):
                raise result
            return result

        token_route = gg_api.get("/api_tokens/self").mock(side_effect=answer)
        server = build_server()
        server._caller_cache = CallerCache(clock=lambda: clock[0])

        async with Client(server) as client:
            old_tools = {tool.name for tool in await client.list_tools()}
            answers["Token old-token"] = [httpx.Response(401, json={"detail": "Invalid API key."})]
            clock[0] += caller_module.FRESH_SECONDS
            with pytest.raises(MCPError, match=r"failed \(ConnectError\)"):
                await client.list_tools()
            answers["Token new-token"] = [httpx.Response(200, json=token_info())]
            clock[0] += caller_module.RETRY_AFTER_FAILURE_SECONDS
            new_tools = {tool.name for tool in await client.list_tools()}

        assert old_tools < new_tools == EXPECTED_FULL_TOOL_CATALOG
        assert [call.request.headers["Authorization"] for call in token_route.calls] == [
            "Token old-token",
            "Token old-token",
            "Token new-token",
            "Token new-token",
        ]

    async def test_identity_calls_during_a_failed_sign_in_backoff_do_not_sign_in_again(
        self,
        stdio_env: None,
        gg_api: Any,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        GIVEN a stdio session whose sign-in fails at startup
        WHEN get_my_identity is called twice during the backoff
        THEN both calls fail with the startup failure, and sign-in is not attempted again
        """
        monkeypatch.delenv("GITGUARDIAN_PERSONAL_ACCESS_TOKEN")
        monkeypatch.setenv("ENABLE_LOCAL_OAUTH", "true")
        sign_ins = 0

        async def failing_sign_in(*_args: Any, **_kwargs: Any) -> str:
            nonlocal sign_ins
            sign_ins += 1
            raise RuntimeError("sign-in failed")

        monkeypatch.setattr(utils, "acquire_single_tenant_token", failing_sign_in)
        monkeypatch.setattr(client_module, "acquire_single_tenant_token", failing_sign_in)

        async with Client(build_server()) as client:
            results = [await client.call_tool("get_my_identity", {}, raise_on_error=False) for _ in range(2)]

        assert [result.content[0].text for result in results] == [
            "Error calling tool 'get_my_identity': The caller lookup failed (RuntimeError)."
        ] * 2
        assert sign_ins == 1


CONTRACT_KEYS = ("description", "inputSchema", "outputSchema", "annotations")


class TestTransportParity:
    """The stdio and HTTP transports offer the same tools under the same contract."""

    @pytest.mark.parametrize(
        ("scopes", "expected"),
        [
            pytest.param(None, EXPECTED_FULL_TOOL_CATALOG, id="every-scope"),
            pytest.param(["scan"], EXPECTED_SCAN_ONLY_TOOL_CATALOG, id="scan-only"),
        ],
    )
    async def test_stdio_shows_the_tools_http_shows_for_the_same_scopes(
        self, stdio_env: None, gg_api: Any, mock_token_scopes: Any, scopes: list[str] | None, expected: set[str]
    ) -> None:
        """
        GIVEN a token with every scope, or with scan only
        WHEN a stdio client lists the tools
        THEN it sees exactly the tools an HTTP client with the same token sees
        """
        if scopes is not None:
            mock_token_scopes(scopes)

        async with Client(build_server()) as client:
            tools = await client.list_tools()

        assert {tool.name for tool in tools} == expected

    async def test_stdio_advertises_the_contract_http_advertises(
        self, stdio_env: None, monkeypatch: pytest.MonkeyPatch, gg_api: Any, mock_token_scopes: Any
    ) -> None:
        """
        GIVEN a token with every scope
        WHEN a stdio client and an HTTP client list the tools
        THEN every tool has the same description, input schema, output schema and annotations on both
        """
        async with Client(build_server()) as client:
            stdio = {
                tool.name: tool.model_dump(mode="json", by_alias=True, exclude_none=True)
                for tool in await client.list_tools()
            }

        for name, value in {
            "MULTI_TENANCY_ENABLED": "true",
            "MCP_PORT": "8000",
            "MCP_OAUTH_PROXY_ENABLED": "true",
            "MCP_BASE_URL": MCP_BASE_URL,
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.delenv("GITGUARDIAN_PERSONAL_ACCESS_TOKEN")
        app = build_http_app(build_server())
        async with _run_lifespan(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url=MCP_BASE_URL) as http_client:
                http = {tool["name"]: tool for tool in rpc_result(await rpc(http_client, "tools/list", {}))["tools"]}

        assert stdio.keys() == http.keys()
        for name in stdio:
            assert {key: stdio[name].get(key) for key in CONTRACT_KEYS} == {
                key: http[name].get(key) for key in CONTRACT_KEYS
            }, name
