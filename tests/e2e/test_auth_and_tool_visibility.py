"""Auth handshake and scope-based tool visibility of the remote MCP server.

These are the behaviors every remote client depends on before any tool runs:
requests without credentials must be rejected with re-auth metadata, and
tools/list must reflect the token's actual scopes (fetched live from the
GitGuardian API).
"""

import asyncio
import json
import logging
import re
from http import HTTPStatus

import fastmcp
import httpx
import pytest

from gg_api_core.logging_config import configure_logging
from gg_api_core.version import APP_VERSION
from tests.e2e.harness import (
    EXPECTED_FULL_TOOL_CATALOG,
    EXPECTED_REQUESTED_SCOPES,
    EXPECTED_SCAN_ONLY_TOOL_CATALOG,
    EXPECTED_SCOPES,
    TEST_PAT,
    assert_authenticated_request,
    call_tool,
    list_tool_names,
    mcp_headers,
    rpc,
    rpc_result,
    token_info,
    tool_error_text,
    tool_output,
)

# Tool-shaped identifiers (verb_noun) as they appear in cross-tool guidance.
_TOOL_NAME_PATTERN = re.compile(
    r"\b(?:assign|count|create|find|generate|get|list|manage|read|revoke|scan|update|write)_[a-z]+(?:_[a-z]+)*\b"
)


def _property_names(schema):
    """Yield every property name declared anywhere in a JSON schema."""
    if isinstance(schema, dict):
        yield from schema.get("properties", {})
        for value in schema.values():
            yield from _property_names(value)
    elif isinstance(schema, list):
        for value in schema:
            yield from _property_names(value)


class TestProtocolHandshake:
    async def test_initialize_returns_the_production_server_identity_and_capabilities(self, mcp_client, gg_api):
        """
        GIVEN an authenticated MCP client beginning a protocol session
        WHEN it sends initialize with a supported protocol version
        THEN the server identifies itself and advertises its tool capability
        """
        response = await rpc(
            mcp_client,
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "e2e-client", "version": "1.0.0"},
            },
        )

        result = rpc_result(response)
        assert result["protocolVersion"] == "2025-06-18"
        assert result["serverInfo"]["name"] == "GitGuardian"
        assert result["serverInfo"]["version"] == APP_VERSION
        assert result["serverInfo"]["version"] != fastmcp.__version__
        assert "tools" in result["capabilities"]
        assert result["instructions"]
        assert not gg_api.calls


class TestUnauthenticatedRequests:
    async def test_missing_authorization_header_is_rejected_with_reauth_metadata(self, mcp_client, gg_api):
        """
        GIVEN the remote server
        WHEN a tools/list request arrives without an Authorization header
        THEN it is rejected with HTTP 401 and a WWW-Authenticate header pointing
             to both the protected-resource and authorization-server metadata,
             and the GitGuardian API is never contacted
        """
        response = await rpc(mcp_client, "tools/list", headers={"Accept": "application/json, text/event-stream"})

        assert response.status_code == 401
        www_authenticate = response.headers["www-authenticate"]
        assert "resource_metadata=" in www_authenticate
        assert 'as_metadata="https://mcp.gitguardian.com/.well-known/oauth-authorization-server"' in www_authenticate
        assert not gg_api.calls


class TestScopeBasedToolVisibility:
    async def test_full_scopes_expose_the_whole_catalog(self, mcp_client, mock_token_scopes):
        """
        GIVEN a token holding every GitGuardian scope
        WHEN tools/list is requested
        THEN read, write, scan and honeytoken tools are all visible
        """
        names = await list_tool_names(mcp_client)

        assert names == EXPECTED_FULL_TOOL_CATALOG

    async def test_requested_scopes_expose_the_whole_catalog(self, mcp_client, mock_token_scopes):
        """
        GIVEN a token holding exactly the scopes the server requests
        WHEN tools/list is requested
        THEN every tool is visible
        """
        mock_token_scopes(EXPECTED_REQUESTED_SCOPES)

        names = await list_tool_names(mcp_client)

        assert names == EXPECTED_FULL_TOOL_CATALOG

    async def test_tool_definitions_only_point_at_exposed_tools(self, mcp_client, mock_token_scopes):
        """
        GIVEN a token holding every GitGuardian scope
        WHEN tools/list is requested
        THEN no tool description or input schema sends agents to a tool the server does not expose
        """
        tools = rpc_result(await rpc(mcp_client, "tools/list", request_id=1), expected_id=1)["tools"]
        exposed = {tool["name"] for tool in tools}

        for tool in tools:
            schema = tool["inputSchema"]
            text = json.dumps([tool.get("description", ""), schema])
            mentioned = set(_TOOL_NAME_PATTERN.findall(text)) - set(_property_names(schema))
            assert mentioned <= exposed, f"{tool['name']} points at unexposed tools {sorted(mentioned - exposed)}"

    async def test_tool_annotations_tell_clients_which_tools_write(self, mcp_client, mock_token_scopes):
        """
        GIVEN a token holding every GitGuardian scope
        WHEN tools/list is requested
        THEN every tool declares whether it writes, and how, so clients can decide what to auto-approve
        """
        tools = rpc_result(await rpc(mcp_client, "tools/list", request_id=1), expected_id=1)["tools"]
        read_only = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
        changes_state = {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        }
        adds = {**changes_state, "destructiveHint": False, "idempotentHint": False}
        expected = dict.fromkeys(EXPECTED_FULL_TOOL_CATALOG, read_only) | {
            "assign_internal_incident": changes_state,
            "unassign_internal_incident": changes_state,
            "assign_public_incident": changes_state,
            "unassign_public_incident": changes_state,
            "resolve_internal_incident": changes_state,
            "ignore_internal_incident": changes_state,
            "reopen_internal_incident": changes_state,
            "resolve_public_incident": changes_state,
            "ignore_public_incident": changes_state,
            "reopen_public_incident": changes_state,
            "add_internal_incident_comment": adds,
            "add_public_incident_comment": adds,
            "edit_internal_incident_comment": changes_state,
            "edit_public_incident_comment": changes_state,
            "generate_honeytoken": adds,
            "revoke_secret": {**changes_state, "openWorldHint": True},
            "set_internal_incident_severity": changes_state,
            "set_public_incident_severity": changes_state,
            "create_internal_incident_code_fix_request": adds,
            "create_public_incident_share_link": {**adds, "idempotentHint": True},
            "revoke_public_incident_share_link": changes_state,
            "add_internal_incident_custom_tag": {**adds, "idempotentHint": True},
            "add_public_incident_custom_tag": {**adds, "idempotentHint": True},
            "remove_internal_incident_custom_tag": changes_state,
            "remove_public_incident_custom_tag": changes_state,
        }

        assert {tool["name"]: tool.get("annotations") for tool in tools} == expected

    async def test_token_scopes_are_fetched_from_the_api_with_the_callers_token(
        self, mcp_client, gg_api, mock_token_scopes
    ):
        """
        GIVEN a bearer token sent by the MCP client
        WHEN tools/list is requested
        THEN the server resolves scopes via GET /api_tokens/self, forwarding
             the caller's token in GitGuardian's Token scheme
        """
        await list_tool_names(mcp_client)

        token_requests = [call.request for call in gg_api.calls if call.request.url.path == "/v1/api_tokens/self"]
        assert token_requests, "expected a live scope fetch against /api_tokens/self"
        assert token_requests[0].headers["Authorization"] == f"Token {TEST_PAT}"
        assert token_requests[0].headers["X-Privacy-Mode"] == "true"

    async def test_tool_visibility_is_isolated_between_tenants_on_one_server(self, mcp_client, gg_api):
        """
        GIVEN two tenants with different token scopes using the same server
        WHEN each tenant requests tools/list
        THEN each receives only the catalog authorized by its own token
        """

        def token_response(request: httpx.Request) -> httpx.Response:
            authorization = request.headers["Authorization"]
            if authorization == "Token full-scope-token":
                return httpx.Response(200, json=token_info(EXPECTED_SCOPES))
            if authorization == "Token scan-only-token":
                return httpx.Response(200, json=token_info(["scan"]))
            raise AssertionError(f"Unexpected tenant token: {authorization}")

        token_route = gg_api.get("/api_tokens/self").mock(side_effect=token_response)

        first_full_catalog = await list_tool_names(mcp_client, headers=mcp_headers("full-scope-token"))
        scan_catalog = await list_tool_names(mcp_client, headers=mcp_headers("scan-only-token"))
        second_full_catalog = await list_tool_names(mcp_client, headers=mcp_headers("full-scope-token"))

        assert first_full_catalog == EXPECTED_FULL_TOOL_CATALOG
        assert scan_catalog == EXPECTED_SCAN_ONLY_TOOL_CATALOG
        assert second_full_catalog == EXPECTED_FULL_TOOL_CATALOG
        # One lookup per distinct token: scopes and logged caller identity both come
        # from the same cached token info.
        assert token_route.call_count == 2

    @pytest.mark.parametrize(("ttl_seconds", "new_lookups"), [(300.0, 0), (0.0, 1)], ids=["fresh", "expired"])
    async def test_a_tokens_scopes_are_looked_up_again_only_once_its_cache_entry_expires(
        self, mcp_client, mock_token_scopes, monkeypatch, ttl_seconds, new_lookups
    ):
        """
        GIVEN a token whose scopes were looked up for a first tools/list
        WHEN the same token lists tools again
        THEN the scopes come from the cache while the entry is fresh, and from the API once it expired
        """
        monkeypatch.setattr("gg_api_core.caller.FRESH_SECONDS", ttl_seconds)
        token_route = mock_token_scopes()

        first = await list_tool_names(mcp_client)
        lookups_after_first = token_route.call_count
        second = await list_tool_names(mcp_client, request_id=2)

        assert first == second == EXPECTED_FULL_TOOL_CATALOG
        assert lookups_after_first == 1
        assert token_route.call_count - lookups_after_first == new_lookups

    async def test_concurrent_requests_keep_tenant_context_isolated(self, mcp_client, gg_api):
        """
        GIVEN two tenants making overlapping discovery and tool requests
        WHEN both requests execute concurrently on the same server instance
        THEN each catalog and outbound API call retains its own tenant token
        """
        scope_requests_ready = asyncio.Event()
        seen_scope_tokens: set[str] = set()

        async def concurrent_token_response(request: httpx.Request) -> httpx.Response:
            authorization = request.headers["Authorization"]
            seen_scope_tokens.add(authorization)
            if seen_scope_tokens == {"Token full-scope-token", "Token scan-only-token"}:
                scope_requests_ready.set()
            try:
                await asyncio.wait_for(scope_requests_ready.wait(), timeout=1)
            except TimeoutError as exc:
                raise AssertionError(
                    f"Concurrent scope requests did not overlap; observed tokens: {sorted(seen_scope_tokens)}"
                ) from exc
            scopes = EXPECTED_SCOPES if authorization == "Token full-scope-token" else ["scan"]
            return httpx.Response(200, json=token_info(scopes))

        token_route = gg_api.get("/api_tokens/self").mock(side_effect=concurrent_token_response)

        full_catalog, scan_catalog = await asyncio.wait_for(
            asyncio.gather(
                list_tool_names(
                    mcp_client,
                    headers=mcp_headers("full-scope-token"),
                    request_id=101,
                ),
                list_tool_names(
                    mcp_client,
                    headers=mcp_headers("scan-only-token"),
                    request_id=102,
                ),
            ),
            timeout=2,
        )

        assert full_catalog == EXPECTED_FULL_TOOL_CATALOG
        assert scan_catalog == EXPECTED_SCAN_ONLY_TOOL_CATALOG
        assert token_route.call_count == 2

        tool_requests_ready = asyncio.Event()
        seen_tool_names: set[str] = set()

        async def incident_response(_request: httpx.Request) -> httpx.Response:
            seen_tool_names.add("incident")
            if seen_tool_names == {"incident", "scan"}:
                tool_requests_ready.set()
            try:
                await asyncio.wait_for(tool_requests_ready.wait(), timeout=1)
            except TimeoutError as exc:
                raise AssertionError(
                    f"Concurrent tool requests did not overlap; observed tools: {sorted(seen_tool_names)}"
                ) from exc
            return httpx.Response(200, json={"id": 77})

        async def scan_response(_request: httpx.Request) -> httpx.Response:
            seen_tool_names.add("scan")
            if seen_tool_names == {"incident", "scan"}:
                tool_requests_ready.set()
            try:
                await asyncio.wait_for(tool_requests_ready.wait(), timeout=1)
            except TimeoutError as exc:
                raise AssertionError(
                    f"Concurrent tool requests did not overlap; observed tools: {sorted(seen_tool_names)}"
                ) from exc
            return httpx.Response(200, json=[{"policy_break_count": 0}])

        incident_route = gg_api.get("/incidents/secrets/77").mock(side_effect=incident_response)
        scan_route = gg_api.post("/multiscan").mock(side_effect=scan_response)

        incident_result, scan_result = await asyncio.wait_for(
            asyncio.gather(
                call_tool(
                    mcp_client,
                    "get_internal_incident",
                    {"incident_id": 77},
                    headers=mcp_headers("full-scope-token"),
                    request_id=201,
                ),
                call_tool(
                    mcp_client,
                    "scan_secrets",
                    {"documents": [{"document": "x = 1", "filename": "x.py"}]},
                    headers=mcp_headers("scan-only-token"),
                    request_id=202,
                ),
            ),
            timeout=2,
        )

        assert tool_output(incident_result) == {"incident": {"id": 77}}
        assert tool_output(scan_result) == {"scan_results": [{"policy_break_count": 0}]}
        assert_authenticated_request(incident_route, "full-scope-token")
        assert_authenticated_request(scan_route, "scan-only-token")


class TestPerRequestScopeCost:
    async def test_tool_dispatch_reuses_the_cached_scopes(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN the stateless remote deployment
        WHEN the same tool is called twice with one token
        THEN the scopes are looked up upstream once, then served from the token's cache entry
        """
        gg_api.get("/incidents/secrets/77").respond(200, json={"id": 77})

        await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77})
        await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77})

        scope_fetches = [call for call in gg_api.calls if call.request.url.path == "/v1/api_tokens/self"]
        assert len(scope_fetches) == 1


class TestScopeEnforcementOnCall:
    async def test_a_scope_hidden_tool_is_refused_before_reaching_the_api(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN a scan-only token, for which incident write tools are hidden
        WHEN a client calls one of those tools directly
        THEN the call fails naming the missing scope, and the API is never asked to act
        """
        mock_token_scopes(["scan"])
        write_route = gg_api.post("/incidents/secrets/77/reopen").respond(200, json={"id": 77})

        result = await call_tool(mcp_client, "reopen_internal_incident", {"incident_id": 77})

        assert "incidents:write" in tool_error_text(result)
        assert not write_route.called

    async def test_a_tool_the_scopes_allow_still_runs(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN a token with the incidents:read scope
        WHEN a client calls get_internal_incident
        THEN the call reaches the API and returns its result
        """
        mock_token_scopes(["incidents:read"])
        route = gg_api.get("/incidents/secrets/77").respond(200, json={"id": 77})

        result = await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77})

        assert route.called
        assert tool_output(result) == {"incident": {"id": 77}}


_CLIENT_INFO = {"name": "e2e-client", "version": "1.0.0"}
_INITIALIZE_PARAMS = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": _CLIENT_INFO}
_SESSIONLESS_META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": _CLIENT_INFO,
    "io.modelcontextprotocol/clientCapabilities": {},
}

# What a client sends when it connects, before it calls any tool.
_CONNECT_REQUESTS = [
    pytest.param("initialize", _INITIALIZE_PARAMS, {}, id="initialize"),
    pytest.param(
        "server/discover",
        {"_meta": _SESSIONLESS_META},
        {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "server/discover"},
        id="server/discover",
    ),
    pytest.param("prompts/list", {}, {}, id="prompts/list"),
    pytest.param("resources/list", {}, {}, id="resources/list"),
    pytest.param("tools/list", {}, {}, id="tools/list"),
]


def _reject_token(gg_api):
    return gg_api.get("/api_tokens/self").respond(
        status_code=HTTPStatus.UNAUTHORIZED, json={"detail": "Invalid API key."}
    )


class TestRejectedToken:
    @pytest.mark.parametrize(("method", "params", "extra_headers"), _CONNECT_REQUESTS)
    async def test_a_rejected_token_gets_the_challenge_on_every_connect_request(
        self, mcp_client, gg_api, method, params, extra_headers, caplog
    ):
        """
        GIVEN a token the GitGuardian API rejects with 401
        WHEN the client sends any of the requests it makes on connect
        THEN the response asks the MCP client to authenticate again, not only on tools/list
        """
        _reject_token(gg_api)
        caplog.set_level(logging.INFO, logger="gg_api_core.oauth_proxy_auth")

        response = await rpc(mcp_client, method, params, headers={**mcp_headers(), **extra_headers})

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert "resource_metadata=" in response.headers["www-authenticate"]
        assert "error" in response.json()
        rejected_events = [r for r in caplog.records if getattr(r, "oauth_step", None) == "downstream_unauthorized"]
        assert len(rejected_events) == 1

    async def test_a_tool_call_from_a_rejected_token_is_refused_as_that_tool_failing(self, mcp_client, gg_api, caplog):
        """
        GIVEN a token the GitGuardian API rejects with 401
        WHEN the client calls a tool
        THEN the response asks the client to authenticate again, and the refusal is logged as that tool's failure
        """
        _reject_token(gg_api)
        caplog.set_level(logging.INFO, logger="gg_api_core.middleware")

        response = await rpc(
            mcp_client, "tools/call", {"name": "get_internal_incident", "arguments": {"incident_id": 7}}
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert "rejected this token" in tool_error_text(response.json()["result"])
        (failure,) = [r for r in caplog.records if r.getMessage() == "tool_call_failed"]
        assert (failure.tool, failure.upstream_status, failure.failure_kind) == (
            "get_internal_incident",
            401,
            "expected",
        )

    async def test_a_malformed_tool_call_from_a_rejected_token_gets_the_challenge(self, mcp_client, gg_api, capsys):
        """
        GIVEN a token the GitGuardian API rejects with 401
        WHEN the client sends a tools/call without a tool name, which the SDK refuses before any tool hook
        THEN the response still asks the client to authenticate again, and one protocol failure event records it
        """
        _reject_token(gg_api)
        configure_logging(log_level="INFO", log_format="json")

        response = await rpc(mcp_client, "tools/call", {"arguments": {}})

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert "resource_metadata=" in response.headers["www-authenticate"]
        rendered = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line.startswith("{")]
        (failure,) = [line for line in rendered if line["event"] in ("mcp_request_failed", "tool_call_failed")]
        assert failure["event"] == "mcp_request_failed"
        assert failure["mcp_method"] == "tools/call"
        assert failure["caller_cache"] == "rejected"
        assert failure["upstream_status"] == 401

    async def test_a_rejected_token_is_looked_up_once_for_a_whole_connect_sequence(self, mcp_client, gg_api):
        """
        GIVEN a token the GitGuardian API rejects with 401
        WHEN the client initializes, then lists prompts and tools
        THEN every request is challenged, and the token is looked up once
        """
        token_route = _reject_token(gg_api)

        statuses = [
            (await rpc(mcp_client, "initialize", _INITIALIZE_PARAMS)).status_code,
            (await rpc(mcp_client, "prompts/list", {}, request_id=2)).status_code,
            (await rpc(mcp_client, "tools/list", {}, request_id=3)).status_code,
        ]

        assert statuses == [HTTPStatus.UNAUTHORIZED] * 3
        assert token_route.call_count == 1

    async def test_rejected_token_on_scope_fetch_triggers_reauthentication(self, mcp_client, gg_api):
        """
        GIVEN a token the GitGuardian API rejects with 401
        WHEN tools/list triggers the scope fetch
        THEN the response asks the MCP client to authenticate again
        """
        gg_api.get("/api_tokens/self").respond(
            status_code=HTTPStatus.UNAUTHORIZED,
            json={"detail": "Invalid API key."},
        )

        response = await rpc(mcp_client, "tools/list")

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert "www-authenticate" in response.headers

    @pytest.mark.parametrize(
        ("retry_after_seconds", "accepted_next"), [(30.0, False), (0.0, True)], ids=["remembered", "expired"]
    )
    async def test_a_rejected_token_is_looked_up_again_once_its_rejection_expires(
        self, mcp_client, gg_api, monkeypatch, retry_after_seconds, accepted_next
    ):
        """
        GIVEN a token the API rejected during a first tools/list, and accepts afterwards
        WHEN the same token lists tools again
        THEN it is still challenged while the rejection is remembered, and gets its tools once it expired
        """
        monkeypatch.setattr("gg_api_core.caller.RETRY_AFTER_FAILURE_SECONDS", retry_after_seconds)
        api_state = {"rejects_token": True}

        def token_response(request: httpx.Request) -> httpx.Response:
            if api_state["rejects_token"]:
                return httpx.Response(HTTPStatus.UNAUTHORIZED, json={"detail": "Invalid API key."})
            return httpx.Response(HTTPStatus.OK, json=token_info(EXPECTED_SCOPES))

        gg_api.get("/api_tokens/self").mock(side_effect=token_response)

        rejected = await rpc(mcp_client, "tools/list")
        api_state["rejects_token"] = False
        second = await rpc(mcp_client, "tools/list", request_id=2)

        assert rejected.status_code == HTTPStatus.UNAUTHORIZED
        assert (second.status_code == HTTPStatus.OK) is accepted_next


class TestThrottledTokenLookup:
    async def test_failed_scope_lookup_keeps_the_api_code_on_the_first_call_and_replay(
        self, mcp_client, gg_api, caplog
    ):
        token_route = gg_api.get("/api_tokens/self").respond(
            HTTPStatus.TOO_MANY_REQUESTS,
            headers={"Retry-After": "60"},  # The API client's retry budget is shorter.
            json={"code": "rate_limited", "detail": "Do not forward this upstream detail."},
        )

        for request_id in (1, 2):
            result = await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77}, request_id=request_id)
            assert "this token's scopes could not be checked" in tool_error_text(result)
            assert "Do not forward" not in tool_error_text(result)

        assert token_route.call_count == 1
        failures = [r for r in caplog.records if r.getMessage() == "tool_call_failed"]
        assert [(r.upstream_status, r.gg_error_code, r.failure_kind) for r in failures] == [
            (429, "rate_limited", "unexpected"),
            (429, "rate_limited", "unexpected"),
        ]

    async def test_a_throttled_lookup_runs_the_tool_with_the_last_good_token_info(
        self, mcp_client, gg_api, monkeypatch, no_retry_delay
    ):
        """
        GIVEN a token looked up once, whose cache entry then expires while the API throttles it
        WHEN a tool that requires a scope is called
        THEN the tool runs with the last good token info instead of being refused
        """
        api_state = {"throttled": False}

        def token_response(request: httpx.Request) -> httpx.Response:
            if api_state["throttled"]:
                return httpx.Response(HTTPStatus.TOO_MANY_REQUESTS, json={"detail": "Throttled."})
            return httpx.Response(HTTPStatus.OK, json=token_info(EXPECTED_SCOPES))

        gg_api.get("/api_tokens/self").mock(side_effect=token_response)
        gg_api.get("/incidents/secrets/77").respond(200, json={"id": 77})

        first = await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77})
        monkeypatch.setattr("gg_api_core.caller.FRESH_SECONDS", 0.0)
        api_state["throttled"] = True
        second = await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77}, request_id=2)

        assert tool_output(first) == tool_output(second) == {"incident": {"id": 77}}


async def test_health_endpoint_requires_no_auth(mcp_client, gg_api):
    """
    GIVEN the remote server
    WHEN the load balancer probes /health without credentials
    THEN it answers 200 OK without contacting the GitGuardian API
    """
    response = await mcp_client.get("/health")

    assert response.status_code == 200
    assert response.text == "OK"
    assert not gg_api.calls


_LIST_TOOLS_ERAS = [
    pytest.param({}, {}, id="legacy"),
    pytest.param(
        {"_meta": _SESSIONLESS_META},
        {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list"},
        id="sessionless",
    ),
]


@pytest.fixture
def every_log_record(monkeypatch):
    """Every record any logger handles, whatever its handlers or propagation."""
    records: list[logging.LogRecord] = []
    handle = logging.Logger.handle

    def recording_handle(self, record):
        records.append(record)
        return handle(self, record)

    monkeypatch.setattr(logging.Logger, "handle", recording_handle)
    return records


class TestLookupDefectReplays:
    @pytest.mark.parametrize(("list_params", "list_headers"), _LIST_TOOLS_ERAS)
    async def test_a_lookup_defect_logs_one_traceback_however_many_requests_replay_it(
        self, mcp_client, gg_api, every_log_record, list_params, list_headers
    ):
        """
        GIVEN a token lookup that fails inside the server: the API answers with something that is not token info
        WHEN tools/list and a tool that reads the token info each run twice during the backoff
        THEN tools/list gets a protocol error naming the failure, each tool call fails naming its tool,
             and of every log record, only the lookup's own carries a traceback
        """
        token_route = gg_api.get("/api_tokens/self").respond(200, json=["not token info"])
        failure = "The caller lookup failed (ValueError)."

        for request_id in (1, 2):
            response = await rpc(
                mcp_client, "tools/list", list_params, request_id, headers={**mcp_headers(), **list_headers}
            )
            assert response.json()["error"] == {"code": -32603, "message": failure}
        for request_id in (3, 4):
            result = await call_tool(mcp_client, "get_my_identity", request_id=request_id)
            assert result["isError"] is True
            assert tool_error_text(result) == f"Error calling tool 'get_my_identity': {failure}"

        assert token_route.call_count == 1
        tracebacks = [record for record in every_log_record if record.exc_info]
        assert [record.getMessage() for record in tracebacks] == ["caller_lookup_failed"]
