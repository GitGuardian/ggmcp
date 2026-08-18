"""HTTP startup accepts only modes whose credentials arrive with each request."""

import os
from unittest.mock import patch

import pytest

from gg_api_core.mcp_server import get_mcp_server
from gg_mcp_server import run
from gg_mcp_server.server import build_http_app, build_server


@pytest.mark.parametrize("mode", ["oauth-proxy", "header"])
def test_http_derives_multi_tenancy_without_a_separate_flag(mode):
    with patch.dict(os.environ, {"MCP_AUTH_MODE": mode, "MCP_PORT": "8000"}, clear=True):
        server = build_server()
        assert server.auth is not None
        assert build_http_app(server) is not None


@pytest.mark.parametrize("multi_tenancy", [None, "false", "", "true"], ids=["unset", "false", "empty", "true"])
def test_legacy_shared_identity_is_refused_even_when_multi_tenancy_is_enabled(multi_tenancy):
    env = {
        "MCP_PORT": "8000",
        "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "server-wide-pat",
        "ENABLE_LOCAL_OAUTH": "false",
    }
    if multi_tenancy is not None:
        env["MULTI_TENANCY_ENABLED"] = multi_tenancy
    with patch.dict(os.environ, env, clear=True):
        with pytest.raises(ValueError):
            build_http_app(build_server())


@pytest.mark.parametrize("mode", ["oauth-proxy", "header"])
def test_http_rejects_a_server_pat_before_constructing_any_auth_provider(mode):
    env = {"MCP_AUTH_MODE": mode, "MCP_PORT": "8000", "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "server-wide-pat"}
    with patch.dict(os.environ, env, clear=True), patch("gg_api_core.mcp_server.create_oauth_proxy") as proxy:
        with pytest.raises(ValueError, match="server-side"):
            get_mcp_server("test")
    proxy.assert_not_called()


@pytest.mark.parametrize("mode", ["env-pat", "local-oauth"])
def test_http_app_and_direct_http_runner_reject_stdio_modes(mode):
    env = {"MCP_AUTH_MODE": mode, "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "local-pat"}
    with patch.dict(os.environ, env, clear=True):
        with pytest.raises(ValueError, match="HTTP requires MCP_AUTH_MODE"):
            build_http_app(build_server())
        with patch.object(run, "get_server") as get_server:
            with pytest.raises(ValueError, match="HTTP requires MCP_AUTH_MODE"):
                run.run_http_with_uvicorn()
        get_server.assert_not_called()


@pytest.mark.parametrize("mode", ["oauth-proxy", "header"])
def test_direct_stdio_runner_rejects_http_modes(mode):
    with patch.dict(os.environ, {"MCP_AUTH_MODE": mode, "MCP_PORT": "8000"}, clear=True):
        with patch.object(run, "get_server") as get_server:
            with pytest.raises(ValueError, match="stdio requires MCP_AUTH_MODE"):
                run.run_stdio()
        get_server.assert_not_called()


@pytest.mark.parametrize(
    ("env", "runner"),
    [
        ({"MCP_AUTH_MODE": "oauth-proxy", "MCP_PORT": "8000"}, "run_http_with_uvicorn"),
        ({"MCP_AUTH_MODE": "header", "MCP_PORT": "8000"}, "run_http_with_uvicorn"),
        ({"MCP_AUTH_MODE": "env-pat", "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "local-pat"}, "run_stdio"),
        ({"MCP_AUTH_MODE": "local-oauth"}, "run_stdio"),
    ],
)
def test_cli_selects_transport_from_auth_mode(env, runner):
    with patch.dict(os.environ, env, clear=True):
        with patch.object(run, "run_http_with_uvicorn") as http, patch.object(run, "run_stdio") as stdio:
            run.run_mcp_server()
    assert http.call_count == (runner == "run_http_with_uvicorn")
    assert stdio.call_count == (runner == "run_stdio")


def test_cli_rejects_an_ambiguous_port_before_starting_either_transport():
    with patch.dict(os.environ, {"MCP_PORT": "8000"}, clear=True):
        with patch.object(run, "run_http_with_uvicorn") as http, patch.object(run, "run_stdio") as stdio:
            with pytest.raises(ValueError, match="MCP_AUTH_MODE is not declared"):
                run.run_mcp_server()
    http.assert_not_called()
    stdio.assert_not_called()
