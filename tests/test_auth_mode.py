"""Tests for the MCP_AUTH_MODE resolution and boot-time validation.

The auth mode is the single source of truth for transport and tenancy. These
tests pin the explicit-mode parsing, the legacy back-compat inference (with
deprecation warnings), and the boot asserts that refuse unsafe combinations.
"""

import logging
import os
from unittest.mock import patch

import pytest

from gg_api_core.mcp_server import get_mcp_server
from gg_api_core.request_headers import build_request_headers
from gg_api_core.settings import AuthMode, Settings, get_settings


def _settings(env: dict[str, str]) -> Settings:
    with patch.dict(os.environ, env, clear=True):
        return get_settings()


class TestAuthModeEnum:
    """The enum's derived tenancy and transport."""

    @pytest.mark.parametrize(
        ("mode", "multi_tenant", "transport"),
        [
            (AuthMode.OAUTH_PROXY, True, "http"),
            (AuthMode.HEADER, True, "http"),
            (AuthMode.ENV_PAT, False, "stdio"),
            (AuthMode.LOCAL_OAUTH, False, "stdio"),
        ],
    )
    def test_derived_tenancy_and_transport(self, mode, multi_tenant, transport):
        """
        GIVEN an AuthMode
        WHEN its is_multi_tenant and transport are read
        THEN HTTP modes are multi-tenant, stdio modes are single-tenant
        """
        assert mode.is_multi_tenant is multi_tenant
        assert mode.transport == transport


class TestExplicitModeResolution:
    """MCP_AUTH_MODE wins and is parsed leniently."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("oauth-proxy", AuthMode.OAUTH_PROXY),
            ("header", AuthMode.HEADER),
            ("env-pat", AuthMode.ENV_PAT),
            ("local-oauth", AuthMode.LOCAL_OAUTH),
            # underscore and case variants are accepted
            ("oauth_proxy", AuthMode.OAUTH_PROXY),
            ("ENV_PAT", AuthMode.ENV_PAT),
            ("Local-OAuth", AuthMode.LOCAL_OAUTH),
        ],
    )
    def test_explicit_mode_parses(self, raw, expected):
        """
        GIVEN MCP_AUTH_MODE set to a valid (possibly variant) spelling
        WHEN auth_mode is read
        THEN it resolves to the matching AuthMode
        """
        assert _settings({"MCP_AUTH_MODE": raw}).auth_mode is expected

    @pytest.mark.parametrize("raw", ["bogus", "", "   "])
    def test_invalid_mode_raises(self, raw):
        """
        GIVEN MCP_AUTH_MODE set to an unknown value
        WHEN auth_mode is read
        THEN it raises ValueError listing the valid modes
        """
        with pytest.raises(ValueError, match="Invalid MCP_AUTH_MODE"):
            _settings({"MCP_AUTH_MODE": raw}).auth_mode


class TestLegacyInference:
    """Back-compat mapping of the deprecated selector vars."""

    def test_oauth_proxy_enabled_maps_to_oauth_proxy(self):
        """
        GIVEN MCP_OAUTH_PROXY_ENABLED=true and no MCP_AUTH_MODE
        WHEN auth_mode is read
        THEN it resolves to oauth-proxy with a deprecation warning
        """
        with pytest.warns(DeprecationWarning, match="MCP_OAUTH_PROXY_ENABLED"):
            assert _settings({"MCP_OAUTH_PROXY_ENABLED": "true"}).auth_mode is AuthMode.OAUTH_PROXY

    def test_enable_local_oauth_false_with_pat_maps_to_env_pat(self):
        """
        GIVEN ENABLE_LOCAL_OAUTH=false and a PAT, no MCP_AUTH_MODE
        WHEN auth_mode is read
        THEN it resolves to env-pat
        """
        with pytest.warns(DeprecationWarning, match="ENABLE_LOCAL_OAUTH"):
            assert (
                _settings({"ENABLE_LOCAL_OAUTH": "false", "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "x"}).auth_mode
                is AuthMode.ENV_PAT
            )

    def test_enable_local_oauth_false_without_pat_maps_to_header(self):
        """
        GIVEN ENABLE_LOCAL_OAUTH=false and no PAT, no MCP_AUTH_MODE
        WHEN auth_mode is read
        THEN it resolves to header (HTTP, multi-tenant)
        """
        with pytest.warns(DeprecationWarning, match="ENABLE_LOCAL_OAUTH"):
            assert _settings({"ENABLE_LOCAL_OAUTH": "false"}).auth_mode is AuthMode.HEADER

    def test_pat_alone_maps_to_env_pat(self):
        """
        GIVEN a PAT with no MCP_AUTH_MODE and no ENABLE_LOCAL_OAUTH
        WHEN auth_mode is read
        THEN it resolves to env-pat (the old ladder surprise is gone)
        """
        assert _settings({"GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "x"}).auth_mode is AuthMode.ENV_PAT

    def test_nothing_set_maps_to_local_oauth(self):
        """
        GIVEN no auth-related env vars at all
        WHEN auth_mode is read
        THEN it resolves to local-oauth (single-tenant default)
        """
        assert _settings({}).auth_mode is AuthMode.LOCAL_OAUTH


class TestValidateAuthMode:
    """Boot asserts refuse unsafe mode/var combinations."""

    def test_header_requires_mcp_port(self):
        """
        GIVEN MCP_AUTH_MODE=header without MCP_PORT
        WHEN validate_auth_mode is called
        THEN it raises ValueError
        """
        with pytest.raises(ValueError, match="MCP_PORT"):
            _settings({"MCP_AUTH_MODE": "header"}).validate_auth_mode()

    def test_oauth_proxy_requires_mcp_port(self):
        """
        GIVEN MCP_AUTH_MODE=oauth-proxy without MCP_PORT
        WHEN validate_auth_mode is called
        THEN it raises ValueError
        """
        with pytest.raises(ValueError, match="MCP_PORT"):
            _settings({"MCP_AUTH_MODE": "oauth-proxy"}).validate_auth_mode()

    def test_env_pat_requires_pat(self):
        """
        GIVEN MCP_AUTH_MODE=env-pat without a PAT
        WHEN validate_auth_mode is called
        THEN it raises ValueError
        """
        with pytest.raises(ValueError, match="GITGUARDIAN_PERSONAL_ACCESS_TOKEN"):
            _settings({"MCP_AUTH_MODE": "env-pat"}).validate_auth_mode()

    def test_http_mode_forbids_server_side_pat(self):
        """
        GIVEN MCP_AUTH_MODE=header with a server-side PAT
        WHEN validate_auth_mode is called
        THEN it raises ValueError (the PAT would collapse every tenant)
        """
        with pytest.raises(ValueError, match="collapse every tenant"):
            _settings(
                {"MCP_AUTH_MODE": "header", "MCP_PORT": "8000", "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "x"}
            ).validate_auth_mode()

    def test_stdio_mode_forbids_mcp_port(self):
        """
        GIVEN MCP_AUTH_MODE=env-pat with MCP_PORT set
        WHEN validate_auth_mode is called
        THEN it raises ValueError
        """
        with pytest.raises(ValueError, match="MCP_PORT"):
            _settings(
                {"MCP_AUTH_MODE": "env-pat", "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "x", "MCP_PORT": "8000"}
            ).validate_auth_mode()

    def test_multi_tenancy_enabled_contradiction_raises(self):
        """
        GIVEN MCP_AUTH_MODE=env-pat but MULTI_TENANCY_ENABLED=true
        WHEN validate_auth_mode is called
        THEN it raises ValueError (tenancy is derived, not declared)
        """
        with pytest.raises(ValueError, match="contradicts"):
            _settings(
                {
                    "MCP_AUTH_MODE": "env-pat",
                    "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "x",
                    "MULTI_TENANCY_ENABLED": "true",
                }
            ).validate_auth_mode()

    def test_http_transport_without_declared_mode_raises(self):
        """
        GIVEN MCP_PORT set but no MCP_AUTH_MODE and no legacy HTTP selector
        WHEN validate_auth_mode is called
        THEN it raises ValueError asking for a declared HTTP mode
        """
        with pytest.raises(ValueError, match="MCP_AUTH_MODE is not declared"):
            _settings({"MCP_PORT": "8000"}).validate_auth_mode()

    @pytest.mark.parametrize(
        "env",
        [
            {"MCP_AUTH_MODE": "oauth-proxy", "MCP_PORT": "8000"},
            {"MCP_AUTH_MODE": "header", "MCP_PORT": "8000"},
            {"MCP_AUTH_MODE": "env-pat", "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "x"},
            {"MCP_AUTH_MODE": "local-oauth"},
        ],
    )
    def test_valid_configurations_pass(self, env):
        """
        GIVEN a valid mode/var combination
        WHEN validate_auth_mode is called
        THEN it does not raise
        """
        assert _settings(env).validate_auth_mode().value == env["MCP_AUTH_MODE"]


@pytest.mark.parametrize("mode", list(AuthMode))
def test_explicit_mode_controls_every_derived_auth_helper(mode):
    settings = _settings(
        {
            "MCP_AUTH_MODE": mode.value,
            "MCP_OAUTH_PROXY_ENABLED": "false" if mode is AuthMode.OAUTH_PROXY else "true",
            "ENABLE_LOCAL_OAUTH": "false" if mode is AuthMode.LOCAL_OAUTH else "true",
        }
    )
    assert settings.auth_mode is mode
    assert settings.is_multi_tenant == mode.is_multi_tenant
    assert settings.is_oauth_enabled == (mode is AuthMode.LOCAL_OAUTH)
    assert settings.is_oauth_proxy_enabled == (mode is AuthMode.OAUTH_PROXY)


@pytest.mark.parametrize("mode", list(AuthMode))
@pytest.mark.parametrize("legacy_tenancy", ["true", "false", ""])
def test_legacy_tenancy_is_checked_against_the_mode(mode, legacy_tenancy):
    env = {"MCP_AUTH_MODE": mode.value, "MULTI_TENANCY_ENABLED": legacy_tenancy}
    if mode.is_multi_tenant:
        env["MCP_PORT"] = "8000"
    elif mode is AuthMode.ENV_PAT:
        env["GITGUARDIAN_PERSONAL_ACCESS_TOKEN"] = "local-pat"
    settings = _settings(env)
    with pytest.warns(DeprecationWarning, match="MULTI_TENANCY_ENABLED"):
        if (legacy_tenancy == "true") == mode.is_multi_tenant:
            assert settings.validate_auth_mode() is mode
        else:
            with pytest.raises(ValueError, match="contradicts"):
                settings.validate_auth_mode()


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"MCP_OAUTH_PROXY_ENABLED": "true", "MCP_PORT": "8000"}, AuthMode.OAUTH_PROXY),
        ({"ENABLE_LOCAL_OAUTH": "false", "MCP_PORT": "8000"}, AuthMode.HEADER),
        ({"ENABLE_LOCAL_OAUTH": "false", "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "local-pat"}, AuthMode.ENV_PAT),
        ({"ENABLE_LOCAL_OAUTH": "true"}, AuthMode.LOCAL_OAUTH),
    ],
)
def test_safe_legacy_configurations_still_boot_with_a_warning(env, expected):
    with pytest.warns(DeprecationWarning):
        assert _settings(env).validate_auth_mode() is expected


@pytest.mark.parametrize("mode", ["oauth-proxy", "header"])
def test_legacy_http_mode_cannot_combine_a_pat_with_multi_tenancy(mode):
    env = {
        "MCP_PORT": "8000",
        "MULTI_TENANCY_ENABLED": "true",
        "GITGUARDIAN_PERSONAL_ACCESS_TOKEN": "server-pat",
    }
    env.update({"MCP_OAUTH_PROXY_ENABLED": "true"} if mode == "oauth-proxy" else {"ENABLE_LOCAL_OAUTH": "false"})
    with pytest.warns(DeprecationWarning):
        with pytest.raises(ValueError):
            _settings(env).validate_auth_mode()


@pytest.mark.parametrize(
    ("mode", "server_mode"),
    [
        (AuthMode.OAUTH_PROXY, "OAUTH_PROXY"),
        (AuthMode.HEADER, "AUTHORIZATION_HEADER"),
        (AuthMode.ENV_PAT, "PERSONAL_ACCESS_TOKEN_ENV_VAR"),
        (AuthMode.LOCAL_OAUTH, "LOCAL_OAUTH_FLOW"),
    ],
)
def test_factory_selects_the_mode_and_logs_resolved_identity(mode, server_mode, caplog):
    env = {"MCP_AUTH_MODE": mode.value, "GITGUARDIAN_URL": "https://dashboard.gitguardian.com"}
    if mode.is_multi_tenant:
        env["MCP_PORT"] = "8000"
    elif mode is AuthMode.ENV_PAT:
        env["GITGUARDIAN_PERSONAL_ACCESS_TOKEN"] = "private-server-pat"
    with patch.dict(os.environ, env, clear=True), caplog.at_level(logging.INFO, logger="gg_api_core.mcp_server"):
        server = get_mcp_server("test")
    assert server.authentication_mode.value == server_mode
    startup = next(record.getMessage() for record in caplog.records if record.name == "gg_api_core.mcp_server")
    tenancy = "multi-tenant" if mode.is_multi_tenant else "single-tenant"
    assert startup == f"Resolved auth mode={mode.value}, gg_url_host=dashboard.gitguardian.com, tenancy={tenancy}"
    assert "private-server-pat" not in caplog.text


def test_startup_log_keeps_only_the_gitguardian_hostname(caplog):
    env = {
        "MCP_AUTH_MODE": "local-oauth",
        "GITGUARDIAN_URL": "https://username:private-password@example.com/private-path?private-query=value",
    }
    with patch.dict(os.environ, env, clear=True), caplog.at_level(logging.INFO, logger="gg_api_core.mcp_server"):
        get_mcp_server("test")
    assert "gg_url_host=example.com" in caplog.text
    assert "username" not in caplog.text
    assert "private-" not in caplog.text


@pytest.mark.parametrize("mode", list(AuthMode))
def test_outgoing_transport_metadata_is_derived_from_the_mode(mode):
    with patch.dict(os.environ, {"MCP_AUTH_MODE": mode.value}, clear=True):
        assert f"transport={mode.transport}" in build_request_headers()["User-Agent"]
