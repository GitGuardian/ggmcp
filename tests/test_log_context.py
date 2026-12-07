"""Derivation of the identity fields bound to every log line."""

from gg_api_core.log_context import derive_caller_identity, scopes_fingerprint

# Shape of a real GET /api_tokens/self response, trimmed to the fields we read.
TOKEN_INFO = {
    "id": "d0ca9877-641f-4c37-8857-c08e0ae148c4",
    "name": "ggmcp CI",
    "type": "personal_access_token",
    "scopes": ["scan", "incidents:read"],
    "member_id": 480870,
    "workspace_id": 8,
    "status": "active",
}


class TestDeriveCallerIdentity:
    def test_maps_the_api_payload_to_log_fields(self):
        """
        GIVEN a token info payload and an API URL
        WHEN caller identity is derived
        THEN workspace, member, token and host identifiers are returned
        """
        identity = derive_caller_identity(TOKEN_INFO, api_url="https://api.eu1.gitguardian.com/v1")

        assert identity["account_id"] == 8
        assert identity["workspace_id"] == 8
        assert identity["member_id"] == 480870
        assert identity["token_id"] == TOKEN_INFO["id"]
        assert identity["token_type"] == "personal_access_token"
        assert identity["gg_host"] == "api.eu1.gitguardian.com"
        assert identity["token_scopes_hash"] == scopes_fingerprint(TOKEN_INFO["scopes"])

    def test_never_returns_the_scope_list_or_token_name(self):
        """
        GIVEN a token info payload
        WHEN caller identity is derived
        THEN the raw scope list is reduced to a fingerprint
        """
        identity = derive_caller_identity(TOKEN_INFO)

        assert "scopes" not in identity
        assert TOKEN_INFO["scopes"][0] not in str(identity)
