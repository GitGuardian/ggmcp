"""Remote e2e tests for the agent skills the server bundles.

A skill reaches a client as MCP resources (``skill://<name>/...``) and through the MCP
Skills extension (``skills/list``, ``skills/get``), which only exists at the 2026-07-28
protocol revision.
"""

import hashlib
import json
import re
from typing import Any

import httpx

from gg_mcp_server.register_skills import bundled_skills_root
from tests.e2e.harness import EXPECTED_FULL_TOOL_CATALOG, mcp_headers, rpc, rpc_result

SKILLS_EXTENSION = "io.modelcontextprotocol/skills"
SESSIONLESS_REVISION = "2026-07-28"

TRIAGE_SKILL_URI = "skill://triage-incidents/SKILL.md"
TRIAGE_SKILL_FILES = {
    "SKILL.md",
    "references/gitguardian-platform.md",
    "references/remediation-doctrine.md",
    "references/triage-workflow.md",
}
TRIAGE_SKILL_URIS = {f"skill://triage-incidents/{path}" for path in TRIAGE_SKILL_FILES}

# A backticked name that starts with one of the catalog's verbs is a tool reference.
TOOL_REFERENCE = re.compile(
    r"`((?:add|assign|count|create|edit|generate|get|ignore|list|remove|reopen|resolve|revoke|scan|set|unassign)"
    r"_[a-z_]+)`"
)


def bundled_file(path: str) -> bytes:
    """Return the bytes of one file of the bundled triage-incidents skill."""
    return (bundled_skills_root() / "triage-incidents" / path).read_bytes()


async def sessionless_rpc(client: httpx.AsyncClient, method: str, params: dict[str, Any] | None = None) -> Any:
    """Send one request the way a 2026-07-28 client does, and return its result."""
    declaration = {
        "io.modelcontextprotocol/protocolVersion": SESSIONLESS_REVISION,
        "io.modelcontextprotocol/clientInfo": {"name": "e2e-client", "version": "1.0.0"},
        "io.modelcontextprotocol/clientCapabilities": {"extensions": {SKILLS_EXTENSION: {}}},
    }
    headers = {**mcp_headers(), "MCP-Protocol-Version": SESSIONLESS_REVISION, "Mcp-Method": method}
    return rpc_result(await rpc(client, method, {**(params or {}), "_meta": declaration}, headers=headers))


class TestSkillResources:
    async def test_a_scan_only_token_lists_every_file_of_the_skill(self, mcp_client, mock_token_scopes):
        """
        GIVEN a token that holds only the scan scope
        WHEN resources/list is requested
        THEN every file of the triage-incidents skill is listed, with its manifest
        """
        mock_token_scopes(["scan"])

        resources = rpc_result(await rpc(mcp_client, "resources/list"))["resources"]

        assert {resource["uri"] for resource in resources} == TRIAGE_SKILL_URIS | {"skill://triage-incidents/_manifest"}

    async def test_reading_the_skill_returns_the_bundled_file(self, mcp_client, mock_token_scopes):
        """
        GIVEN the bundled triage-incidents skill
        WHEN its SKILL.md is read as a resource
        THEN the client receives the bundled file as markdown
        """
        result = rpc_result(await rpc(mcp_client, "resources/read", {"uri": TRIAGE_SKILL_URI}))

        (content,) = result["contents"]
        assert content["mimeType"] == "text/markdown"
        assert content["text"].encode() == bundled_file("SKILL.md")

    async def test_the_manifest_lists_each_file_with_its_digest(self, mcp_client, mock_token_scopes):
        """
        GIVEN the bundled triage-incidents skill
        WHEN its manifest is read
        THEN each file is listed with the sha256 digest of the bundled bytes
        """
        result = rpc_result(await rpc(mcp_client, "resources/read", {"uri": "skill://triage-incidents/_manifest"}))

        manifest = json.loads(result["contents"][0]["text"])
        assert {file["path"]: file["hash"] for file in manifest["files"]} == {
            path: f"sha256:{hashlib.sha256(bundled_file(path)).hexdigest()}" for path in TRIAGE_SKILL_FILES
        }

    async def test_a_path_outside_the_skill_is_not_served(self, mcp_client, mock_token_scopes):
        """
        GIVEN a URI that climbs out of the skill folder
        WHEN it is read as a resource
        THEN the server answers that the resource does not exist
        """
        uri = "skill://triage-incidents/references/../../../register_skills.py"

        response = await rpc(mcp_client, "resources/read", {"uri": uri})

        assert response.json()["error"]["message"].startswith("Resource not found")

    async def test_skills_are_not_served_without_a_token(self, mcp_client, gg_api):
        """
        GIVEN the remote server
        WHEN a skill is read without an Authorization header
        THEN the request is rejected with HTTP 401
        """
        headers = {"Accept": "application/json, text/event-stream"}

        response = await rpc(mcp_client, "resources/read", {"uri": TRIAGE_SKILL_URI}, headers=headers)

        assert response.status_code == 401
        assert not gg_api.calls


class TestSkillsExtension:
    async def test_discovery_advertises_the_skills_extension(self, mcp_client, mock_token_scopes):
        """
        GIVEN a client speaking the 2026-07-28 revision
        WHEN it discovers the server
        THEN the server advertises the Skills extension
        """
        result = await sessionless_rpc(mcp_client, "server/discover")

        assert SKILLS_EXTENSION in result["capabilities"]["extensions"]

    async def test_skills_list_describes_the_skill_and_its_files(self, mcp_client, mock_token_scopes):
        """
        GIVEN a client that declares the Skills extension
        WHEN it requests skills/list
        THEN the triage-incidents skill is described with its frontmatter and the digest of each file
        """
        (skill,) = (await sessionless_rpc(mcp_client, "skills/list"))["skills"]

        assert skill["uri"] == TRIAGE_SKILL_URI
        assert skill["frontmatter"]["name"] == "triage-incidents"
        assert skill["frontmatter"]["description"].startswith("Use when triaging")
        assert {resource["uri"]: resource["digest"] for resource in skill["resources"]} == {
            f"skill://triage-incidents/{path}": f"sha256:{hashlib.sha256(bundled_file(path)).hexdigest()}"
            for path in TRIAGE_SKILL_FILES
        }

    async def test_skills_get_returns_the_listed_skill(self, mcp_client, mock_token_scopes):
        """
        GIVEN the skill returned by skills/list
        WHEN skills/get is requested with its URI
        THEN the same skill entry is returned
        """
        (listed,) = (await sessionless_rpc(mcp_client, "skills/list"))["skills"]

        result = await sessionless_rpc(mcp_client, "skills/get", {"uri": TRIAGE_SKILL_URI})

        assert result["skill"] == listed

    async def test_skills_list_is_refused_before_the_2026_07_28_revision(self, mcp_client, mock_token_scopes):
        """
        GIVEN a client that speaks an older protocol revision
        WHEN it requests skills/list
        THEN the server answers that the method does not exist at that revision
        """
        response = await rpc(mcp_client, "skills/list")

        assert response.json()["error"]["code"] == -32601


class TestSkillMatchesTheCatalog:
    def test_every_tool_the_skill_names_is_in_the_catalog(self):
        """
        GIVEN the bundled triage-incidents skill
        WHEN the tools its files name are collected
        THEN each one is a tool the server registers
        """
        named_tools = {
            name for path in TRIAGE_SKILL_FILES for name in TOOL_REFERENCE.findall(bundled_file(path).decode())
        }

        assert named_tools
        assert named_tools <= EXPECTED_FULL_TOOL_CATALOG
