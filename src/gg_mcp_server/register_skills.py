"""Agent skill registration for the GitGuardian MCP server.

The server bundles the agent skills that work through its own tools, so a client gets
them from the connection it already has instead of installing them separately. Each
skill is a folder under ``skills/``: a ``SKILL.md`` and the reference files it links to,
copied from https://github.com/GitGuardian/agent-skills by ``make sync-skills``.

Clients reach a skill in two ways:

- as MCP resources: ``skill://<name>/SKILL.md``, its reference files, and
  ``skill://<name>/_manifest`` listing them;
- through the MCP Skills extension (SEP-2640): ``skills/list`` and ``skills/get``.

Skills are public documents, so every authenticated caller sees them whatever the
token's scopes. A skill names tools; the scope filter still decides which ones exist.
"""

from importlib.resources import as_file, files
from pathlib import Path

from fastmcp.skills.provider import SkillsDirectoryProvider

from gg_api_core.mcp_server import AbstractGitGuardianFastMCP


def bundled_skills_root() -> Path:
    """Return the directory holding the bundled skill folders."""
    with as_file(files("gg_mcp_server") / "skills") as root:
        return root


def register_skills(mcp: AbstractGitGuardianFastMCP) -> None:
    """Serve every bundled skill on ``mcp``, as resources and through the Skills extension.

    Raises:
        ValueError: a bundled folder is not a valid Agent Skill, so the server never
            starts with a skill missing.
    """
    # The provider brings the Skills extension with it.
    mcp.add_provider(SkillsDirectoryProvider(bundled_skills_root()))
