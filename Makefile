SHELL := /bin/bash
.PHONY: test test-with-env lint format typecheck sync-skills

# =============================================================================
# CI commands (no .env sourcing)
# =============================================================================

# Run all tests
test:
	ENABLE_LOCAL_OAUTH=false uv run pytest

# =============================================================================
# Local dev commands (sources .env)
# =============================================================================

# Run all tests with .env loaded
test-with-env:
	set -a && source .env && set +a && make test

# =============================================================================
# Code quality
# =============================================================================

# Linting
lint:
	uv run ruff check .

# Format code
format:
	uv run ruff format .

# Type checking
typecheck:
	uv run pyrefly check

# =============================================================================
# Bundled agent skills
# =============================================================================

# The release of GitGuardian/agent-skills the bundled skills are copied from.
AGENT_SKILLS_VERSION := 0.9.0
# The skills that work through this server's tools.
BUNDLED_SKILLS := triage-incidents
SKILLS_DIR := src/gg_mcp_server/skills

# Overwrite each bundled skill with its files at AGENT_SKILLS_VERSION, leaving out its evals.
# A file the release no longer has stays in place: delete it by hand.
sync-skills:
	curl -fsSL "https://github.com/GitGuardian/agent-skills/archive/refs/tags/v$(AGENT_SKILLS_VERSION).tar.gz" \
		| tar -xz -C $(SKILLS_DIR) --strip-components=2 --exclude='evals' \
			$(foreach skill,$(BUNDLED_SKILLS),agent-skills-$(AGENT_SKILLS_VERSION)/skills/$(skill))
