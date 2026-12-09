import logging
from contextlib import ExitStack
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import sentry_sdk
import structlog

from gg_api_core.logging_config import _DEMOTED_LOGGERS
from tests.local_sentry import init_local_sentry


@pytest.fixture()
def mock_gitguardian_client():
    """Mock the GitGuardian client wherever tools obtain it, so no test reaches the API or an OAuth flow."""
    # Create a mock client with common methods
    mock_client = MagicMock()
    mock_client.get_current_token_info = AsyncMock(
        return_value={
            "scopes": [
                "scan",
                "incidents:read",
                "sources:read",
                "honeytokens:read",
                "honeytokens:write",
            ],
            "id": "test-token-id",
            "name": "Test Token",
            "member_id": 480870,
        }
    )

    # Set dashboard_url for self-hosted detection - use SaaS by default for tests
    mock_client.dashboard_url = "https://dashboard.gitguardian.com"

    # Mock other common methods that tests might use
    mock_client.list_honeytokens = AsyncMock(return_value={"honeytokens": []})
    mock_client.list_occurrences = AsyncMock(return_value={"occurrences": [], "total_count": 0})
    mock_client.multiple_scan = AsyncMock(return_value=[])
    mock_client.paginate_all = AsyncMock(return_value={"data": [], "cursor": None, "has_more": False})
    mock_client.get_current_member = AsyncMock(return_value={"email": "test@example.com"})

    # List of all modules that import get_client directly with "from gg_api_core.utils import get_client"
    # We must patch where it's USED, not where it's DEFINED
    modules_using_get_client = [
        "gg_api_core.utils",
        "gg_api_core.mcp_server",
        "gg_api_core.tools.incident_assignment",
        "gg_api_core.tools.catalog_reads",
        "gg_api_core.tools.count_internal_incidents",
        "gg_api_core.tools.generate_honey_token",
        "gg_api_core.tools.get_internal_incident",
        "gg_api_core.tools.get_public_incident",
        "gg_api_core.tools.get_remediation_workflow",
        "gg_api_core.tools.incident_comments",
        "gg_api_core.tools.incident_custom_tags",
        "gg_api_core.tools.incident_locations",
        "gg_api_core.tools.incident_severity",
        "gg_api_core.tools.incident_status",
        "gg_api_core.tools.list_internal_incidents",
        "gg_api_core.tools.list_public_incidents",
        "gg_api_core.tools.list_public_occurrences",
        "gg_api_core.tools.list_internal_occurrences",
        "gg_api_core.tools.list_sources",
        "gg_api_core.tools.members",
        "gg_api_core.tools.revoke_secret",
        "gg_api_core.tools.scan_secret",
    ]

    with ExitStack() as stack:
        # Patch get_client in all modules that use it
        for module in modules_using_get_client:
            stack.enter_context(patch(f"{module}.get_client", return_value=mock_client))

        # Also patch GitGuardianClient constructor to prevent any direct instantiation
        stack.enter_context(patch("gg_api_core.utils.GitGuardianClient", return_value=mock_client))

        # Reset the singleton to None before each test to ensure clean state
        import gg_api_core.utils

        gg_api_core.utils._client_singleton = None
        yield mock_client
        # Clean up singleton after test
        gg_api_core.utils._client_singleton = None


@pytest.fixture(autouse=True)
def restore_logging_configuration():
    """Restore global logging state after each test."""
    root = logging.getLogger()
    saved_structlog_config = structlog.get_config()
    saved_handlers = list(root.handlers)
    saved_root_level = root.level
    saved_levels = {name: logging.getLogger(name).level for name in _DEMOTED_LOGGERS}

    yield

    structlog.configure(**saved_structlog_config)
    root.handlers = saved_handlers
    root.setLevel(saved_root_level)
    for name, level in saved_levels.items():
        logging.getLogger(name).setLevel(level)


@pytest.fixture
def sentry_transactions(monkeypatch):
    """Initialize production Sentry with full trace sampling and a local transport."""
    transactions: list[dict] = []
    monkeypatch.setenv("SENTRY_TRACES_SAMPLE_RATE", "1.0")
    init_local_sentry(monkeypatch, [], transactions)
    try:
        yield transactions
    finally:
        sentry_sdk.get_global_scope().set_client(None)


@pytest.fixture
def sentry_capture(monkeypatch):
    """Initialize production Sentry with full trace sampling; collect error events and transactions."""
    events: list[dict] = []
    transactions: list[dict] = []
    monkeypatch.setenv("SENTRY_TRACES_SAMPLE_RATE", "1.0")
    init_local_sentry(monkeypatch, events, transactions)
    try:
        yield events, transactions
    finally:
        sentry_sdk.get_global_scope().set_client(None)


@pytest.fixture
def sentry_events(monkeypatch):
    """Initialize the production Sentry configuration with a local transport."""
    events: list[dict] = []
    init_local_sentry(monkeypatch, events, [])
    sentry_sdk.get_isolation_scope().clear_breadcrumbs()
    try:
        yield events
    finally:
        sentry_sdk.get_isolation_scope().clear_breadcrumbs()
        sentry_sdk.get_global_scope().set_client(None)
