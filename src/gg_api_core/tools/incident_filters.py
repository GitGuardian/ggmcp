"""Shared parameter validation and filter mapping for internal incidents."""

from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationInfo, field_validator

from gg_api_core.client import GitGuardianClient, _serialize_enum_filter, _to_date_only
from gg_api_core.tools.ids import NumericId


# Severity numeric values (IntegerChoices in Django)
class SeverityValues:
    CRITICAL = 10
    HIGH = 20
    MEDIUM = 30
    LOW = 40
    INFO = 50
    UNKNOWN = 100


SEVERITY_NAME_TO_VALUE = {
    "critical": SeverityValues.CRITICAL,
    "high": SeverityValues.HIGH,
    "medium": SeverityValues.MEDIUM,
    "low": SeverityValues.LOW,
    "info": SeverityValues.INFO,
    "unknown": SeverityValues.UNKNOWN,
}


# Default filters to reduce noise - exclude test files, false positives, and low-priority incidents
DEFAULT_EXCLUDED_TAGS = [
    "TEST_FILE",
    "FALSE_POSITIVE",
    "CHECK_RUN_SKIP_FALSE_POSITIVE",
    "CHECK_RUN_SKIP_LOW_RISK",
    "CHECK_RUN_SKIP_TEST_CRED",
]
# The same status, severity and validity values every list tool takes. /incidents-for-mcp
# reads severity as numbers and calls the unknown validity not_checked, so
# build_incident_query translates both.
Status = Literal["TRIGGERED", "ASSIGNED", "RESOLVED", "IGNORED"]
Severity = Literal["critical", "high", "medium", "low", "info", "unknown"]
Validity = Literal["valid", "invalid", "failed_to_check", "no_checker", "unknown"]
VALIDITY_TO_API = {"unknown": "not_checked"}

DEFAULT_SEVERITIES: list[Severity] = ["critical", "high", "medium", "unknown"]  # Exclude LOW and INFO
DEFAULT_STATUSES: list[Status] = ["TRIGGERED", "ASSIGNED", "RESOLVED"]  # Exclude IGNORED
DEFAULT_VALIDITIES: list[Validity] = ["valid", "failed_to_check", "no_checker", "unknown"]  # Exclude INVALID
EMPTY_LIST_NOTE = "Pass [] for no filter."

# The closed vocabularies below are the values /incidents-for-mcp accepts, under the names
# the agent sees. Where the endpoint names a value differently, a *_TO_API table holds the
# translation and build_incident_query applies it.

# The source types of the public API, as list_sources returns them. The endpoint filters on
# its own source types, and one public name can cover several of them.
SourceType = Literal[
    "github",
    "gitlab",
    "bitbucket",
    "bitbucket_cloud",
    "azure_devops",
    "gerrit_repository",
    "github_v2_repository",
    "slack",
    "microsoft_teams",
    "jira_cloud",
    "jira_data_center",
    "servicenow",
    "linear_team",
    "confluence_cloud",
    "confluence_data_center",
    "notion_workspace",
    "aws_ecr",
    "azure_cr",
    "docker_hub",
    "google_artifact",
    "jfrog_artifact",
    "red_hat_quay",
    "aws_ecr_v2_repository",
    "azure_cr_v2_repository",
    "docker_hub_v2_repository",
    "google_artifact_v2_repository",
    "harbor_repository",
    "jfrog_container_registry_v2_repository",
    "red_hat_quay_v2_repository",
    "jfrog_package",
    "sharepoint_online",
    "sharepoint_online_drive",
    "sharepoint_online_pages",
    "microsoft_onedrive",
    "aws_s3_bucket",
    "custom_source",
    "endpoints",
    "nhi_source",
]
SOURCE_TYPE_TO_API: dict[str, tuple[str, ...]] = {
    "github": ("gh_repository", "ghe_repository"),
    "gitlab": ("gl_project",),
    "bitbucket": ("bb_repository",),
    "bitbucket_cloud": ("bb_cloud_repository",),
    "azure_devops": ("ado_repository",),
    "slack": ("slack_channel",),
    "microsoft_teams": ("microsoft_teams_channel",),
    "jira_cloud": ("jira_cloud_project",),
    "jira_data_center": ("jira_data_center_project",),
    "servicenow": ("servicenow_table",),
    "confluence_cloud": ("confluence_cloud_space",),
    "confluence_data_center": ("confluence_data_center_space",),
    "aws_ecr": ("aws_ecr_repository",),
    "azure_cr": ("azure_cr_repository",),
    "docker_hub": ("docker_hub_repository",),
    "google_artifact": ("google_artifact_repository",),
    "jfrog_artifact": ("jfrog_artifact_repository",),
    "red_hat_quay": ("red_hat_quay_repository",),
    "sharepoint_online": ("sharepoint_online_drive", "sharepoint_online_pages"),
}

# Integration names. The endpoint keeps short names for the version control integrations.
Integration = Literal[
    "github",
    "github_enterprise_server",
    "gitlab",
    "bitbucket",
    "bitbucket_cloud",
    "azure_devops",
    "gerrit",
    "github_v2",
    "slack",
    "microsoft_teams",
    "jira_cloud",
    "jira_data_center",
    "servicenow",
    "linear",
    "confluence_cloud",
    "confluence_data_center",
    "notion",
    "aws_ecr",
    "azure_cr",
    "docker_hub",
    "google_artifact",
    "jfrog_artifact",
    "red_hat_quay",
    "aws_ecr_v2",
    "azure_cr_v2",
    "docker_hub_v2",
    "google_artifact_v2",
    "harbor",
    "jfrog_container_registry_v2",
    "red_hat_quay_v2",
    "jfrog_package_registry",
    "sharepoint_online",
    "microsoft_onedrive",
    "aws_s3",
    "custom_sources",
    "endpoints",
    "nhi_sources",
]
INTEGRATION_TO_API: dict[str, tuple[str, ...]] = {
    "github": ("gh",),
    "github_enterprise_server": ("ghe",),
    "gitlab": ("gl",),
    "bitbucket": ("bb",),
    "bitbucket_cloud": ("bb_cloud",),
    "azure_devops": ("ado",),
}

IssueTracker = Literal["jira_cloud_notifier", "jira_data_center_notifier", "servicenow"]
PublicExposure = Literal["source_publicly_visible", "public_incident_linked", "leaked_outside_perimeter"]
SourceCriticality = Literal["critical", "high", "medium", "low", "unknown"]
Presence = Literal["present", "removed"]
SecretManagerType = Literal[
    "hashicorpvault",
    "awssecretsmanager",
    "azurekeyvault",
    "gcpsecretmanager",
    "cyberarksaas",
    "cyberarkselfhosted",
    "akeyless",
    "delineasecretserver",
    "none",
]
SECRET_MANAGER_TYPE_TO_API: dict[str, tuple[str, ...]] = {"none": ("NONE",)}

# The filters whose values are matched whatever their case.
LOWERCASE_FILTERS = frozenset(
    {
        "severity",
        "validity",
        "source_type",
        "source_criticality",
        "presence",
        "public_exposure",
        "integration",
        "issue_tracker",
        "secret_manager_type",
    }
)

STATUS_DESCRIPTION = (
    "Filter by status: TRIGGERED (unassigned active), ASSIGNED (assigned active), RESOLVED, IGNORED. "
    f"Default excludes IGNORED. {EMPTY_LIST_NOTE}"
)


class IncidentFilters(BaseModel):
    """Shared filters for the MCP incident list and count endpoints."""

    # Search
    search: str | None = Field(
        default=None,
        description="Search term to filter incidents by name or content",
    )

    # Status and assignment filters
    status: list[Status] | None = Field(
        default=DEFAULT_STATUSES,
        description=STATUS_DESCRIPTION,
    )
    mine: bool = Field(
        default=False,
        description="If True, count only incidents assigned to the current user. Overrides assignee_id.",
    )
    assignee_id: int | None = Field(
        default=None,
        ge=0,
        description="Filter by assignee member ID. Use 0 for unassigned incidents. Cannot be used with 'mine'.",
    )

    # Severity, score, and validity filters
    severity: list[Severity] | None = Field(
        default=DEFAULT_SEVERITIES,
        description=f"Filter by severity. Default excludes low and info. {EMPTY_LIST_NOTE}",
    )
    score_min: int | None = Field(
        default=None,
        description="Filter incidents with a score greater than or equal to this value (0-100).",
        ge=0,
        le=100,
    )
    score_max: int | None = Field(
        default=None,
        description="Filter incidents with a score less than or equal to this value (0-100).",
        ge=0,
        le=100,
    )
    validity: list[Validity] | None = Field(
        default=DEFAULT_VALIDITIES,
        description=f"Filter by the secret's validity. Default excludes invalid. {EMPTY_LIST_NOTE}",
    )

    # Secret type filters
    detector_group_name: list[str] | None = Field(
        default=None,
        description="Filter by detector group name (e.g., 'AWS Keys', 'GitHub Tokens')",
    )
    detector_type: list[str] | None = Field(
        default=None,
        description="Filter by detector type/nature",
    )
    detector_category: list[str] | None = Field(
        default=None,
        description="Filter by detector category",
    )
    issue_name: list[str] | None = Field(
        default=None,
        description="Filter by issue/incident name",
    )
    secret_category: list[str] | None = Field(
        default=None,
        description="Filter by secret category",
    )
    secret_family: list[str] | None = Field(
        default=None,
        description="Filter by secret family",
    )
    secret_provider: list[str] | None = Field(
        default=None,
        description="Filter by secret provider (e.g., 'aws', 'github', 'google')",
    )

    # Source filters
    source_ids: list[NumericId] | None = Field(
        default=None,
        description="Filter by source ID(s). Can be obtained using the list_sources tool.",
    )
    source_type: list[SourceType] | None = Field(
        default=None,
        description=(
            "Filter by the type of source the secret was found in, as list_sources names it. "
            "github covers GitHub.com and GitHub Enterprise Server."
        ),
    )
    source_criticality: list[SourceCriticality] | None = Field(
        default=None,
        description="Filter by the criticality of the source the secret was found in.",
    )

    # Occurrence and presence filters
    occurrence_count_min: int | None = Field(
        default=None,
        description="Filter incidents with at least this many occurrences",
    )
    presence: list[Presence] | None = Field(
        default=None,
        description="Filter by whether the incident has occurrences still present in, or removed from, their source.",
    )

    # Date filters
    opened_for_days: int | None = Field(
        default=None,
        description="Filter incidents that have been open for at least this many days",
    )

    # Tags and exposure filters
    tags: list[str] | None = Field(
        default=None,
        description="Filter by tag names (e.g., 'REGRESSION', 'PUBLICLY_EXPOSED', 'TEST_FILE')",
    )
    exclude_tags: list[str] | None = Field(
        default=DEFAULT_EXCLUDED_TAGS,
        description="Exclude incidents with these tag names. Default excludes TEST_FILE, FALSE_POSITIVE, and CHECK_RUN_SKIP_* tags.",
    )
    public_exposure: list[PublicExposure] | None = Field(
        default=None,
        description="Filter by how the secret is exposed publicly.",
    )

    # Integration filters
    integration: list[Integration] | None = Field(
        default=None,
        description=(
            "Filter by the integration the secret was found through. "
            "github is GitHub.com, github_enterprise_server is GitHub Enterprise Server."
        ),
    )
    issue_tracker: list[IssueTracker] | None = Field(
        default=None,
        description="Filter to incidents with a ticket in one of these issue trackers.",
    )

    # Boolean filters
    has_related_issues: bool | None = Field(
        default=None,
        description="Filter to incidents with (True) or without (False) related issues",
    )
    location: bool | None = Field(
        default=None,
        description="Filter to incidents with (True) or without (False) location information",
    )
    feedback: bool | None = Field(
        default=None,
        description="Filter to incidents with (True) or without (False) feedback",
    )
    publicly_shared: bool | None = Field(
        default=None,
        description="Filter to incidents that are (True) or aren't (False) publicly shared",
    )

    # Vault/Secret Manager filters
    secret_manager_type: list[SecretManagerType] | None = Field(
        default=None,
        description="Filter by the type of vault the secret is stored in. none matches secrets stored in no vault.",
    )
    secret_manager_instance: list[NumericId] | None = Field(
        default=None,
        description="Filter by vault instance ID(s)",
    )

    # NHI (Non-Human Identity) filters
    nhi_env: list[str] | None = Field(
        default=None,
        description="Filter by NHI environment name(s)",
    )
    nhi_policy: list[str] | None = Field(
        default=None,
        description="Filter by NHI policy breach name(s)",
    )

    # Team filters
    teams: list[NumericId] | None = Field(
        default=None,
        description="Filter by team ID(s)",
    )

    # Similar issues filter
    similar_to: NumericId | None = Field(
        default=None,
        description="Filter incidents similar to the given incident ID",
    )

    # Date filters
    date_before: str | None = Field(
        default=None,
        description="Filter incidents detected before this date (YYYY-MM-DD format)",
    )
    date_after: str | None = Field(
        default=None,
        description="Filter incidents detected after this date (YYYY-MM-DD format)",
    )

    # Secret scope filter
    secret_scope: list[str] | None = Field(
        default=None,
        description="Filter by secret scope name(s)",
    )

    # Analyzer status filter
    analyzer_status: list[str] | None = Field(
        default=None,
        description="Filter by analyzer status. Values: no_checker, not_checked, checked, invalid, failed_to_check",
    )

    # Custom tags filter
    custom_tags: list[int] | None = Field(
        default=None,
        description="Filter by custom tag ID(s)",
    )

    @field_validator(
        "status",
        "severity",
        "validity",
        "detector_group_name",
        "detector_type",
        "detector_category",
        "issue_name",
        "secret_category",
        "secret_family",
        "secret_provider",
        "source_ids",
        "source_type",
        "source_criticality",
        "presence",
        "tags",
        "exclude_tags",
        "public_exposure",
        "integration",
        "issue_tracker",
        "secret_manager_type",
        "secret_manager_instance",
        "nhi_env",
        "nhi_policy",
        "teams",
        "secret_scope",
        "analyzer_status",
        "custom_tags",
        mode="before",
    )
    @classmethod
    def coerce_to_list(cls, v: Any, info: ValidationInfo) -> list[Any] | None:
        """Convert single values to lists, and the values of a closed vocabulary to its case."""
        if v is None:
            return None
        values = v if isinstance(v, list) else [v]
        if info.field_name == "status":
            return [value.upper() if isinstance(value, str) else value for value in values]
        if info.field_name in LOWERCASE_FILTERS:
            return [value.lower() if isinstance(value, str) else value for value in values]
        return values


def build_filter_info(params: IncidentFilters) -> dict[str, Any]:
    """Build a dictionary describing the filters applied to the query."""
    filters: dict[str, Any] = {}

    if params.search:
        filters["search"] = params.search
    if params.status:
        filters["status"] = params.status
    if params.severity:
        filters["severity"] = params.severity
    if params.score_min is not None:
        filters["score_min"] = params.score_min
    if params.score_max is not None:
        filters["score_max"] = params.score_max
    if params.validity:
        filters["validity"] = params.validity
    if params.assignee_id is not None:
        filters["assignee_id"] = params.assignee_id
    if params.detector_group_name:
        filters["detector_group_name"] = params.detector_group_name
    if params.detector_type:
        filters["detector_type"] = params.detector_type
    if params.detector_category:
        filters["detector_category"] = params.detector_category
    if params.issue_name:
        filters["issue_name"] = params.issue_name
    if params.secret_category:
        filters["secret_category"] = params.secret_category
    if params.secret_family:
        filters["secret_family"] = params.secret_family
    if params.secret_provider:
        filters["secret_provider"] = params.secret_provider
    if params.source_ids:
        filters["source_ids"] = params.source_ids
    if params.source_type:
        filters["source_type"] = params.source_type
    if params.source_criticality:
        filters["source_criticality"] = params.source_criticality
    if params.presence:
        filters["presence"] = params.presence
    if params.tags:
        filters["tags"] = params.tags
    if params.exclude_tags:
        filters["exclude_tags"] = params.exclude_tags
    if params.public_exposure:
        filters["public_exposure"] = params.public_exposure
    if params.integration:
        filters["integration"] = params.integration
    if params.issue_tracker:
        filters["issue_tracker"] = params.issue_tracker
    if params.opened_for_days:
        filters["opened_for_days"] = params.opened_for_days
    if params.occurrence_count_min:
        filters["occurrence_count_min"] = params.occurrence_count_min
    if params.has_related_issues is not None:
        filters["has_related_issues"] = params.has_related_issues
    if params.location is not None:
        filters["location"] = params.location
    if params.feedback is not None:
        filters["feedback"] = params.feedback
    if params.publicly_shared is not None:
        filters["publicly_shared"] = params.publicly_shared
    if params.secret_manager_type:
        filters["secret_manager_type"] = params.secret_manager_type
    if params.secret_manager_instance:
        filters["secret_manager_instance"] = params.secret_manager_instance
    if params.nhi_env:
        filters["nhi_env"] = params.nhi_env
    if params.nhi_policy:
        filters["nhi_policy"] = params.nhi_policy
    if params.teams:
        filters["teams"] = params.teams
    if params.similar_to is not None:
        filters["similar_to"] = params.similar_to
    if params.date_before:
        filters["date_before"] = params.date_before
    if params.date_after:
        filters["date_after"] = params.date_after
    if params.secret_scope:
        filters["secret_scope"] = params.secret_scope
    if params.analyzer_status:
        filters["analyzer_status"] = params.analyzer_status
    if params.custom_tags:
        filters["custom_tags"] = params.custom_tags

    return filters


async def resolve_assignee(client: GitGuardianClient, params: IncidentFilters) -> tuple[int | None, str | None]:
    """The member id to filter on, from mine and assignee_id, or the error when they conflict."""
    if params.mine:
        member = await client.get_current_member()
        current_user_id = member["id"]
        if params.assignee_id is not None and params.assignee_id != current_user_id:
            return None, (
                f"Conflict: 'mine=True' implies assignee_id={current_user_id}, "
                f"but assignee_id={params.assignee_id} was explicitly provided. "
                "Please use either 'mine=True' or an explicit 'assignee_id', not both."
            )
        return current_user_id, None
    return params.assignee_id, None


def _to_api(values: list[Any] | None, translation: dict[str, tuple[str, ...]]) -> list[str] | None:
    """The endpoint's values for the agent's ones, each sent once."""
    if not values:
        return None
    return list(dict.fromkeys(api_value for value in values for api_value in translation.get(value, (value,))))


def build_incident_query(params: IncidentFilters, assignee_id: int | None) -> dict[str, Any]:
    """Translate the shared filters into the /incidents-for-mcp query.

    Multi-value filters are comma-joined under ``<name>__in``. The key order is
    the order the API has always received them in.
    """
    query: dict[str, Any] = {}

    def add_list(key: str, values: list[Any] | None) -> None:
        if values:
            query[key] = _serialize_enum_filter(values)

    if params.search:
        query["search"] = params.search
    add_list("status__in", params.status)
    if assignee_id is not None:
        # A member id: the endpoint resolves it to the user. assignee__in expects
        # a user id and would silently match nothing.
        query["assignee_member_id"] = _serialize_enum_filter(assignee_id)
    if params.severity:
        add_list("severity__in", [SEVERITY_NAME_TO_VALUE[severity] for severity in params.severity])
    if params.score_min is not None:
        query["score__ge"] = params.score_min
    if params.score_max is not None:
        query["score__le"] = params.score_max
    if params.validity:
        add_list("validity__in", [VALIDITY_TO_API.get(validity, validity) for validity in params.validity])
    for name in (
        "detector_group_name",
        "detector_type",
        "detector_category",
        "issue_name",
        "secret_category",
        "secret_family",
        "secret_provider",
    ):
        add_list(f"{name}__in", getattr(params, name))
    add_list("source__in", params.source_ids)
    add_list("source_type__in", _to_api(params.source_type, SOURCE_TYPE_TO_API))
    add_list("source_criticality__in", params.source_criticality)
    if params.occurrence_count_min is not None:
        query["occurrence_count"] = f">={params.occurrence_count_min}"
    add_list("presence__in", params.presence)
    if params.opened_for_days is not None:
        query["opened_for"] = f">={params.opened_for_days}"
    add_list("tags__in", params.tags)
    add_list("public_exposure__in", params.public_exposure)
    add_list("integration__in", _to_api(params.integration, INTEGRATION_TO_API))
    add_list("issue_tracker__in", params.issue_tracker)
    for name in ("has_related_issues", "location", "feedback", "publicly_shared"):
        value = getattr(params, name)
        if value is not None:
            query[name] = str(value).lower()
    add_list("secret_manager_type__in", _to_api(params.secret_manager_type, SECRET_MANAGER_TYPE_TO_API))
    for name in ("secret_manager_instance", "nhi_env", "nhi_policy", "teams"):
        add_list(f"{name}__in", getattr(params, name))
    if params.similar_to is not None:
        query["similar_to"] = params.similar_to
    if params.date_before:
        query["date__le"] = _to_date_only(params.date_before)
    if params.date_after:
        query["date__ge"] = _to_date_only(params.date_after)
    for name in ("secret_scope", "analyzer_status", "custom_tags"):
        add_list(f"{name}__in", getattr(params, name))
    if params.exclude_tags:
        query["tags__nin"] = ",".join(params.exclude_tags)
    return query
