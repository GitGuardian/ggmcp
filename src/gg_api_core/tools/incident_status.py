"""Tools that resolve, ignore or reopen a secret incident, one tool per change and per kind."""

import logging
from collections.abc import Awaitable
from typing import Annotated, Any, Literal, Self

import httpx
from fastmcp.exceptions import ToolError
from pydantic import BaseModel, Field, model_validator

from gg_api_core.client import GitGuardianClient, caused_by_downstream_401
from gg_api_core.tools.ids import NumericId
from gg_api_core.tools.incident_writes import (
    CHANGED_DESCRIPTION,
    IncidentKind,
    apply_or_confirm,
    check_advice,
    incident_reader,
)
from gg_api_core.utils import get_client

logger = logging.getLogger(__name__)

StatusChange = Literal["resolve", "ignore", "reopen"]
# What the incident's status is once each change is made.
_STATUSES_AFTER = {"resolve": {"RESOLVED"}, "ignore": {"IGNORED"}, "reopen": {"TRIGGERED", "ASSIGNED"}}


MAX_BULK_INCIDENTS = 50


class InternalIncidentSelection(BaseModel):
    """Select one incident or a bounded batch, with each ID processed once."""

    incident_id: NumericId | None = Field(default=None, description="One internal incident ID; omit incident_ids")
    incident_ids: list[NumericId] | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_BULK_INCIDENTS,
        description=f"1–{MAX_BULK_INCIDENTS} distinct internal incident IDs; omit incident_id",
    )

    @model_validator(mode="after")
    def check_selection(self) -> Self:
        if (self.incident_id is None) == (self.incident_ids is None):
            raise ValueError("Provide exactly one of incident_id or incident_ids")
        if self.incident_ids is not None and len(set(self.incident_ids)) != len(self.incident_ids):
            raise ValueError("incident_ids must contain distinct IDs")
        return self


class ResolveInternalIncidentParams(InternalIncidentSelection):
    """Parameters for resolving internal incidents with one shared revocation answer."""

    secret_revoked: bool = Field(
        description="Whether the secret was revoked or rotated. Must come from the user: ask, do not assume."
    )


class IgnoreInternalIncidentParams(InternalIncidentSelection):
    """Parameters for ignoring internal incidents with one shared reason."""

    ignore_reason: Literal["test_credential", "false_positive", "low_risk", "invalid"] = Field(
        description="Why the incident is ignored. Must come from the user: ask, do not choose. 'test_credential' "
        "(a secret used for testing), 'false_positive' (not a real secret), 'low_risk' (the secret poses little "
        "risk), 'invalid' (the secret is invalid or inactive)"
    )


class ReopenInternalIncidentParams(BaseModel):
    """Parameters for reopening an internal incident."""

    incident_id: NumericId = Field(description="ID of the internal secret incident")


class ResolvePublicIncidentParams(BaseModel):
    """Parameters for resolving a Public Monitoring incident."""

    incident_id: NumericId = Field(description="ID of the Public Monitoring incident")
    resolve_reason: Literal["revoked", "dmca_request", "source_deleted"] = Field(
        description="Why the incident is resolved. Must come from the user: ask, do not choose. 'revoked' (the "
        "secret was revoked or rotated), 'dmca_request' (taken down through a DMCA request), 'source_deleted' (the "
        "public source holding the secret was deleted)"
    )


class IgnorePublicIncidentParams(BaseModel):
    """Parameters for ignoring a Public Monitoring incident."""

    incident_id: NumericId = Field(description="ID of the Public Monitoring incident")
    ignore_reason: Literal[
        "test_credential", "false_positive", "low_risk", "invalid", "ignore_actor", "ignore_secret"
    ] = Field(
        description="Why the incident is ignored. Must come from the user: ask, do not choose. 'test_credential', "
        "'false_positive', 'low_risk', 'invalid', 'ignore_actor' (ignore the account that leaked it), "
        "'ignore_secret' (ignore this secret)"
    )


class ReopenPublicIncidentParams(BaseModel):
    """Parameters for reopening a Public Monitoring incident."""

    incident_id: NumericId = Field(description="ID of the Public Monitoring incident")


class IncidentStatusResult(BaseModel):
    """The incident after its status changed."""

    incident_kind: IncidentKind = Field(description="Kind of the incident that changed: internal or public")
    incident_id: int = Field(description="ID of the incident that changed")
    action: StatusChange = Field(description="The change that was asked for")
    changed: bool = Field(description=CHANGED_DESCRIPTION)
    status: str | None = Field(description="The incident's status now, such as RESOLVED or IGNORED")
    incident: dict[str, Any] = Field(description="The incident as it is now")


async def _apply(
    client: GitGuardianClient,
    kind: IncidentKind,
    incident_id: int,
    action: StatusChange,
    call: Awaitable[dict[str, Any]],
    *,
    retry_on_rate_limit: bool = True,
) -> IncidentStatusResult:
    """Make the change, and describe the incident it leaves."""
    incident, changed = await apply_or_confirm(
        call,
        incident_reader(client, kind, incident_id, retry_on_rate_limit=retry_on_rate_limit),
        lambda current: current.get("status") in _STATUSES_AFTER[action],
        check_advice(kind),
    )
    return IncidentStatusResult(
        incident_kind=kind,
        incident_id=incident_id,
        action=action,
        changed=changed,
        status=incident.get("status"),
        incident=incident,
    )


class IncidentStatusError(BaseModel):
    """An unsuccessful batch item; changed is unknown for an uncertain write."""

    incident_id: int
    changed: None = None
    error: str = Field(description="Why the change failed, is uncertain, or was skipped")
    skipped: bool = Field(default=False, description="True when this incident was never attempted")


class BulkIncidentStatusResult(BaseModel):
    """One outcome per requested ID, in input order. Errors remain visible in a successful tool response."""

    results: list[IncidentStatusResult | IncidentStatusError]


# Both shapes are JSON objects. Mark the union as an object so FastMCP keeps
# structuredContent flat, preserving the legacy single-ID wire format.
InternalIncidentStatusResult = Annotated[
    IncidentStatusResult | BulkIncidentStatusResult, Field(json_schema_extra={"type": "object"})
]


def _http_error(error: BaseException) -> httpx.HTTPStatusError | None:
    """Find the API response through the ToolError wrappers used for incident writes."""
    current: BaseException | None = error
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        if isinstance(current, httpx.HTTPStatusError):
            return current
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


async def _change_internal_incidents(
    params: ResolveInternalIncidentParams | IgnoreInternalIncidentParams,
) -> InternalIncidentStatusResult:
    client = await get_client()
    action: StatusChange = "resolve" if isinstance(params, ResolveInternalIncidentParams) else "ignore"

    async def change(incident_id: int) -> IncidentStatusResult:
        if isinstance(params, ResolveInternalIncidentParams):
            call = client.resolve_incident(str(incident_id), secret_revoked=params.secret_revoked)
        else:
            call = client.ignore_incident(str(incident_id), ignore_reason=params.ignore_reason)
        return await _apply(
            client, "internal", incident_id, action, call, retry_on_rate_limit=params.incident_ids is None
        )

    # Keep the existing single-ID result and error/authentication behavior.
    if params.incident_id is not None:
        return await change(params.incident_id)

    results: list[IncidentStatusResult | IncidentStatusError] = []
    stopped: str | None = None
    for incident_id in params.incident_ids or []:
        if stopped is not None:
            results.append(IncidentStatusError(incident_id=incident_id, error=stopped, skipped=True))
            continue
        try:
            results.append(await change(incident_id))
        except ToolError as error:
            # Preserve the HTTP 401 challenge that lets MCP clients reauthenticate.
            if caused_by_downstream_401(error):
                raise
            message = str(error)
            api_error = _http_error(error)
            if api_error is not None and api_error.response.status_code == 429:
                retry_after = api_error.response.headers.get("retry-after")
                if retry_after:
                    message += f" Retry-After: {retry_after}."
                stopped = f"Skipped because the API rate limit stopped this batch. {message}"
            results.append(IncidentStatusError(incident_id=incident_id, error=message))
    return BulkIncidentStatusResult(results=results)


async def resolve_internal_incident(
    params: ResolveInternalIncidentParams,
) -> InternalIncidentStatusResult:
    """Resolve one internal incident or a bounded batch."""
    return await _change_internal_incidents(params)


async def ignore_internal_incident(
    params: IgnoreInternalIncidentParams,
) -> InternalIncidentStatusResult:
    """Ignore one internal incident or a bounded batch."""
    return await _change_internal_incidents(params)


async def reopen_internal_incident(params: ReopenInternalIncidentParams) -> IncidentStatusResult:
    """Reopen a resolved or ignored internal secret incident."""
    client = await get_client()
    return await _apply(
        client, "internal", params.incident_id, "reopen", client.reopen_incident(str(params.incident_id))
    )


async def resolve_public_incident(params: ResolvePublicIncidentParams) -> IncidentStatusResult:
    """Resolve a Public Monitoring incident."""
    client = await get_client()
    call = client.resolve_public_incident(str(params.incident_id), resolve_reason=params.resolve_reason)
    return await _apply(client, "public", params.incident_id, "resolve", call)


async def ignore_public_incident(params: IgnorePublicIncidentParams) -> IncidentStatusResult:
    """Ignore a Public Monitoring incident."""
    client = await get_client()
    call = client.ignore_public_incident(str(params.incident_id), ignore_reason=params.ignore_reason)
    return await _apply(client, "public", params.incident_id, "ignore", call)


async def reopen_public_incident(params: ReopenPublicIncidentParams) -> IncidentStatusResult:
    """Reopen a resolved or ignored Public Monitoring incident."""
    client = await get_client()
    call = client.reopen_public_incident(str(params.incident_id))
    return await _apply(client, "public", params.incident_id, "reopen", call)
