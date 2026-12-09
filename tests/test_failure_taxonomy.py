"""One failure verdict supplies ownership, expectedness, and reauthentication."""

import httpx
import pytest
from fastmcp.exceptions import NotFoundError, ResourceError, ToolError
from fastmcp.exceptions import ValidationError as FastMCPValidationError
from mcp.shared.exceptions import MCPError
from mcp.types import INTERNAL_ERROR, INVALID_PARAMS, METHOD_NOT_FOUND

from gg_api_core.client import DownstreamUnauthorizedError
from gg_api_core.failures import _MAX_NESTED_GROUPS, classify_failure
from gg_api_core.model_arguments import ToolBodyError
from gg_api_core.redirects import CrossOriginRedirectError
from gg_api_core.scopes import MissingScopesError


def _caused_by(outer: BaseException, cause: BaseException) -> BaseException:
    outer.__cause__ = cause
    return outer


def _status_error(status: int) -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://api.gitguardian.com/v1/incidents/secrets")
    return httpx.HTTPStatusError("error", request=request, response=httpx.Response(status, request=request))


def _rejected_token() -> DownstreamUnauthorizedError:
    rejected = DownstreamUnauthorizedError("401 for /incidents")
    rejected.__cause__ = _status_error(401)
    return rejected


@pytest.mark.parametrize(
    ("status", "expected"),
    [(400, True), (401, True), (403, True), (404, True), (409, True), (408, False), (429, False), (500, False)],
)
def test_http_status_supplies_evidence_and_expectedness(status, expected):
    """
    GIVEN a tool error raised from an upstream HTTP status
    WHEN the failure is classified
    THEN it carries that status, only 408 and 5xx are server faults, and none asks to sign in again
    """
    failure = classify_failure(_caused_by(ToolError("Tool failed"), _status_error(status)))

    assert failure.upstream_status == status
    assert failure.expected is expected
    assert failure.as_log_fields()["fault"] == ("client" if expected else "server")
    assert not failure.requires_reauthentication  # A bare HTTP status carries no rejected-token marker.


def test_a_wrapped_rejected_token_requires_reauthentication():
    """
    GIVEN a tool error raised from a token the API rejected with a 401
    WHEN the failure is classified
    THEN it is an expected 401 that asks to sign in again, and the rejection is named by its import path
    """
    rejected = _rejected_token()
    failure = classify_failure(_caused_by(ToolError("Sign in again"), rejected))

    assert failure.upstream_status == 401
    assert failure.expected
    assert failure.requires_reauthentication
    assert classify_failure(rejected).error_class == "gg_api_core.client.DownstreamUnauthorizedError"


@pytest.mark.parametrize(
    ("second", "expected", "reauthenticate"),
    [
        pytest.param(_rejected_token(), True, True, id="another-rejected-token"),
        pytest.param(ToolError("Deliberate refusal"), True, False, id="unrelated-refusal"),
        pytest.param(ValueError("Defect"), False, False, id="unrelated-defect"),
    ],
)
def test_reauthentication_requires_every_group_member_to_be_a_rejected_token(second, expected, reauthenticate):
    """
    GIVEN an exception group holding a rejected token and a second failure
    WHEN the failure is classified
    THEN only a second rejected token asks to sign in again, and a defect makes it unexpected
    """
    group = ExceptionGroup("Task group failed", [_rejected_token(), second])
    failure = classify_failure(_caused_by(ToolError("Tool failed"), group))

    assert failure.upstream_status == 401
    assert failure.expected is expected
    assert failure.requires_reauthentication is reauthenticate


def test_a_server_defect_beats_an_api_400_in_the_same_group():
    """
    GIVEN an exception group holding an API 400 and a defect
    WHEN the failure is classified
    THEN the defect wins: it is an unexpected server fault that still carries the 400
    """
    failure = classify_failure(ExceptionGroup("Two failures", [_status_error(400), ValueError("Defect")]))

    assert failure.upstream_status == 400
    assert failure.kind == "unexpected"
    assert failure.as_log_fields()["fault"] == "server"


def test_a_group_of_api_answers_reports_the_one_behind_its_verdict():
    """
    GIVEN an exception group holding an API 404 followed by an API 500
    WHEN the failure is classified
    THEN it is a server fault that reports the 500, not the 404 seen first
    """
    failure = classify_failure(ExceptionGroup("Two upstream failures", [_status_error(404), _status_error(500)]))

    assert not failure.expected
    assert failure.upstream_status == 500


def test_a_suppressed_401_does_not_trigger_reauthentication():
    """
    GIVEN a refusal raised from None while a rejected token was being handled
    WHEN the failure is classified
    THEN the suppressed 401 neither supplies an upstream status nor asks to sign in again
    """
    try:
        try:
            raise _rejected_token()
        except DownstreamUnauthorizedError:
            raise ToolError("Separate refusal") from None
    except ToolError as exc:
        failure = classify_failure(exc)

    assert failure.expected
    assert failure.upstream_status is None
    assert not failure.requires_reauthentication


def test_a_cyclic_cause_terminates_classification():
    """
    GIVEN two exceptions that name each other as their cause
    WHEN the failure is classified, alone or grouped with a rejected token
    THEN classification ends, the failure is unexpected, and it does not ask to sign in again
    """
    first = RuntimeError("First")
    second = RuntimeError("Second")
    first.__cause__ = second
    second.__cause__ = first

    assert not classify_failure(first).expected
    mixed = classify_failure(ExceptionGroup("Cyclic cause and a rejected token", [first, _rejected_token()]))
    assert not mixed.expected
    assert not mixed.requires_reauthentication


def test_a_group_whose_members_were_raised_from_it_terminates_classification():
    """
    GIVEN an exception group whose two members were each raised from the group itself
    WHEN the failure is classified
    THEN classification returns promptly, and the failure is unexpected
    """
    first, second = RuntimeError("First"), RuntimeError("Second")
    group = ExceptionGroup("Members raised from their own group", [first, second])
    first.__cause__ = group
    second.__cause__ = group

    assert not classify_failure(group).expected


def test_deep_groups_with_shared_members_do_not_exhaust_the_failure_handler():
    """
    GIVEN 1200 levels of exception groups, each holding the level below twice
    WHEN the failure is classified
    THEN classification returns without exhausting the stack, and the failure is unexpected
    """
    group: Exception = ValueError("Defect")
    for _ in range(1200):
        group = ExceptionGroup("Shared failure", [group, group])

    assert not classify_failure(group).expected


def test_upstream_evidence_survives_groups_nested_too_deep_to_classify():
    """
    GIVEN an API refusal nested in more exception groups than the classifier walks
    WHEN the failure is classified
    THEN it is unexpected, and still carries the upstream status that withholds exception text
    """
    group: BaseException = _status_error(404)
    for _ in range(_MAX_NESTED_GROUPS + 1):
        group = ExceptionGroup("Nested failure", [group])

    failure = classify_failure(group)

    assert not failure.expected
    assert failure.upstream_status == 404


@pytest.mark.parametrize(
    ("exception", "expected"),
    [
        pytest.param(
            _caused_by(FastMCPValidationError("Invalid arguments"), ValueError("Parser rejected input")),
            True,
            id="bad-arguments",
        ),
        pytest.param(ToolError("An ignore reason is required"), True, id="deliberate-refusal"),
        pytest.param(MissingScopesError("assign_incident", ["incidents:write"]), True, id="missing-scopes"),
        pytest.param(_caused_by(ToolError("Tool failed"), KeyError("results")), False, id="bug"),
        pytest.param(_caused_by(ToolBodyError("Bad response shape"), ValueError("x")), False, id="bad-response"),
        pytest.param(CrossOriginRedirectError("Redirected"), False, id="cross-origin-redirect"),
        pytest.param(httpx.ReadTimeout("Timed out"), False, id="timeout"),
        # FastMCP raises an unknown tool, resource or prompt bare, and answers it with an MCPError raised from it.
        pytest.param(NotFoundError("Unknown resource: 'gitguardian://missing'"), True, id="lookup-miss"),
        pytest.param(
            _caused_by(MCPError(code=INVALID_PARAMS, message="Resource not found"), NotFoundError("Unknown resource")),
            True,
            id="answered-lookup-miss",
        ),
        pytest.param(MCPError(code=METHOD_NOT_FOUND, message="Method not found"), True, id="method-not-found"),
        pytest.param(_caused_by(NotFoundError("Lookup failed"), RuntimeError("Defect")), False, id="lookup-defect"),
        pytest.param(
            _caused_by(
                MCPError(code=INVALID_PARAMS, message="Resource not found"),
                _caused_by(NotFoundError("Lookup failed"), RuntimeError("Defect")),
            ),
            False,
            id="answered-lookup-defect",
        ),
        pytest.param(_caused_by(ToolError("Tool failed"), NotFoundError("Dependency missing")), False, id="tool-miss"),
        pytest.param(
            _caused_by(
                MCPError(code=INTERNAL_ERROR, message="Error reading resource"),
                _caused_by(ResourceError("Error reading resource"), NotFoundError("Dependency missing")),
            ),
            False,
            id="resource-read-miss",
        ),
        pytest.param(MCPError(code=INTERNAL_ERROR, message="Request failed"), False, id="mcp-internal-error"),
        pytest.param(
            _caused_by(ToolError("Tool failed"), MCPError(code=METHOD_NOT_FOUND, message="Method not found")),
            False,
            id="tool-method-not-found",
        ),
    ],
)
def test_failures_without_http_status(exception, expected):
    """
    GIVEN a failure that no upstream HTTP status explains
    WHEN the failure is classified
    THEN only bad arguments, deliberate refusals, missing scopes and bare dispatch refusals are expected
    """
    failure = classify_failure(exception)

    assert failure.expected is expected
    assert failure.upstream_status is None
    assert not failure.requires_reauthentication


def test_missing_scopes_survive_a_wrapper():
    """
    GIVEN a tool error raised from a missing-scopes refusal
    WHEN the failure's log fields are built
    THEN they name the missing scopes
    """
    missing = MissingScopesError("assign_incident", ["incidents:write"])
    failure = classify_failure(_caused_by(ToolError("Call failed"), missing))

    assert failure.as_log_fields()["missing_scopes"] == ["incidents:write"]


def test_plain_errors_omit_absent_log_fields():
    """
    GIVEN a plain defect with no upstream status and no missing scopes
    WHEN the failure's log fields are built
    THEN they hold only the error class, the fault and the failure kind
    """
    assert classify_failure(ValueError("boom")).as_log_fields() == {
        "error_class": "ValueError",
        "fault": "server",
        "failure_kind": "unexpected",
    }
