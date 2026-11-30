"""Read-path incident tools: list_internal_incidents, count_internal_incidents, get_internal_incident,
list_internal_occurrences.

These are the highest-traffic tools of the remote server. The tests pin the
exact wire contract with the GitGuardian API (paths, query params, and their
serialization) and the reshaping applied to responses, so any refactor of the
functional core that drifts either side fails here.
"""

import json
from http import HTTPStatus

import httpx
import pytest

from gg_api_core.client import DEFAULT_PAGINATION_MAX_BYTES, MAX_PAGINATION_PAGES
from tests.e2e.harness import (
    TEST_MEMBER_ID,
    call_tool,
    rpc,
    sent_params,
    token_info,
    tool_error_text,
    tool_output,
)

INCIDENT = {"id": 77, "status": "TRIGGERED", "severity": "high", "detector": {"name": "aws_iam"}}

DEFAULT_LIST_QUERY = {
    "page": "1",
    "page_size": "20",
    "ordering": "-date",
    "status__in": "TRIGGERED,ASSIGNED,RESOLVED",
    "severity__in": "10,20,30,100",
    "validity__in": "valid,failed_to_check,no_checker,not_checked",
    "tags__nin": "TEST_FILE,FALSE_POSITIVE,CHECK_RUN_SKIP_FALSE_POSITIVE,CHECK_RUN_SKIP_LOW_RISK,CHECK_RUN_SKIP_TEST_CRED",
}

# Turns off the filters list_internal_incidents and count_internal_incidents apply by default.
NO_DEFAULT_FILTERS = {"status": None, "severity": None, "validity": None, "exclude_tags": None}

INCIDENT_ENDPOINTS = {
    "list_internal_incidents": "/incidents-for-mcp",
    "count_internal_incidents": "/incidents-for-mcp/count",
}


class TestListIncidents:
    async def test_default_call_applies_the_opinionated_filters(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN no explicit filters
        WHEN list_internal_incidents is called
        THEN the API receives the documented default filters (open statuses,
             low/info severity excluded, noise tags excluded) and the response
             is reshaped with pagination flags and the applied-filter echo
        """
        route = gg_api.get("/incidents-for-mcp").respond(
            200, json={"results": [INCIDENT], "count": 1, "next": None, "previous": None}
        )

        result = await call_tool(mcp_client, "list_internal_incidents", {})

        assert sent_params(route) == DEFAULT_LIST_QUERY
        output = tool_output(result)
        assert output["incidents"] == [INCIDENT]
        assert output["per_page"] == 20
        assert output["has_more"] is False
        assert output["stop_reason"] == "end"
        assert output["next_arguments"] is None
        assert output["applied_filters"]["status"] == ["TRIGGERED", "ASSIGNED", "RESOLVED"]

    async def test_filters_serialize_to_the_api_dialect(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN severity names, source ids, booleans, a count floor and a date
        WHEN list_internal_incidents is called
        THEN they serialize as severity codes, source__in, lowercase booleans,
             a ">=N" operator string, and a date-only bound
        """
        route = gg_api.get("/incidents-for-mcp").respond(200, json={"results": [], "next": None, "previous": None})

        await call_tool(
            mcp_client,
            "list_internal_incidents",
            {
                "severity": ["critical", "high"],
                "source_ids": [11, 22],
                "publicly_shared": True,
                "occurrence_count_min": 3,
                "date_after": "2026-07-01T15:30:00Z",
                "status": None,
                "validity": None,
                "exclude_tags": None,
            },
        )

        params = sent_params(route)
        assert params["severity__in"] == "10,20"
        assert params["source__in"] == "11,22"
        assert params["publicly_shared"] == "true"
        assert params["occurrence_count"] == ">=3"
        assert params["date__ge"] == "2026-07-01"
        assert "status__in" not in params
        assert "validity__in" not in params
        assert "tags__nin" not in params

    @pytest.mark.xfail(
        strict=True,
        reason="mine=True is not rejected clearly for service tokens",
    )
    async def test_service_token_without_member_id_rejects_mine_filter(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN a service token without a member ID
        WHEN list_internal_incidents is called with mine=True
        THEN the tool fails clearly without querying unfiltered incidents
        """
        gg_api.get("/api_tokens/self").respond(200, json=token_info(member_id=None))
        incidents = gg_api.get("/incidents-for-mcp").respond(200, json={"results": []})

        result = await call_tool(mcp_client, "list_internal_incidents", {"mine": True})

        assert "mine" in tool_error_text(result).lower()
        assert not incidents.called

    async def test_get_all_accumulates_page_number_pagination_until_exhausted(
        self, mcp_client, gg_api, mock_token_scopes
    ):
        """
        GIVEN two pages of incidents
        WHEN list_internal_incidents is called with get_all=True
        THEN both pages are fetched and merged into a single response
        """
        pages = {
            "1": {"results": [{"id": 1}], "next": "https://api.gitguardian.com/v1/incidents-for-mcp?page=2"},
            "2": {"results": [{"id": 2}], "next": None},
        }
        route = gg_api.get("/incidents-for-mcp").mock(
            side_effect=lambda request: httpx.Response(200, json=pages[request.url.params["page"]])
        )

        result = await call_tool(mcp_client, "list_internal_incidents", {"get_all": True})

        assert route.call_count == 2
        output = tool_output(result)
        assert [i["id"] for i in output["incidents"]] == [1, 2]
        assert output["has_more"] is False
        assert output["stop_reason"] == "end"

    async def test_get_all_cut_by_the_size_cap_resumes_at_the_dropped_page(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN three pages whose second page would push the result past the size cap
        WHEN list_internal_incidents is called with get_all=True, then again with the next_arguments it returns
        THEN the first call returns page 1 only and says the size budget stopped it, and the second call returns
             the page it dropped
        """
        big = "x" * (DEFAULT_PAGINATION_MAX_BYTES * 3 // 5)
        pages = {
            str(n): {
                "results": [{"id": n, "note": big}],
                "next": None if n == 3 else f"https://api.gitguardian.com/v1/incidents-for-mcp?page={n + 1}",
            }
            for n in (1, 2, 3)
        }
        gg_api.get("/incidents-for-mcp").mock(
            side_effect=lambda request: httpx.Response(200, json=pages[request.url.params["page"]])
        )

        first = tool_output(await call_tool(mcp_client, "list_internal_incidents", {"get_all": True}))
        resumed = tool_output(await call_tool(mcp_client, "list_internal_incidents", first["next_arguments"]))

        assert [i["id"] for i in first["incidents"]] == [1]
        assert first["has_more"] is True
        assert first["stop_reason"] == "size_budget"
        assert first["next_arguments"] == {"get_all": True, "cursor": "2:5", "per_page": 5}
        assert [i["id"] for i in resumed["incidents"]] == [2]

    async def test_get_all_cut_by_the_page_cap_reports_the_last_page_it_returned(
        self, mcp_client, gg_api, mock_token_scopes
    ):
        """
        GIVEN more pages than the get_all page cap
        WHEN list_internal_incidents is called with get_all=True
        THEN the result says the page limit stopped it, and its next_arguments resume at the first page it left out
        """
        gg_api.get("/incidents-for-mcp").mock(
            side_effect=lambda request: httpx.Response(
                200,
                json={
                    "results": [{"id": int(request.url.params["page"])}],
                    "next": "https://api.gitguardian.com/v1/incidents-for-mcp?page=next",
                },
            )
        )

        output = tool_output(await call_tool(mcp_client, "list_internal_incidents", {"get_all": True}))

        assert [i["id"] for i in output["incidents"]] == list(range(1, MAX_PAGINATION_PAGES + 1))
        assert output["has_more"] is True
        assert output["stop_reason"] == "page_limit"
        assert output["next_arguments"]["cursor"] == f"{MAX_PAGINATION_PAGES + 1}:5"

    @staticmethod
    def _paged_incidents(total: int, note_bytes: int = 0):
        """A paged /incidents-for-mcp: page p of size s holds ids (p-1)*s+1 to p*s, up to total."""

        def respond(request: httpx.Request) -> httpx.Response:
            page, size = int(request.url.params["page"]), int(request.url.params["page_size"])
            ids = range((page - 1) * size + 1, min(page * size, total) + 1)
            more = page * size < total
            return httpx.Response(
                200,
                json={
                    "results": [{"id": i, "note": "x" * note_bytes} for i in ids],
                    "next": "https://api.gitguardian.com/v1/incidents-for-mcp?page=next" if more else None,
                    "previous": None,
                },
            )

        return respond

    async def test_get_all_stays_within_its_budget_whatever_page_size_is_asked(
        self, mcp_client, gg_api, mock_token_scopes
    ):
        """
        GIVEN incidents of about 3 KB each, and get_all asked for pages of 100
        WHEN list_internal_incidents is called
        THEN it fetches small pages, stops within its size budget, and says how to continue
        """
        route = gg_api.get("/incidents-for-mcp").mock(side_effect=self._paged_incidents(total=500, note_bytes=3000))

        output = tool_output(await call_tool(mcp_client, "list_internal_incidents", {"get_all": True, "per_page": 100}))

        returned = [i["id"] for i in output["incidents"]]
        assert {call.request.url.params["page_size"] for call in route.calls} == {"5"}
        assert len(json.dumps(output["incidents"])) <= DEFAULT_PAGINATION_MAX_BYTES
        assert returned == list(range(1, len(returned) + 1))
        assert len(returned) % 5 == 0
        assert output["per_page"] == 5
        assert output["has_more"] is True
        assert output["stop_reason"] == "size_budget"
        assert output["next_arguments"]["cursor"] == f"{len(returned) // 5 + 1}:5"

    async def test_get_all_resumed_with_the_page_and_size_it_returns_skips_and_repeats_nothing(
        self, mcp_client, gg_api, mock_token_scopes
    ):
        """
        GIVEN 40 incidents of about 3 KB each, more than one get_all call can hold
        WHEN get_all is called again with the next_arguments it returns, until has_more is false
        THEN every incident comes back exactly once, in order
        """
        gg_api.get("/incidents-for-mcp").mock(side_effect=self._paged_incidents(total=40, note_bytes=3000))

        seen: list[int] = []
        arguments = {"get_all": True, "per_page": 100}
        for _ in range(10):
            output = tool_output(await call_tool(mcp_client, "list_internal_incidents", arguments))
            assert len(json.dumps(output["incidents"])) <= DEFAULT_PAGINATION_MAX_BYTES
            seen.extend(i["id"] for i in output["incidents"])
            if not output["has_more"]:
                break
            arguments = output["next_arguments"]

        assert seen == list(range(1, 41))

    @pytest.mark.parametrize(
        ("page", "page_size", "fetched_page_size"),
        [(4, 20, "5"), (3, 7, "1"), (2, 12, "4"), (1, 100, "5")],
    )
    async def test_get_all_from_a_cursor_starts_where_its_page_starts(
        self, mcp_client, gg_api, mock_token_scopes, page, page_size, fetched_page_size
    ):
        """
        GIVEN 200 incidents
        WHEN get_all is called with a cursor naming a page counted in pages of another page size
        THEN its first incident is the one that page starts with, fetched at a page size that divides that one
        """
        route = gg_api.get("/incidents-for-mcp").mock(side_effect=self._paged_incidents(total=200))

        output = tool_output(
            await call_tool(mcp_client, "list_internal_incidents", {"get_all": True, "cursor": f"{page}:{page_size}"})
        )

        assert output["incidents"][0]["id"] == (page - 1) * page_size + 1
        assert {call.request.url.params["page_size"] for call in route.calls} == {fetched_page_size}
        assert output["per_page"] == int(fetched_page_size)

    @pytest.mark.parametrize("more", [True, False])
    async def test_a_single_page_reports_more_results_as_the_other_list_tools_do(
        self, mcp_client, gg_api, mock_token_scopes, more
    ):
        """
        GIVEN a page of incidents, with or without a next page
        WHEN list_internal_incidents is called without get_all
        THEN has_more, stop_reason and next_arguments say whether more incidents match, as in the other list tools
        """
        gg_api.get("/incidents-for-mcp").mock(side_effect=self._paged_incidents(total=10 if more else 5))

        output = tool_output(await call_tool(mcp_client, "list_internal_incidents", {"per_page": 5}))

        assert output["has_more"] is more
        assert output["stop_reason"] == ("page" if more else "end")
        assert output["next_arguments"] == ({"per_page": 5, "cursor": "2:5"} if more else None)

    @pytest.mark.parametrize("cursor", ["2", "abc", "0:5", "2:0", "2:101", "2:5:1"])
    async def test_a_cursor_it_did_not_return_is_refused(self, mcp_client, gg_api, mock_token_scopes, cursor):
        """
        GIVEN a cursor that is not one list_internal_incidents returns
        WHEN it is passed
        THEN the call fails saying to pass next_arguments as given, and the API is never called
        """
        route = gg_api.get("/incidents-for-mcp").respond(200, json={"results": [], "next": None})

        result = await call_tool(mcp_client, "list_internal_incidents", {"cursor": cursor})

        assert "pass next_arguments from a previous result as given" in tool_error_text(result)
        assert not route.called

    @pytest.mark.parametrize(
        ("filters", "expected"),
        [
            pytest.param(
                {"source_criticality": ["critical", "high"]},
                {"source_criticality__in": "critical,high"},
                id="source-criticality",
            ),
            pytest.param(
                {"detector_group_name": ["AWS Keys"]}, {"detector_group_name__in": "AWS Keys"}, id="detector-group"
            ),
            pytest.param(
                {"detector_category": ["specific"]}, {"detector_category__in": "specific"}, id="detector-category"
            ),
            pytest.param({"presence": ["present"]}, {"presence__in": "present"}, id="presence"),
            pytest.param(
                {"issue_tracker": ["jira_cloud_notifier"]},
                {"issue_tracker__in": "jira_cloud_notifier"},
                id="issue-tracker",
            ),
            pytest.param(
                {"secret_manager_type": ["hashicorpvault", "awssecretsmanager"]},
                {"secret_manager_type__in": "hashicorpvault,awssecretsmanager"},
                id="secret-manager-type",
            ),
            pytest.param({"teams": [1]}, {"teams__in": "1"}, id="teams"),
            pytest.param({"search": "aws"}, {"search": "aws"}, id="search"),
            pytest.param(
                {"date_after": "2024-01-01", "date_before": "2025-12-31"},
                {"date__ge": "2024-01-01", "date__le": "2025-12-31"},
                id="date-range",
            ),
        ],
    )
    async def test_each_filter_maps_to_its_api_parameter(
        self, mcp_client, gg_api, mock_token_scopes, filters, expected
    ):
        """
        GIVEN one tool filter
        WHEN list_internal_incidents is called
        THEN the API receives it under its own query parameter, serialized the
             way the API expects
        """
        route = gg_api.get("/incidents-for-mcp").respond(200, json={"results": [], "next": None, "previous": None})

        await call_tool(mcp_client, "list_internal_incidents", filters)

        params = sent_params(route)
        assert {key: params.get(key) for key in expected} == expected


@pytest.mark.parametrize("tool_name", ["list_internal_incidents", "count_internal_incidents"])
class TestSharedIncidentFilters:
    @pytest.mark.parametrize(
        ("filters", "expected_query", "expected_echo"),
        [
            pytest.param(
                {
                    "score_min": 0,
                    "score_max": 0,
                    "occurrence_count_min": 0,
                    "opened_for_days": 0,
                    "assignee_id": 0,
                    "has_related_issues": False,
                    "location": False,
                    "feedback": False,
                    "publicly_shared": False,
                },
                {
                    "score__ge": "0",
                    "score__le": "0",
                    "occurrence_count": ">=0",
                    "opened_for": ">=0",
                    "assignee_member_id": "0",
                    "has_related_issues": "false",
                    "location": "false",
                    "feedback": "false",
                    "publicly_shared": "false",
                },
                {
                    "score_min": 0,
                    "score_max": 0,
                    "assignee_id": 0,
                    "has_related_issues": False,
                    "location": False,
                    "feedback": False,
                    "publicly_shared": False,
                },
                id="zero-and-false",
            ),
            pytest.param(
                {"status": [], "severity": [], "validity": [], "exclude_tags": []},
                {},
                {},
                id="empty-lists-clear-defaults",
            ),
            pytest.param(
                {"severity": ["CRITICAL", "High"], "status": ["resolved"]},
                {"severity__in": "10,20", "status__in": "RESOLVED"},
                {"severity": ["critical", "high"], "status": ["RESOLVED"]},
                id="values-in-any-case",
            ),
        ],
    )
    async def test_filter_edge_cases_preserve_query_and_echo(
        self, mcp_client, gg_api, mock_token_scopes, tool_name, filters, expected_query, expected_echo
    ):
        """
        GIVEN zero, false, empty, or mixed-type filter values
        WHEN either internal incident tool is called
        THEN query serialization and the applied-filter echo retain their existing behavior
        """
        route = gg_api.get(INCIDENT_ENDPOINTS[tool_name]).respond(
            200, json={"results": [], "count": 0, "next": None, "previous": None}
        )

        result = await call_tool(mcp_client, tool_name, {**NO_DEFAULT_FILTERS, **filters})

        pagination = (
            {"page": "1", "page_size": "20", "ordering": "-date"} if tool_name == "list_internal_incidents" else {}
        )
        assert sent_params(route) == {**pagination, **expected_query}
        # The existing echo omits zero occurrence/day floors even though the API receives them.
        assert tool_output(result)["applied_filters"] == expected_echo

    @pytest.mark.parametrize(
        ("filters", "expected_query"),
        [
            pytest.param(
                {"source_type": ["github"]},
                {"source_type__in": "gh_repository,ghe_repository"},
                id="source-type-covering-two",
            ),
            pytest.param(
                {"source_type": ["gitlab", "slack", "servicenow", "aws_ecr"]},
                {"source_type__in": "gl_project,slack_channel,servicenow_table,aws_ecr_repository"},
                id="source-types-renamed",
            ),
            pytest.param(
                {"source_type": ["sharepoint_online", "sharepoint_online_drive", "custom_source"]},
                {"source_type__in": "sharepoint_online_drive,sharepoint_online_pages,custom_source"},
                id="source-types-sent-once",
            ),
            pytest.param(
                {"integration": ["github", "github_enterprise_server", "gitlab"]},
                {"integration__in": "gh,ghe,gl"},
                id="integrations-renamed",
            ),
            pytest.param(
                {"integration": ["bitbucket", "bitbucket_cloud", "azure_devops", "slack"]},
                {"integration__in": "bb,bb_cloud,ado,slack"},
                id="integrations-renamed-and-kept",
            ),
            pytest.param(
                {"issue_tracker": ["jira_cloud_notifier", "jira_data_center_notifier", "servicenow"]},
                {"issue_tracker__in": "jira_cloud_notifier,jira_data_center_notifier,servicenow"},
                id="issue-tracker",
            ),
            pytest.param(
                {"public_exposure": ["source_publicly_visible", "public_incident_linked", "leaked_outside_perimeter"]},
                {"public_exposure__in": "source_publicly_visible,public_incident_linked,leaked_outside_perimeter"},
                id="public-exposure",
            ),
            pytest.param(
                {"source_criticality": ["critical", "high", "medium", "low", "unknown"]},
                {"source_criticality__in": "critical,high,medium,low,unknown"},
                id="source-criticality",
            ),
            pytest.param({"presence": ["present", "removed"]}, {"presence__in": "present,removed"}, id="presence"),
            pytest.param(
                {"secret_manager_type": ["hashicorpvault", "none"]},
                {"secret_manager_type__in": "hashicorpvault,NONE"},
                id="secret-manager-type",
            ),
            pytest.param(
                {"source_type": "GitHub", "integration": "GitLab", "presence": "Present"},
                {"source_type__in": "gh_repository,ghe_repository", "integration__in": "gl", "presence__in": "present"},
                id="single-values-in-any-case",
            ),
        ],
    )
    async def test_closed_vocabulary_filters_are_sent_in_the_endpoint_vocabulary(
        self, mcp_client, gg_api, mock_token_scopes, tool_name, filters, expected_query
    ):
        """
        GIVEN filters whose values are a closed vocabulary, some named differently by the endpoint
        WHEN either internal incident tool is called
        THEN the endpoint receives exactly its own values for them
        """
        route = gg_api.get(INCIDENT_ENDPOINTS[tool_name]).respond(
            200, json={"results": [], "count": 0, "next": None, "previous": None}
        )

        await call_tool(mcp_client, tool_name, {**NO_DEFAULT_FILTERS, **filters})

        pagination = (
            {"page": "1", "page_size": "20", "ordering": "-date"} if tool_name == "list_internal_incidents" else {}
        )
        assert sent_params(route) == {**pagination, **expected_query}

    @pytest.mark.parametrize(
        ("field", "value", "allowed"),
        [
            pytest.param("source_type", "unicorn", "'github'", id="source-type"),
            pytest.param("source_type", "gh_repository", "'github'", id="source-type-endpoint-name"),
            pytest.param("integration", "unicorn", "'github_enterprise_server'", id="integration"),
            pytest.param("integration", "gh", "'github_enterprise_server'", id="integration-endpoint-name"),
            pytest.param("issue_tracker", "jira", "'jira_cloud_notifier'", id="issue-tracker"),
            pytest.param("public_exposure", "public", "'leaked_outside_perimeter'", id="public-exposure"),
            pytest.param("source_criticality", "info", "'critical'", id="source-criticality"),
            pytest.param("presence", "unicorn", "'present' or 'removed'", id="presence"),
            pytest.param("secret_manager_type", "vault", "'hashicorpvault'", id="secret-manager-type"),
            pytest.param("severity", "blocker", "'critical'", id="severity"),
            pytest.param("validity", "not_checked", "'unknown'", id="validity"),
            pytest.param("status", "OPENED", "'TRIGGERED'", id="status"),
        ],
    )
    async def test_a_value_outside_a_closed_vocabulary_is_refused_before_the_api(
        self, mcp_client, gg_api, mock_token_scopes, tool_name, field, value, allowed
    ):
        """
        GIVEN one supported and one unsupported value for a closed-vocabulary filter
        WHEN either internal incident tool is called
        THEN the call fails naming the filter and its allowed values, and the incidents API is never queried
        """
        route = gg_api.get(INCIDENT_ENDPOINTS[tool_name]).respond(200, json={"results": [], "count": 0})
        supported = {"status": "RESOLVED", "severity": "high", "validity": "valid"}.get(field)

        result = await call_tool(mcp_client, tool_name, {field: [supported, value] if supported else [value]})

        error = tool_error_text(result)
        assert f"Invalid arguments for tool '{tool_name}': {field}." in error
        assert allowed in error
        assert not route.called

    async def test_mine_conflicting_with_assignee_id_short_circuits(
        self, mcp_client, gg_api, mock_token_scopes, tool_name
    ):
        """
        GIVEN mine=True together with a different explicit assignee_id
        WHEN either internal incident tool is called
        THEN a conflict error is returned and the incidents API is never queried
        """
        gg_api.get(f"/members/{TEST_MEMBER_ID}").respond(200, json={"id": TEST_MEMBER_ID})
        incidents = gg_api.get(INCIDENT_ENDPOINTS[tool_name]).respond(200, json={"results": [], "count": 0})

        result = await call_tool(mcp_client, tool_name, {"mine": True, "assignee_id": 1})

        assert tool_error_text(result).startswith(f"Conflict: 'mine=True' implies assignee_id={TEST_MEMBER_ID}")
        assert not incidents.called


@pytest.mark.parametrize("tool_name", ["list_internal_incidents", "count_internal_incidents"])
class TestSharedIncidentErrors:
    async def test_a_rejected_token_triggers_reauthentication(self, mcp_client, gg_api, mock_token_scopes, tool_name):
        """
        GIVEN the API rejecting the token with 401
        WHEN either internal incident tool is called
        THEN the response asks the MCP client to authenticate again
        """
        gg_api.get(INCIDENT_ENDPOINTS[tool_name]).respond(
            status_code=HTTPStatus.UNAUTHORIZED,
            json={"detail": "Invalid API key."},
        )

        response = await rpc(mcp_client, "tools/call", {"name": tool_name, "arguments": {}})

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert "www-authenticate" in response.headers


class TestCountIncidents:
    async def test_count_mine_filters_on_the_resolved_member(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN mine=True
        WHEN count_internal_incidents is called
        THEN the count query filters on the caller's member id
        """
        gg_api.get(f"/members/{TEST_MEMBER_ID}").respond(200, json={"id": TEST_MEMBER_ID})
        route = gg_api.get("/incidents-for-mcp/count").respond(200, json={"count": 2})

        result = await call_tool(mcp_client, "count_internal_incidents", {"mine": True})

        assert sent_params(route)["assignee_member_id"] == str(TEST_MEMBER_ID)
        assert tool_output(result)["count"] == 2


class TestGetIncident:
    async def test_incident_is_fetched_by_id_and_wrapped(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN an incident id
        WHEN get_internal_incident is called with defaults
        THEN the incident endpoint is hit without query params and the raw
             incident is returned under the incident key
        """
        route = gg_api.get("/incidents/secrets/77").respond(200, json=INCIDENT)

        result = await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77})

        assert str(route.calls.last.request.url) == "https://api.gitguardian.com/v1/incidents/secrets/77"
        assert tool_output(result) == {"incident": INCIDENT}

    async def test_call_tool_result_carries_both_structured_and_text_content(
        self, mcp_client, gg_api, mock_token_scopes
    ):
        """
        GIVEN a successful tool call in stateless JSON mode
        WHEN the raw CallToolResult is inspected
        THEN it carries the payload both as structuredContent and as JSON text,
             with isError false
        """
        gg_api.get("/incidents/secrets/77").respond(200, json=INCIDENT)

        result = await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77})

        assert result["isError"] is False
        assert result["structuredContent"] == {"incident": INCIDENT}
        assert result["content"][0]["type"] == "text"
        assert json.loads(result["content"][0]["text"]) == {"incident": INCIDENT}

    async def test_zero_occurrences_is_forwarded_not_dropped(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN with_occurrences=0
        WHEN get_internal_incident is called
        THEN the API is asked for no occurrences explicitly, instead of falling
             back to its default of 20
        """
        route = gg_api.get("/incidents/secrets/77").respond(200, json=INCIDENT)

        await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77, "with_occurrences": 0})

        assert sent_params(route) == {"with_occurrences": "0"}


ACTIVITY_LOG = [
    {"id": 2, "content": {"type": "note", "comment": "Rotating the key today"}},
    {"id": 1, "content": {"type": "action", "content_key": "TRIGGER", "data": {}}},
]


class TestGetIncidentHistory:
    async def test_history_is_not_read_unless_asked_for(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN an incident id and no with_history
        WHEN get_internal_incident is called
        THEN the activity log is not requested and the output has no history key
        """
        gg_api.get("/incidents/secrets/77").respond(200, json=INCIDENT)
        history_route = gg_api.get("/incidents/secrets/77/activity-logs").respond(200, json=ACTIVITY_LOG)

        result = await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77})

        assert not history_route.called
        assert tool_output(result) == {"incident": INCIDENT}

    async def test_with_history_returns_the_activity_log_alongside_the_incident(
        self, mcp_client, gg_api, mock_token_scopes
    ):
        """
        GIVEN an incident with two activity log entries
        WHEN get_internal_incident is called with with_history=true
        THEN the 50 most recent entries are requested, newest first, and returned under history with has_more false
        """
        gg_api.get("/incidents/secrets/77").respond(200, json=INCIDENT)
        history_route = gg_api.get("/incidents/secrets/77/activity-logs").respond(200, json=ACTIVITY_LOG)

        result = await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77, "with_history": True})

        assert sent_params(history_route) == {"per_page": "50", "ordering": "-created_at"}
        assert tool_output(result) == {
            "incident": INCIDENT,
            "history": {"entries": ACTIVITY_LOG, "has_more": False, "unavailable_reason": None},
        }

    async def test_a_longer_history_says_more_entries_exist(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN an activity log with a next page
        WHEN get_internal_incident is called with with_history=true
        THEN history.has_more is true
        """
        gg_api.get("/incidents/secrets/77").respond(200, json=INCIDENT)
        gg_api.get("/incidents/secrets/77/activity-logs").respond(
            200,
            json=ACTIVITY_LOG,
            headers={
                "Link": '<https://api.gitguardian.com/v1/incidents/secrets/77/activity-logs?cursor=abc>; rel="next"'
            },
        )

        result = await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77, "with_history": True})

        assert tool_output(result)["history"]["has_more"] is True

    async def test_an_unreadable_history_still_returns_the_incident(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN an activity log the API refuses with a 403
        WHEN get_internal_incident is called with with_history=true
        THEN the incident is returned, and history says why it could not be read
        """
        gg_api.get("/incidents/secrets/77").respond(200, json=INCIDENT)
        gg_api.get("/incidents/secrets/77/activity-logs").respond(403, json={"detail": "Insufficient permissions."})

        result = await call_tool(mcp_client, "get_internal_incident", {"incident_id": 77, "with_history": True})

        output = tool_output(result)
        assert output["incident"] == INCIDENT
        assert output["history"]["entries"] == []
        assert "403" in output["history"]["unavailable_reason"]
        assert "Insufficient permissions." in output["history"]["unavailable_reason"]

    async def test_a_rejected_token_on_the_history_asks_to_authenticate_again(
        self, mcp_client, gg_api, mock_token_scopes
    ):
        """
        GIVEN a token the API rejects with a 401 on the activity log
        WHEN get_internal_incident is called with with_history=true
        THEN the response asks the MCP client to authenticate again
        """
        gg_api.get("/incidents/secrets/77").respond(200, json=INCIDENT)
        gg_api.get("/incidents/secrets/77/activity-logs").respond(401, json={"detail": "Invalid API key."})

        response = await rpc(
            mcp_client,
            "tools/call",
            {"name": "get_internal_incident", "arguments": {"incident_id": 77, "with_history": True}},
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert "www-authenticate" in response.headers


class TestListRepoOccurrences:
    async def test_occurrences_query_and_cursor_pagination(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN a source id and a next page advertised via the Link header
        WHEN list_internal_occurrences is called
        THEN the query carries the default noise filters, and next_arguments hand back the decoded cursor
             with has_more=True
        """
        occurrence = {"id": 9, "incident_id": 77, "filepath": "src/config.py"}
        route = gg_api.get("/occurrences/secrets").respond(
            200,
            json={"results": [occurrence]},
            headers={"Link": '<https://api.gitguardian.com/v1/occurrences/secrets?cursor=cD0yMDI2%3D%3D>; rel="next"'},
        )

        result = await call_tool(mcp_client, "list_internal_occurrences", {"source_id": 55})

        params = sent_params(route)
        assert params["source_id"] == "55"
        assert params["with_sources"] == "false"
        assert params["per_page"] == "20"
        assert params["status"] == "TRIGGERED,ASSIGNED,RESOLVED"
        assert params["severity"] == "critical,high,medium,unknown"
        assert params["validity"] == "valid,failed_to_check,no_checker,unknown"
        assert params["exclude_tags"] == (
            "TEST_FILE,FALSE_POSITIVE,CHECK_RUN_SKIP_FALSE_POSITIVE,CHECK_RUN_SKIP_LOW_RISK,CHECK_RUN_SKIP_TEST_CRED"
        )
        output = tool_output(result)
        assert output["occurrences"] == [occurrence]
        assert output["has_more"] is True
        assert output["stop_reason"] == "page"
        assert output["next_arguments"] == {"source_id": 55, "cursor": "cD0yMDI2==", "per_page": 20}

    async def test_mine_filters_on_the_token_member_id(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN mine=True
        WHEN list_internal_occurrences is called
        THEN the member id from /api_tokens/self is sent as incident_assignee_id
        """
        route = gg_api.get("/occurrences/secrets").respond(200, json={"results": []})

        await call_tool(mcp_client, "list_internal_occurrences", {"mine": True})

        assert sent_params(route)["incident_assignee_id"] == str(TEST_MEMBER_ID)
        assert "assignee_id" not in sent_params(route)

    @pytest.mark.parametrize("tool_name", ["list_internal_occurrences"])
    async def test_service_token_without_member_id_rejects_mine_filter(
        self, mcp_client, gg_api, mock_token_scopes, tool_name
    ):
        """
        GIVEN a service-account token whose member_id is null
        WHEN an occurrences tool is called with mine=True
        THEN the tool fails clearly without querying unfiltered occurrences
        """
        gg_api.get("/api_tokens/self").respond(200, json=token_info(member_id=None))
        occurrences = gg_api.get("/occurrences/secrets").respond(200, json={"results": []})

        result = await call_tool(mcp_client, tool_name, {"mine": True})

        assert "mine" in tool_error_text(result).lower()
        assert not occurrences.called

    @pytest.mark.parametrize("tool_name", ["list_internal_occurrences"])
    async def test_incident_occurrences_can_be_paged_beyond_100(self, mcp_client, gg_api, mock_token_scopes, tool_name):
        """
        GIVEN an incident with 150 occurrences across two API pages
        WHEN its occurrences are requested with a cursor and all exclusions disabled
        THEN all 150 locations are returned exactly once with the incident scope preserved
        """
        occurrences = [{"id": i, "incident_id": 501, "filepath": f"file{i}.py"} for i in range(150)]
        route = gg_api.get("/occurrences/secrets").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json=occurrences[:100],
                    headers={"Link": '<https://api.gitguardian.com/v1/occurrences/secrets?cursor=next100>; rel="next"'},
                ),
                httpx.Response(200, json=occurrences[100:]),
            ]
        )
        filters = {
            "incident_id": 501,
            "tags": [],
            "exclude_tags": [],
            "status": [],
            "severity": [],
            "validity": [],
            "per_page": 100,
            "get_all": False,
        }
        first = tool_output(await call_tool(mcp_client, tool_name, filters))
        assert first["has_more"] is True
        assert len(first["occurrences"]) == 100
        assert first["next_arguments"] == {**filters, "cursor": "next100"}
        second = tool_output(await call_tool(mcp_client, tool_name, first["next_arguments"]))
        assert second["has_more"] is False
        assert second["next_arguments"] is None
        assert len(second["occurrences"]) == 50
        assert first["occurrences"] + second["occurrences"] == occurrences
        assert second["applied_filters"]["incident_id"] == 501
        assert route.call_count == 2
        for call in route.calls:
            query = call.request.url.params
            assert query["incident_id"] == "501"
            assert query["per_page"] == "100"
            assert not {"source_id", "tags", "exclude_tags", "status", "severity", "validity"}.intersection(query)
        assert route.calls[1].request.url.params["cursor"] == "next100"

    async def test_size_limited_pagination_resumes_without_skipping_a_page(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN three occurrence pages whose pairs exceed the aggregation byte limit
        WHEN get_all results are continued using the returned cursor
        THEN each page is returned once, including pages deferred by the byte limit
        """
        occurrences = [{"id": i, "incident_id": 501, "filepath": "a.py", "content": "x" * 12_000} for i in range(3)]

        def page_response(request):
            index = int(request.url.params.get("cursor", "0"))
            headers = {}
            if index < 2:
                headers["Link"] = f'<https://api.gitguardian.com/v1/occurrences/secrets?cursor={index + 1}>; rel="next"'
            return httpx.Response(200, json=[occurrences[index]], headers=headers)

        gg_api.get("/occurrences/secrets").mock(side_effect=page_response)
        params = {"source_id": 55, "get_all": True}
        returned = []
        for _ in range(3):
            output = tool_output(await call_tool(mcp_client, "list_internal_occurrences", params))
            returned.extend(output["occurrences"])
            if not output["has_more"]:
                break
            params = output["next_arguments"]

        assert [occ["id"] for occ in returned] == [0, 1, 2]
        assert output["has_more"] is False

    async def test_get_all_stops_when_the_last_page_is_empty(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN an occurrence page followed by an empty terminal page
        WHEN get_all follows the final cursor
        THEN the response has no next_arguments and does not advertise more data
        """
        occurrence = {"id": 1, "incident_id": 501, "filepath": "a.py"}
        gg_api.get("/occurrences/secrets").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json=[occurrence],
                    headers={"Link": '<https://api.gitguardian.com/v1/occurrences/secrets?cursor=end>; rel="next"'},
                ),
                httpx.Response(200, json=[]),
            ]
        )

        output = tool_output(
            await call_tool(mcp_client, "list_internal_occurrences", {"source_id": 55, "get_all": True})
        )

        assert output["occurrences"] == [occurrence]
        assert output["has_more"] is False
        assert output["stop_reason"] == "end"
        assert output["next_arguments"] is None

    async def test_date_range_and_presence_are_forwarded(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN a date range and a presence filter
        WHEN list_internal_occurrences is called
        THEN the range reaches the occurrences query as the date_after and date_before the API documents,
             not as from_date and to_date, which it ignores, and presence reaches it unchanged
        """
        route = gg_api.get("/occurrences/secrets").respond(200, json={"results": []})

        await call_tool(
            mcp_client,
            "list_internal_occurrences",
            {"date_after": "2024-01-01", "date_before": "2024-12-31", "presence": "present"},
        )

        params = sent_params(route)
        assert params["date_after"] == "2024-01-01"
        assert params["date_before"] == "2024-12-31"
        assert not {"from_date", "to_date"} & set(params)
        assert params["presence"] == "present"


def _full_incident(incident_id: int, bulk: int = 0) -> dict:
    """An incident shaped like the API's, with optional bulk in fields a list summary drops."""
    return {
        "id": incident_id,
        "status": "TRIGGERED",
        "severity": "high",
        "score": 80,
        "occurrences_count": 3,
        "hash": "a" * 64,
        "secret": {
            "id": 11,
            "status": "active",
            "validity_status": "valid",
            "hash": "b" * 64,
            "last_validity_check_at": "2026-11-01T00:00:00Z",
            "revocation_requested_at": None,
            "detector": {
                "name": "aws_iam",
                "display_name": "AWS Keys",
                "detector_group_name": "aws_iam",
                "category": "cloud",
                "supports_analyzer": True,
                "revocation_credentials": None,
            },
        },
        "displayed_occurrence": {
            "id": 21,
            "filepath": "config/settings.py",
            "presence": "present",
            "value_hash": "c" * 64,
            "secrets_engine_version": "2.140.0",
            "insights": [{"name": "x", "source": "y", "metadata": {"blob": "z" * bulk}}],
            "source": {
                "id": 31,
                "type": "github",
                "display_name": "acme/app",
                "source_criticality": "high",
                "monitoring_status": "monitored",
                "deleted_at": None,
            },
            "matches": [
                {
                    "name": "apikey",
                    "string_matched": "AKIA****",
                    "indice_start": 4,
                    "indice_end": 24,
                    "pre_line_start": None,
                    "pre_line_end": None,
                    "post_line_start": 12,
                    "post_line_end": 12,
                }
            ],
        },
    }


class TestIncidentSummariesInLists:
    async def test_a_listed_incident_keeps_what_triage_reads(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN the API returns full incidents
        WHEN list_internal_incidents is called
        THEN each incident keeps its top-level fields, and its secret and displayed occurrence are cut
        to validity, detector, source, file and lines
        """
        gg_api.get("/incidents-for-mcp").respond(200, json={"results": [_full_incident(7)], "next": None})

        (incident,) = tool_output(await call_tool(mcp_client, "list_internal_incidents", {}))["incidents"]

        assert {k: incident[k] for k in ("id", "status", "severity", "score", "occurrences_count", "hash")} == {
            "id": 7,
            "status": "TRIGGERED",
            "severity": "high",
            "score": 80,
            "occurrences_count": 3,
            "hash": "a" * 64,
        }
        assert incident["secret"] == {
            "id": 11,
            "status": "active",
            "validity_status": "valid",
            "detector": {
                "name": "aws_iam",
                "display_name": "AWS Keys",
                "detector_group_name": "aws_iam",
                "category": "cloud",
            },
        }
        assert incident["displayed_occurrence"] == {
            "id": 21,
            "filepath": "config/settings.py",
            "presence": "present",
            "source": {"id": 31, "type": "github", "display_name": "acme/app", "source_criticality": "high"},
            "matches": [
                {
                    "name": "apikey",
                    "pre_line_start": None,
                    "pre_line_end": None,
                    "post_line_start": 12,
                    "post_line_end": 12,
                }
            ],
        }

    async def test_get_incident_returns_the_apis_incident_untouched(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN the API returns a full incident
        WHEN get_internal_incident is called
        THEN it comes back untouched, nested objects included
        """
        full = _full_incident(7)
        gg_api.get("/incidents/secrets/7").respond(200, json=full)

        output = tool_output(await call_tool(mcp_client, "get_internal_incident", {"incident_id": 7}))

        assert output["incident"]["secret"] == full["secret"]
        assert output["incident"]["displayed_occurrence"] == full["displayed_occurrence"]

    async def test_get_all_sizes_its_budget_on_the_summarized_incidents(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN three pages whose full incidents are each larger than the whole get_all budget
        WHEN list_internal_incidents is called with get_all=True
        THEN all three pages are returned, since the budget counts the summaries agents receive
        """
        pages = {
            str(n): {
                "results": [_full_incident(n, bulk=DEFAULT_PAGINATION_MAX_BYTES)],
                "next": None if n == 3 else f"https://api.gitguardian.com/v1/incidents-for-mcp?page={n + 1}",
            }
            for n in (1, 2, 3)
        }
        gg_api.get("/incidents-for-mcp").mock(
            side_effect=lambda request: httpx.Response(200, json=pages[request.url.params["page"]])
        )

        output = tool_output(await call_tool(mcp_client, "list_internal_incidents", {"get_all": True}))

        assert [i["id"] for i in output["incidents"]] == [1, 2, 3]
        assert output["has_more"] is False
