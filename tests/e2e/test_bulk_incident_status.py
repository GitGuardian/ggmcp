"""Bulk writes through MCP, with the real client and isolated HTTP responses."""

from unittest.mock import AsyncMock

import httpx
import jsonschema
import pytest

from gg_api_core.tools.incident_status import MAX_BULK_INCIDENTS
from tests.e2e.harness import call_tool, rpc, rpc_result, sent_body, tool_error_text, tool_output


@pytest.fixture(
    params=[
        ("resolve_internal_incident", "resolve", {"secret_revoked": False}, "RESOLVED"),
        ("ignore_internal_incident", "ignore", {"ignore_reason": "low_risk"}, "IGNORED"),
    ],
    ids=["resolve", "ignore"],
)
def operation(request):
    return request.param


async def test_bulk_success_and_already_changed(mcp_client, gg_api, mock_token_scopes, operation):
    """Each ID gets the shared answer; a confirmed 409 retains changed=false."""
    tool, action, answer, status = operation
    routes = [
        gg_api.post(f"/incidents/secrets/{i}/{action}").respond(200, json={"id": i, "status": status}) for i in (1, 3)
    ]
    conflict = gg_api.post(f"/incidents/secrets/2/{action}").respond(409, json={"detail": "Already changed."})
    read = gg_api.get("/incidents/secrets/2").respond(200, json={"id": 2, "status": status})

    output = tool_output(await call_tool(mcp_client, tool, {"incident_ids": [1, "2", 3], **answer}))

    assert [item["incident_id"] for item in output["results"]] == [1, 2, 3]
    assert [item["changed"] for item in output["results"]] == [True, False, True]
    for route in [*routes, conflict]:
        assert route.call_count == 1
        assert sent_body(route) == answer
    assert read.call_count == 1

    # Both the legacy single result and the batch result satisfy the published output schema.
    catalog = rpc_result(await rpc(mcp_client, "tools/list", {}))["tools"]
    schema = next(entry["outputSchema"] for entry in catalog if entry["name"] == tool)
    jsonschema.validate(output, schema)
    single = tool_output(await call_tool(mcp_client, tool, {"incident_id": 1, **answer}))
    jsonschema.validate(single, schema)
    assert single["incident_id"] == 1
    assert "results" not in single


@pytest.mark.parametrize("failure_status", [400, 403, 404, 409, 503])
async def test_partial_failure_preserves_results_and_continues(
    mcp_client, gg_api, mock_token_scopes, monkeypatch, operation, failure_status
):
    """Refusals and uncertain writes stay visible, with one POST per incident."""
    tool, action, answer, status = operation
    sleep = AsyncMock()
    monkeypatch.setattr("gg_api_core.client.asyncio.sleep", sleep)
    first = gg_api.post(f"/incidents/secrets/1/{action}").respond(200, json={"id": 1, "status": status})
    failed = gg_api.post(f"/incidents/secrets/2/{action}").respond(failure_status, json={"detail": "Refused."})
    last = gg_api.post(f"/incidents/secrets/3/{action}").respond(200, json={"id": 3, "status": status})
    if failure_status == 409:
        gg_api.get("/incidents/secrets/2").respond(200, json={"id": 2, "status": "TRIGGERED"})

    result = await call_tool(mcp_client, tool, {"incident_ids": [1, 2, 3], **answer})

    assert result.get("isError") is not True
    items = tool_output(result)["results"]
    assert [item["changed"] for item in items] == [True, None, True]
    assert str(failure_status) in items[1]["error"]
    assert items[1]["skipped"] is False
    if failure_status == 503:
        assert "may or may not have been applied" in items[1]["error"]
        assert "get_internal_incident" in items[1]["error"]
    for route in (first, failed, last):
        assert route.call_count == 1
    sleep.assert_not_awaited()


async def test_timeout_keeps_the_outcome_uncertain_and_continues(mcp_client, gg_api, mock_token_scopes, operation):
    tool, action, answer, status = operation
    failed = gg_api.post(f"/incidents/secrets/1/{action}").mock(side_effect=httpx.ReadTimeout("timed out"))
    last = gg_api.post(f"/incidents/secrets/2/{action}").respond(200, json={"id": 2, "status": status})

    output = tool_output(await call_tool(mcp_client, tool, {"incident_ids": [1, 2], **answer}))

    assert output["results"][0]["changed"] is None
    assert "may or may not have been applied" in output["results"][0]["error"]
    assert output["results"][1]["changed"] is True
    assert failed.call_count == last.call_count == 1


async def test_rate_limit_stops_without_waiting_or_retrying(
    mcp_client, gg_api, mock_token_scopes, monkeypatch, operation
):
    tool, action, answer, status = operation
    sleep = AsyncMock()
    monkeypatch.setattr("gg_api_core.client.asyncio.sleep", sleep)
    first = gg_api.post(f"/incidents/secrets/1/{action}").respond(200, json={"id": 1, "status": status})
    limited = gg_api.post(f"/incidents/secrets/2/{action}").respond(
        429, json={"detail": "Request was throttled. Expected available in 60 seconds."}, headers={"Retry-After": "60"}
    )
    remaining = [gg_api.post(f"/incidents/secrets/{i}/{action}").respond(200, json={"id": i}) for i in (3, 4)]

    output = tool_output(await call_tool(mcp_client, tool, {"incident_ids": [1, 2, 3, 4], **answer}))

    items = output["results"]
    assert [item["incident_id"] for item in items] == [1, 2, 3, 4]
    assert items[0]["changed"] is True
    assert items[1]["changed"] is None
    assert items[1]["skipped"] is False
    assert "429" in items[1]["error"]
    assert "60 seconds" in items[1]["error"]
    assert "Retry-After: 60" in items[1]["error"]
    assert all(item["skipped"] and item["changed"] is None for item in items[2:])
    assert all("rate limit" in item["error"] for item in items[2:])
    assert first.call_count == limited.call_count == 1
    assert all(not route.called for route in remaining)
    sleep.assert_not_awaited()


async def test_rate_limited_conflict_readback_stops_the_batch(
    mcp_client, gg_api, mock_token_scopes, monkeypatch, operation
):
    tool, action, answer, status = operation
    sleep = AsyncMock()
    monkeypatch.setattr("gg_api_core.client.asyncio.sleep", sleep)
    conflict = gg_api.post(f"/incidents/secrets/1/{action}").respond(409, json={"detail": "Conflict."})
    read = gg_api.get("/incidents/secrets/1").respond(429, json={"detail": "Throttled."}, headers={"Retry-After": "1"})
    remaining = gg_api.post(f"/incidents/secrets/2/{action}").respond(200, json={"id": 2, "status": status})

    output = tool_output(await call_tool(mcp_client, tool, {"incident_ids": [1, 2], **answer}))

    assert "429" in output["results"][0]["error"]
    assert output["results"][1]["skipped"] is True
    assert conflict.call_count == read.call_count == 1
    assert not remaining.called
    sleep.assert_not_awaited()


@pytest.mark.parametrize(
    "selection",
    [
        {},
        {"incident_id": 1, "incident_ids": [2]},
        {"incident_ids": []},
        {"incident_ids": list(range(1, MAX_BULK_INCIDENTS + 2))},
        {"incident_ids": [1, "1"]},
        {"incident_ids": [1, "2/resolve"]},
        {"incident_ids": [1, True]},
    ],
)
async def test_invalid_batch_never_writes(mcp_client, gg_api, mock_token_scopes, operation, selection):
    tool, action, answer, status = operation

    result = await call_tool(mcp_client, tool, {**selection, **answer})

    assert "incident_id" in tool_error_text(result)
    assert all(call.request.method == "GET" for call in gg_api.calls)


async def test_a_one_element_batch_has_a_batch_result(mcp_client, gg_api, mock_token_scopes, operation):
    tool, action, answer, status = operation
    route = gg_api.post(f"/incidents/secrets/1/{action}").respond(200, json={"id": 1, "status": status})

    output = tool_output(await call_tool(mcp_client, tool, {"incident_ids": [1], **answer}))

    assert len(output["results"]) == 1
    assert output["results"][0]["changed"] is True
    assert route.call_count == 1


async def test_catalog_explains_the_cap_and_requires_the_user_answer(mcp_client, mock_token_scopes, operation):
    tool, action, answer, status = operation
    catalog = rpc_result(await rpc(mcp_client, "tools/list", {}))["tools"]
    entry = next(entry for entry in catalog if entry["name"] == tool)

    assert f"1–{MAX_BULK_INCIDENTS}" in entry["description"]
    assert "must come from the user" in entry["description"]
    schema = entry["inputSchema"]
    assert schema["required"] == list(answer)
    variants = schema["properties"]["incident_ids"]["anyOf"]
    batch = next(variant for variant in variants if variant.get("type") == "array")
    assert batch["maxItems"] == MAX_BULK_INCIDENTS
    assert batch["minItems"] == 1


async def test_bulk_still_requires_write_scope(mcp_client, gg_api, mock_token_scopes, operation):
    tool, action, answer, status = operation
    mock_token_scopes(scopes=["incidents:read"])

    result = await call_tool(mcp_client, tool, {"incident_ids": [1, 2], **answer})

    assert "incidents:write" in tool_error_text(result)
    assert all(call.request.method == "GET" for call in gg_api.calls)


async def test_rejected_token_preserves_reauthentication(mcp_client, gg_api, mock_token_scopes, operation):
    tool, action, answer, status = operation
    first = gg_api.post(f"/incidents/secrets/1/{action}").respond(401, json={"detail": "Invalid API key."})
    remaining = gg_api.post(f"/incidents/secrets/2/{action}").respond(200, json={"id": 2, "status": status})

    response = await rpc(mcp_client, "tools/call", {"name": tool, "arguments": {"incident_ids": [1, 2], **answer}})

    assert response.status_code == 401
    assert "www-authenticate" in response.headers
    assert first.call_count == 1
    assert not remaining.called
