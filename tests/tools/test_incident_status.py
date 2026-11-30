"""Selection validation and batch orchestration for internal incident status tools."""

from unittest.mock import AsyncMock, call

import httpx
import pytest
from pydantic import ValidationError

from gg_api_core.tools.incident_status import (
    MAX_BULK_INCIDENTS,
    BulkIncidentStatusResult,
    IgnoreInternalIncidentParams,
    IncidentStatusResult,
    ResolveInternalIncidentParams,
    ignore_internal_incident,
    resolve_internal_incident,
)

CASES = [
    (
        ResolveInternalIncidentParams,
        resolve_internal_incident,
        "resolve_incident",
        {"secret_revoked": False},
        "RESOLVED",
    ),
    (
        IgnoreInternalIncidentParams,
        ignore_internal_incident,
        "ignore_incident",
        {"ignore_reason": "low_risk"},
        "IGNORED",
    ),
]


@pytest.mark.parametrize(("model", "tool", "method", "answer", "status"), CASES)
class TestInternalIncidentStatus:
    @pytest.mark.parametrize(
        "selection",
        [
            {},
            {"incident_id": 1, "incident_ids": [2]},
            {"incident_ids": []},
            {"incident_ids": list(range(1, MAX_BULK_INCIDENTS + 2))},
            {"incident_ids": [1, 1]},
            {"incident_ids": [1, "1"]},
            {"incident_ids": [1, True]},
            {"incident_ids": [1, 0]},
            {"incident_ids": [1, "2/resolve"]},
            {"incident_ids": [1, "4٢"]},
        ],
    )
    def test_invalid_selection_is_rejected(self, model, tool, method, answer, status, selection):
        with pytest.raises(ValidationError):
            model.model_validate({**selection, **answer})

    def test_the_cap_and_numeric_strings_are_accepted(self, model, tool, method, answer, status):
        ids = list(range(1, MAX_BULK_INCIDENTS + 1))
        params = model.model_validate({"incident_ids": [str(i) for i in ids], **answer})
        assert params.incident_ids == ids

    async def test_single_id_preserves_the_result(self, mock_gitguardian_client, model, tool, method, answer, status):
        write = AsyncMock(return_value={"id": 1, "status": status})
        setattr(mock_gitguardian_client, method, write)

        result = await tool(model.model_validate({"incident_id": "1", **answer}))

        assert isinstance(result, IncidentStatusResult)
        assert result.incident_id == 1
        assert result.changed is True
        write.assert_awaited_once_with("1", **answer)

    async def test_a_batch_processes_each_id_once_in_order(
        self, mock_gitguardian_client, model, tool, method, answer, status
    ):
        write = AsyncMock(side_effect=[{"id": i, "status": status} for i in (3, 1, 2)])
        setattr(mock_gitguardian_client, method, write)

        result = await tool(model.model_validate({"incident_ids": [3, 1, 2], **answer}))

        assert isinstance(result, BulkIncidentStatusResult)
        assert [item.incident_id for item in result.results] == [3, 1, 2]
        assert all(item.changed is True for item in result.results)
        assert write.await_args_list == [call(str(i), **answer) for i in (3, 1, 2)]

    async def test_a_failure_keeps_other_results(self, mock_gitguardian_client, model, tool, method, answer, status):
        request = httpx.Request("POST", "https://api.gitguardian.com/v1/incidents/secrets/2/resolve")
        failure = httpx.HTTPStatusError("Not found", request=request, response=httpx.Response(404, request=request))
        write = AsyncMock(side_effect=[{"id": 1, "status": status}, failure, {"id": 3, "status": status}])
        setattr(mock_gitguardian_client, method, write)

        result = await tool(model.model_validate({"incident_ids": [1, 2, 3], **answer}))

        assert isinstance(result, BulkIncidentStatusResult)
        items = result.model_dump()["results"]
        assert [item["changed"] for item in items] == [True, None, True]
        assert items[1]["error"] == "Not found"
        assert items[1]["skipped"] is False
        assert write.await_count == 3

    async def test_single_id_failure_still_raises(self, mock_gitguardian_client, model, tool, method, answer, status):
        from fastmcp.exceptions import ToolError

        setattr(mock_gitguardian_client, method, AsyncMock(side_effect=httpx.ReadTimeout("timed out")))

        with pytest.raises(ToolError, match="may or may not have been applied"):
            await tool(model.model_validate({"incident_id": 1, **answer}))
