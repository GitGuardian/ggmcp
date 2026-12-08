"""scan_secrets: the highest-volume tool of the remote server.

Pins the /multiscan wire contract (documents pass through verbatim, results
come back untouched) and the input-validation and crash behavior around it.
"""

import json
from http import HTTPStatus

import pytest

from gg_api_core.logging_config import configure_logging
from tests.e2e.harness import call_tool, sent_body, tool_error_text, tool_output

SCAN_RESULT = {
    "policy_break_count": 1,
    "policies": ["Secrets detection"],
    "policy_breaks": [
        {
            "type": "AWS Keys",
            "policy": "Secrets detection",
            "matches": [{"type": "apikey", "match": "AKIA...", "line_start": 3}],
        }
    ],
}


class TestScanSecrets:
    @pytest.mark.parametrize(
        "documents",
        [
            pytest.param([{"document": "x = 1\n"}], id="no-filename"),
            pytest.param([{"document": "x = 1\n", "filename": "a.py"}, {"document": "y = 2\n"}], id="mixed-batch"),
        ],
    )
    async def test_document_of_any_shape_is_scanned(self, mcp_client, gg_api, mock_token_scopes, documents):
        """
        GIVEN documents without a filename, or mixed in one batch
        WHEN scan_secrets is called
        THEN every document is sent to the API and the results are returned
        """
        results = [SCAN_RESULT] * len(documents)
        route = gg_api.post("/multiscan").respond(200, json=results)

        result = await call_tool(mcp_client, "scan_secrets", {"documents": documents})

        assert route.called
        assert sent_body(route) == documents
        assert tool_output(result) == {"scan_results": results}

    @pytest.mark.parametrize(
        ("status", "fields", "level"),
        [
            pytest.param(HTTPStatus.BAD_REQUEST, ("detail", "code"), "warning", id="refusal"),
            pytest.param(HTTPStatus.BAD_REQUEST, ("error",), "warning", id="error-field"),
            pytest.param(HTTPStatus.TOO_MANY_REQUESTS, ("detail",), "error", id="rate-limit"),
        ],
    )
    async def test_scan_error_body_stays_out_of_debug_logs(
        self, mcp_client, gg_api, mock_token_scopes, capsys, status, fields, level
    ):
        marker = "scan-response-canary"
        configure_logging(log_level="DEBUG", log_format="json")
        gg_api.post("/multiscan").respond(status, json=dict.fromkeys(fields, marker))

        result = await call_tool(mcp_client, "scan_secrets", {"documents": [{"document": marker}]})

        error_text = tool_error_text(result)
        if status == HTTPStatus.BAD_REQUEST:
            assert marker in error_text
        else:
            assert "Rate limited by upstream API" in error_text

        stderr = capsys.readouterr().err
        assert marker not in stderr
        (failure,) = [
            record
            for line in stderr.splitlines()
            if line.startswith("{") and (record := json.loads(line))["event"] == "tool_call_failed"
        ]
        assert (failure["upstream_status"], failure["level"]) == (status, level)
        if level == "error":
            assert any(frame.endswith(" in _request") for frame in failure["exception_frames"])
        else:
            assert "exception_frames" not in failure
        assert "exception" not in failure

    async def test_empty_document_list_is_rejected_without_an_api_call(self, mcp_client, gg_api, mock_token_scopes):
        """
        GIVEN an empty documents list
        WHEN scan_secrets is called
        THEN validation fails locally and the API is never contacted
        """
        route = gg_api.post("/multiscan").respond(200, json=[])

        result = await call_tool(mcp_client, "scan_secrets", {"documents": []})

        assert "documents" in tool_error_text(result)
        assert not route.called

    @pytest.mark.parametrize(
        ("document", "field"),
        [
            pytest.param({"document": "x = 1\n", "language": "python"}, "language", id="unknown-key"),
            pytest.param({"filename": "a.py"}, "document", id="no-content"),
            pytest.param({"document": "x = 1\n", "filename": "a" * 257}, "filename", id="filename-too-long"),
        ],
    )
    async def test_a_malformed_document_is_refused_naming_the_field(
        self, mcp_client, gg_api, mock_token_scopes, document, field
    ):
        """
        GIVEN a document with a key scan_secrets does not take, without content, or with too long a filename
        WHEN scan_secrets is called
        THEN validation fails locally naming that field, and the API is never contacted
        """
        route = gg_api.post("/multiscan").respond(200, json=[])

        result = await call_tool(mcp_client, "scan_secrets", {"documents": [document]})

        assert field in tool_error_text(result)
        assert not route.called


class TestExcludedSecrets:
    async def test_a_secret_with_a_resolved_or_ignored_incident_is_still_reported(
        self, mcp_client, gg_api, mock_token_scopes
    ):
        """
        GIVEN a document holding a secret whose incident was ignored in GitGuardian
        WHEN scan_secrets is called
        THEN the scan asks the API for all secrets, and the break comes back flagged as excluded
        """
        excluded_break = {
            "type": "AWS Keys",
            "policy": "Secrets detection",
            "matches": [{"type": "apikey", "match": "AKIA...", "line_start": 1}],
            "is_excluded": True,
            "exclude_reason": "Ignored in dashboard",
        }
        scan_result = {"policy_break_count": 1, "policies": ["Secrets detection"], "policy_breaks": [excluded_break]}
        route = gg_api.post("/multiscan").respond(200, json=[scan_result])

        result = await call_tool(
            mcp_client, "scan_secrets", {"documents": [{"document": "k = 1\n", "filename": "a.py"}]}
        )

        assert route.calls.last.request.url.params["all_secrets"] == "true"
        assert tool_output(result) == {"scan_results": [scan_result]}
