"""Shared failure classification for MCP logs and Sentry."""

from __future__ import annotations

from typing import Any

import httpx
from fastmcp.exceptions import NotFoundError, ToolError
from fastmcp.exceptions import ValidationError as ArgumentValidationError
from mcp.shared.exceptions import MCPError
from mcp.types import METHOD_NOT_FOUND

from .scopes import MissingScopesError

# Upstream 408/429 responses indicate slowness or overload and remain server faults.
_CLIENT_FAULT_HTTP_STATUSES = frozenset(range(400, 500)) - {408, 429}

# Add method-specific MCP refusals here. Internal errors stay unexpected.
_EXPECTED_MCP_ERRORS = {
    "subscriptions/listen": frozenset({METHOD_NOT_FOUND}),
}
_GG_ERROR_CODE_MAX_LENGTH = 64


def classify_failure(exc: BaseException, *, method: str | None = None) -> dict[str, Any]:
    """Classify a failure and collect safe metadata for logging and Sentry.

    Expectedness follows validation and root-cause rules. HTTP ownership follows
    the first upstream response found, including inside exception groups.
    """
    # 1. Follow the cause chain; respect cycles and `raise ... from None`.
    chain: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and all(current is not seen for seen in chain):
        chain.append(current)
        if current.__cause__ is not None:
            current = current.__cause__
        elif current.__suppress_context__:
            current = None
        else:
            current = current.__context__

    # 2. All expected-refusal rules live together here.
    root = chain[-1]
    if any(isinstance(link, ArgumentValidationError) for link in chain):
        expected = True
    elif isinstance(root, httpx.HTTPStatusError):
        expected = root.response.status_code in _CLIENT_FAULT_HTTP_STATUSES
    elif isinstance(root, MCPError):
        expected = root.code in _EXPECTED_MCP_ERRORS.get(method or "", frozenset())
    elif method == "tools/call" and isinstance(root, NotFoundError):
        # FastMCP also uses NotFoundError for resources and prompts.
        expected = True
    else:
        # ToolError subclasses can represent defects such as malformed responses.
        expected = type(root) is ToolError or isinstance(root, MissingScopesError)

    cls = type(exc)
    module = getattr(cls, "__module__", "")
    failure: dict[str, Any] = {
        "error_class": cls.__name__ if module in ("builtins", "") else f"{module}.{cls.__name__}",
        "fault": "client" if expected else "server",
        "failure_kind": "expected" if expected else "unexpected",
    }
    if isinstance(exc, MissingScopesError):
        failure["missing_scopes"] = exc.missing_scopes

    # 3. Find the first upstream HTTP response, searching group members before causes.
    pending: list[BaseException] = [exc]
    seen: set[int] = set()
    status_error: httpx.HTTPStatusError | None = None
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, httpx.HTTPStatusError):
            status_error = current
            break
        cause = current.__cause__
        if cause is None and not current.__suppress_context__:
            cause = current.__context__
        if cause is not None:
            pending.append(cause)
        if isinstance(current, BaseExceptionGroup):
            pending.extend(reversed(current.exceptions))

    if status_error is None:
        return failure

    # 4. Attach HTTP ownership and bounded machine codes; omit response prose.
    response = status_error.response
    failure["upstream_status"] = response.status_code
    failure["fault"] = "client" if response.status_code in _CLIENT_FAULT_HTTP_STATUSES else "server"
    try:
        body = response.json()
    except Exception:
        body = None
    if isinstance(body, dict):
        for key in ("code", "error"):
            value = body.get(key)
            if isinstance(value, str) and value and len(value) <= _GG_ERROR_CODE_MAX_LENGTH:
                failure["gg_error_code"] = value
                break
    return failure


def is_expected_tool_failure(exception: BaseException, *, method: str | None = None) -> bool:
    """Compatibility helper for callers that only need expectedness."""
    return classify_failure(exception, method=method)["failure_kind"] == "expected"
