"""Shared failure classification for MCP logs and Sentry.

Client-fault rules live here. Consumers use ``classify_failure`` for ownership,
expectedness, and safe upstream metadata.
"""

from __future__ import annotations

from typing import Any

import httpx
from fastmcp.exceptions import NotFoundError, ToolError
from fastmcp.exceptions import ValidationError as ArgumentValidationError
from mcp.shared.exceptions import MCPError
from mcp.types import METHOD_NOT_FOUND

from .scopes import MissingScopesError

# These upstream 4xx responses indicate overload or slowness.
_UPSTREAM_TROUBLE_STATUSES = frozenset({408, 429})

# Add method-specific MCP refusals here. Internal errors stay unexpected.
_EXPECTED_MCP_ERRORS = {
    "subscriptions/listen": frozenset({METHOD_NOT_FOUND}),
}
_GG_ERROR_CODE_MAX_LENGTH = 64


def _is_client_http_status(status: int) -> bool:
    return 400 <= status < 500 and status not in _UPSTREAM_TROUBLE_STATUSES


def _is_expected_failure(chain: list[BaseException], method: str | None) -> bool:
    """Recognize validation failures and deliberate refusals from their root cause."""
    if any(isinstance(link, ArgumentValidationError) for link in chain):
        return True

    root = chain[-1]
    if isinstance(root, httpx.HTTPStatusError):
        return _is_client_http_status(root.response.status_code)
    if isinstance(root, MCPError):
        return root.code in _EXPECTED_MCP_ERRORS.get(method or "", frozenset())
    # FastMCP uses NotFoundError for tools, resources, and prompts.
    if method == "tools/call" and isinstance(root, NotFoundError):
        return True
    # ToolError subclasses can represent defects such as malformed API responses.
    return type(root) is ToolError or isinstance(root, MissingScopesError)


def classify_failure(exc: BaseException, *, method: str | None = None) -> dict[str, Any]:
    """Return the classification and safe metadata shared by all failure consumers.

    Expectedness follows validation and root-cause rules. When an upstream HTTP
    response exists, ownership follows its status, including through exception
    groups. Without one, expected refusals belong to the client.
    """
    expected = _is_expected_failure(_exception_chain(exc), method)
    failure: dict[str, Any] = {
        "error_class": _qualified_name(exc),
        "fault": "client" if expected else "server",
        "failure_kind": "expected" if expected else "unexpected",
    }
    if isinstance(exc, MissingScopesError):
        failure["missing_scopes"] = exc.missing_scopes

    status_error = _find_status_error(exc)
    if status_error is not None:
        response = status_error.response
        failure["upstream_status"] = response.status_code
        failure["fault"] = "client" if _is_client_http_status(response.status_code) else "server"
        code = _gg_error_code(response)
        if code:
            failure["gg_error_code"] = code
    return failure


def is_expected_tool_failure(exception: BaseException, *, method: str | None = None) -> bool:
    """Compatibility helper for callers that only need expectedness."""
    return classify_failure(exception, method=method)["failure_kind"] == "expected"


def _exception_chain(exception: BaseException) -> list[BaseException]:
    """Follow causes, respecting cycles and context severed by ``raise ... from None``."""
    chain: list[BaseException] = []
    current: BaseException | None = exception
    while current is not None and all(current is not seen for seen in chain):
        chain.append(current)
        if current.__cause__ is not None:
            current = current.__cause__
        elif current.__suppress_context__:
            current = None
        else:
            current = current.__context__
    return chain


def _find_status_error(exc: BaseException, _seen: set[int] | None = None) -> httpx.HTTPStatusError | None:
    """Find an HTTP status error through causes and exception groups."""
    seen = _seen if _seen is not None else set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, httpx.HTTPStatusError):
            return current
        seen.add(id(current))

        if isinstance(current, BaseExceptionGroup):
            for nested in current.exceptions:
                found = _find_status_error(nested, seen)
                if found is not None:
                    return found

        if current.__cause__ is not None:
            current = current.__cause__
        elif current.__suppress_context__:
            current = None
        else:
            current = current.__context__
    return None


def _qualified_name(exc: BaseException) -> str:
    cls = type(exc)
    module = getattr(cls, "__module__", "")
    return cls.__name__ if module in ("builtins", "") else f"{module}.{cls.__name__}"


def _gg_error_code(response: httpx.Response) -> str | None:
    """Read a bounded machine error code without logging ``detail`` prose."""
    try:
        body = response.json()
    except Exception:
        return None
    if not isinstance(body, dict):
        return None
    for key in ("code", "error"):
        value = body.get(key)
        if isinstance(value, str) and value and len(value) <= _GG_ERROR_CODE_MAX_LENGTH:
            return value
    return None
