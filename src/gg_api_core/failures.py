"""Classify exceptions that reach MCP middleware."""

import traceback
from collections.abc import Iterator
from dataclasses import dataclass
from enum import IntEnum
from types import TracebackType
from typing import Any, Literal

import httpx
from fastmcp.exceptions import NotFoundError, ToolError
from fastmcp.exceptions import ValidationError as ArgumentValidationError
from mcp.shared.exceptions import MCPError
from mcp.types import METHOD_NOT_FOUND

from gg_api_core.client import DownstreamUnauthorizedError
from gg_api_core.scopes import MissingScopesError

# 4xx answers that say the API is overloaded or slow rather than that the request was wrong.
_UPSTREAM_TROUBLE_STATUSES = frozenset({408, 429})


class _Outcome(IntEnum):
    # In a group, a server failure wins over a refusal. Only a group made
    # entirely of token rejections should ask the HTTP client to sign in again.
    REAUTHENTICATE = 0
    REFUSAL = 1
    UNEXPECTED = 2


@dataclass(frozen=True)
class Failure:
    """The policy decision and the safe details available to its consumers."""

    outcome: _Outcome
    error_class: str
    upstream_status: int | None
    missing_scopes: tuple[str, ...]
    upstream_frames: tuple[str, ...]

    @property
    def expected(self) -> bool:
        return self.outcome != _Outcome.UNEXPECTED

    @property
    def kind(self) -> Literal["expected", "unexpected"]:
        return "expected" if self.expected else "unexpected"

    @property
    def requires_reauthentication(self) -> bool:
        return self.outcome == _Outcome.REAUTHENTICATE

    def as_log_fields(self) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "error_class": self.error_class,
            "fault": "client" if self.expected else "server",
            "failure_kind": self.kind,
        }
        if self.missing_scopes:
            fields["missing_scopes"] = list(self.missing_scopes)
        if self.upstream_status is not None:
            fields["upstream_status"] = self.upstream_status
            if not self.expected:
                # A server fault keeps where it failed; an API refusal needs no frames.
                fields["exception_frames"] = list(self.upstream_frames)
        return fields


def qualified_name(cls: type) -> str:
    """The class's import path, or its bare name for a builtin."""
    return cls.__name__ if cls.__module__ in ("", "builtins") else f"{cls.__module__}.{cls.__name__}"


def _frame_sites(trace: TracebackType | None) -> tuple[str, ...]:
    """Where each frame of a traceback ran, without messages, source lines or locals."""
    return tuple(
        f"{frame.f_code.co_filename}:{lineno} in {frame.f_code.co_name}" for frame, lineno in traceback.walk_tb(trace)
    )


# Each nested group costs a few stack frames. Deeper nesting, which includes a group nested
# in itself, never reaches a known cause and is treated as a defect.
_MAX_NESTED_GROUPS = 100


def _raised_from(exception: BaseException) -> BaseException | None:
    """The exception this one was raised from: its cause, or a context it did not suppress."""
    if exception.__cause__ is not None:
        return exception.__cause__
    return None if exception.__suppress_context__ else exception.__context__


def _chain(start: BaseException) -> list[BaseException]:
    """The exception and those it was raised from, outermost first.

    The chain ends at an exception raised from nothing, at a group, whose members start
    chains of their own, or before it loops back to an exception it already holds.
    """
    chain = [start]
    held = {id(start)}
    while not isinstance(chain[-1], BaseExceptionGroup):
        link = _raised_from(chain[-1])
        if link is None or id(link) in held:
            break
        chain.append(link)
        held.add(id(link))
    return chain


def _visible_exceptions(exception: BaseException) -> Iterator[BaseException]:
    """Every exception the failure shows, each once and outermost first.

    This covers group members and what each exception was raised from, at any depth.
    """
    pending = [exception]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        nested = list(current.exceptions) if isinstance(current, BaseExceptionGroup) else []
        if (raised_from := _raised_from(current)) is not None:
            nested.append(raised_from)
        pending.extend(reversed(nested))


def _branch(start: BaseException, depth: int, groups: dict[int, _Outcome]) -> _Outcome:
    """Classify an exception through the exceptions it was raised from; groups holds each group's outcome."""
    chain = _chain(start)
    end = chain[-1]
    if not isinstance(end, BaseExceptionGroup):
        # A chain that loops back on itself never reaches a known cause.
        return _end(chain) if _raised_from(end) is None else _Outcome.UNEXPECTED
    if id(end) not in groups:
        if depth >= _MAX_NESTED_GROUPS:
            return _Outcome.UNEXPECTED
        starts = list(end.exceptions)
        if (raised_from := _raised_from(end)) is not None:
            starts.append(raised_from)
        # The worst outcome among the group's members and the exception it was raised from.
        groups[id(end)] = max(_branch(member, depth + 1, groups) for member in starts)
    return groups[id(end)]


def _end(chain: list[BaseException]) -> _Outcome:
    """Classify a chain by the exception it ends at and the wrappers around it."""
    end = chain[-1]
    if any(isinstance(link, ArgumentValidationError) for link in chain):
        return _Outcome.REFUSAL
    if isinstance(end, httpx.HTTPStatusError):
        status = end.response.status_code
        if status == 401 and any(isinstance(link, DownstreamUnauthorizedError) for link in chain):
            return _Outcome.REAUTHENTICATE
        if 400 <= status < 500 and status not in _UPSTREAM_TROUBLE_STATUSES:
            return _Outcome.REFUSAL
    if isinstance(end, DownstreamUnauthorizedError):
        return _Outcome.REAUTHENTICATE
    if type(end) is ToolError or isinstance(end, MissingScopesError):
        return _Outcome.REFUSAL
    return _Outcome.UNEXPECTED


def _dispatch_refusal(exception: BaseException) -> bool:
    """Whether the MCP layer refused the request before any handler ran.

    FastMCP raises an unknown tool, resource or prompt as a bare NotFoundError, and the SDK
    answers a method it does not serve with a bare METHOD_NOT_FOUND error. A handler's own
    NotFoundError arrives wrapped, and can describe a defect. Past the middleware, FastMCP
    answers an unknown resource or prompt with an MCPError raised from that NotFoundError.
    """
    if isinstance(exception, MCPError) and isinstance(miss := _raised_from(exception), NotFoundError):
        exception = miss
    if _raised_from(exception) is not None:
        return False
    return isinstance(exception, NotFoundError) or (
        isinstance(exception, MCPError) and exception.code == METHOD_NOT_FOUND
    )


def classify_failure(exception: BaseException) -> Failure:
    """Classify an exception by its worst branch.

    A branch follows an exception through those it was raised from. Each member of an
    exception group starts its own branch, so a sibling's refusal cannot mask a defect.
    The upstream status and missing scopes come from every visible exception instead, so
    a verdict cut short by nesting still withholds upstream text. Of several API answers,
    the worst is reported, so a server fault's status and frame sites are its own.
    """
    visible = list(_visible_exceptions(exception))
    upstream = max(
        (error for error in visible if isinstance(error, httpx.HTTPStatusError)), key=lambda e: _end([e]), default=None
    )
    return Failure(
        outcome=_Outcome.REFUSAL if _dispatch_refusal(exception) else _branch(exception, 0, {}),
        error_class=qualified_name(type(exception)),
        upstream_status=upstream.response.status_code if upstream is not None else None,
        missing_scopes=next(
            (tuple(e.missing_scopes) for e in visible if isinstance(e, MissingScopesError) and e.missing_scopes), ()
        ),
        upstream_frames=_frame_sites(upstream.__traceback__ or exception.__traceback__) if upstream is not None else (),
    )
