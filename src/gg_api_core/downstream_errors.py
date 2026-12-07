"""Safe status metadata shared by live API failures and cached replays."""

from dataclasses import dataclass

import httpx

_GG_ERROR_CODE_MAX_LENGTH = 64


@dataclass(frozen=True)
class DownstreamStatus:
    """The HTTP status and bounded machine code, detached from the response."""

    code: int
    gg_error_code: str | None = None

    @classmethod
    def from_response(cls, response: httpx.Response) -> "DownstreamStatus":
        """Read the machine code from a GitGuardian error response."""
        try:
            body = response.json()
        except Exception:
            # Diagnostic metadata must never replace the original HTTP failure.
            body = None
        if isinstance(body, dict):
            for key in ("code", "error"):
                value = body.get(key)
                if isinstance(value, str) and 0 < len(value) <= _GG_ERROR_CODE_MAX_LENGTH:
                    return cls(response.status_code, value)
        return cls(response.status_code)

    @property
    def is_client_fault(self) -> bool:
        """Whether the caller can act on the status; timeout and throttling are upstream trouble."""
        return 400 <= self.code < 500 and self.code not in (408, 429)


class DownstreamError(Exception):
    """A domain error carrying normalized status metadata when available."""

    def __init__(self, message: str, status: DownstreamStatus | None) -> None:
        super().__init__(message)
        self.status = status


def downstream_status(exc: BaseException) -> DownstreamStatus | None:
    """Read the status on one exception; callers choose how to traverse the chain."""
    if isinstance(exc, DownstreamError):
        return exc.status
    if isinstance(exc, httpx.HTTPStatusError):
        return DownstreamStatus.from_response(exc.response)
    return None


def rejected_status(exc: BaseException | None) -> DownstreamStatus | None:
    """Recognize a translated GitGuardian rejection on this exception."""
    if isinstance(exc, DownstreamError) and (status := exc.status) is not None and status.code == 401:
        return status
    return None


def find_downstream_rejection(exc: BaseException | None) -> DownstreamStatus | None:
    """Find a GitGuardian rejection, which FastMCP may wrap as a ToolError."""
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        if status := rejected_status(exc):
            return status
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return None
