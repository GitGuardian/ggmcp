"""Cached failure details and the error raised when a message needs a caller."""

from dataclasses import dataclass
from typing import Literal

from gg_api_core.downstream_errors import DownstreamError, DownstreamStatus


@dataclass(frozen=True)
class CallerFailure:
    """A lookup failure without the original request, response, or traceback."""

    error_class: str
    status: DownstreamStatus | None = None
    transient: bool = False

    @property
    def rejected(self) -> bool:
        """Whether the API rejected the token."""
        return self.status is not None and self.status.code == 401

    @property
    def client_fault(self) -> bool:
        """Whether the caller can act on the failure, such as a rejected token."""
        return self.status is not None and self.status.is_client_fault

    @property
    def cache_outcome(self) -> Literal["rejected", "error"]:
        """The caller cache outcome to record on this request."""
        return "rejected" if self.rejected else "error"


class CallerLookupError(DownstreamError):
    """Report a caller lookup failure at the point where it prevents dispatch."""

    def __init__(self, failure: CallerFailure) -> None:
        if failure.rejected:
            message = "The GitGuardian API rejected this token. Authenticate again."
        elif failure.status is not None:
            message = f"The caller lookup failed with GitGuardian API status {failure.status.code}."
        else:
            message = f"The caller lookup failed ({failure.error_class})."
        super().__init__(message, failure.status)
