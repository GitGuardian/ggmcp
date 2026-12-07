"""Safe details of a failed caller lookup, shared by the cache and error reporters."""

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class CallerFailure:
    """A lookup failure without the original request, response, or traceback."""

    error_class: str
    status_code: int | None = None
    transient: bool = False

    @property
    def cache_outcome(self) -> Literal["rejected", "error"]:
        """The caller cache outcome to record on this request."""
        return "rejected" if self.status_code == 401 else "error"


class CallerLookupError(Exception):
    """Report a caller lookup failure at the point where it prevents dispatch."""

    def __init__(self, failure: CallerFailure) -> None:
        self.status_code = failure.status_code
        if self.status_code == 401:
            message = "The GitGuardian API rejected this token. Authenticate again."
        elif self.status_code is not None:
            message = f"The caller lookup failed with GitGuardian API status {self.status_code}."
        else:
            message = f"The caller lookup failed ({failure.error_class})."
        super().__init__(message)
