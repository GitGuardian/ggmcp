"""The token a local (stdio) server signs in with, for its caller lookups.

The caller cache looks each token up with that token alone. When the API rejects
the token, this module replaces it with a new sign-in, and the server resolves
the replacement under its own key. Tool calls keep the client's own retry, which
replaces a rejected token inside the request.
"""

import asyncio
import time
from collections.abc import Callable

from gg_api_core.caller import RETRY_AFTER_FAILURE_SECONDS, lookup_failure, report_lookup_failure
from gg_api_core.caller_failure import CallerFailure
from gg_api_core.utils import get_client, single_tenant_client


class LocalSignIn:
    """Hand out the local client's token, signing in when it has none or the API rejected it.

    Sign-ins run one at a time, so a token another message already replaced is
    not replaced again. A failed sign-in is reported once and answers every
    message that needs a sign-in until its retry time, so those messages fail
    without signing in again. A sign-in that gives back the rejected token, such
    as a token from the environment, answers them with the rejection.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = asyncio.Lock()
        self._failure: CallerFailure | None = None
        self._retry_at = 0.0

    async def token(self) -> str | CallerFailure:
        """The client's token, from the first sign-in if there is no client yet."""
        return await self._sign_in(rejected=None, rejection=None)

    async def replace(self, rejected: str, rejection: CallerFailure) -> str | CallerFailure:
        """A token to use instead of one the API rejected: a new sign-in, unless another message did it."""
        return await self._sign_in(rejected=rejected, rejection=rejection)

    async def _sign_in(self, *, rejected: str | None, rejection: CallerFailure | None) -> str | CallerFailure:
        async with self._lock:
            client = single_tenant_client()
            if client is not None and client.token is not None and client.token != rejected:
                return client.token
            if self._failure is not None and self._clock() < self._retry_at:
                return self._failure
            try:
                client = client or await get_client()
                token = await client.sign_in_again(rejected)
            except Exception as exc:
                failure = lookup_failure(exc)
                if not failure.client_fault:
                    report_lookup_failure(exc, failure)
                return self._fail(failure)
            if token == rejected and rejection is not None:
                return self._fail(rejection)
            self._failure = None
            return token

    def _fail(self, failure: CallerFailure) -> CallerFailure:
        self._failure, self._retry_at = failure, self._clock() + RETRY_AFTER_FAILURE_SECONDS
        return failure
