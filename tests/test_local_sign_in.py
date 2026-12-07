"""How a local server signs in again when the API rejects its token."""

import asyncio
from pathlib import Path
from typing import Any, Iterator

import pytest

from gg_api_core import caller as caller_module
from gg_api_core import client as client_module
from gg_api_core import oauth, utils
from gg_api_core.caller_failure import CallerFailure
from gg_api_core.client import GitGuardianClient
from gg_api_core.downstream_errors import DownstreamStatus
from gg_api_core.local_sign_in import LocalSignIn

REJECTION = CallerFailure("DownstreamUnauthorizedError", DownstreamStatus(401))


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class SignIns:
    """Answers each sign-in with the next result, and counts them."""

    def __init__(self, *results: str | Exception) -> None:
        self.results = list(results)
        self.count = 0
        self.release = asyncio.Event()
        self.release.set()

    async def __call__(self, *_args: Any, **_kwargs: Any) -> str:
        self.count += 1
        await self.release.wait()
        result = self.results.pop(0) if len(self.results) > 1 else self.results[0]
        if isinstance(result, Exception):
            raise result
        return result


@pytest.fixture(autouse=True)
def local_client_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """No client yet, and a token file of the test's own: clearing a rejected token must not touch the real one."""
    storage_class = oauth.FileTokenStorage
    monkeypatch.setattr(oauth, "FileTokenStorage", lambda: storage_class(token_file=tmp_path / "tokens.json"))
    monkeypatch.delenv("MULTI_TENANCY_ENABLED", raising=False)
    utils._client_singleton = None
    yield
    utils._client_singleton = None


def _use_sign_ins(monkeypatch: pytest.MonkeyPatch, sign_ins: SignIns) -> SignIns:
    monkeypatch.setattr(utils, "acquire_single_tenant_token", sign_ins)
    monkeypatch.setattr(client_module, "acquire_single_tenant_token", sign_ins)
    return sign_ins


def _signed_in_client(token: str) -> GitGuardianClient:
    utils._client_singleton = GitGuardianClient(personal_access_token=token, allow_token_refresh=True)
    return utils._client_singleton


class TestLocalSignIn:
    async def test_the_first_token_comes_from_the_first_sign_in(self, monkeypatch):
        sign_ins = _use_sign_ins(monkeypatch, SignIns("first-token"))
        sign_in = LocalSignIn()

        assert await sign_in.token() == await sign_in.token() == "first-token"
        assert sign_ins.count == 1

    async def test_a_token_rejected_by_several_messages_is_replaced_once(self, monkeypatch):
        """
        GIVEN two messages whose lookups the API rejected for the same token
        WHEN both ask for a replacement at once
        THEN one sign-in runs, and both messages get its token
        """
        sign_ins = _use_sign_ins(monkeypatch, SignIns("new-token"))
        _signed_in_client("old-token")
        sign_in = LocalSignIn()
        sign_ins.release.clear()

        first = asyncio.create_task(sign_in.replace("old-token", REJECTION))
        second = asyncio.create_task(sign_in.replace("old-token", REJECTION))
        await asyncio.sleep(0)
        sign_ins.release.set()

        assert await asyncio.gather(first, second) == ["new-token", "new-token"]
        assert sign_ins.count == 1

    async def test_a_token_a_tool_call_already_replaced_is_handed_out_without_signing_in(self, monkeypatch):
        sign_ins = _use_sign_ins(monkeypatch, SignIns("unexpected-token"))
        client = _signed_in_client("old-token")
        client._oauth_token = "token-from-a-tool-call"

        assert await LocalSignIn().replace("old-token", REJECTION) == "token-from-a-tool-call"
        assert sign_ins.count == 0

    async def test_a_sign_in_that_gives_back_the_rejected_token_answers_with_the_rejection(self, monkeypatch):
        """
        GIVEN a sign-in that can only give back the token the API rejected, such as a token from the environment
        WHEN a replacement is asked for, again during the retry delay, then after it
        THEN each answer is the rejection, and only the first and last ask sign in
        """
        sign_ins = _use_sign_ins(monkeypatch, SignIns("env-token"))
        _signed_in_client("env-token")
        clock = FakeClock()
        sign_in = LocalSignIn(clock=clock)

        answers = [await sign_in.replace("env-token", REJECTION), await sign_in.replace("env-token", REJECTION)]
        counts = [sign_ins.count]
        clock.now += caller_module.RETRY_AFTER_FAILURE_SECONDS
        answers.append(await sign_in.replace("env-token", REJECTION))
        counts.append(sign_ins.count)

        assert answers == [REJECTION] * 3
        assert counts == [1, 2]

    async def test_a_failed_sign_in_is_reported_once_and_answers_until_its_retry_time(self, monkeypatch):
        """
        GIVEN a sign-in that fails
        WHEN the token is asked for, again during the retry delay, then after it
        THEN the failure is reported once and answers during the delay, and the sign-in runs again after it
        """
        reported: list[BaseException] = []
        monkeypatch.setattr(caller_module, "capture_unexpected_error", reported.append)
        sign_ins = _use_sign_ins(monkeypatch, SignIns(RuntimeError("no token source"), "late-token"))
        clock = FakeClock()
        sign_in = LocalSignIn(clock=clock)

        failures = [await sign_in.token(), await sign_in.token()]
        counts = [sign_ins.count]
        clock.now += caller_module.RETRY_AFTER_FAILURE_SECONDS

        assert failures == [CallerFailure("RuntimeError")] * 2
        assert [str(error) for error in reported] == ["no token source"]
        assert await sign_in.token() == "late-token"
        assert counts + [sign_ins.count] == [1, 2]
