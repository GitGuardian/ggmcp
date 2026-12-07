"""A local (stdio) process signs in through GitGuardianClient.sign_in, for tool calls and caller lookups alike."""

import asyncio
from pathlib import Path
from typing import Any, Iterator

import httpx
import pytest
import respx

from gg_api_core import caller as caller_module
from gg_api_core import client as client_module
from gg_api_core import oauth
from gg_api_core.client import GitGuardianClient, SignInBackoffError


class SignIns:
    """Answers each sign-in with the next result and counts them; a cleared release holds them."""

    def __init__(self, *results: str | Exception) -> None:
        self.results = list(results)
        self.count = 0
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.release.set()

    async def __call__(self, *_args: Any, **_kwargs: Any) -> str:
        self.count += 1
        self.started.set()
        await self.release.wait()
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


@pytest.fixture(autouse=True)
def isolated_token_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """Clearing a rejected token must not touch the real token file."""
    storage_class = oauth.FileTokenStorage
    monkeypatch.setattr(oauth, "FileTokenStorage", lambda: storage_class(token_file=tmp_path / "tokens.json"))
    monkeypatch.setenv("GITGUARDIAN_URL", "https://dashboard.gitguardian.com")
    yield


def _client(monkeypatch: pytest.MonkeyPatch, token: str | None, sign_ins: SignIns) -> GitGuardianClient:
    monkeypatch.setattr(client_module, "acquire_single_tenant_token", sign_ins)
    return GitGuardianClient(personal_access_token=token, allow_token_refresh=True)


async def test_a_tool_call_and_a_caller_lookup_rejected_together_share_one_sign_in(monkeypatch):
    """
    GIVEN a tool call and a caller lookup that the API both rejected for the same token
    WHEN both replace it at once, the tool call through its own retry
    THEN one sign-in runs, and both continue with the token it returned
    """
    sign_ins = SignIns("new-token")
    client = _client(monkeypatch, "old-token", sign_ins)
    sign_ins.release.clear()

    def reject_the_old_token(request: httpx.Request) -> httpx.Response:
        if request.headers["Authorization"] == "Token old-token":
            return httpx.Response(401, json={"detail": "Invalid API key."})
        return httpx.Response(200, json={"id": 77})

    with respx.mock(base_url=client.public_api_url) as api:
        route = api.get("/incidents/secrets/77").mock(side_effect=reject_the_old_token)
        tool_call = asyncio.create_task(client._request("GET", "/incidents/secrets/77"))
        await sign_ins.started.wait()
        lookup = asyncio.create_task(client.sign_in(rejected="old-token"))
        await asyncio.sleep(0)
        sign_ins.release.set()
        incident, replacement = await asyncio.gather(tool_call, lookup)

    assert sign_ins.count == 1
    assert (incident, replacement) == ({"id": 77}, "new-token")
    assert [call.request.headers["Authorization"] for call in route.calls] == ["Token old-token", "Token new-token"]


async def test_a_failed_sign_in_is_reported_once_and_not_tried_again_until_the_retry_delay_ends(monkeypatch):
    reported: list[BaseException] = []
    monkeypatch.setattr(caller_module, "capture_unexpected_error", reported.append)
    sign_ins = SignIns(RuntimeError("no token source"), "late-token")
    client = _client(monkeypatch, None, sign_ins)
    now = [1000.0]
    client._clock = lambda: now[0]

    with pytest.raises(RuntimeError, match="no token source"):
        await client.sign_in()
    with pytest.raises(SignInBackoffError, match="no token source"):
        await client.sign_in()
    counts = [sign_ins.count]
    now[0] += caller_module.RETRY_AFTER_FAILURE_SECONDS

    assert await client.sign_in() == "late-token"
    assert counts + [sign_ins.count] == [1, 2]
    assert [str(error) for error in reported] == ["no token source"]
