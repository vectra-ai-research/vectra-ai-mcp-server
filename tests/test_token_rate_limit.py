"""Vectra's token endpoint allows about one request per 30 seconds per API client."""

import httpx
import pytest

from vectra_mcp_server import vectra_client as vc
from vectra_mcp_server.vectra_client import (
    TokenManager,
    VectraAuthenticationError,
    VectraRateLimitError,
)

URL = "https://t.example/oauth2/token"


def _resp(status, headers=None, body=None):
    return httpx.Response(
        status, headers=headers or {}, json=body or {},
        request=httpx.Request("POST", URL),
    )


@pytest.fixture
def fake_http(monkeypatch):
    """Replace httpx.AsyncClient so each post() returns the next queued response."""
    state = {"queue": [], "posts": 0, "sleeps": []}

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, **kwargs):
            state["posts"] += 1
            return state["queue"].pop(0)

    async def fake_sleep(seconds):
        state["sleeps"].append(seconds)

    monkeypatch.setattr(vc.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    monkeypatch.setattr(vc.asyncio, "sleep", fake_sleep)
    return state


def _mgr():
    return TokenManager("id", "secret", URL)


GOOD = {"access_token": "tok", "expires_in": 3600}


async def test_a_429_is_retried_once_after_retry_after(fake_http):
    fake_http["queue"] = [_resp(429, {"Retry-After": "12"}), _resp(200, body=GOOD)]
    assert await _mgr().get_access_token() == "tok"
    assert fake_http["posts"] == 2
    assert fake_http["sleeps"] == [12]


async def test_a_429_without_retry_after_waits_thirty_seconds(fake_http):
    fake_http["queue"] = [_resp(429), _resp(200, body=GOOD)]
    assert await _mgr().get_access_token() == "tok"
    assert fake_http["sleeps"] == [30]


async def test_two_429s_raise_a_clear_rate_limit_error(fake_http):
    fake_http["queue"] = [_resp(429, {"Retry-After": "20"}), _resp(429, {"Retry-After": "20"})]
    with pytest.raises(VectraRateLimitError) as exc:
        await _mgr().get_access_token()
    assert exc.value.retry_after == 20
    assert "token endpoint" in str(exc.value)
    assert fake_http["posts"] == 2


async def test_after_a_refused_token_the_next_call_fails_fast_without_sending(fake_http):
    mgr = _mgr()
    fake_http["queue"] = [_resp(429, {"Retry-After": "20"}), _resp(429, {"Retry-After": "20"})]
    with pytest.raises(VectraRateLimitError):
        await mgr.get_access_token()
    posts = fake_http["posts"]
    with pytest.raises(VectraRateLimitError) as exc:
        await mgr.get_access_token()
    assert fake_http["posts"] == posts          # nothing sent
    assert exc.value.local is True
    assert 1 <= exc.value.retry_after <= 20


async def test_a_wait_longer_than_the_cap_is_not_slept_through(fake_http):
    fake_http["queue"] = [_resp(429, {"Retry-After": "300"})]
    with pytest.raises(VectraRateLimitError) as exc:
        await _mgr().get_access_token()
    assert exc.value.retry_after == 300
    assert fake_http["posts"] == 1
    assert fake_http["sleeps"] == []


async def test_bad_credentials_are_still_reported_as_such_and_not_retried(fake_http):
    fake_http["queue"] = [_resp(401)]
    with pytest.raises(VectraAuthenticationError):
        await _mgr().get_access_token()
    assert fake_http["posts"] == 1
    assert fake_http["sleeps"] == []


async def test_a_good_token_is_cached(fake_http):
    mgr = _mgr()
    fake_http["queue"] = [_resp(200, body=GOOD)]
    await mgr.get_access_token()
    await mgr.get_access_token()
    assert fake_http["posts"] == 1
