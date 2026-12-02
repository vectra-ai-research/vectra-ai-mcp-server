"""run_investigation under Vectra's limit of 5 submissions a minute.

The pacing rules themselves are in test_endpoint_rate_limit.py. These tests
check that they are wired in: the client paces only POST /investigations/, a real
429 is honored, and the tool hands the agent a retry time instead of an error
string.
"""

import json
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from mcp.server.fastmcp import FastMCP

from vectra_mcp_server.rate_limit import (
    INVESTIGATION_SUBMIT,
    EndpointLimit,
    SlidingWindowLimiter,
)
from vectra_mcp_server.tool.investigation_tools import (
    _INVESTIGATION_TIMEOUT,
    _SUBMIT_TIMEOUT,
    InvestigationMCPTools,
)
from vectra_mcp_server.vectra_client import VectraClient, VectraRateLimitError

QUERY = "SELECT timestamp FROM network.dns WHERE timestamp > date_add('hour', -1, now()) LIMIT 1"
LIMIT = EndpointLimit(requests=5, period=60.0, max_wait=45.0, margin=1.0)


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def __call__(self):
        return self.now

    async def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def ok():
    return httpx.Response(200, json={"request_id": "r-1", "searchable_range": {"searchable_days_allowed": 15}})


def make_client(responses=None):
    """A real VectraClient whose network and clock are replaced."""
    clock = FakeClock()
    client = VectraClient.__new__(VectraClient)
    client._endpoint_limiters = {
        INVESTIGATION_SUBMIT: SlidingWindowLimiter(LIMIT, clock=clock, sleep=clock.sleep)
    }
    client.rate_limiter = SimpleNamespace(acquire=AsyncMock())
    client.token_manager = SimpleNamespace(get_access_token=AsyncMock(return_value="token"))
    client.config = SimpleNamespace(
        api_base_url="https://tenant.example/api/v3.5", base_url="https://tenant.example"
    )
    client.logger = logging.getLogger("test-pacing")
    client.client = SimpleNamespace(request=AsyncMock(side_effect=responses or (lambda **_: ok())))
    return client, clock


async def test_five_submissions_go_straight_through():
    client, clock = make_client()
    for _ in range(5):
        await client.create_investigation(QUERY)
    assert client.client.request.await_count == 5
    assert clock.slept == []


async def test_the_sixth_in_a_burst_is_refused_with_a_retry_time_and_never_sent():
    client, clock = make_client()
    for _ in range(5):
        await client.create_investigation(QUERY)

    with pytest.raises(VectraRateLimitError) as caught:
        await client.create_investigation(QUERY)

    err = caught.value
    assert err.local is True
    assert err.status_code == 429
    assert err.retry_after == 61
    assert client.client.request.await_count == 5  # nothing was sent


async def test_a_submission_within_the_cap_waits_then_goes_through():
    client, clock = make_client()
    for _ in range(5):
        await client.create_investigation(QUERY)
    clock.now += 30

    result = await client.create_investigation(QUERY)

    assert result["request_id"] == "r-1"
    assert clock.slept == [pytest.approx(31.0)]
    assert client.client.request.await_count == 6


async def test_a_real_429_is_honored_and_holds_the_next_submission():
    responses = [httpx.Response(429, headers={"Retry-After": "17"}), ok()]
    client, clock = make_client(responses)

    with pytest.raises(VectraRateLimitError) as caught:
        await client.create_investigation(QUERY)
    assert caught.value.local is False
    assert caught.value.retry_after == 17
    assert "retry after 17 seconds" in str(caught.value)

    await client.create_investigation(QUERY)
    assert clock.slept == [pytest.approx(17.0)]


async def test_a_429_with_no_hint_falls_back_to_the_endpoint_period():
    client, _ = make_client([httpx.Response(429)])
    with pytest.raises(VectraRateLimitError) as caught:
        await client.create_investigation(QUERY)
    assert caught.value.retry_after == 60


async def test_polling_and_discovery_are_never_paced():
    client, clock = make_client()
    for _ in range(30):
        await client.get_investigation_results("3f8a2c1e-9b7d-4e5a-a2f1-6c8d9e0b3a4f")
        await client._make_request("GET", "investigations/tables/", api_version="v3.5")
    assert clock.slept == []
    assert client.client.request.await_count == 60


async def test_a_429_on_an_unpaced_endpoint_is_retried_once_then_keeps_its_old_shape(monkeypatch):
    monkeypatch.setattr("vectra_mcp_server.vectra_client.GENERAL_429_BACKOFF", 0)
    client, _ = make_client([httpx.Response(429), httpx.Response(429)])
    with pytest.raises(VectraRateLimitError) as caught:
        await client._make_request("GET", "detections")
    assert str(caught.value) == "Rate limit exceeded"
    assert caught.value.retry_after is None
    assert client.client.request.await_count == 2


async def test_an_unpaced_429_that_clears_on_retry_succeeds(monkeypatch):
    monkeypatch.setattr("vectra_mcp_server.vectra_client.GENERAL_429_BACKOFF", 0)
    client, _ = make_client([httpx.Response(429), httpx.Response(200, json={"results": []})])
    assert await client._make_request("GET", "detections") == {"results": []}
    assert client.client.request.await_count == 2


async def test_the_retry_honors_retry_after(monkeypatch):
    slept = []

    async def fake_sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr("vectra_mcp_server.vectra_client.asyncio.sleep", fake_sleep)
    client, _ = make_client([httpx.Response(429, headers={"Retry-After": "3"}), httpx.Response(200, json={})])
    await client._make_request("GET", "detections")
    assert slept == [3.0]


async def test_investigation_submit_is_never_retried_by_the_general_path():
    client, _ = make_client([httpx.Response(429, headers={"Retry-After": "17"}), ok()])
    with pytest.raises(VectraRateLimitError):
        await client.create_investigation(QUERY)
    assert client.client.request.await_count == 1


# --- the tool ------------------------------------------------------------

def make_tools(client):
    return InvestigationMCPTools(FastMCP(name="test"), client)


async def test_the_tool_returns_a_retry_time_when_pacing_refuses():
    client = MagicMock()
    client.create_investigation = AsyncMock(
        side_effect=VectraRateLimitError("next slot in 40 seconds", status_code=429, retry_after=40, local=True)
    )

    out = json.loads(await make_tools(client).run_investigation(QUERY))

    assert out["rate_limited"] is True
    assert out["retry_after_seconds"] == 40
    assert out["source"] == "mcp_server_pacing"
    assert "again with the same query" in out["message"]
    assert out["query"].startswith("SELECT timestamp")


async def test_the_tool_reports_a_429_from_vectra_the_same_way():
    client = MagicMock()
    client.create_investigation = AsyncMock(
        side_effect=VectraRateLimitError("Rate limit exceeded; retry after 17 seconds", status_code=429, retry_after=17)
    )

    out = json.loads(await make_tools(client).run_investigation(QUERY))

    assert out["rate_limited"] is True
    assert out["retry_after_seconds"] == 17
    assert out["source"] == "vectra_api"


async def test_the_tool_defaults_to_a_minute_when_no_hint_exists():
    client = MagicMock()
    client.create_investigation = AsyncMock(side_effect=VectraRateLimitError("Rate limit exceeded", status_code=429))

    out = json.loads(await make_tools(client).run_investigation(QUERY))

    assert out["retry_after_seconds"] == 60


async def test_a_successful_submission_is_unchanged():
    client = MagicMock()
    client.create_investigation = AsyncMock(return_value={"request_id": "r-9", "searchable_range": {"searchable_days_allowed": 15}})

    out = json.loads(await make_tools(client).run_investigation(QUERY))

    assert out["request_id"] == "r-9"
    assert out["status"] == "submitted"
    assert "rate_limited" not in out


def test_the_submit_timeout_leaves_room_for_the_paced_wait():
    """A call paced for 30s must not be cancelled by the 20s API timeout."""
    assert _SUBMIT_TIMEOUT >= _INVESTIGATION_TIMEOUT + LIMIT.max_wait
