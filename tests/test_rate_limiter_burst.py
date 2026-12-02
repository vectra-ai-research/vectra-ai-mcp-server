"""The general limiter: 8 a second steady. Vectra allows a burst of 20; we default to 10."""

import time

from vectra_mcp_server.config import TenantConfig, VectraConfig
from vectra_mcp_server.vectra_client import RateLimiter


def test_defaults_match_vectras_v35_limit():
    f = VectraConfig.model_fields
    assert (f["rate_limit_requests"].default, f["rate_limit_period"].default, f["rate_limit_burst"].default) == (8, 1, 10)
    t = TenantConfig.model_fields
    assert (t["rate_limit_requests"].default, t["rate_limit_period"].default, t["rate_limit_burst"].default) == (8, 1, 10)


async def test_a_burst_of_twenty_is_not_delayed():
    limiter = RateLimiter(8, 1, burst=20)
    start = time.monotonic()
    for _ in range(20):
        await limiter.acquire()
    assert time.monotonic() - start < 0.2


async def test_after_the_burst_requests_are_paced_to_the_steady_rate():
    limiter = RateLimiter(8, 1, burst=20)
    for _ in range(20):
        await limiter.acquire()
    start = time.monotonic()
    for _ in range(4):
        await limiter.acquire()
    # four more at 8 a second needs about half a second
    assert 0.35 <= time.monotonic() - start <= 1.2


def test_burst_defaults_to_one_periods_worth():
    assert RateLimiter(5, 60).capacity == 5


async def test_the_limiter_is_taken_after_the_access_token_and_just_before_sending():
    """A slow token fetch must not let paced requests pile up behind it."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    import httpx

    from vectra_mcp_server.vectra_client import VectraClient

    order = []

    async def token():
        order.append("token")
        return "t"

    async def limit():
        order.append("limiter")

    async def send(**_):
        order.append("send")
        return httpx.Response(200, json={})

    client = VectraClient.__new__(VectraClient)
    client._endpoint_limiters = {}
    client.rate_limiter = SimpleNamespace(acquire=limit)
    client.token_manager = SimpleNamespace(get_access_token=token)
    client.config = SimpleNamespace(api_base_url="https://t.example/api/v3.5", base_url="https://t.example")
    import logging
    client.logger = logging.getLogger("test-order")
    client.client = SimpleNamespace(request=send)

    await client._make_request("GET", "hosts/")

    assert order == ["token", "limiter", "send"]
