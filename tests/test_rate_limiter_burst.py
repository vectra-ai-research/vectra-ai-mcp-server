"""The general limiter: 8 a second steady, burst of 20 (Vectra's v3.5 default)."""

import time

from vectra_mcp_server.config import TenantConfig, VectraConfig
from vectra_mcp_server.vectra_client import RateLimiter


def test_defaults_match_vectras_v35_limit():
    f = VectraConfig.model_fields
    assert (f["rate_limit_requests"].default, f["rate_limit_period"].default, f["rate_limit_burst"].default) == (8, 1, 20)
    t = TenantConfig.model_fields
    assert (t["rate_limit_requests"].default, t["rate_limit_period"].default, t["rate_limit_burst"].default) == (8, 1, 20)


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
