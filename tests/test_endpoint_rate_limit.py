"""Pacing for endpoints Vectra limits more tightly than the rest of the API.

POST /investigations/ allows 5 submissions a minute. Before this, the sixth
query in a hunt came back to the agent as `Rate limit exceeded`. These tests pin
the pacing rules on a fake clock, so none of them sleeps.
"""

import asyncio
import math

import pytest

from vectra_mcp_server.rate_limit import (
    DEFAULT_LIMITS,
    INVESTIGATION_LIMIT_ENV,
    INVESTIGATION_SUBMIT,
    EndpointLimit,
    SlidingWindowLimiter,
    WaitTooLong,
    endpoint_key,
    parse_retry_after,
    resolve_limits,
)

LIMIT = EndpointLimit(requests=5, period=60.0, max_wait=45.0, margin=1.0)


class FakeClock:
    """A clock that only moves when something sleeps or the test advances it."""

    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def __call__(self):
        return self.now

    async def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def limiter(limit=LIMIT):
    clock = FakeClock()
    return SlidingWindowLimiter(limit, clock=clock, sleep=clock.sleep), clock


async def test_the_first_five_submissions_do_not_wait():
    lim, clock = limiter()
    waits = [await lim.acquire() for _ in range(5)]
    assert waits == [0.0] * 5
    assert clock.slept == []


async def test_the_sixth_waits_for_the_first_to_age_out_of_the_window():
    # A generous cap so the call is held; the default cap refuses it (see below).
    lim, clock = limiter(EndpointLimit(requests=5, period=60.0, max_wait=100.0, margin=1.0))
    for _ in range(5):
        await lim.acquire()
    # 60s window plus the 1s margin, measured from the first submission.
    waited = await lim.acquire()
    assert waited == pytest.approx(61.0)
    assert clock.slept == [pytest.approx(61.0)]


async def test_a_wait_within_the_cap_is_held_then_released():
    lim, clock = limiter()
    for _ in range(5):
        await lim.acquire()
    clock.now += 30  # half a minute passes with nothing sent
    waited = await lim.acquire()
    assert waited == pytest.approx(31.0)  # 61s from the first, minus the 30s already gone
    assert clock.slept == [pytest.approx(31.0)]


async def test_a_wait_longer_than_the_cap_is_refused_with_the_seconds_to_wait():
    lim, clock = limiter()
    for _ in range(5):
        await lim.acquire()
    with pytest.raises(WaitTooLong) as caught:
        await lim.acquire()
    assert caught.value.retry_after == 61
    assert clock.slept == []  # refused calls do not sleep


async def test_a_refused_call_does_not_use_up_budget():
    lim, clock = limiter()
    for _ in range(5):
        await lim.acquire()
    for _ in range(3):
        with pytest.raises(WaitTooLong):
            await lim.acquire()
    # Do as told: wait the advertised time, and the very next call goes through.
    clock.now += 61
    assert await lim.acquire() == 0.0


async def test_steady_state_never_exceeds_five_in_any_window():
    lim, clock = limiter(EndpointLimit(requests=5, period=60.0, max_wait=1000.0))
    sent = []
    for _ in range(20):
        await lim.acquire()
        sent.append(clock.now)
    for i, t in enumerate(sent):
        in_window = [s for s in sent if t - 60.0 < s <= t]
        assert len(in_window) <= 5, f"{len(in_window)} submissions in the 60s ending at {t}"
    # 20 submissions need three full waits after the first burst of five.
    assert sent[-1] - sent[0] >= 3 * 60.0


async def test_concurrent_callers_queue_instead_of_waking_together():
    """Slots are reserved before sleeping, so seven callers get seven distinct turns."""
    real = SlidingWindowLimiter(
        EndpointLimit(requests=2, period=0.2, max_wait=5.0, margin=0.0)
    )
    times = []
    loop = asyncio.get_running_loop()
    start = loop.time()

    async def call():
        await real.acquire()
        times.append(loop.time() - start)

    await asyncio.gather(*(call() for _ in range(6)))
    times.sort()
    # Two per 0.2s: the third and fourth cannot start before ~0.2, the fifth and sixth before ~0.4.
    assert times[2] >= 0.18 and times[4] >= 0.38


async def test_a_cancelled_waiter_gives_its_slot_back():
    lim, clock = limiter()

    never = asyncio.Event()

    async def hang(_seconds):
        await never.wait()

    for _ in range(5):
        await lim.acquire()
    clock.now += 30
    lim._sleep = hang
    task = asyncio.ensure_future(lim.acquire())
    await asyncio.sleep(0)  # let it reserve a slot and start sleeping
    assert len(lim._slots) == 6
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(lim._slots) == 5


async def test_penalize_holds_later_calls_for_the_servers_hint():
    lim, clock = limiter()
    lim.penalize(20)
    waited = await lim.acquire()
    assert waited == pytest.approx(20.0)


async def test_penalize_longer_than_the_cap_is_refused():
    lim, _ = limiter()
    lim.penalize(60)
    with pytest.raises(WaitTooLong) as caught:
        await lim.acquire()
    assert caught.value.retry_after == 60


def test_only_investigation_submit_is_limited_separately():
    assert set(DEFAULT_LIMITS) == {INVESTIGATION_SUBMIT}
    limit = DEFAULT_LIMITS[INVESTIGATION_SUBMIT]
    assert (limit.requests, limit.period) == (5, 60.0)


@pytest.mark.parametrize(
    ("method", "endpoint", "limited"),
    [
        ("POST", "investigations", True),
        ("post", "/investigations/", True),
        ("GET", "investigations/3f8a2c1e-9b7d-4e5a-a2f1-6c8d9e0b3a4f", False),   # polling
        ("GET", "investigations/tables/", False),                                 # discovery
        ("GET", "investigations/schemas/ssl/", False),
        ("GET", "investigations", False),
        ("POST", "detections", False),
    ],
)
def test_which_requests_are_paced(method, endpoint, limited):
    assert (endpoint_key(method, endpoint) in DEFAULT_LIMITS) is limited


@pytest.mark.parametrize(
    ("value", "expected"),
    [("17", 17), (" 5 ", 5), ("0", 0), ("", None), (None, None), ("-3", None),
     ("Wed, 21 Oct 2026 07:28:00 GMT", None), ("soon", None)],
)
def test_retry_after_header(value, expected):
    assert parse_retry_after(value) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("3", 3), ("10", 10), ("0", 5), ("-1", 5), ("1001", 5), ("lots", 5), ("", 5)],
)
def test_the_submit_limit_can_be_adjusted_from_the_environment(raw, expected):
    limits = resolve_limits({INVESTIGATION_LIMIT_ENV: raw})
    assert limits[INVESTIGATION_SUBMIT].requests == expected
    # The cap on how long a caller is held is not adjustable here.
    assert limits[INVESTIGATION_SUBMIT].max_wait == DEFAULT_LIMITS[INVESTIGATION_SUBMIT].max_wait


def test_resolve_limits_does_not_change_the_defaults():
    resolve_limits({INVESTIGATION_LIMIT_ENV: "2"})
    assert DEFAULT_LIMITS[INVESTIGATION_SUBMIT].requests == 5


def test_the_cap_sits_under_a_typical_client_timeout():
    # A tool call held longer than this risks the MCP client giving up first.
    assert DEFAULT_LIMITS[INVESTIGATION_SUBMIT].max_wait < 60
    # ...and a full burst makes the next call wait more than the cap, which is
    # why it is refused with a retry time instead of held.
    assert math.ceil(60 + 1) > DEFAULT_LIMITS[INVESTIGATION_SUBMIT].max_wait
