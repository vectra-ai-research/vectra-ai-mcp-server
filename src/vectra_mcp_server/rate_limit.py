"""Per-endpoint request pacing.

Vectra does not apply one rate limit to the whole API. Most endpoints tolerate
the client's general limiter (100 requests a minute by default), but
``POST /investigations/`` allows 5 requests per minute per user. A hunt that
submits a dozen queries in a row hits that within seconds, and every call past
the fifth used to come back to the agent as ``Rate limit exceeded``.

This module paces those calls on the client side so the limit is not reached in
normal use. It has no dependencies beyond the standard library, so it is easy to
test with a fake clock.

How a call is paced
-------------------
A sliding window: at most ``requests`` submissions in any ``period + margin``
seconds. A caller that arrives with no free slot is told when one opens.

* If the wait is within ``max_wait``, the caller sleeps and then proceeds. The
  slot is reserved before the sleep, so concurrent callers queue one after
  another instead of all waking together.
* If the wait is longer than ``max_wait``, nothing is reserved and
  ``WaitTooLong`` is raised with the seconds to wait. Holding a tool call for a
  full minute risks the MCP client's own timeout, which is worse than asking the
  caller to come back.

``margin`` is a safety gap. The server's window may not align with ours (fixed
rather than sliding, or clock skew), so we leave a second of slack rather than
send the sixth request at the exact moment the first one expires.

Scope
-----
Per client object, and the profile provider keeps one client per tenant, so each
tenant has its own budget. It does not span processes: two MCP servers pointed at
the same tenant (Codex and Claude, say) can together exceed the limit. A real 429
is handled separately; see ``penalize``.
"""

from __future__ import annotations

import asyncio
import math
import os
import time
from collections import deque
from dataclasses import dataclass, replace
from typing import Awaitable, Callable, Deque, Dict, Mapping, Optional, Tuple

#: How a limited endpoint is identified: HTTP method and the path relative to the
#: API version, lower-cased and without surrounding slashes.
EndpointKey = Tuple[str, str]

#: ``POST /investigations/``: submitting a query.
INVESTIGATION_SUBMIT: EndpointKey = ("POST", "investigations")

#: Variable that lowers or raises the investigation submit limit, for the day
#: Vectra changes it. Whole submissions per minute.
INVESTIGATION_LIMIT_ENV = "VECTRA_INVESTIGATION_SUBMITS_PER_MINUTE"


@dataclass(frozen=True)
class EndpointLimit:
    """How many calls an endpoint allows and how long we will hold a caller."""

    requests: int
    period: float
    #: Longest a caller is held waiting for a slot, in seconds. Longer waits are
    #: refused with ``WaitTooLong`` so the caller can retry.
    max_wait: float
    #: Extra gap added to the window, in seconds. See the module docstring.
    margin: float = 1.0


#: Limits that differ from the client's general limiter. Add an entry here when
#: another endpoint turns out to be tighter.
#:
#: The 45 second cap sits under a typical 60 second MCP client timeout. A full
#: burst of five submissions makes the sixth wait about 61 seconds, so it is
#: refused with a retry time rather than held.
DEFAULT_LIMITS: Dict[EndpointKey, EndpointLimit] = {
    INVESTIGATION_SUBMIT: EndpointLimit(requests=5, period=60.0, max_wait=45.0),
}


class WaitTooLong(Exception):
    """No slot opens within the allowed wait."""

    def __init__(self, retry_after: int):
        super().__init__(f"no free slot for {retry_after} seconds")
        #: Whole seconds until a slot is free.
        self.retry_after = retry_after


def endpoint_key(method: str, endpoint: str) -> EndpointKey:
    """Normalize a request to the form used as a key in the limits table."""
    return (method.upper(), endpoint.strip("/").lower())


def resolve_limits(environ: Optional[Mapping[str, str]] = None) -> Dict[EndpointKey, EndpointLimit]:
    """The limits table with environment overrides applied.

    An unusable override (not a whole number from 1 to 1000) is ignored rather
    than raised: a typo in an environment variable should not stop the server
    from starting.
    """
    env = os.environ if environ is None else environ
    limits = dict(DEFAULT_LIMITS)
    raw = env.get(INVESTIGATION_LIMIT_ENV)
    if raw:
        try:
            value = int(raw)
        except ValueError:
            return limits
        if 1 <= value <= 1000:
            limits[INVESTIGATION_SUBMIT] = replace(limits[INVESTIGATION_SUBMIT], requests=value)
    return limits


def parse_retry_after(value: Optional[str]) -> Optional[int]:
    """Seconds from a ``Retry-After`` header, or None.

    Only the whole-seconds form is read. The HTTP-date form is valid but Vectra
    does not send it, and a wrong guess at parsing it would be worse than
    falling back to the endpoint's own period.
    """
    if not value:
        return None
    try:
        seconds = int(value.strip())
    except ValueError:
        return None
    return seconds if seconds >= 0 else None


class SlidingWindowLimiter:
    """At most ``limit.requests`` calls in any ``limit.period + limit.margin`` seconds."""

    def __init__(
        self,
        limit: EndpointLimit,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        if limit.requests < 1:
            raise ValueError("requests must be at least 1")
        self.limit = limit
        self._clock = clock
        self._sleep = sleep
        #: Times at which calls were or will be sent, in ascending order. Future
        #: entries are calls that have reserved a slot and are still sleeping.
        self._slots: Deque[float] = deque()
        self._blocked_until = 0.0
        self._lock = asyncio.Lock()

    def _prune(self, now: float) -> None:
        window = self.limit.period + self.limit.margin
        while self._slots and self._slots[0] + window <= now:
            self._slots.popleft()

    async def acquire(self) -> float:
        """Wait for a free slot and take it. Returns the seconds waited.

        Raises ``WaitTooLong`` if the wait would exceed ``limit.max_wait``. In
        that case nothing is reserved, so a refused call does not use up budget.
        """
        limit = self.limit
        async with self._lock:
            now = self._clock()
            self._prune(now)

            start = max(now, self._blocked_until)
            if len(self._slots) >= limit.requests:
                # The request that must age out of the window first is the
                # `requests`-th most recent one.
                start = max(start, self._slots[-limit.requests] + limit.period + limit.margin)
            if self._slots:
                start = max(start, self._slots[-1])

            wait = start - now
            if wait > limit.max_wait:
                raise WaitTooLong(math.ceil(wait))
            self._slots.append(start)

        if wait > 0:
            try:
                await self._sleep(wait)
            except asyncio.CancelledError:
                # The caller gave up (for example a tool-level timeout). Return
                # the slot so a cancelled call does not cost budget it never used.
                try:
                    self._slots.remove(start)
                except ValueError:
                    pass
                raise
        return max(wait, 0.0)

    def penalize(self, seconds: float) -> None:
        """Hold every later call until ``seconds`` from now.

        Used when the server answers 429 anyway: another process may share the
        budget, so waiting out the server's own hint is better than letting the
        next submission hit the same wall.
        """
        if seconds > 0:
            self._blocked_until = max(self._blocked_until, self._clock() + seconds)
