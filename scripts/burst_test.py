#!/usr/bin/env python3
"""Does the tenant allow 15 requests a second on the general API?

Read-only. Sends GET /api/v3.5/hosts/?size=small&page_size=1 at fixed rates and
counts the status codes. Two modes:

  raw      (default) Bypasses this server's limiter and talks to the API
           directly, so the 429s you see are Vectra's, not ours. This finds the
           real limit. Runs each rate for --seconds, with a pause between.

  client   Goes through VectraClient with its limiter set to 15 per second
           (VECTRA_RATE_LIMIT_REQUESTS=15, VECTRA_RATE_LIMIT_PERIOD=1). Asks the
           server to send 100 requests as fast as it likes and checks it paces
           itself to 15/s with no 429s.

Usage
-----
    python scripts/burst_test.py                      # raw: 10, 15, 20, 30 per second
    python scripts/burst_test.py --rates 15 25 --seconds 5
    python scripts/burst_test.py --mode client --requests 100

Needs a profile or VECTRA_BASE_URL / VECTRA_CLIENT_ID / VECTRA_CLIENT_SECRET.
Do not run it against a production tenant at rates you have not agreed.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from vectra_mcp_server.profiles.resolver import ConfigurationError, resolve  # noqa: E402
from vectra_mcp_server.vectra_client import USER_AGENT, RateLimiter, VectraClient, VectraRateLimitError  # noqa: E402

ENDPOINT = "hosts/"
PARAMS = {"size": "small", "page_size": 1}


def build_client(profile):
    resolution = resolve(profile, warn_on_shadow=False)
    config = resolution.server_config
    tenant = config.tenants[0]
    return VectraClient(config.vectra_config_for_tenant(tenant)), tenant, resolution


async def raw_phase(client, tenant, rate: int, seconds: int):
    """Fire `rate` requests at the start of each second, for `seconds` seconds."""
    token = await client.token_manager.get_access_token()
    url = f"{tenant.base_url}/api/v3.5/{ENDPOINT}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json", "User-Agent": USER_AGENT}
    codes = collections.Counter()
    retry_after = []
    latencies = []
    errors = collections.Counter()

    async def one():
        t0 = time.monotonic()
        try:
            r = await client.client.request("GET", url, params=PARAMS, headers=headers)
            codes[r.status_code] += 1
            if r.status_code == 429 and r.headers.get("Retry-After"):
                retry_after.append(r.headers["Retry-After"])
        except Exception as e:  # noqa: BLE001
            codes[type(e).__name__] += 1
            errors[f"{type(e).__name__}: {e}"[:120]] += 1
        latencies.append(time.monotonic() - t0)

    start = time.monotonic()
    for sec in range(seconds):
        tick = start + sec
        await asyncio.sleep(max(0, tick - time.monotonic()))
        await asyncio.gather(*(one() for _ in range(rate)))
    elapsed = time.monotonic() - start
    for msg, n in errors.items():
        print(f"        error x{n}: {msg}")
    return codes, retry_after, latencies, elapsed


async def run_raw(args) -> int:
    client, tenant, res = build_client(args.profile)
    print(f"profile: {res.profile_name or '(environment)'}  tenant: {tenant.base_url}")
    print(f"mode: raw, {args.seconds}s per rate, GET /api/v3.5/{ENDPOINT}\n")
    print(f"{'rate/s':>7} {'sent':>6} {'200':>5} {'429':>5} {'other':>6} {'p50 ms':>8} {'max ms':>8}  retry-after")
    first_429 = None
    for rate in args.rates:
        codes, ra, lat, elapsed = await raw_phase(client, tenant, rate, args.seconds)
        sent = sum(codes.values())
        other = sent - codes[200] - codes[429]
        lat.sort()
        p50 = lat[len(lat) // 2] * 1000 if lat else 0
        print(f"{rate:>7} {sent:>6} {codes[200]:>5} {codes[429]:>5} {other:>6} "
              f"{p50:>8.0f} {max(lat) * 1000 if lat else 0:>8.0f}  {sorted(set(ra)) or '-'}")
        if codes[429] and first_429 is None:
            first_429 = rate
        if args.pause:
            await asyncio.sleep(args.pause)
    print()
    if first_429 is None:
        print(f"No 429 up to {max(args.rates)}/s sustained for {args.seconds}s.")
    else:
        print(f"First 429 at {first_429}/s.")
    return 0


async def run_client(args) -> int:
    client, tenant, res = build_client(args.profile)
    cfg = client.config
    # A saved profile can carry its own limits, so set the limiter explicitly.
    client.rate_limiter = RateLimiter(args.client_rate, 1, burst=args.client_burst)
    print(f"profile: {res.profile_name or '(environment)'}  tenant: {tenant.base_url}")
    print(f"configured: {cfg.rate_limit_requests} per {cfg.rate_limit_period}s; "
          f"test limiter: {args.client_rate} per 1s, burst {args.client_burst}")
    print(f"mode: client, {args.requests} requests released at once\n")
    codes = collections.Counter()
    sent = []      # (t_sent, t_done, status) for every request that reached Vectra
    real = client.client.request
    t0 = time.monotonic()

    async def traced(*a, **kw):
        t_sent = time.monotonic() - t0
        r = await real(*a, **kw)
        sent.append((t_sent, time.monotonic() - t0, r.status_code))
        return r

    client.client.request = traced

    async def one():
        try:
            await client._make_request("GET", ENDPOINT, params=PARAMS)
            codes[200] += 1
        except VectraRateLimitError:
            codes[429] += 1
        except Exception as e:  # noqa: BLE001
            codes[type(e).__name__] += 1
            errors[f"{type(e).__name__}: {e}"[:140]] += 1

    errors = collections.Counter()
    await asyncio.gather(*(one() for _ in range(args.requests)))
    elapsed = time.monotonic() - t0
    print(f"finished in {elapsed:.1f}s  ->  {args.requests / elapsed:.1f} requests/s overall")
    print("status codes:", dict(codes))
    for msg, n in errors.items():
        print(f"  error x{n}: {msg}")
    print()

    # Per whole second: how many left for Vectra, and what came back.
    by_sec = collections.defaultdict(lambda: collections.Counter())
    for t_sent, _, status in sent:
        by_sec[int(t_sent)][status] += 1
    print("second   left   200   429   peak-in-flight")
    for sec in sorted(by_sec):
        peak = 0
        for t_sent, _, _ in sent:
            if int(t_sent) == sec:
                peak = max(peak, sum(1 for a, b, _ in sent if a <= t_sent < b))
        c = by_sec[sec]
        print(f"{sec:>6} {sum(c.values()):>6} {c[200]:>5} {c[429]:>5} {peak:>10}")
    first_429 = min((t for t, _, st in sent if st == 429), default=None)
    if first_429 is not None:
        before = sum(1 for t, _, _ in sent if t <= first_429)
        in_flight = sum(1 for a, b, _ in sent if a <= first_429 < b)
        print(f"\nfirst 429 left at {first_429:.2f}s; {before} requests had left by then; "
              f"{in_flight} were in flight")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile")
    ap.add_argument("--mode", choices=("raw", "client"), default="raw")
    ap.add_argument("--rates", type=int, nargs="+", default=[5, 8, 12, 20])
    ap.add_argument("--seconds", type=int, default=5)
    ap.add_argument("--pause", type=int, default=10, help="seconds to rest between rates")
    ap.add_argument("--requests", type=int, default=100)
    ap.add_argument("--client-rate", type=int, default=8, help="limiter rate for client mode")
    ap.add_argument("--client-burst", type=int, default=20, help="limiter burst for client mode")
    args = ap.parse_args()
    try:
        return asyncio.run(run_raw(args) if args.mode == "raw" else run_client(args))
    except ConfigurationError as exc:
        print(f"configuration error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
