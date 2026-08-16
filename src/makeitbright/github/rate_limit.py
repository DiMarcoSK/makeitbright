"""Rate limiting for GitHub API requests.

v0.1 scope: one local rate limiter class, instantiated once per bucket that's
actually used -- `github.search` (`search_requests_per_minute`, in `search`)
and `github.core` (`core_requests_per_hour` converted to a per-minute rate,
in `collect`) -- paired with reactive backoff driven by the `x-ratelimit-*`
response headers and `Retry-After`. A true per-endpoint token-bucket manager
shared across concurrent stages (`github.code_search`/`git.clone` buckets)
is deferred; v0.1 never calls code search, and git clone has its own
timeout-based limits instead (`acquisition.clone_timeout_seconds`).
"""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class RateLimitStatus:
    """Parsed `x-ratelimit-*` / `Retry-After` headers from one response."""

    limit: int | None = None
    remaining: int | None = None
    reset_at: float | None = None  # unix timestamp, from x-ratelimit-reset
    retry_after: float | None = None  # seconds, from Retry-After


def parse_rate_limit_status(response: httpx.Response) -> RateLimitStatus:
    headers = response.headers

    def _int(name: str) -> int | None:
        value = headers.get(name)
        return int(value) if value is not None and value.isdigit() else None

    retry_after_raw = headers.get("retry-after")
    retry_after = float(retry_after_raw) if retry_after_raw and retry_after_raw.isdigit() else None

    return RateLimitStatus(
        limit=_int("x-ratelimit-limit"),
        remaining=_int("x-ratelimit-remaining"),
        reset_at=_int("x-ratelimit-reset"),
        retry_after=retry_after,
    )


class RateLimiter:
    """Paces requests to at most `requests_per_minute`, and reactively sleeps
    when the server signals it's out of budget.
    """

    def __init__(self, requests_per_minute: float, *, jitter: bool = True) -> None:
        if requests_per_minute <= 0:
            raise ValueError("requests_per_minute must be positive")
        self._min_interval = 60.0 / requests_per_minute
        self._jitter = jitter
        self._lock = asyncio.Lock()
        self._next_allowed_at = 0.0

    async def wait_for_turn(self) -> None:
        """Block until the next locally-paced request slot is free."""
        async with self._lock:
            now = time.monotonic()
            delay = self._next_allowed_at - now
            if delay > 0:
                await asyncio.sleep(delay)
                now = time.monotonic()
            self._next_allowed_at = now + self._min_interval

    async def observe(self, status: RateLimitStatus) -> None:
        """After a response: sleep if the server told us to."""
        sleep_seconds = 0.0
        if status.retry_after is not None:
            sleep_seconds = status.retry_after
        elif status.remaining == 0 and status.reset_at is not None:
            sleep_seconds = max(0.0, status.reset_at - time.time())

        if sleep_seconds <= 0:
            return
        if self._jitter:
            sleep_seconds += random.uniform(0, 1)
        await asyncio.sleep(sleep_seconds)
