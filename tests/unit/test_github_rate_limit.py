"""Unit tests for makeitbright.github.rate_limit."""

from __future__ import annotations

import time

import httpx
import pytest

from makeitbright.github.rate_limit import RateLimiter, parse_rate_limit_status


def _response(headers: dict[str, str]) -> httpx.Response:
    return httpx.Response(200, headers=headers, request=httpx.Request("GET", "https://api.github.com/x"))


def test_parse_rate_limit_status_extracts_known_headers() -> None:
    status = parse_rate_limit_status(
        _response(
            {
                "x-ratelimit-limit": "30",
                "x-ratelimit-remaining": "5",
                "x-ratelimit-reset": "1999999999",
            }
        )
    )
    assert status.limit == 30
    assert status.remaining == 5
    assert status.reset_at == 1999999999
    assert status.retry_after is None


def test_parse_rate_limit_status_reads_retry_after() -> None:
    status = parse_rate_limit_status(_response({"retry-after": "42"}))
    assert status.retry_after == 42.0


def test_parse_rate_limit_status_missing_headers_are_none() -> None:
    status = parse_rate_limit_status(_response({}))
    assert status.limit is None
    assert status.remaining is None
    assert status.reset_at is None
    assert status.retry_after is None


def test_rate_limiter_rejects_non_positive_rate() -> None:
    with pytest.raises(ValueError):
        RateLimiter(0)
    with pytest.raises(ValueError):
        RateLimiter(-5)


async def test_rate_limiter_paces_calls_to_the_configured_rate() -> None:
    limiter = RateLimiter(600, jitter=False)  # 600/min == one call per 0.1s
    start = time.monotonic()
    for _ in range(3):
        await limiter.wait_for_turn()
    elapsed = time.monotonic() - start
    assert elapsed >= 0.2  # two intervals of ~0.1s between three calls


async def test_rate_limiter_observe_noop_when_budget_remains() -> None:
    limiter = RateLimiter(600, jitter=False)
    start = time.monotonic()
    await limiter.observe(parse_rate_limit_status(_response({"x-ratelimit-remaining": "10"})))
    assert time.monotonic() - start < 0.05


async def test_rate_limiter_observe_sleeps_for_retry_after() -> None:
    # Retry-After is always whole seconds per HTTP semantics -- parse_rate_limit_status
    # deliberately only accepts digit strings (see test_parse_rate_limit_status_reads_retry_after).
    limiter = RateLimiter(600, jitter=False)
    start = time.monotonic()
    await limiter.observe(parse_rate_limit_status(_response({"retry-after": "1"})))
    assert time.monotonic() - start >= 1.0
