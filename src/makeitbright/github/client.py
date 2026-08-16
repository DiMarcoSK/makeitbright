"""GitHub REST API client.

v0.1 scope: commit search (`GitHubClient.search_commits`) plus repository and
commit metadata.
`search_code` stays out of v0.1 scope entirely.
"""

from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass
from typing import Any, Self

import httpx

from makeitbright.core.errors import GitHubAPIError
from makeitbright.github.rate_limit import RateLimiter, parse_rate_limit_status

DEFAULT_USER_AGENT = "makeitbright/0.1"
API_VERSION = "2022-11-28"


@dataclass(frozen=True)
class SearchPage:
    """One page of GitHub commit-search results.

    `items` holds each result's raw JSON exactly as GitHub returned it --
    callers are responsible for redacting before persistence (which
    `storage.repositories.upsert_search_result` already does).
    """

    items: list[dict[str, Any]]
    total_count: int
    incomplete_results: bool
    page: int
    has_next_page: bool


class GitHubClient:
    """Thin async wrapper over the subset of the GitHub REST API makeitbright
    needs -- not a general-purpose GitHub SDK.

    Retry/backoff behavior:
    401/422 fail immediately (auth/query errors are not transient); 403/429
    back off using the rate limiter's `observe()` plus exponential backoff as
    a fallback; timeouts, network errors and 5xx retry with backoff; JSON
    parse errors raise rather than silently returning partial data.
    """

    def __init__(
        self,
        *,
        token: str,
        endpoint: str = "https://api.github.com",
        user_agent: str = DEFAULT_USER_AGENT,
        timeout_seconds: float = 30.0,
        rate_limiter: RateLimiter | None = None,
        max_retries: int = 5,
        base_backoff_seconds: float = 2.0,
        max_backoff_seconds: float = 300.0,
    ) -> None:
        self._client = httpx.AsyncClient(
            base_url=endpoint,
            timeout=timeout_seconds,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": user_agent,
            },
        )
        # Always own a rate limiter -- reactive backoff (retry-after / remaining=0)
        # lives in `observe()` and must fire regardless of whether the caller
        # cared about local pacing. Callers that don't pass one get an
        # effectively-unthrottled default (pacing is a no-op; reactive
        # backoff still works).
        self._rate_limiter = rate_limiter if rate_limiter is not None else RateLimiter(100_000)
        self._max_retries = max_retries
        self._base_backoff_seconds = base_backoff_seconds
        self._max_backoff_seconds = max_backoff_seconds

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def search_commits(
        self, query: str, *, page: int = 1, per_page: int = 100
    ) -> SearchPage:
        """`GET /search/commits`."""
        data = await self._get(
            "/search/commits", params={"q": query, "per_page": per_page, "page": page}
        )
        # `not_found_ok` defaults False above, so `_get` always either returns
        # a dict or raises -- this narrows the type for the dict-only access
        # below without weakening `_get`'s contract for the `not_found_ok`
        # callers (`get_repository`/`get_commit`) that legitimately get None.
        assert data is not None
        items = data.get("items", [])
        total_count = int(data.get("total_count", 0))
        return SearchPage(
            items=items,
            total_count=total_count,
            incomplete_results=bool(data.get("incomplete_results", False)),
            page=page,
            has_next_page=len(items) > 0 and (page * per_page) < total_count,
        )

    async def get_repository(self, owner: str, repo: str) -> dict[str, Any] | None:
        """`GET /repos/{owner}/{repo}`. Returns `None` on 404 -- a
        repository can be renamed, made private or deleted after being
        indexed by search, which is a normal outcome, not an error.
        """
        return await self._get(f"/repos/{owner}/{repo}", params={}, not_found_ok=True)

    async def get_commit(self, owner: str, repo: str, sha: str) -> dict[str, Any] | None:
        """`GET /repos/{owner}/{repo}/commits/{sha}`. Returns `None` on 404 (same rationale as
        `get_repository`).
        """
        return await self._get(f"/repos/{owner}/{repo}/commits/{sha}", params={}, not_found_ok=True)

    async def _get(
        self, path: str, *, params: dict[str, Any], not_found_ok: bool = False
    ) -> dict[str, Any] | None:
        attempt = 0
        while True:
            attempt += 1
            await self._rate_limiter.wait_for_turn()

            try:
                response = await self._client.get(path, params=params)
            except httpx.TimeoutException as exc:
                self._raise_if_exhausted(attempt, path, f"timed out ({exc})")
                await self._sleep_backoff(attempt)
                continue
            except httpx.TransportError as exc:
                self._raise_if_exhausted(attempt, path, f"network error ({exc})")
                await self._sleep_backoff(attempt)
                continue

            status = parse_rate_limit_status(response)
            await self._rate_limiter.observe(status)

            if response.status_code == 401:
                raise GitHubAPIError(
                    "GitHub authentication failed (401) -- token invalid, expired or missing scope"
                )
            if response.status_code == 422:
                raise GitHubAPIError(
                    f"GitHub rejected the search query as invalid (422): {response.text[:300]}"
                )
            if response.status_code in (403, 429):
                self._raise_if_exhausted(attempt, path, f"rate limited ({response.status_code})")
                # `observe()` above already slept when the response signalled a
                # concrete wait (retry-after, or remaining=0 + reset). A 403/429
                # with no such signal gets nothing from `observe`, so fall back here.
                signalled = status.retry_after is not None or status.remaining == 0
                if not signalled:
                    await self._sleep_backoff(attempt)
                continue
            if response.status_code == 404:
                if not_found_ok:
                    return None
                raise GitHubAPIError(f"GitHub resource not found (404): {path}")
            if response.status_code >= 500:
                self._raise_if_exhausted(attempt, path, f"server error {response.status_code}")
                await self._sleep_backoff(attempt)
                continue

            response.raise_for_status()
            try:
                result: dict[str, Any] = response.json()
                return result
            except ValueError as exc:
                raise GitHubAPIError(f"GitHub returned malformed JSON for {path}: {exc}") from exc

    def _raise_if_exhausted(self, attempt: int, path: str, reason: str) -> None:
        if attempt > self._max_retries:
            raise GitHubAPIError(
                f"GitHub request to {path} failed after {attempt} attempts: {reason}"
            )

    async def _sleep_backoff(self, attempt: int) -> None:
        delay = min(self._base_backoff_seconds * (2 ** (attempt - 1)), self._max_backoff_seconds)
        delay += random.uniform(0, min(1.0, delay * 0.1))
        await asyncio.sleep(delay)
