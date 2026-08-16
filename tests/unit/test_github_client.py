"""Unit tests for makeitbright.github.client.

Uses respx to mock httpx at the transport level -- no real network calls.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from makeitbright.core.errors import GitHubAPIError
from makeitbright.github.client import GitHubClient

GITHUB_API = "https://api.github.com"
SEARCH_URL = f"{GITHUB_API}/search/commits"


def _search_response(
    *, total_count: int = 0, incomplete: bool = False, items: list[dict] | None = None
) -> httpx.Response:
    return httpx.Response(
        200,
        json={"total_count": total_count, "incomplete_results": incomplete, "items": items or []},
    )


@respx.mock
async def test_search_commits_happy_path() -> None:
    route = respx.get(SEARCH_URL).mock(
        return_value=_search_response(total_count=1, items=[{"sha": "abc123"}])
    )
    async with GitHubClient(token="tok") as client:
        page = await client.search_commits('"sk-proj-"', page=1, per_page=100)

    assert route.called
    assert page.total_count == 1
    assert page.items == [{"sha": "abc123"}]
    assert page.has_next_page is False
    assert page.incomplete_results is False


@respx.mock
async def test_search_commits_sends_auth_and_version_headers() -> None:
    route = respx.get(SEARCH_URL).mock(return_value=_search_response())
    async with GitHubClient(token="my-secret-token") as client:
        await client.search_commits("q")

    request = route.calls.last.request
    assert request.headers["authorization"] == "Bearer my-secret-token"
    assert request.headers["x-github-api-version"] == "2022-11-28"


@respx.mock
async def test_search_commits_has_next_page_when_more_results_exist() -> None:
    respx.get(SEARCH_URL).mock(
        return_value=_search_response(total_count=250, items=[{"sha": f"c{i}"} for i in range(100)])
    )
    async with GitHubClient(token="tok") as client:
        page = await client.search_commits("q", page=1, per_page=100)
    assert page.has_next_page is True


@respx.mock
async def test_search_commits_no_next_page_when_window_exhausted() -> None:
    respx.get(SEARCH_URL).mock(
        return_value=_search_response(total_count=250, items=[{"sha": f"c{i}"} for i in range(50)])
    )
    async with GitHubClient(token="tok") as client:
        page = await client.search_commits("q", page=3, per_page=100)  # 300 >= 250
    assert page.has_next_page is False


@respx.mock
async def test_401_raises_immediately_without_retry() -> None:
    route = respx.get(SEARCH_URL).mock(
        return_value=httpx.Response(401, json={"message": "Bad credentials"})
    )
    async with GitHubClient(token="bad-token", max_retries=5) as client:
        with pytest.raises(GitHubAPIError, match="401"):
            await client.search_commits("q")
    assert route.call_count == 1


@respx.mock
async def test_422_raises_immediately_without_retry() -> None:
    route = respx.get(SEARCH_URL).mock(return_value=httpx.Response(422, text="Validation Failed"))
    async with GitHubClient(token="tok", max_retries=5) as client:
        with pytest.raises(GitHubAPIError, match="422"):
            await client.search_commits("q")
    assert route.call_count == 1


@respx.mock
async def test_404_raises_immediately() -> None:
    respx.get(SEARCH_URL).mock(return_value=httpx.Response(404))
    async with GitHubClient(token="tok") as client:
        with pytest.raises(GitHubAPIError, match="404"):
            await client.search_commits("q")


@respx.mock
async def test_429_retries_then_succeeds() -> None:
    route = respx.get(SEARCH_URL).mock(
        side_effect=[
            httpx.Response(429, headers={"retry-after": "0"}),
            _search_response(total_count=0),
        ]
    )
    async with GitHubClient(token="tok", base_backoff_seconds=0.01) as client:
        page = await client.search_commits("q")
    assert page.total_count == 0
    assert route.call_count == 2


@respx.mock
async def test_429_exhausts_retries_and_raises() -> None:
    respx.get(SEARCH_URL).mock(return_value=httpx.Response(429, headers={"retry-after": "0"}))
    async with GitHubClient(token="tok", max_retries=2, base_backoff_seconds=0.01) as client:
        with pytest.raises(GitHubAPIError, match="rate limited"):
            await client.search_commits("q")


@respx.mock
async def test_secondary_rate_limit_without_headers_falls_back_to_backoff() -> None:
    """A 403 with no rate-limit signal at all still backs off before retrying.
    """
    route = respx.get(SEARCH_URL).mock(
        side_effect=[httpx.Response(403), _search_response(total_count=0)]
    )
    async with GitHubClient(
        token="tok", base_backoff_seconds=0.05, max_backoff_seconds=0.05
    ) as client:
        page = await client.search_commits("q")
    assert page.total_count == 0
    assert route.call_count == 2


@respx.mock
async def test_server_error_retries_then_succeeds() -> None:
    route = respx.get(SEARCH_URL).mock(
        side_effect=[httpx.Response(503), _search_response(total_count=0)]
    )
    async with GitHubClient(token="tok", base_backoff_seconds=0.01) as client:
        page = await client.search_commits("q")
    assert page.total_count == 0
    assert route.call_count == 2


@respx.mock
async def test_server_error_exhausts_retries_and_raises() -> None:
    respx.get(SEARCH_URL).mock(return_value=httpx.Response(500))
    async with GitHubClient(token="tok", max_retries=1, base_backoff_seconds=0.01) as client:
        with pytest.raises(GitHubAPIError, match="server error"):
            await client.search_commits("q")


@respx.mock
async def test_network_error_retries_then_succeeds() -> None:
    route = respx.get(SEARCH_URL).mock(
        side_effect=[httpx.ConnectError("boom"), _search_response(total_count=0)]
    )
    async with GitHubClient(token="tok", base_backoff_seconds=0.01) as client:
        page = await client.search_commits("q")
    assert page.total_count == 0
    assert route.call_count == 2


@respx.mock
async def test_timeout_retries_then_succeeds() -> None:
    route = respx.get(SEARCH_URL).mock(
        side_effect=[httpx.ReadTimeout("timed out"), _search_response(total_count=0)]
    )
    async with GitHubClient(token="tok", base_backoff_seconds=0.01) as client:
        page = await client.search_commits("q")
    assert page.total_count == 0
    assert route.call_count == 2


@respx.mock
async def test_malformed_json_raises() -> None:
    respx.get(SEARCH_URL).mock(
        return_value=httpx.Response(
            200, content=b"not json", headers={"content-type": "application/json"}
        )
    )
    async with GitHubClient(token="tok") as client:
        with pytest.raises(GitHubAPIError, match="malformed JSON"):
            await client.search_commits("q")


@respx.mock
async def test_get_repository_happy_path() -> None:
    route = respx.get(f"{GITHUB_API}/repos/acme/backend").mock(
        return_value=httpx.Response(200, json={"full_name": "acme/backend", "size": 42})
    )
    async with GitHubClient(token="tok") as client:
        data = await client.get_repository("acme", "backend")

    assert route.called
    assert data == {"full_name": "acme/backend", "size": 42}


@respx.mock
async def test_get_repository_404_returns_none_without_raising() -> None:
    respx.get(f"{GITHUB_API}/repos/acme/gone").mock(return_value=httpx.Response(404))
    async with GitHubClient(token="tok") as client:
        data = await client.get_repository("acme", "gone")
    assert data is None


@respx.mock
async def test_get_commit_happy_path() -> None:
    sha = "a" * 40
    route = respx.get(f"{GITHUB_API}/repos/acme/backend/commits/{sha}").mock(
        return_value=httpx.Response(200, json={"sha": sha, "commit": {"message": "fix"}})
    )
    async with GitHubClient(token="tok") as client:
        data = await client.get_commit("acme", "backend", sha)

    assert route.called
    assert data is not None
    assert data["sha"] == sha


@respx.mock
async def test_get_commit_404_returns_none_without_raising() -> None:
    sha = "b" * 40
    respx.get(f"{GITHUB_API}/repos/acme/backend/commits/{sha}").mock(
        return_value=httpx.Response(404)
    )
    async with GitHubClient(token="tok") as client:
        data = await client.get_commit("acme", "backend", sha)
    assert data is None
