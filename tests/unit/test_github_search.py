"""Unit tests for makeitbright.github.search.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.github.search import GITHUB_MAX_SEARCH_RESULTS, run_search
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    create_all_for_tests,
    create_session_factory,
    create_sqlite_engine,
)
from makeitbright.storage.models import SearchResult

GITHUB_API = "https://api.github.com"
SEARCH_URL = f"{GITHUB_API}/search/commits"


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    engine = create_sqlite_engine(f"sqlite:///{tmp_path / 'test.sqlite3'}")
    create_all_for_tests(engine)
    factory = create_session_factory(engine)
    with factory() as s:
        yield s
    engine.dispose()


@pytest.fixture
def assessment_id(session: Session) -> str:
    assessment = repo.create_assessment(
        session, name="test-assessment", config_path="config.yaml", config_hash="sha256:abc"
    )
    session.commit()
    return assessment.id


def _config(queries: list[dict], *, per_page: int = 100, enabled: bool = True) -> AppConfig:
    return AppConfig(
        project={"name": "test"},
        github={
            "search": {"queries": queries, "per_page": per_page, "enabled": enabled},
            # Fast in tests: no meaningful pacing delay between calls.
            "rate_limits": {"search_requests_per_minute": 6000},
        },
        scope={"organizations": ["acme"]},
    )


def _item(sha: str, *, message: str = "fix bug") -> dict:
    return {
        "sha": sha,
        "url": f"https://api.github.com/repos/acme/backend/commits/{sha}",
        "html_url": f"https://github.com/acme/backend/commit/{sha}",
        "score": 1.0,
        "commit": {"message": message},
        "repository": {
            "full_name": "acme/backend",
            "name": "backend",
            "owner": {"login": "acme"},
        },
    }


def _page(*, total_count: int, items: list[dict], incomplete: bool = False) -> httpx.Response:
    return httpx.Response(
        200, json={"total_count": total_count, "incomplete_results": incomplete, "items": items}
    )


@respx.mock
async def test_run_search_disabled_returns_empty_list(session: Session, assessment_id: str) -> None:
    config = _config(queries=[{"id": "q1", "query": '"sk-proj-"'}], enabled=False)
    outcomes = await run_search(session, config, assessment_id=assessment_id, token="tok")
    assert outcomes == []


@respx.mock
async def test_run_search_persists_results_and_marks_completed(
    session: Session, assessment_id: str
) -> None:
    respx.get(SEARCH_URL).mock(
        return_value=_page(total_count=2, items=[_item("a" * 40), _item("b" * 40)])
    )
    config = _config(queries=[{"id": "q1", "query": '"sk-proj-"'}])

    outcomes = await run_search(session, config, assessment_id=assessment_id, token="tok")

    assert len(outcomes) == 1
    assert outcomes[0].status == "completed"
    assert outcomes[0].result_count == 2
    results = session.scalars(select(SearchResult)).all()
    assert {r.commit_sha for r in results} == {"a" * 40, "b" * 40}
    assert all(r.repository_full_name == "acme/backend" for r in results)


@respx.mock
async def test_run_search_redacts_raw_json(session: Session, assessment_id: str) -> None:
    respx.get(SEARCH_URL).mock(
        return_value=_page(
            total_count=1,
            items=[_item("c" * 40, message="rotate sk-proj-abcdefghijklmnopqrstuv now")],
        )
    )
    config = _config(queries=[{"id": "q1", "query": '"sk-proj-"'}])

    await run_search(session, config, assessment_id=assessment_id, token="tok")

    result = session.scalars(select(SearchResult)).one()
    assert result.raw_json_redacted is not None
    assert "sk-proj-" not in str(result.raw_json_redacted)


@respx.mock
async def test_run_search_paginates_across_pages(session: Session, assessment_id: str) -> None:
    route = respx.get(SEARCH_URL).mock(
        side_effect=[
            _page(total_count=3, items=[_item("a" * 40), _item("b" * 40)]),
            _page(total_count=3, items=[_item("c" * 40)]),
        ]
    )
    config = _config(queries=[{"id": "q1", "query": '"sk-proj-"'}], per_page=2)

    outcomes = await run_search(session, config, assessment_id=assessment_id, token="tok")

    assert route.call_count == 2
    assert outcomes[0].status == "completed"
    assert outcomes[0].result_count == 3


@respx.mock
async def test_run_search_marks_partial_complete_on_incomplete_results_flag(
    session: Session, assessment_id: str
) -> None:
    respx.get(SEARCH_URL).mock(
        return_value=_page(total_count=1, items=[_item("d" * 40)], incomplete=True)
    )
    config = _config(queries=[{"id": "q1", "query": '"sk-proj-"'}])

    outcomes = await run_search(session, config, assessment_id=assessment_id, token="tok")

    assert outcomes[0].status == "partial_complete"
    assert outcomes[0].incomplete_results is True


@respx.mock
async def test_run_search_marks_partial_complete_when_result_window_exceeded(
    session: Session, assessment_id: str
) -> None:
    route = respx.get(SEARCH_URL).mock(
        return_value=_page(total_count=1500, items=[_item("e" * 40)])
    )
    config = _config(queries=[{"id": "q1", "query": '"sk-proj-"'}])

    outcomes = await run_search(session, config, assessment_id=assessment_id, token="tok")

    # per_page=100 (default), window cap = 1000 -> loop stops at page 10.
    assert route.call_count == GITHUB_MAX_SEARCH_RESULTS // 100
    assert outcomes[0].status == "partial_complete"
    assert outcomes[0].total_count == 1500


@respx.mock
async def test_run_search_marks_failed_on_github_api_error_without_raising(
    session: Session, assessment_id: str
) -> None:
    respx.get(SEARCH_URL).mock(return_value=httpx.Response(401))
    config = _config(queries=[{"id": "q1", "query": '"sk-proj-"'}])

    outcomes = await run_search(session, config, assessment_id=assessment_id, token="bad-token")

    assert outcomes[0].status == "failed"


@respx.mock
async def test_run_search_resume_skips_already_completed_query(
    session: Session, assessment_id: str
) -> None:
    route = respx.get(SEARCH_URL).mock(return_value=_page(total_count=1, items=[_item("f" * 40)]))
    config = _config(queries=[{"id": "q1", "query": '"sk-proj-"'}])

    await run_search(session, config, assessment_id=assessment_id, token="tok", resume=True)
    assert route.call_count == 1

    outcomes = await run_search(
        session, config, assessment_id=assessment_id, token="tok", resume=True
    )
    assert route.call_count == 1  # not called again
    assert outcomes[0].status == "completed"


@respx.mock
async def test_run_search_no_resume_reruns_completed_query(
    session: Session, assessment_id: str
) -> None:
    route = respx.get(SEARCH_URL).mock(return_value=_page(total_count=1, items=[_item("g" * 40)]))
    config = _config(queries=[{"id": "q1", "query": '"sk-proj-"'}])

    await run_search(session, config, assessment_id=assessment_id, token="tok", resume=True)
    assert route.call_count == 1

    await run_search(session, config, assessment_id=assessment_id, token="tok", resume=False)
    assert route.call_count == 2


@respx.mock
async def test_run_search_resume_continues_from_last_completed_page(
    session: Session, assessment_id: str
) -> None:
    route = respx.get(SEARCH_URL).mock(
        side_effect=[
            _page(total_count=4, items=[_item("h" * 40), _item("i" * 40)]),
            httpx.Response(401),  # page 2 fails
        ]
    )
    config = _config(queries=[{"id": "q1", "query": '"sk-proj-"'}], per_page=2)

    first = await run_search(session, config, assessment_id=assessment_id, token="tok")
    assert first[0].status == "failed"
    assert route.call_count == 2

    route.mock(side_effect=[_page(total_count=4, items=[_item("j" * 40), _item("k" * 40)])])
    second = await run_search(
        session, config, assessment_id=assessment_id, token="tok", resume=True
    )

    # Resume must start at page 2, not re-request page 1.
    last_request_params = route.calls.last.request.url.params
    assert last_request_params["page"] == "2"
    assert second[0].status == "completed"


@respx.mock
async def test_run_search_query_id_filter_runs_only_matching_query(
    session: Session, assessment_id: str
) -> None:
    route = respx.get(SEARCH_URL).mock(return_value=_page(total_count=1, items=[_item("m" * 40)]))
    config = _config(
        queries=[
            {"id": "q1", "query": '"sk-proj-"'},
            {"id": "q2", "query": '"github_pat_"'},
        ]
    )

    outcomes = await run_search(
        session, config, assessment_id=assessment_id, token="tok", query_id_filter="q2"
    )

    assert len(outcomes) == 1
    assert outcomes[0].query_config_id == "q2"
    assert route.call_count == 1


@respx.mock
async def test_run_search_skips_disabled_queries(session: Session, assessment_id: str) -> None:
    route = respx.get(SEARCH_URL).mock(return_value=_page(total_count=1, items=[_item("n" * 40)]))
    config = _config(
        queries=[
            {"id": "q1", "query": '"sk-proj-"', "enabled": False},
            {"id": "q2", "query": '"github_pat_"'},
        ]
    )

    outcomes = await run_search(session, config, assessment_id=assessment_id, token="tok")

    assert len(outcomes) == 1
    assert outcomes[0].query_config_id == "q2"
    assert route.call_count == 1
