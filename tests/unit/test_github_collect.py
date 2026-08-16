"""Unit tests for makeitbright.github.collect.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.github.collect import run_collect
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    create_all_for_tests,
    create_session_factory,
    create_sqlite_engine,
)

GITHUB_API = "https://api.github.com"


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


def _config() -> AppConfig:
    return AppConfig(
        project={"name": "test"},
        github={
            "search": {"enabled": False},
            # Fast in tests: no meaningful pacing delay between calls (mirrors
            # the same rationale as github.search's test config).
            "rate_limits": {"core_requests_per_hour": 36_000_000},
        },
        scope={"organizations": ["acme"]},
    )


def _seed_search_result(
    session: Session, assessment_id: str, *, full_name: str = "acme/backend", sha: str = "a" * 40
) -> None:
    owner, name = full_name.split("/")
    query = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query="q",
        expanded_query="q",
    )
    repo.upsert_search_result(
        session,
        assessment_id=assessment_id,
        query_id=query.id,
        provider_result_key=sha,
        repository_full_name=full_name,
        repository_owner=owner,
        repository_name=name,
        commit_sha=sha,
    )
    session.commit()


@respx.mock
async def test_collect_populates_repository_and_commit(
    session: Session, assessment_id: str
) -> None:
    _seed_search_result(session, assessment_id)
    respx.get(f"{GITHUB_API}/repos/acme/backend").mock(
        return_value=httpx.Response(
            200,
            json={
                "full_name": "acme/backend",
                "name": "backend",
                "owner": {"login": "acme"},
                "html_url": "https://github.com/acme/backend",
                "clone_url": "https://github.com/acme/backend.git",
                "default_branch": "main",
                "private": False,
                "fork": False,
                "archived": False,
                "disabled": False,
                "size": 1234,
            },
        )
    )
    respx.get(f"{GITHUB_API}/repos/acme/backend/commits/{'a' * 40}").mock(
        return_value=httpx.Response(
            200,
            json={
                "sha": "a" * 40,
                "html_url": f"https://github.com/acme/backend/commit/{'a' * 40}",
                "commit": {
                    "message": "fix bug",
                    "author": {
                        "name": "Jane", "email": "jane@example.com", "date": "2026-01-01T00:00:00Z"
                    },
                    "committer": {
                        "name": "Jane", "email": "jane@example.com", "date": "2026-01-01T00:00:00Z"
                    },
                },
            },
        )
    )

    outcome = await run_collect(session, _config(), assessment_id=assessment_id, token="tok")

    assert outcome.repositories_collected == 1
    assert outcome.commits_collected == 1

    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert row is not None
    assert row.acquisition_status == "metadata_complete"
    assert row.size_kb == 1234

    assert repo.existing_commit_shas(session, row.id) == {"a" * 40}


@respx.mock
async def test_collect_500_commits_same_repository_produce_one_row(
    session: Session, assessment_id: str
) -> None:
    for i in range(500):
        _seed_search_result(session, assessment_id, sha=f"{i:040x}")

    respx.get(f"{GITHUB_API}/repos/acme/backend").mock(
        return_value=httpx.Response(
            200, json={"full_name": "acme/backend", "name": "backend", "owner": {"login": "acme"}}
        )
    )
    respx.get(url__regex=rf"{GITHUB_API}/repos/acme/backend/commits/.*").mock(
        return_value=httpx.Response(200, json={"sha": "x", "commit": {}})
    )

    outcome = await run_collect(session, _config(), assessment_id=assessment_id, token="tok")

    assert outcome.repositories_collected == 1
    assert outcome.commits_collected == 500
    names = list(repo.distinct_repository_full_names(session, assessment_id))
    assert names == ["acme/backend"]


@respx.mock
async def test_collect_repository_not_found_marks_removed(
    session: Session, assessment_id: str
) -> None:
    _seed_search_result(session, assessment_id, full_name="acme/gone", sha="b" * 40)
    respx.get(f"{GITHUB_API}/repos/acme/gone").mock(return_value=httpx.Response(404))

    outcome = await run_collect(session, _config(), assessment_id=assessment_id, token="tok")

    assert outcome.repositories_removed == 1
    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/gone")
    assert row is not None
    assert row.acquisition_status == "removed_or_unavailable"


@respx.mock
async def test_collect_resume_skips_already_collected_repository(
    session: Session, assessment_id: str
) -> None:
    _seed_search_result(session, assessment_id)
    route = respx.get(f"{GITHUB_API}/repos/acme/backend").mock(
        return_value=httpx.Response(
            200, json={"full_name": "acme/backend", "name": "backend", "owner": {"login": "acme"}}
        )
    )
    respx.get(url__regex=rf"{GITHUB_API}/repos/acme/backend/commits/.*").mock(
        return_value=httpx.Response(200, json={"sha": "a" * 40, "commit": {}})
    )

    await run_collect(session, _config(), assessment_id=assessment_id, token="tok")
    assert route.call_count == 1

    await run_collect(session, _config(), assessment_id=assessment_id, token="tok", resume=True)
    assert route.call_count == 1  # not re-fetched


@respx.mock
async def test_collect_skips_malformed_full_name(session: Session, assessment_id: str) -> None:
    query = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query="q",
        expanded_query="q",
    )
    repo.upsert_search_result(
        session,
        assessment_id=assessment_id,
        query_id=query.id,
        provider_result_key="x",
        repository_full_name="",
        repository_owner="",
        repository_name="",
    )
    session.commit()

    outcome = await run_collect(session, _config(), assessment_id=assessment_id, token="tok")
    assert outcome.repositories_skipped_malformed == [""]
