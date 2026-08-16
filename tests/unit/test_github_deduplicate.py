"""Unit tests for makeitbright.github.deduplicate.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.github.deduplicate import run_deduplicate
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    create_all_for_tests,
    create_session_factory,
    create_sqlite_engine,
)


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


def _config(**scope_overrides: object) -> AppConfig:
    return AppConfig(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"organizations": ["acme"], **scope_overrides},
    )


def _add_repository(session: Session, assessment_id: str, **kwargs: object) -> None:
    defaults: dict[str, object] = {
        "assessment_id": assessment_id,
        "owner": "acme",
        "name": "backend",
        "full_name": "acme/backend",
        "canonical_url": "https://github.com/acme/backend",
        "acquisition_status": "metadata_complete",
    }
    defaults.update(kwargs)
    repo.upsert_repository(session, **defaults)  # type: ignore[arg-type]
    session.commit()


def test_denylisted_repository_is_out_of_scope_and_not_queued(
    session: Session, assessment_id: str
) -> None:
    _add_repository(session, assessment_id)
    config = _config(repository_denylist=["acme/backend"])

    outcome = run_deduplicate(session, config, assessment_id=assessment_id)

    assert outcome.out_of_scope == 1
    assert outcome.queued == 0
    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert row is not None
    assert row.scope_status == "out_of_scope"
    assert row.acquisition_status == "skipped_by_policy"


def test_denylisted_owner_is_out_of_scope(session: Session, assessment_id: str) -> None:
    _add_repository(session, assessment_id)
    config = _config(owner_denylist=["acme"])

    outcome = run_deduplicate(session, config, assessment_id=assessment_id)

    assert outcome.out_of_scope == 1
    assert outcome.queued == 0


def test_allowlisted_repository_is_in_scope_and_queued(
    session: Session, assessment_id: str
) -> None:
    _add_repository(session, assessment_id)
    config = _config(repository_allowlist=["acme/backend"])

    outcome = run_deduplicate(session, config, assessment_id=assessment_id)

    assert outcome.in_scope == 1
    assert outcome.queued == 1
    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert row is not None
    assert row.scope_status == "in_scope"
    assert row.acquisition_status == "acquire_queued"


def test_undecided_repository_stays_discovered_but_is_queued(
    session: Session, assessment_id: str
) -> None:
    _add_repository(session, assessment_id)
    config = _config()

    outcome = run_deduplicate(session, config, assessment_id=assessment_id)

    assert outcome.in_scope == 0
    assert outcome.out_of_scope == 0
    assert outcome.queued == 1
    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert row is not None
    assert row.scope_status == "discovered"
    assert row.acquisition_status == "acquire_queued"


def test_fork_excluded_by_default(session: Session, assessment_id: str) -> None:
    _add_repository(session, assessment_id, is_fork=True)
    config = _config()

    outcome = run_deduplicate(session, config, assessment_id=assessment_id)

    assert outcome.queued == 0
    assert outcome.skipped == 1
    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert row is not None
    assert row.acquisition_status == "skipped_by_policy"


def test_fork_included_when_scope_allows(session: Session, assessment_id: str) -> None:
    _add_repository(session, assessment_id, is_fork=True)
    config = _config(include_forks=True)

    outcome = run_deduplicate(session, config, assessment_id=assessment_id)

    assert outcome.queued == 1


def test_repository_not_yet_metadata_complete_is_untouched(
    session: Session, assessment_id: str
) -> None:
    _add_repository(session, assessment_id, acquisition_status="discovered")
    config = _config()

    outcome = run_deduplicate(session, config, assessment_id=assessment_id)

    assert outcome.repositories_evaluated == 0
    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert row is not None
    assert row.acquisition_status == "discovered"
