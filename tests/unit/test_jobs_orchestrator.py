"""Unit tests for makeitbright.jobs.orchestrator.

Exercises `run_pipeline` over the stage range that needs no GitHub API or
git/gitleaks subprocess mocking (`deduplicate -> report`, with
`acquisition.enabled=false`/`scanning.enabled=false` so `acquire`/`scan`
take their no-op "disabled" branch) -- full end-to-end coverage of
`search`/`collect`/`acquire`/`scan` themselves already lives in each stage's
own test module (tests/unit/test_github_*.py, test_git_acquisition.py,
test_scanners_manager.py); this module only tests the *sequencing*.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.core.errors import DependencyMissingError
from makeitbright.jobs.orchestrator import run_pipeline
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    create_all_for_tests,
    create_session_factory,
    create_sqlite_engine,
)
from makeitbright.storage.models import JobStep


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


@pytest.fixture
def job_run_id(session: Session, assessment_id: str) -> str:
    job_run = repo.create_job_run(
        session, assessment_id=assessment_id, command="run", config_hash="sha256:abc"
    )
    session.commit()
    return job_run.id


def _config(**overrides: object) -> AppConfig:
    base = dict(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"organizations": ["acme"]},
        acquisition={"enabled": False},
        scanning={"enabled": False},
    )
    base.update(overrides)
    return AppConfig(**base)  # type: ignore[arg-type]


def _run(
    session: Session,
    config: AppConfig,
    *,
    assessment_id: str,
    job_run_id: str,
    tmp_path: Path,
    from_stage: str = "deduplicate",
    to_stage: str = "report",
    should_cancel: object = None,
):
    kwargs = dict(
        assessment_id=assessment_id,
        job_run_id=job_run_id,
        from_stage=from_stage,
        to_stage=to_stage,
        resume=True,
        token=None,
        pepper=b"p" * 32,
        mirrors_root=tmp_path / "mirrors",
        tmp_root=tmp_path / "tmp",
        evidence_root=tmp_path / "evidence",
        reports_dir=tmp_path / "reports",
    )
    if should_cancel is not None:
        kwargs["should_cancel"] = should_cancel
    return run_pipeline(session, config, **kwargs)  # type: ignore[arg-type]


def test_run_pipeline_completes_disabled_stage_range(
    session: Session, assessment_id: str, job_run_id: str, tmp_path: Path
) -> None:
    outcome = _run(
        session, _config(), assessment_id=assessment_id, job_run_id=job_run_id, tmp_path=tmp_path
    )

    assert outcome.final_status == "completed"
    assert [s.stage for s in outcome.stages] == [
        "deduplicate",
        "acquire",
        "scan",
        "correlate",
        "evidence",
        "report",
    ]
    assert all(s.status == "completed" for s in outcome.stages)
    assert (tmp_path / "reports" / "report.json").exists()


def test_run_pipeline_records_job_steps(
    session: Session, assessment_id: str, job_run_id: str, tmp_path: Path
) -> None:
    _run(session, _config(), assessment_id=assessment_id, job_run_id=job_run_id, tmp_path=tmp_path)

    steps = session.scalars(select(JobStep).filter_by(job_run_id=job_run_id)).all()
    assert {s.stage for s in steps} == {
        "deduplicate",
        "acquire",
        "scan",
        "correlate",
        "evidence",
        "report",
    }
    assert all(s.status == "completed" for s in steps)
    assert all(s.started_at is not None and s.completed_at is not None for s in steps)


def test_run_pipeline_stops_on_stage_failure(
    session: Session, assessment_id: str, job_run_id: str, tmp_path: Path
) -> None:
    config = _config(
        acquisition={"enabled": True, "git_binary": "mib-nonexistent-git-binary"},
    )

    outcome = _run(
        session,
        config,
        assessment_id=assessment_id,
        job_run_id=job_run_id,
        tmp_path=tmp_path,
        from_stage="acquire",
        to_stage="report",
    )

    assert outcome.final_status == "failed"
    assert [s.stage for s in outcome.stages] == ["acquire"]
    assert outcome.stages[0].status == "failed"
    assert isinstance(outcome.error, DependencyMissingError)


def test_run_pipeline_stops_immediately_on_cancellation(
    session: Session, assessment_id: str, job_run_id: str, tmp_path: Path
) -> None:
    outcome = _run(
        session,
        _config(),
        assessment_id=assessment_id,
        job_run_id=job_run_id,
        tmp_path=tmp_path,
        should_cancel=lambda: True,
    )

    assert outcome.final_status == "partial_complete"
    assert len(outcome.stages) == 1
    assert outcome.stages[0].status == "cancelled"
    assert not (tmp_path / "reports" / "report.json").exists()


def test_run_pipeline_cancellation_after_first_stage(
    session: Session, assessment_id: str, job_run_id: str, tmp_path: Path
) -> None:
    calls = {"count": 0}

    def cancel_after_one() -> bool:
        calls["count"] += 1
        return calls["count"] > 1

    outcome = _run(
        session,
        _config(),
        assessment_id=assessment_id,
        job_run_id=job_run_id,
        tmp_path=tmp_path,
        should_cancel=cancel_after_one,
    )

    assert outcome.final_status == "partial_complete"
    statuses = [s.status for s in outcome.stages]
    assert statuses[0] == "completed"
    assert statuses[-1] == "cancelled"


def test_run_pipeline_single_stage_range(
    session: Session, assessment_id: str, job_run_id: str, tmp_path: Path
) -> None:
    outcome = _run(
        session,
        _config(),
        assessment_id=assessment_id,
        job_run_id=job_run_id,
        tmp_path=tmp_path,
        from_stage="report",
        to_stage="report",
    )
    assert outcome.final_status == "completed"
    assert [s.stage for s in outcome.stages] == ["report"]
