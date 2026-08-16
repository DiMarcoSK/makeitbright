"""Unit tests for makeitbright.git.acquisition.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.git.acquisition import run_acquire, verify_mirror
from makeitbright.git.mirror import clone_mirror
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


def _init_source_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "--quiet", str(path)], check=True, capture_output=True)
    (path / "file.txt").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "."], check=True, capture_output=True)
    subprocess.run(
        [
            "git", "-C", str(path),
            "-c", "user.email=test@example.com", "-c", "user.name=Test",
            "commit", "--quiet", "-m", "init",
        ],
        check=True,
        capture_output=True,
    )
    return path


def _config(**acquisition_overrides: object) -> AppConfig:
    return AppConfig(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"organizations": ["acme"]},
        acquisition={"enabled": True, "mirror": True, **acquisition_overrides},
        scanning={"enabled": False},
    )


def _add_queued_repository(
    session: Session, assessment_id: str, *, clone_url: str, full_name: str = "acme/backend"
) -> str:
    owner, name = full_name.split("/")
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner=owner,
        name=name,
        full_name=full_name,
        canonical_url=clone_url,
        clone_url=clone_url,
        acquisition_status="acquire_queued",
    )
    session.commit()
    return repository.id


async def test_verify_mirror_passes_for_valid_mirror(tmp_path: Path) -> None:
    source = _init_source_repo(tmp_path / "source")
    final_path = tmp_path / "mirrors" / "backend.git"
    await clone_mirror(
        clone_url=str(source), temp_path=tmp_path / "tmp" / "c1", final_path=final_path,
        git_binary="git", timeout_seconds=60,
    )
    ok, detail = await verify_mirror(final_path, git_binary="git")
    assert ok is True, detail


async def test_verify_mirror_fails_for_non_bare_directory(tmp_path: Path) -> None:
    not_a_repo = tmp_path / "not-a-repo"
    not_a_repo.mkdir()
    subprocess.run(["git", "init", "--quiet", str(not_a_repo)], check=True, capture_output=True)
    ok, _detail = await verify_mirror(not_a_repo, git_binary="git")
    assert ok is False


async def test_run_acquire_clones_queued_repository(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    source = _init_source_repo(tmp_path / "source")
    _add_queued_repository(session, assessment_id, clone_url=str(source))

    outcome = await run_acquire(
        session,
        _config(),
        assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors",
        tmp_root=tmp_path / "tmp",
    )

    assert outcome.acquired == 1
    assert outcome.failed == 0
    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert row is not None
    assert row.acquisition_status == "acquired"
    assert row.mirror_path is not None
    assert Path(row.mirror_path).exists()


async def test_run_acquire_disabled_is_noop(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    source = _init_source_repo(tmp_path / "source")
    _add_queued_repository(session, assessment_id, clone_url=str(source))

    outcome = await run_acquire(
        session,
        _config(enabled=False),
        assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors",
        tmp_root=tmp_path / "tmp",
    )

    assert outcome.repositories_seen == 0


async def test_run_acquire_content_strategy_marks_acquired_without_cloning(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    """: `strategy="content"` does no
    network/disk work at all -- just marks the repository ready for `scan`
    to fetch commits lazily.
    """
    repository_id = _add_queued_repository(
        session, assessment_id, clone_url="https://github.com/acme/backend.git"
    )

    outcome = await run_acquire(
        session,
        _config(strategy="content"),
        assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors",
        tmp_root=tmp_path / "tmp",
    )

    assert outcome.repositories_seen == 1
    assert outcome.acquired == 1
    assert not (tmp_path / "mirrors").exists()  # nothing was cloned

    repository = repo.find_repository(
        session, assessment_id=assessment_id, full_name="acme/backend"
    )
    assert repository is not None
    assert repository.id == repository_id
    assert repository.acquisition_status == "acquired"
    assert repository.mirror_path is None


async def test_run_acquire_content_strategy_resume_skips_already_acquired(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    _add_queued_repository(
        session, assessment_id, clone_url="https://github.com/acme/backend.git"
    )
    config = _config(strategy="content")

    first = await run_acquire(
        session,
        config,
        assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors",
        tmp_root=tmp_path / "tmp",
    )
    assert first.acquired == 1

    second = await run_acquire(
        session,
        config,
        assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors",
        tmp_root=tmp_path / "tmp",
    )
    assert second.acquired == 0
    assert second.skipped == 1


async def test_run_acquire_resume_skips_already_acquired(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    source = _init_source_repo(tmp_path / "source")
    _add_queued_repository(session, assessment_id, clone_url=str(source))
    config = _config(update_existing=False)

    first = await run_acquire(
        session, config, assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors", tmp_root=tmp_path / "tmp",
    )
    assert first.acquired == 1

    second = await run_acquire(
        session, config, assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors", tmp_root=tmp_path / "tmp", resume=True,
    )
    assert second.acquired == 0
    assert second.skipped == 1


async def test_run_acquire_update_existing_refreshes_mirror(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    source = _init_source_repo(tmp_path / "source")
    _add_queued_repository(session, assessment_id, clone_url=str(source))
    config = _config(update_existing=True)

    first = await run_acquire(
        session, config, assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors", tmp_root=tmp_path / "tmp",
    )
    assert first.acquired == 1

    second = await run_acquire(
        session, config, assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors", tmp_root=tmp_path / "tmp", resume=True,
    )
    assert second.updated == 1
    assert second.acquired == 0


async def test_run_acquire_too_large_is_skipped(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    source = _init_source_repo(tmp_path / "source")
    _add_queued_repository(session, assessment_id, clone_url=str(source))
    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert row is not None
    row.size_kb = 10 * 1024 * 1024  # far beyond default max_repository_size_mb
    session.commit()

    outcome = await run_acquire(
        session, _config(), assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors", tmp_root=tmp_path / "tmp",
    )

    assert outcome.too_large == 1
    assert outcome.acquired == 0
    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert row is not None
    assert row.acquisition_status == "too_large"


async def test_run_acquire_failure_recorded_and_retried(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    _add_queued_repository(session, assessment_id, clone_url=str(tmp_path / "does-not-exist"))
    config = _config(retries=1)

    outcome = await run_acquire(
        session, config, assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors", tmp_root=tmp_path / "tmp",
    )

    assert outcome.failed == 1
    row = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert row is not None
    assert row.acquisition_status == "acquisition_failed"


async def test_run_acquire_explicit_repository_filter(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    source_a = _init_source_repo(tmp_path / "source-a")
    source_b = _init_source_repo(tmp_path / "source-b")
    _add_queued_repository(session, assessment_id, clone_url=str(source_a), full_name="acme/a")
    _add_queued_repository(session, assessment_id, clone_url=str(source_b), full_name="acme/b")

    outcome = await run_acquire(
        session, _config(), assessment_id=assessment_id,
        mirrors_root=tmp_path / "mirrors", tmp_root=tmp_path / "tmp",
        repository_full_name="acme/a",
    )

    assert outcome.repositories_seen == 1
    assert outcome.acquired == 1
    row_b = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/b")
    assert row_b is not None
    assert row_b.acquisition_status == "acquire_queued"  # untouched
