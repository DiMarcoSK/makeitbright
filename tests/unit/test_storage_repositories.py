"""Unit tests for makeitbright.storage.repositories.

Uses `create_all_for_tests` (direct `Base.metadata.create_all`) rather than
Alembic, to keep these fast and focused on the upsert/ORM logic. Migration
correctness itself is covered separately in
tests/integration/test_storage_migrations.py.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from makeitbright.core.types import Severity
from makeitbright.findings.normalize import NormalizedFinding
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


# --------------------------------------------------------------------------
# assessments / job_runs
# --------------------------------------------------------------------------


def test_create_assessment_generates_id_and_defaults(session: Session) -> None:
    assessment = repo.create_assessment(
        session, name="acme", config_path="c.yaml", config_hash="sha256:x"
    )
    assert assessment.id.startswith("asm_")
    assert assessment.status == "pending"
    assert assessment.started_at is None


def test_mark_assessment_started_and_completed(session: Session, assessment_id: str) -> None:
    repo.mark_assessment_started(session, assessment_id)
    started = repo.get_assessment(session, assessment_id)
    assert started is not None
    assert started.status == "running"
    assert started.started_at is not None

    repo.mark_assessment_completed(session, assessment_id)
    completed = repo.get_assessment(session, assessment_id)
    assert completed is not None
    assert completed.status == "completed"
    assert completed.completed_at is not None


def test_get_assessment_returns_none_for_unknown_id(session: Session) -> None:
    assert repo.get_assessment(session, "asm_does_not_exist") is None


def test_mark_assessment_started_raises_for_unknown_id(session: Session) -> None:
    with pytest.raises(ValueError, match="unknown assessment_id"):
        repo.mark_assessment_started(session, "asm_nope")


def test_create_job_run_and_update_status(session: Session, assessment_id: str) -> None:
    job_run = repo.create_job_run(
        session, assessment_id=assessment_id, command="search", config_hash="sha256:x"
    )
    assert job_run.status == "pending"

    repo.update_job_run_status(
        session, job_run.id, status="running", mark_started=True
    )
    session.refresh(job_run)
    assert job_run.status == "running"
    assert job_run.started_at is not None

    repo.update_job_run_status(
        session,
        job_run.id,
        status="failed",
        error_message="token ghp_abcdefghijklmnopqrstuvwxyzABCDEF12 rejected",
        mark_completed=True,
    )
    session.refresh(job_run)
    assert job_run.status == "failed"
    assert job_run.completed_at is not None
    assert job_run.error_message_redacted is not None
    assert "ghp_" not in job_run.error_message_redacted


# --------------------------------------------------------------------------
# job_steps
# --------------------------------------------------------------------------


def test_upsert_job_step_is_idempotent(session: Session, assessment_id: str) -> None:
    job_run = repo.create_job_run(
        session, assessment_id=assessment_id, command="scan", config_hash="sha256:x"
    )
    first = repo.upsert_job_step(
        session, job_run_id=job_run.id, stage="scan", entity_type="repository", entity_id="repo_1"
    )
    second = repo.upsert_job_step(
        session,
        job_run_id=job_run.id,
        stage="scan",
        entity_type="repository",
        entity_id="repo_1",
        status="running",
    )
    assert first.id == second.id
    session.refresh(first)
    assert first.status == "running"


def test_upsert_job_step_without_entity_defaults_to_empty_strings(
    session: Session, assessment_id: str
) -> None:
    job_run = repo.create_job_run(
        session, assessment_id=assessment_id, command="search", config_hash="sha256:x"
    )
    step = repo.upsert_job_step(session, job_run_id=job_run.id, stage="search")
    assert step.entity_type == ""
    assert step.entity_id == ""


# --------------------------------------------------------------------------
# search_queries / search_results
# --------------------------------------------------------------------------


def test_upsert_search_query_is_idempotent(session: Session, assessment_id: str) -> None:
    first = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query='"sk-proj-"',
        expanded_query='"sk-proj-" org:acme',
    )
    second = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query='"sk-proj-"',
        expanded_query='"sk-proj-" org:acme',
        status="running",
    )
    assert first.id == second.id
    session.refresh(first)
    assert first.status == "running"


def test_upsert_search_query_distinct_partition_key_is_separate_row(
    session: Session, assessment_id: str
) -> None:
    a = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query="q",
        expanded_query="q",
        partition_key="page-1",
    )
    b = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query="q",
        expanded_query="q",
        partition_key="page-2",
    )
    assert a.id != b.id


def test_update_search_query_progress_accumulates_counts(
    session: Session, assessment_id: str
) -> None:
    query = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query="q",
        expanded_query="q",
    )
    repo.update_search_query_progress(
        session, query.id, result_count_delta=10, last_page_completed=1
    )
    repo.update_search_query_progress(
        session, query.id, result_count_delta=5, last_page_completed=2
    )
    session.refresh(query)
    assert query.result_count == 15
    assert query.last_page_completed == 2


def test_update_search_query_progress_raises_for_unknown_id(session: Session) -> None:
    with pytest.raises(ValueError, match="unknown search_query"):
        repo.update_search_query_progress(session, "sq_nope", status="failed")


def test_upsert_search_result_is_idempotent(session: Session, assessment_id: str) -> None:
    query = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query="q",
        expanded_query="q",
    )
    first = repo.upsert_search_result(
        session,
        assessment_id=assessment_id,
        query_id=query.id,
        provider_result_key="commit:abc123",
        repository_full_name="acme/backend",
        repository_owner="acme",
        repository_name="backend",
    )
    second = repo.upsert_search_result(
        session,
        assessment_id=assessment_id,
        query_id=query.id,
        provider_result_key="commit:abc123",
        repository_full_name="acme/backend",
        repository_owner="acme",
        repository_name="backend",
        score=1.5,
    )
    assert first.id == second.id
    assert repo.count_search_results(session, query.id) == 1


def test_upsert_search_result_redacts_raw_json(session: Session, assessment_id: str) -> None:
    query = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query="q",
        expanded_query="q",
    )
    result = repo.upsert_search_result(
        session,
        assessment_id=assessment_id,
        query_id=query.id,
        provider_result_key="commit:xyz",
        repository_full_name="acme/backend",
        repository_owner="acme",
        repository_name="backend",
        raw_json={
            "sha": "abc123",
            "commit": {"message": "add key sk-proj-abcdefghijklmnopqrstuv here"},
        },
    )
    assert result.raw_json_redacted is not None
    assert "sk-proj-" not in str(result.raw_json_redacted)
    assert result.raw_json_redacted["sha"] == "abc123"  # unrelated fields untouched


# --------------------------------------------------------------------------
# repositories / commits
# --------------------------------------------------------------------------


def test_upsert_repository_is_idempotent(session: Session, assessment_id: str) -> None:
    first = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
    second = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
        is_archived=True,
    )
    assert first.id == second.id
    session.refresh(first)
    assert first.is_archived is True


def test_upsert_repository_redacts_metadata_json(session: Session, assessment_id: str) -> None:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
        metadata_json={"description": "uses AKIA1234567890ABCDEF internally"},
    )
    assert repository.metadata_json_redacted is not None
    assert "AKIA1234567890ABCDEF" not in str(repository.metadata_json_redacted)


def test_distinct_repository_full_names(session: Session, assessment_id: str) -> None:
    repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
    repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="frontend",
        full_name="acme/frontend",
        canonical_url="https://github.com/acme/frontend",
    )
    names = list(repo.distinct_repository_full_names(session, assessment_id))
    assert names == ["acme/backend", "acme/frontend"]


def test_upsert_commit_is_idempotent(session: Session, assessment_id: str) -> None:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
    first = repo.upsert_commit(
        session,
        assessment_id=assessment_id,
        repository_id=repository.id,
        sha="a" * 40,
        author_email="jane@example.com",
    )
    second = repo.upsert_commit(
        session,
        assessment_id=assessment_id,
        repository_id=repository.id,
        sha="a" * 40,
        author_email="jane@example.com",
        author_name="Jane Example",
    )
    assert first.id == second.id
    assert repo.count_commits(session, repository.id) == 1
    session.refresh(first)
    assert first.author_name == "Jane Example"


def test_upsert_commit_redacts_email_and_message(session: Session, assessment_id: str) -> None:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
    commit = repo.upsert_commit(
        session,
        assessment_id=assessment_id,
        repository_id=repository.id,
        sha="b" * 40,
        author_email="jane@example.com",
        committer_email="bot@example.com",
        message="rotate the sk-proj-abcdefghijklmnopqrstuv key",
    )
    assert commit.author_email_redacted == "j***@example.com"
    assert commit.author_email_domain == "example.com"
    assert commit.committer_email_redacted == "b***@example.com"
    assert commit.message_redacted is not None
    assert "sk-proj-" not in commit.message_redacted


def test_upsert_commit_different_repository_same_sha_is_separate_row(
    session: Session, assessment_id: str
) -> None:
    repo_a = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="a",
        full_name="acme/a",
        canonical_url="https://github.com/acme/a",
    )
    repo_b = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="b",
        full_name="acme/b",
        canonical_url="https://github.com/acme/b",
    )
    commit_a = repo.upsert_commit(
        session, assessment_id=assessment_id, repository_id=repo_a.id, sha="c" * 40
    )
    commit_b = repo.upsert_commit(
        session, assessment_id=assessment_id, repository_id=repo_b.id, sha="c" * 40
    )
    assert commit_a.id != commit_b.id


def test_find_repository_returns_none_when_absent(session: Session, assessment_id: str) -> None:
    assert (
        repo.find_repository(session, assessment_id=assessment_id, full_name="acme/missing")
        is None
    )


def test_find_repository_does_not_reset_status(session: Session, assessment_id: str) -> None:
    repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
        acquisition_status="metadata_complete",
    )
    found = repo.find_repository(session, assessment_id=assessment_id, full_name="acme/backend")
    assert found is not None
    assert found.acquisition_status == "metadata_complete"


def test_existing_and_distinct_commit_shas(session: Session, assessment_id: str) -> None:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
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
        provider_result_key="a" * 40,
        repository_full_name="acme/backend",
        repository_owner="acme",
        repository_name="backend",
        commit_sha="a" * 40,
    )
    repo.upsert_search_result(
        session,
        assessment_id=assessment_id,
        query_id=query.id,
        provider_result_key="b" * 40,
        repository_full_name="acme/backend",
        repository_owner="acme",
        repository_name="backend",
        commit_sha="b" * 40,
    )
    assert repo.distinct_commit_shas(
        session, assessment_id=assessment_id, repository_full_name="acme/backend"
    ) == ["a" * 40, "b" * 40]
    assert repo.existing_commit_shas(session, repository.id) == set()

    repo.upsert_commit(
        session, assessment_id=assessment_id, repository_id=repository.id, sha="a" * 40
    )
    assert repo.existing_commit_shas(session, repository.id) == {"a" * 40}


# --------------------------------------------------------------------------
# deduplicate / acquire helpers
# --------------------------------------------------------------------------


def test_repositories_ready_for_dedup_only_metadata_complete(
    session: Session, assessment_id: str
) -> None:
    repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="ready",
        full_name="acme/ready",
        canonical_url="https://github.com/acme/ready",
        acquisition_status="metadata_complete",
    )
    repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="pending",
        full_name="acme/pending",
        canonical_url="https://github.com/acme/pending",
        acquisition_status="discovered",
    )
    ready = repo.repositories_ready_for_dedup(session, assessment_id)
    assert [r.full_name for r in ready] == ["acme/ready"]


def test_update_repository_scope(session: Session, assessment_id: str) -> None:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
    updated = repo.update_repository_scope(
        session, repository.id, scope_status="in_scope", acquisition_status="acquire_queued"
    )
    assert updated.scope_status == "in_scope"
    assert updated.acquisition_status == "acquire_queued"


def test_repositories_queued_for_acquisition_filters_by_status(
    session: Session, assessment_id: str
) -> None:
    repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="queued",
        full_name="acme/queued",
        canonical_url="https://github.com/acme/queued",
        acquisition_status="acquire_queued",
    )
    repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="skipped",
        full_name="acme/skipped",
        canonical_url="https://github.com/acme/skipped",
        acquisition_status="skipped_by_policy",
    )
    queued = repo.repositories_queued_for_acquisition(session, assessment_id=assessment_id)
    assert [r.full_name for r in queued] == ["acme/queued"]


def test_update_repository_acquisition_preserves_mirror_path_on_failure(
    session: Session, assessment_id: str
) -> None:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
    repo.update_repository_acquisition(
        session, repository.id, acquisition_status="acquired", mirror_path="/data/mirror.git"
    )
    updated = repo.update_repository_acquisition(
        session, repository.id, acquisition_status="acquisition_failed"
    )
    assert updated.acquisition_status == "acquisition_failed"
    assert updated.mirror_path == "/data/mirror.git"


def test_next_acquisition_attempt_increments(session: Session, assessment_id: str) -> None:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
    assert repo.next_acquisition_attempt(session, repository.id) == 1
    repo.upsert_repository_acquisition(
        session, repository_id=repository.id, attempt=1, status="acquisition_failed"
    )
    assert repo.next_acquisition_attempt(session, repository.id) == 2


def test_upsert_repository_acquisition_is_idempotent_per_attempt(
    session: Session, assessment_id: str
) -> None:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
    first = repo.upsert_repository_acquisition(
        session, repository_id=repository.id, attempt=1, status="acquiring"
    )
    second = repo.upsert_repository_acquisition(
        session,
        repository_id=repository.id,
        attempt=1,
        status="acquired",
        mirror_path="/data/m.git",
    )
    assert first.id == second.id
    session.refresh(first)
    assert first.status == "acquired"
    assert first.mirror_path == "/data/m.git"


def test_upsert_repository_acquisition_redacts_stderr(
    session: Session, assessment_id: str
) -> None:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
    acquisition = repo.upsert_repository_acquisition(
        session,
        repository_id=repository.id,
        attempt=1,
        status="acquisition_failed",
        stderr="fatal: could not read Username, AKIA1234567890ABCDEF present in URL",
    )
    assert acquisition.stderr_redacted is not None
    assert "AKIA1234567890ABCDEF" not in acquisition.stderr_redacted


# --------------------------------------------------------------------------
# scanner_runs / raw_findings / findings / finding_occurrences / correlation_reasons
# --------------------------------------------------------------------------


@pytest.fixture
def repository_id(session: Session, assessment_id: str) -> str:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
        acquisition_status="acquired",
        mirror_path="/data/mirrors/backend.git",
    )
    session.commit()
    return repository.id


def _normalized(**overrides: object) -> NormalizedFinding:
    defaults: dict[str, object] = dict(
        secret_fingerprint="hmac_sha256:abc",
        scanner_fingerprint="commitsha:file.py:rule-id:12",
        scanner_name="gitleaks",
        repository_id="repo_x",
        repository_full_name="acme/backend",
        repository_url="https://github.com/acme/backend",
        commit_sha="a" * 40,
        commit_url="https://github.com/acme/backend/commit/" + "a" * 40,
        file_path="config/settings.py",
        line_start=12,
        line_end=12,
        rule_id="openai-api-key",
        rule_name="OpenAI API Key",
        severity=Severity.MEDIUM,
        author_name="Jane Example",
        author_email="jane@example.com",
        commit_timestamp="2026-08-13T12:00:00Z",
        redacted_match="sk-proj-********",
        redaction_strategy="prefix_suffix",
    )
    defaults.update(overrides)
    return NormalizedFinding(**defaults)  # type: ignore[arg-type]


def test_repositories_ready_for_scan_only_acquired(session: Session, assessment_id: str) -> None:
    repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="acquired",
        full_name="acme/acquired",
        canonical_url="https://github.com/acme/acquired",
        acquisition_status="acquired",
        mirror_path="/x",
    )
    repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="queued",
        full_name="acme/queued",
        canonical_url="https://github.com/acme/queued",
        acquisition_status="acquire_queued",
    )
    ready = repo.repositories_ready_for_scan(session, assessment_id=assessment_id)
    assert [r.full_name for r in ready] == ["acme/acquired"]


def test_upsert_scanner_run_is_idempotent(session: Session, repository_id: str) -> None:
    first = repo.upsert_scanner_run(
        session,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_version="8.18.4",
        scan_config_hash="sha256:abc",
        status="completed",
        finding_count=2,
    )
    second = repo.upsert_scanner_run(
        session,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_version="8.18.4",
        scan_config_hash="sha256:abc",
        status="completed",
        finding_count=5,
    )
    assert first.id == second.id
    session.refresh(first)
    assert first.finding_count == 5


def test_upsert_scanner_run_redacts_error_message(session: Session, repository_id: str) -> None:
    run = repo.upsert_scanner_run(
        session,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_version="8.18.4",
        scan_config_hash="sha256:abc",
        status="failed",
        error_message="failed near AKIA1234567890ABCDEF",
    )
    assert run.error_message_redacted is not None
    assert "AKIA1234567890ABCDEF" not in run.error_message_redacted


def test_find_completed_scanner_run(session: Session, repository_id: str) -> None:
    assert (
        repo.find_completed_scanner_run(
            session,
            repository_id=repository_id,
            scanner_name="gitleaks",
            scan_config_hash="sha256:abc",
        )
        is None
    )
    repo.upsert_scanner_run(
        session,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_version="8.18.4",
        scan_config_hash="sha256:abc",
        status="failed",
    )
    assert (
        repo.find_completed_scanner_run(
            session,
            repository_id=repository_id,
            scanner_name="gitleaks",
            scan_config_hash="sha256:abc",
        )
        is None
    )
    repo.upsert_scanner_run(
        session,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_version="8.18.5",
        scan_config_hash="sha256:abc",
        status="completed",
    )
    found = repo.find_completed_scanner_run(
        session,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scan_config_hash="sha256:abc",
    )
    assert found is not None
    assert found.scanner_version == "8.18.5"


def test_upsert_raw_finding_is_idempotent_and_redacts(session: Session, repository_id: str) -> None:
    scanner_run = repo.upsert_scanner_run(
        session,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_version="8.18.4",
        scan_config_hash="sha256:abc",
        status="completed",
    )
    first = repo.upsert_raw_finding(
        session,
        scanner_run_id=scanner_run.id,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_rule_id="openai-api-key",
        scanner_fingerprint="fp1",
        raw_json={"Description": "leaked AKIA1234567890ABCDEF maybe"},
    )
    second = repo.upsert_raw_finding(
        session,
        scanner_run_id=scanner_run.id,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_rule_id="openai-api-key",
        scanner_fingerprint="fp1",
        raw_json={"Description": "updated"},
    )
    assert first.id == second.id
    assert "AKIA1234567890ABCDEF" not in str(second.raw_json_redacted)


def test_upsert_finding_creates_and_updates_summary(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    normalized = _normalized(repository_id=repository_id)
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="cf1",
        scanner_fingerprints=["fp1"],
        normalized=normalized,
    )
    assert finding.relationship == "discovered"
    assert finding.status == "detected"
    assert finding.severity == "medium"
    assert finding.author_email_redacted == "j***@example.com"
    assert finding.author_email_domain == "example.com"

    # A later correlate-style direct mutation must survive a subsequent
    # upsert_finding call (new occurrence) that doesn't mention it.
    repo.update_finding_relationship(session, finding.id, relationship="in_scope")

    updated_normalized = _normalized(
        repository_id=repository_id, file_path="other.py", line_start=99
    )
    again = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="cf1",
        scanner_fingerprints=["fp1"],
        normalized=updated_normalized,
    )
    assert again.id == finding.id
    session.refresh(again)
    assert again.file_path == "other.py"
    assert again.relationship == "in_scope"  # untouched by the re-scan upsert


def test_find_finding_by_canonical_fingerprint(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    assert (
        repo.find_finding_by_canonical_fingerprint(
            session, assessment_id=assessment_id, canonical_fingerprint="nope"
        )
        is None
    )
    repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="cf2",
        scanner_fingerprints=["fp1"],
        normalized=_normalized(repository_id=repository_id),
    )
    found = repo.find_finding_by_canonical_fingerprint(
        session, assessment_id=assessment_id, canonical_fingerprint="cf2"
    )
    assert found is not None
    assert found.canonical_fingerprint == "cf2"


def test_extend_finding_seen_range_tracks_min_max(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="cf3",
        scanner_fingerprints=["fp1"],
        normalized=_normalized(repository_id=repository_id),
    )
    repo.extend_finding_seen_range(
        session, finding.id, commit_sha="b" * 40, timestamp="2026-08-14T00:00:00Z"
    )
    repo.extend_finding_seen_range(
        session, finding.id, commit_sha="c" * 40, timestamp="2026-08-10T00:00:00Z"
    )
    session.refresh(finding)
    assert finding.first_seen_at == "2026-08-10T00:00:00Z"
    assert finding.first_seen_commit_sha == "c" * 40
    assert finding.last_seen_at == "2026-08-14T00:00:00Z"
    assert finding.last_seen_commit_sha == "b" * 40


def test_extend_finding_seen_range_ignores_unparseable_timestamp(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="cf4",
        scanner_fingerprints=["fp1"],
        normalized=_normalized(repository_id=repository_id),
    )
    repo.extend_finding_seen_range(session, finding.id, commit_sha="a" * 40, timestamp="garbage")
    session.refresh(finding)
    assert finding.first_seen_at is None


def test_upsert_finding_occurrence_is_idempotent(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="cf5",
        scanner_fingerprints=["fp1"],
        normalized=_normalized(repository_id=repository_id),
    )
    first = repo.upsert_finding_occurrence(
        session,
        finding_id=finding.id,
        repository_id=repository_id,
        scanner_name="gitleaks",
        commit_sha="a" * 40,
        file_path="config/settings.py",
        line_start=12,
    )
    second = repo.upsert_finding_occurrence(
        session,
        finding_id=finding.id,
        repository_id=repository_id,
        scanner_name="gitleaks",
        commit_sha="a" * 40,
        file_path="config/settings.py",
        line_start=12,
    )
    assert first.id == second.id

    third = repo.upsert_finding_occurrence(
        session,
        finding_id=finding.id,
        repository_id=repository_id,
        scanner_name="gitleaks",
        commit_sha="b" * 40,
        file_path="config/settings.py",
        line_start=12,
    )
    assert third.id != first.id


def test_findings_for_assessment(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="cf6",
        scanner_fingerprints=["fp1"],
        normalized=_normalized(repository_id=repository_id),
    )
    findings = repo.findings_for_assessment(session, assessment_id)
    assert len(findings) == 1


def test_upsert_correlation_reason_is_idempotent_per_reason_type(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="cf7",
        scanner_fingerprints=["fp1"],
        normalized=_normalized(repository_id=repository_id),
    )
    first = repo.upsert_correlation_reason(
        session,
        finding_id=finding.id,
        reason_type="repository_allowlist",
        weight=50,
        description="matched",
        matched_indicator_value="acme/backend",
    )
    second = repo.upsert_correlation_reason(
        session,
        finding_id=finding.id,
        reason_type="repository_allowlist",
        weight=50,
        description="matched again",
        matched_indicator_value="acme/backend",
    )
    assert first.id == second.id


def test_upsert_correlation_reason_redacts_matched_value(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="cf8",
        scanner_fingerprints=["fp1"],
        normalized=_normalized(repository_id=repository_id),
    )
    reason = repo.upsert_correlation_reason(
        session,
        finding_id=finding.id,
        reason_type="domain_match",
        weight=20,
        description="contains AKIA1234567890ABCDEF accidentally",
        matched_indicator_value="example.com",
    )
    assert "AKIA1234567890ABCDEF" not in reason.description


# --------------------------------------------------------------------------
# notify / triage
# --------------------------------------------------------------------------


def test_mark_assessment_notified_sets_cursor(session: Session, assessment_id: str) -> None:
    repo.mark_assessment_notified(session, assessment_id, notified_at="2026-08-16T00:00:00Z")
    session.commit()
    refreshed = repo.find_latest_assessment(session, config_path="config.yaml")
    assert refreshed is not None
    assert refreshed.last_notified_at == "2026-08-16T00:00:00Z"


def test_findings_for_notification_filters_by_since_and_severity(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    low = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="notify-low",
        scanner_fingerprints=["fp-low"],
        normalized=_normalized(repository_id=repository_id, severity=Severity.LOW),
    )
    high = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="notify-high",
        scanner_fingerprints=["fp-high"],
        normalized=_normalized(repository_id=repository_id, severity=Severity.CRITICAL),
    )
    session.commit()

    # min_severity excludes the low one.
    results = repo.findings_for_notification(
        session, assessment_id, since=None, min_severity=Severity.HIGH
    )
    assert [f.id for f in results] == [high.id]

    # since excludes both when set to "now".
    future = "2099-01-01T00:00:00Z"
    results = repo.findings_for_notification(
        session, assessment_id, since=future, min_severity=Severity.INFO
    )
    assert results == []

    # No lower bound, low severity threshold -- both returned.
    results = repo.findings_for_notification(
        session, assessment_id, since=None, min_severity=Severity.INFO
    )
    assert {f.id for f in results} == {low.id, high.id}


def test_findings_for_notification_excludes_false_positive_and_suppressed(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    keep = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="notify-keep",
        scanner_fingerprints=["fp-keep"],
        normalized=_normalized(repository_id=repository_id),
    )
    fp = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="notify-fp",
        scanner_fingerprints=["fp-fp"],
        normalized=_normalized(repository_id=repository_id),
    )
    suppressed = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="notify-suppressed",
        scanner_fingerprints=["fp-suppressed"],
        normalized=_normalized(repository_id=repository_id),
    )
    session.commit()
    repo.update_finding_triage(
        session, fp.id, assessment_id=assessment_id, triage_status="false_positive"
    )
    repo.update_finding_triage(
        session, suppressed.id, assessment_id=assessment_id, triage_status="suppressed"
    )
    session.commit()

    results = repo.findings_for_notification(
        session, assessment_id, since=None, min_severity=Severity.INFO
    )
    assert [f.id for f in results] == [keep.id]


def test_update_finding_triage_is_idempotent(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="triage-1",
        scanner_fingerprints=["fp-t1"],
        normalized=_normalized(repository_id=repository_id),
    )
    session.commit()

    first = repo.update_finding_triage(
        session, finding.id, assessment_id=assessment_id, triage_status="acknowledged"
    )
    session.commit()
    second = repo.update_finding_triage(
        session,
        finding.id,
        assessment_id=assessment_id,
        triage_status="false_positive",
        assigned_to="jane",
        note="not real",
    )
    session.commit()

    assert first is not None and second is not None
    assert first.id == second.id
    assert len(repo.findings_for_assessment(session, assessment_id)) == 1
    assert second.triage_status == "false_positive"
    assert second.assigned_to == "jane"
    assert second.triage_note == "not real"
    assert second.triaged_at is not None


def test_update_finding_triage_unknown_id_returns_none(
    session: Session, assessment_id: str
) -> None:
    result = repo.update_finding_triage(
        session, "fnd_does_not_exist", assessment_id=assessment_id, triage_status="acknowledged"
    )
    assert result is None


def test_update_finding_triage_wrong_assessment_returns_none(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="triage-wrong-asm",
        scanner_fingerprints=["fp-t2"],
        normalized=_normalized(repository_id=repository_id),
    )
    session.commit()
    result = repo.update_finding_triage(
        session, finding.id, assessment_id="asm_some_other_assessment", triage_status="suppressed"
    )
    assert result is None


def test_findings_for_triage_list_filters_by_status(
    session: Session, assessment_id: str, repository_id: str
) -> None:
    open_finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="triage-list-open",
        scanner_fingerprints=["fp-l1"],
        normalized=_normalized(repository_id=repository_id),
    )
    other = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="triage-list-ack",
        scanner_fingerprints=["fp-l2"],
        normalized=_normalized(repository_id=repository_id),
    )
    session.commit()
    repo.update_finding_triage(
        session, other.id, assessment_id=assessment_id, triage_status="acknowledged"
    )
    session.commit()

    all_findings = repo.findings_for_triage_list(session, assessment_id)
    assert {f.id for f in all_findings} == {open_finding.id, other.id}

    open_only = repo.findings_for_triage_list(session, assessment_id, status_filter="open")
    assert [f.id for f in open_only] == [open_finding.id]
