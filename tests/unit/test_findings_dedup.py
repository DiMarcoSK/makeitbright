"""Unit tests for makeitbright.findings.dedup.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from makeitbright.findings.dedup import compute_canonical_fingerprint, persist_raw_finding
from makeitbright.scanners.base import ScannerFinding
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    create_all_for_tests,
    create_session_factory,
    create_sqlite_engine,
)

PEPPER = b"p" * 32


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
def repository(session: Session, assessment_id: str):
    row = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
        acquisition_status="acquired",
    )
    session.commit()
    return row


def _scanner_finding(**overrides: object) -> ScannerFinding:
    defaults: dict[str, object] = dict(
        scanner_name="gitleaks",
        scanner_rule_id="openai-api-key",
        scanner_fingerprint="fp1",
        secret_fingerprint="hmac_sha256:abc",
        redacted_match="sk-proj-********",
        redaction_strategy="prefix_suffix",
        file_path="config/settings.py",
        line_start=12,
        line_end=12,
        commit_sha="a" * 40,
        author_name="Jane Example",
        author_email="jane@example.com",
        commit_timestamp="2026-08-13T12:00:00Z",
        entropy=4.8,
        description="OpenAI API Key",
    )
    defaults.update(overrides)
    return ScannerFinding(**defaults)  # type: ignore[arg-type]


def test_compute_canonical_fingerprint_deterministic() -> None:
    a = compute_canonical_fingerprint(
        "hmac_sha256:abc", rule_id="r1", repository_id="repo1", pepper=PEPPER
    )
    b = compute_canonical_fingerprint(
        "hmac_sha256:abc", rule_id="r1", repository_id="repo1", pepper=PEPPER
    )
    assert a == b
    assert a.startswith("hmac_sha256:")


def test_compute_canonical_fingerprint_differs_by_rule() -> None:
    a = compute_canonical_fingerprint(
        "hmac_sha256:abc", rule_id="r1", repository_id="repo1", pepper=PEPPER
    )
    b = compute_canonical_fingerprint(
        "hmac_sha256:abc", rule_id="r2", repository_id="repo1", pepper=PEPPER
    )
    assert a != b


def test_compute_canonical_fingerprint_differs_by_repository() -> None:
    a = compute_canonical_fingerprint(
        "hmac_sha256:abc", rule_id="r1", repository_id="repo1", pepper=PEPPER
    )
    b = compute_canonical_fingerprint(
        "hmac_sha256:abc", rule_id="r1", repository_id="repo2", pepper=PEPPER
    )
    assert a != b


def test_persist_raw_finding_creates_new_finding(
    session: Session, assessment_id: str, repository
) -> None:
    is_new = persist_raw_finding(
        session,
        _scanner_finding(),
        repository=repository,
        assessment_id=assessment_id,
        pepper=PEPPER,
    )
    assert is_new is True

    findings = repo.findings_for_assessment(session, assessment_id)
    assert len(findings) == 1
    assert findings[0].scanner_fingerprints == ["fp1"]


def test_persist_raw_finding_same_secret_same_location_is_idempotent(
    session: Session, assessment_id: str, repository
) -> None:
    raw = _scanner_finding()
    kwargs = dict(repository=repository, assessment_id=assessment_id, pepper=PEPPER)
    persist_raw_finding(session, raw, **kwargs)
    is_new = persist_raw_finding(session, raw, **kwargs)
    assert is_new is False
    assert len(repo.findings_for_assessment(session, assessment_id)) == 1


def test_persist_raw_finding_same_secret_different_commit_adds_occurrence_not_new_finding(
    session: Session, assessment_id: str, repository
) -> None:
    first = _scanner_finding(commit_sha="a" * 40)
    second = _scanner_finding(commit_sha="b" * 40)

    is_new_1 = persist_raw_finding(
        session, first, repository=repository, assessment_id=assessment_id, pepper=PEPPER
    )
    is_new_2 = persist_raw_finding(
        session, second, repository=repository, assessment_id=assessment_id, pepper=PEPPER
    )

    assert is_new_1 is True
    assert is_new_2 is False
    findings = repo.findings_for_assessment(session, assessment_id)
    assert len(findings) == 1


def test_persist_raw_finding_different_secret_is_a_new_finding(
    session: Session, assessment_id: str, repository
) -> None:
    first = _scanner_finding(secret_fingerprint="hmac_sha256:aaa", scanner_fingerprint="fp1")
    second = _scanner_finding(secret_fingerprint="hmac_sha256:bbb", scanner_fingerprint="fp2")
    kwargs = dict(repository=repository, assessment_id=assessment_id, pepper=PEPPER)

    persist_raw_finding(session, first, **kwargs)
    persist_raw_finding(session, second, **kwargs)

    findings = repo.findings_for_assessment(session, assessment_id)
    assert len(findings) == 2


def test_persist_raw_finding_extends_seen_range(
    session: Session, assessment_id: str, repository
) -> None:
    persist_raw_finding(
        session,
        _scanner_finding(commit_sha="a" * 40, commit_timestamp="2026-08-14T00:00:00Z"),
        repository=repository,
        assessment_id=assessment_id,
        pepper=PEPPER,
    )
    persist_raw_finding(
        session,
        _scanner_finding(commit_sha="b" * 40, commit_timestamp="2026-08-10T00:00:00Z"),
        repository=repository,
        assessment_id=assessment_id,
        pepper=PEPPER,
    )
    finding = repo.findings_for_assessment(session, assessment_id)[0]
    assert finding.first_seen_at == "2026-08-10T00:00:00Z"
    assert finding.last_seen_at == "2026-08-14T00:00:00Z"
