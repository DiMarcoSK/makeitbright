"""Unit tests for makeitbright.evidence.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.core.errors import ScopeSecurityViolationError
from makeitbright.core.types import Severity
from makeitbright.evidence.generator import run_evidence
from makeitbright.evidence.store import evidence_dir_for_finding, write_evidence
from makeitbright.findings.normalize import NormalizedFinding
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    create_all_for_tests,
    create_session_factory,
    create_sqlite_engine,
)

FAKE_SECRET_REDACTED = "MIB_FAKE(redacted)-****abcd"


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


def _config() -> AppConfig:
    return AppConfig(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"organizations": ["acme"]},
        acquisition={"enabled": False},
        scanning={"enabled": False},
    )


def _make_finding(
    session: Session,
    *,
    assessment_id: str,
    repository_id: str,
    relationship: str,
    canonical_fingerprint: str = "hmac_sha256:canonical-abc",
) -> str:
    normalized = NormalizedFinding(
        secret_fingerprint="hmac_sha256:abc",
        scanner_fingerprint="commitsha:file.py:rule-id:12",
        scanner_name="gitleaks",
        repository_id=repository_id,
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
        redacted_match=FAKE_SECRET_REDACTED,
        redaction_strategy="prefix_suffix",
    )
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint=canonical_fingerprint,
        scanner_fingerprints=[normalized.scanner_fingerprint],
        normalized=normalized,
    )
    repo.upsert_finding_occurrence(
        session,
        finding_id=finding.id,
        repository_id=repository_id,
        commit_sha=normalized.commit_sha or "",
        file_path=normalized.file_path or "",
        line_start=normalized.line_start or 0,
        scanner_name="gitleaks",
    )
    repo.update_finding_relationship(session, finding.id, relationship=relationship)
    repo.upsert_correlation_reason(
        session,
        finding_id=finding.id,
        reason_type="repository_allowlist",
        weight=50,
        description="repository is explicitly allowlisted",
        matched_indicator_type="repository",
        matched_indicator_value="acme/backend",
    )
    session.commit()
    return finding.id


def test_run_evidence_generates_files_for_in_scope_finding_only(
    session: Session, assessment_id: str, repository_id: str, tmp_path: Path
) -> None:
    in_scope_id = _make_finding(
        session,
        assessment_id=assessment_id,
        repository_id=repository_id,
        relationship="in_scope",
        canonical_fingerprint="hmac_sha256:canonical-in-scope",
    )
    _make_finding(
        session,
        assessment_id=assessment_id,
        repository_id=repository_id,
        relationship="out_of_scope",
        canonical_fingerprint="hmac_sha256:canonical-out-of-scope",
    )

    evidence_root = tmp_path / "evidence"
    outcome = run_evidence(
        session, _config(), assessment_id=assessment_id, evidence_root=evidence_root
    )

    assert outcome.findings_evaluated == 1
    assert outcome.evidence_generated == 1
    assert outcome.evidence_failed == 0

    finding_dir = evidence_root / in_scope_id
    assert (finding_dir / "evidence.json").exists()
    assert (finding_dir / "context.redacted.txt").exists()
    assert (finding_dir / "scanner.redacted.json").exists()


def test_scanner_json_never_reintroduces_plaintext_scanner_keys(
    session: Session, assessment_id: str, repository_id: str, tmp_path: Path
) -> None:
    """`scanner.redacted.json` is assembled from `raw_findings.raw_json_redacted`
     -- confirm `evidence.generator` merges
    that dict in as-is rather than re-adding those keys from anywhere else.
    """
    finding_id = _make_finding(
        session, assessment_id=assessment_id, repository_id=repository_id, relationship="in_scope"
    )
    finding = repo.find_finding_by_canonical_fingerprint(
        session, assessment_id=assessment_id, canonical_fingerprint="hmac_sha256:canonical-abc"
    )
    assert finding is not None
    scanner_run = repo.upsert_scanner_run(
        session,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_version="8.18.0",
        scan_config_hash="cfg-hash",
        status="completed",
        finding_count=1,
    )
    repo.upsert_raw_finding(
        session,
        scanner_run_id=scanner_run.id,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_rule_id="openai-api-key",
        scanner_fingerprint="commitsha:file.py:rule-id:12",
        raw_json={"Description": "OpenAI API Key", "Entropy": 4.8},
    )
    session.commit()

    evidence_root = tmp_path / "evidence"
    run_evidence(session, _config(), assessment_id=assessment_id, evidence_root=evidence_root)

    scanner_json = json.loads(
        (evidence_root / finding_id / "scanner.redacted.json").read_text(encoding="utf-8")
    )
    assert "Secret" not in scanner_json
    assert "Match" not in scanner_json
    assert "Line" not in scanner_json
    assert scanner_json["Description"] == "OpenAI API Key"


def test_evidence_json_has_sdd_sec12_shape(
    session: Session, assessment_id: str, repository_id: str, tmp_path: Path
) -> None:
    finding_id = _make_finding(
        session, assessment_id=assessment_id, repository_id=repository_id, relationship="in_scope"
    )
    evidence_root = tmp_path / "evidence"
    run_evidence(session, _config(), assessment_id=assessment_id, evidence_root=evidence_root)

    payload = json.loads((evidence_root / finding_id / "evidence.json").read_text(encoding="utf-8"))
    assert payload["finding_id"] == finding_id
    assert payload["repository_full_name"] == "acme/backend"
    assert payload["correlation_reasons"] == ["repository_allowlist"]
    assert "integrity" in payload
    assert "generated_at" in payload["integrity"]
    assert FAKE_SECRET_REDACTED in payload["redacted_context"]


def test_run_evidence_updates_finding_evidence_ids(
    session: Session, assessment_id: str, repository_id: str, tmp_path: Path
) -> None:
    finding_id = _make_finding(
        session, assessment_id=assessment_id, repository_id=repository_id, relationship="in_scope"
    )
    run_evidence(
        session, _config(), assessment_id=assessment_id, evidence_root=tmp_path / "evidence"
    )

    findings = repo.findings_for_assessment(session, assessment_id)
    finding = next(f for f in findings if f.id == finding_id)
    assert len(finding.evidence_ids) == 1

    evidence_rows = repo.evidence_for_assessment(session, assessment_id)
    assert len(evidence_rows) == 1
    assert evidence_rows[0].id in finding.evidence_ids


def test_run_evidence_is_idempotent(
    session: Session, assessment_id: str, repository_id: str, tmp_path: Path
) -> None:
    _make_finding(
        session, assessment_id=assessment_id, repository_id=repository_id, relationship="in_scope"
    )
    evidence_root = tmp_path / "evidence"
    run_evidence(session, _config(), assessment_id=assessment_id, evidence_root=evidence_root)
    run_evidence(session, _config(), assessment_id=assessment_id, evidence_root=evidence_root)

    assert len(repo.evidence_for_assessment(session, assessment_id)) == 1


def test_run_evidence_disabled_via_config(
    session: Session, assessment_id: str, repository_id: str, tmp_path: Path
) -> None:
    _make_finding(
        session, assessment_id=assessment_id, repository_id=repository_id, relationship="in_scope"
    )
    config = _config()
    config.reporting.include_evidence_appendix = False
    outcome = run_evidence(
        session, config, assessment_id=assessment_id, evidence_root=tmp_path / "evidence"
    )
    assert outcome.findings_evaluated == 0
    assert outcome.evidence_generated == 0


def test_evidence_dir_for_finding_rejects_traversal(tmp_path: Path) -> None:
    evidence_root = tmp_path / "evidence"
    with pytest.raises(ScopeSecurityViolationError):
        evidence_dir_for_finding(evidence_root, "../../etc")


def test_write_evidence_is_idempotent_overwrite(tmp_path: Path) -> None:
    evidence_root = tmp_path / "evidence"
    write_evidence(
        evidence_root,
        "fnd_test",
        evidence_json={"v": 1},
        context_text="first",
        scanner_json={"v": 1},
    )
    write_evidence(
        evidence_root,
        "fnd_test",
        evidence_json={"v": 2},
        context_text="second",
        scanner_json={"v": 2},
    )
    content = (evidence_root / "fnd_test" / "context.redacted.txt").read_text(encoding="utf-8")
    assert content == "second"
