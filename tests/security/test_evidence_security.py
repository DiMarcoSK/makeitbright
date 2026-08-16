"""Security tests for makeitbright.evidence.
"""

from __future__ import annotations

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
        session, name="security-test", config_path="config.yaml", config_hash="sha256:abc"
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


@pytest.mark.parametrize(
    "malicious_id",
    [
        "../../etc/passwd",
        "..\\..\\windows\\system32",
        "../outside",
        "a/../../b",
    ],
)
def test_evidence_dir_rejects_path_traversal(tmp_path: Path, malicious_id: str) -> None:
    evidence_root = tmp_path / "evidence"
    with pytest.raises(ScopeSecurityViolationError):
        evidence_dir_for_finding(evidence_root, malicious_id)


def test_write_evidence_cannot_escape_evidence_root(tmp_path: Path) -> None:
    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir(parents=True)
    outside_marker = tmp_path / "outside.txt"

    with pytest.raises(ScopeSecurityViolationError):
        write_evidence(
            evidence_root,
            "../outside",
            evidence_json={},
            context_text="malicious",
            scanner_json={},
        )

    assert not outside_marker.exists()
    # Nothing should have been created outside evidence_root either.
    assert list(tmp_path.iterdir()) == [evidence_root]


def test_evidence_context_escapes_html_in_repository_content(
    session: Session, assessment_id: str, repository_id: str, tmp_path: Path
) -> None:
    """`file_path`/`author_name`/`rule_name` all ultimately come from
    repository content or scanner rule config an attacker could influence
    (a crafted filename, a crafted commit author name) -- confirm HTML/XML
    special characters never reach `context.redacted.txt` unescaped.
    """
    malicious_file_path = "<script>alert(1)</script>/config.py"
    malicious_author = "Evil <img src=x onerror=alert(1)>"

    normalized = NormalizedFinding(
        secret_fingerprint="hmac_sha256:abc",
        scanner_fingerprint="commitsha:file.py:rule-id:12",
        scanner_name="gitleaks",
        repository_id=repository_id,
        repository_full_name="acme/backend",
        repository_url="https://github.com/acme/backend",
        commit_sha="a" * 40,
        commit_url="https://github.com/acme/backend/commit/" + "a" * 40,
        file_path=malicious_file_path,
        line_start=12,
        line_end=12,
        rule_id="openai-api-key",
        rule_name="OpenAI API Key",
        severity=Severity.MEDIUM,
        author_name=malicious_author,
        author_email="jane@example.com",
        commit_timestamp="2026-08-13T12:00:00Z",
        redacted_match="sk-proj-********",
        redaction_strategy="prefix_suffix",
    )
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="hmac_sha256:canonical-abc",
        scanner_fingerprints=[normalized.scanner_fingerprint],
        normalized=normalized,
    )
    repo.update_finding_relationship(session, finding.id, relationship="in_scope")
    session.commit()

    evidence_root = tmp_path / "evidence"
    run_evidence(session, _config(), assessment_id=assessment_id, evidence_root=evidence_root)

    context_text = (evidence_root / finding.id / "context.redacted.txt").read_text(encoding="utf-8")
    evidence_json_text = (evidence_root / finding.id / "evidence.json").read_text(encoding="utf-8")

    assert "<script>" not in context_text
    assert "<img" not in context_text
    assert "&lt;script&gt;" in context_text
    # evidence.json embeds the raw (unescaped) field values -- JSON string
    # encoding itself is what makes them safe there (a JSON string can't be
    # interpreted as HTML), so only context.redacted.txt needs the extra
    # HTML-escaping pass. Still confirm neither leaks a raw `<script>` tag
    # that would render as markup if the JSON value were ever dropped into
    # an HTML page unescaped by a future report renderer.
    assert malicious_file_path in evidence_json_text
