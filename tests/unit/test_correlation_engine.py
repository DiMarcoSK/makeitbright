"""Unit tests for makeitbright.correlation.engine.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.correlation.engine import run_correlate
from makeitbright.findings.dedup import persist_raw_finding
from makeitbright.scanners.base import ScannerFinding
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    create_all_for_tests,
    create_session_factory,
    create_sqlite_engine,
)
from makeitbright.storage.models import CorrelationReason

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


def _config(**scope_overrides: object) -> AppConfig:
    return AppConfig(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"organizations": ["acme"], **scope_overrides},
    )


def _seed_finding(
    session: Session,
    assessment_id: str,
    *,
    full_name: str = "acme/backend",
    author_email: str | None = "jane@example.com",
) -> None:
    owner, name = full_name.split("/")
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner=owner,
        name=name,
        full_name=full_name,
        canonical_url=f"https://github.com/{full_name}",
        acquisition_status="acquired",
    )
    session.commit()
    raw = ScannerFinding(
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
        author_email=author_email,
        commit_timestamp="2026-08-13T12:00:00Z",
        entropy=4.8,
        description="OpenAI API Key",
    )
    persist_raw_finding(
        session, raw, repository=repository, assessment_id=assessment_id, pepper=PEPPER
    )


def test_allowlisted_repository_is_in_scope(session: Session, assessment_id: str) -> None:
    _seed_finding(session, assessment_id, full_name="acme/backend", author_email=None)
    config = _config(repository_allowlist=["acme/backend"])

    outcome = run_correlate(session, config, assessment_id=assessment_id)

    assert outcome.in_scope == 1
    finding = repo.findings_for_assessment(session, assessment_id)[0]
    assert finding.relationship == "in_scope"
    reasons = session.scalars(select(CorrelationReason).filter_by(finding_id=finding.id)).all()
    assert len(reasons) == 1
    assert reasons[0].reason_type == "repository_allowlist"
    assert reasons[0].weight == 50


def test_denylisted_owner_is_out_of_scope(session: Session, assessment_id: str) -> None:
    _seed_finding(session, assessment_id, full_name="acme/backend", author_email=None)
    config = _config(owner_denylist=["acme"])

    outcome = run_correlate(session, config, assessment_id=assessment_id)

    assert outcome.out_of_scope == 1
    finding = repo.findings_for_assessment(session, assessment_id)[0]
    assert finding.relationship == "out_of_scope"
    reason = session.scalars(select(CorrelationReason).filter_by(finding_id=finding.id)).one()
    assert reason.reason_type == "owner_denylist"


def test_denylisted_repository_is_out_of_scope(session: Session, assessment_id: str) -> None:
    _seed_finding(session, assessment_id, full_name="acme/backend", author_email=None)
    config = _config(repository_denylist=["acme/backend"])

    outcome = run_correlate(session, config, assessment_id=assessment_id)

    assert outcome.out_of_scope == 1
    reason = session.scalars(select(CorrelationReason)).one()
    assert reason.reason_type == "repository_denylist"


def test_organization_match_is_in_scope(session: Session, assessment_id: str) -> None:
    _seed_finding(session, assessment_id, full_name="acme/backend", author_email=None)
    config = _config()  # organizations=["acme"] from the default in _config

    outcome = run_correlate(session, config, assessment_id=assessment_id)

    assert outcome.in_scope == 1
    reason = session.scalars(select(CorrelationReason)).one()
    assert reason.reason_type == "organization_match"
    assert reason.weight == 35


def test_domain_match_is_in_scope_when_no_organization_match(
    session: Session, assessment_id: str
) -> None:
    _seed_finding(
        session, assessment_id, full_name="other-org/backend", author_email="jane@example.com"
    )
    config = _config(organizations=["acme"], domains=["example.com"])

    outcome = run_correlate(session, config, assessment_id=assessment_id)

    assert outcome.in_scope == 1
    reason = session.scalars(select(CorrelationReason)).one()
    assert reason.reason_type == "domain_match"
    assert reason.weight == 20


def test_no_signal_defaults_to_out_of_scope(session: Session, assessment_id: str) -> None:
    _seed_finding(
        session, assessment_id, full_name="other-org/backend", author_email="jane@unrelated.com"
    )
    config = _config(organizations=["acme"], domains=["example.com"])

    outcome = run_correlate(session, config, assessment_id=assessment_id)

    assert outcome.out_of_scope == 1
    reason = session.scalars(select(CorrelationReason)).one()
    assert reason.reason_type == "no_match"


def test_denylist_takes_priority_over_allowlist(session: Session, assessment_id: str) -> None:
    _seed_finding(session, assessment_id, full_name="acme/backend", author_email=None)
    config = _config(
        repository_allowlist=["acme/backend"], repository_denylist=["acme/backend"]
    )

    outcome = run_correlate(session, config, assessment_id=assessment_id)

    assert outcome.out_of_scope == 1
    reason = session.scalars(select(CorrelationReason)).one()
    assert reason.reason_type == "repository_denylist"


def test_rerun_is_idempotent_not_duplicated(session: Session, assessment_id: str) -> None:
    _seed_finding(session, assessment_id, full_name="acme/backend", author_email=None)
    config = _config(repository_allowlist=["acme/backend"])

    run_correlate(session, config, assessment_id=assessment_id)
    run_correlate(session, config, assessment_id=assessment_id)

    reasons = session.scalars(select(CorrelationReason)).all()
    assert len(reasons) == 1
