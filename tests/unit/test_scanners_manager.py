"""Unit tests for makeitbright.scanners.manager.

Uses the `fake_gitleaks_binary` fixture (tests/unit/conftest.py) rather than
a real installed Gitleaks -- Integration Tests: "mocked
Gitleaks/TruffleHog JSON".
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.scanners.gitleaks import GitleaksNotInstalledError
from makeitbright.scanners.manager import run_scan
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    create_all_for_tests,
    create_session_factory,
    create_sqlite_engine,
)

FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-sk-proj-abcdefghijklmnopqrstuvwxyz123456"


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
def bare_mirror(tmp_path: Path) -> Path:
    mirror = tmp_path / "mirror.git"
    subprocess.run(
        ["git", "init", "--quiet", "--bare", str(mirror)], check=True, capture_output=True
    )
    return mirror


def _config(*, binary: str, retries: int = 0) -> AppConfig:
    return AppConfig(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"organizations": ["acme"]},
        acquisition={"enabled": False},
        scanning={"gitleaks": {"binary": binary}},
    )


def _config_with_validation(*, binary: str, github_enabled: bool = True) -> AppConfig:
    return AppConfig(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"organizations": ["acme"]},
        acquisition={"enabled": False},
        scanning={"gitleaks": {"binary": binary}},
        validation={"enabled": True, "providers": {"github": {"enabled": github_enabled}}},
    )


def _add_acquired_repository(session: Session, assessment_id: str, *, mirror_path: Path) -> str:
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
        acquisition_status="acquired",
        mirror_path=str(mirror_path),
    )
    session.commit()
    return repository.id


def _gitleaks_entry(**overrides: object) -> dict:
    entry = {
        "RuleID": "openai-api-key",
        "Description": "OpenAI API Key",
        "StartLine": 12,
        "EndLine": 12,
        "Match": f'api_key = "{FAKE_SECRET}"',
        "Secret": FAKE_SECRET,
        "Line": f'api_key = "{FAKE_SECRET}"',
        "File": "config/settings.py",
        "Commit": "a" * 40,
        "Entropy": 4.8,
        "Author": "Jane Example",
        "Email": "jane@example.com",
        "Date": "2026-08-13T12:00:00Z",
        "Fingerprint": f"{'a' * 40}:config/settings.py:openai-api-key:12",
    }
    entry.update(overrides)
    return entry


async def test_run_scan_creates_normalized_finding_without_plaintext(
    session: Session,
    assessment_id: str,
    bare_mirror: Path,
    fake_gitleaks_binary: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_acquired_repository(session, assessment_id, mirror_path=bare_mirror)
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))

    outcome = await run_scan(
        session,
        _config(binary=str(fake_gitleaks_binary)),
        assessment_id=assessment_id,
        pepper=b"p" * 32,
        tmp_root=tmp_path / "tmp",
    )

    assert outcome.repositories_scanned == 1
    assert outcome.raw_findings_count == 1
    assert outcome.findings_created == 1

    findings = repo.findings_for_assessment(session, assessment_id)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "openai-api-key"
    assert finding.severity == "medium"
    assert finding.relationship == "discovered"
    assert FAKE_SECRET not in (finding.redacted_match or "")
    assert finding.author_email_redacted == "j***@example.com"

    # The temp report file must not survive the run.
    assert not any((tmp_path / "tmp").glob("gitleaks-*.json"))


async def test_run_scan_resume_skips_already_scanned(
    session: Session,
    assessment_id: str,
    bare_mirror: Path,
    fake_gitleaks_binary: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_acquired_repository(session, assessment_id, mirror_path=bare_mirror)
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "0")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", "[]")
    config = _config(binary=str(fake_gitleaks_binary))

    first = await run_scan(
        session, config, assessment_id=assessment_id, pepper=b"p" * 32, tmp_root=tmp_path / "tmp"
    )
    assert first.repositories_scanned == 1

    second = await run_scan(
        session, config, assessment_id=assessment_id, pepper=b"p" * 32, tmp_root=tmp_path / "tmp"
    )
    assert second.repositories_scanned == 0
    assert second.repositories_skipped == 1


async def test_run_scan_records_failure_and_continues(
    session: Session,
    assessment_id: str,
    bare_mirror: Path,
    fake_gitleaks_binary: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_acquired_repository(session, assessment_id, mirror_path=bare_mirror)
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "2")

    outcome = await run_scan(
        session,
        _config(binary=str(fake_gitleaks_binary)),
        assessment_id=assessment_id,
        pepper=b"p" * 32,
        tmp_root=tmp_path / "tmp",
    )

    assert outcome.repositories_failed == 1
    assert outcome.repositories_scanned == 0


async def test_run_scan_missing_binary_raises(
    session: Session, assessment_id: str, bare_mirror: Path, tmp_path: Path
) -> None:
    _add_acquired_repository(session, assessment_id, mirror_path=bare_mirror)
    with pytest.raises(GitleaksNotInstalledError):
        await run_scan(
            session,
            _config(binary="mib-nonexistent-gitleaks"),
            assessment_id=assessment_id,
            pepper=b"p" * 32,
            tmp_root=tmp_path / "tmp",
        )


async def test_run_scan_skips_repository_without_mirror(
    session: Session, assessment_id: str, tmp_path: Path, fake_gitleaks_binary: Path
) -> None:
    repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
        acquisition_status="acquired",
        mirror_path=None,
    )
    session.commit()

    outcome = await run_scan(
        session,
        _config(binary=str(fake_gitleaks_binary)),
        assessment_id=assessment_id,
        pepper=b"p" * 32,
        tmp_root=tmp_path / "tmp",
    )
    assert outcome.repositories_skipped == 1


async def test_run_scan_validation_bumps_severity_for_active_secret(
    session: Session,
    assessment_id: str,
    bare_mirror: Path,
    fake_gitleaks_binary: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ "Feito quando": an `active`-validated
    finding gets `validation_status="active"` and its severity bumped to
    `critical`, entirely inline inside `scan` (no separate `validate` stage
    or command exists -- see that milestone's "Correction to the roadmap").
    """
    _add_acquired_repository(session, assessment_id, mirror_path=bare_mirror)
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv(
        "MIB_FAKE_GITLEAKS_REPORT",
        json.dumps([_gitleaks_entry(RuleID="github-pat", Fingerprint="x:y:github-pat:1")]),
    )
    config = _config_with_validation(binary=str(fake_gitleaks_binary))

    with respx.mock:
        respx.get("https://api.github.com/user").mock(return_value=httpx.Response(200))
        outcome = await run_scan(
            session,
            config,
            assessment_id=assessment_id,
            pepper=b"p" * 32,
            tmp_root=tmp_path / "tmp",
        )

    assert outcome.findings_created == 1
    finding = repo.findings_for_assessment(session, assessment_id)[0]
    assert finding.validation_status == "active"
    assert finding.severity == "critical"
    assert FAKE_SECRET not in (finding.redacted_match or "")


async def test_run_scan_validation_disabled_leaves_status_not_attempted(
    session: Session,
    assessment_id: str,
    bare_mirror: Path,
    fake_gitleaks_binary: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_acquired_repository(session, assessment_id, mirror_path=bare_mirror)
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv(
        "MIB_FAKE_GITLEAKS_REPORT",
        json.dumps([_gitleaks_entry(RuleID="github-pat", Fingerprint="x:y:github-pat:1")]),
    )

    await run_scan(
        session,
        _config(binary=str(fake_gitleaks_binary)),
        assessment_id=assessment_id,
        pepper=b"p" * 32,
        tmp_root=tmp_path / "tmp",
    )

    finding = repo.findings_for_assessment(session, assessment_id)[0]
    assert finding.validation_status == "not_attempted"
    assert finding.severity == "medium"


async def test_run_scan_validation_unmapped_rule_stays_not_attempted(
    session: Session,
    assessment_id: str,
    bare_mirror: Path,
    fake_gitleaks_binary: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`openai-api-key` has no entry in `RULE_ID_TO_PROVIDER` -- validation
    enabled shouldn't make any HTTP call for it at all, let alone crash.
    """
    _add_acquired_repository(session, assessment_id, mirror_path=bare_mirror)
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    config = _config_with_validation(binary=str(fake_gitleaks_binary))

    with respx.mock:
        # No route registered -- respx raises if anything actually hits the
        # network, which would fail this test if the unmapped rule somehow
        # triggered a validator call.
        outcome = await run_scan(
            session,
            config,
            assessment_id=assessment_id,
            pepper=b"p" * 32,
            tmp_root=tmp_path / "tmp",
        )

    assert outcome.findings_created == 1
    finding = repo.findings_for_assessment(session, assessment_id)[0]
    assert finding.validation_status == "not_attempted"


async def test_run_scan_disabled_is_noop(
    session: Session, assessment_id: str, bare_mirror: Path, tmp_path: Path
) -> None:
    _add_acquired_repository(session, assessment_id, mirror_path=bare_mirror)
    config = AppConfig(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"organizations": ["acme"]},
        acquisition={"enabled": False},
        scanning={"enabled": False},
    )
    outcome = await run_scan(
        session, config, assessment_id=assessment_id, pepper=b"p" * 32, tmp_root=tmp_path / "tmp"
    )
    assert outcome.repositories_seen == 0
