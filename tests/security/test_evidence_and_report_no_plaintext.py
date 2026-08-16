"""Security test: a plaintext secret found by the scanner must never reach
evidence files or the JSON report either -- extends
tests/security/test_no_plaintext_secrets.py's scan-only coverage through
`correlate -> evidence -> report`.

Fake secret uses the `MIB_FAKE_SECRET_DO_NOT_USE` marker prefix, never a
real-looking credential.
"""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path

import pytest

from makeitbright.cli.app import configure_logging
from makeitbright.config.models import AppConfig
from makeitbright.correlation.engine import run_correlate
from makeitbright.evidence.generator import run_evidence
from makeitbright.reporting.aggregate import aggregate_report
from makeitbright.reporting.render import write_json_report
from makeitbright.scanners.manager import run_scan
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import apply_migrations, create_session_factory, create_sqlite_engine

FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-sk-proj-abcdefghijklmnopqrstuvwxyz123456"


def _bare_mirror(tmp_path: Path) -> Path:
    mirror = tmp_path / "mirror.git"
    subprocess.run(
        ["git", "init", "--quiet", "--bare", str(mirror)], check=True, capture_output=True
    )
    return mirror


def _gitleaks_entry() -> dict:
    return {
        "RuleID": "openai-api-key",
        "Description": "OpenAI API Key",
        "StartLine": 12,
        "EndLine": 12,
        "Match": f'api_key = "{FAKE_SECRET}"',
        "Secret": FAKE_SECRET,
        "Line": f'api_key = "{FAKE_SECRET}"  # oops',
        "File": "config/settings.py",
        "Commit": "a" * 40,
        "Entropy": 4.8,
        "Author": "Jane Example",
        "Email": "jane@example.com",
        "Date": "2026-08-13T12:00:00Z",
        "Fingerprint": f"{'a' * 40}:config/settings.py:openai-api-key:12",
    }


async def test_pipeline_never_persists_plaintext_secret_through_evidence_and_report(
    tmp_path: Path,
    fake_gitleaks_binary: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))

    db_path = tmp_path / "makeitbright.sqlite3"
    database_url = f"sqlite:///{db_path}"
    apply_migrations(database_url)
    engine = create_sqlite_engine(database_url)
    session_factory = create_session_factory(engine)

    configure_logging()
    caplog.set_level(logging.DEBUG)

    tmp_root = tmp_path / "scan-tmp"
    evidence_root = tmp_path / "evidence"
    reports_dir = tmp_path / "reports"
    mirror_path = _bare_mirror(tmp_path)

    with session_factory() as session:
        assessment = repo.create_assessment(
            session, name="security-test", config_path="config.yaml", config_hash="sha256:x"
        )
        repo.upsert_repository(
            session,
            assessment_id=assessment.id,
            owner="acme",
            name="backend",
            full_name="acme/backend",
            canonical_url="https://github.com/acme/backend",
            acquisition_status="acquired",
            mirror_path=str(mirror_path),
        )
        session.commit()

        config = AppConfig(
            project={"name": "security-test"},
            github={"search": {"enabled": False}},
            scope={"organizations": [], "repository_allowlist": ["acme/backend"]},
            acquisition={"enabled": False},
            scanning={"gitleaks": {"binary": str(fake_gitleaks_binary)}},
        )

        scan_outcome = await run_scan(
            session, config, assessment_id=assessment.id, pepper=b"p" * 32, tmp_root=tmp_root
        )
        assert scan_outcome.findings_created == 1  # sanity: the scan actually ran

        correlate_outcome = run_correlate(session, config, assessment_id=assessment.id)
        assert correlate_outcome.in_scope == 1  # sanity: allowlist matched

        evidence_outcome = run_evidence(
            session, config, assessment_id=assessment.id, evidence_root=evidence_root
        )
        assert evidence_outcome.evidence_generated == 1  # sanity: evidence was written

        report_data = aggregate_report(session, config, assessment=assessment)
        report_path = write_json_report(report_data.to_dict(), reports_dir)

        assessment_id = assessment.id

    engine.dispose()

    # 1. The database FILE's raw bytes must never contain the plaintext secret.
    db_bytes = db_path.read_bytes()
    assert FAKE_SECRET.encode() not in db_bytes

    # 2. No evidence file (evidence.json/context.redacted.txt/scanner.redacted.json)
    #    contains it.
    for path in evidence_root.rglob("*"):
        if path.is_file():
            assert FAKE_SECRET.encode() not in path.read_bytes(), f"leaked in {path}"

    # 3. The JSON report doesn't contain it either.
    report_bytes = report_path.read_bytes()
    assert FAKE_SECRET.encode() not in report_bytes

    # 4. No file left under the scan's tmp directory contains it.
    for path in tmp_root.rglob("*"):
        if path.is_file():
            assert FAKE_SECRET.encode() not in path.read_bytes(), f"leaked in {path}"

    # 5. Captured log output never contains it.
    assert FAKE_SECRET not in caplog.text

    # Sanity: the finding really is in_scope with evidence attached, not a
    # vacuous pass because nothing happened.
    verify_engine = create_sqlite_engine(database_url)
    with create_session_factory(verify_engine)() as verify_session:
        findings = repo.findings_for_assessment(verify_session, assessment_id)
        assert len(findings) == 1
        assert findings[0].relationship == "in_scope"
        assert len(findings[0].evidence_ids) == 1
        report_json = json.loads(report_bytes)
        assert report_json["findings_summary"]["by_relationship"] == {"in_scope": 1}
    verify_engine.dispose()
