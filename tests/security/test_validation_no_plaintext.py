"""Security test: a plaintext secret validated inline during `scan`
must never reach the database file, log
output, or any file left on disk -- same guarantee as
tests/security/test_no_plaintext_secrets.py and
tests/security/test_content_scan_no_plaintext.py, extended to the new
validation path (`GitleaksAdapter.extract_secrets` ->
`ValidationManager.validate` -> a mocked provider endpoint), which holds the
plaintext in memory only for the duration of one HTTP call and never writes
it anywhere.

Fake secret uses the `MIB_FAKE_SECRET_DO_NOT_USE` marker prefix, never a
real-looking credential.
"""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path

import httpx
import pytest
import respx

from makeitbright.cli.app import configure_logging
from makeitbright.config.models import AppConfig
from makeitbright.scanners.manager import run_scan
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import apply_migrations, create_session_factory, create_sqlite_engine

FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-ghp_abcdefghijklmnopqrstuvwxyz0123456789"


def _gitleaks_entry() -> dict:
    return {
        "RuleID": "github-pat",
        "Description": "GitHub Personal Access Token",
        "StartLine": 3,
        "EndLine": 3,
        "Match": f'GITHUB_TOKEN = "{FAKE_SECRET}"',
        "Secret": FAKE_SECRET,
        "Line": f'GITHUB_TOKEN = "{FAKE_SECRET}"',
        "File": "config/settings.py",
        "Commit": "a" * 40,
        "Entropy": 4.8,
        "Author": "Jane Example",
        "Email": "jane@example.com",
        "Date": "2026-08-13T12:00:00Z",
        "Fingerprint": f"{'a' * 40}:config/settings.py:github-pat:3",
    }


@respx.mock
async def test_validation_never_persists_plaintext_secret_anywhere(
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
    mirror = tmp_path / "mirror.git"
    subprocess.run(
        ["git", "init", "--quiet", "--bare", str(mirror)], check=True, capture_output=True
    )

    respx.get("https://api.github.com/user").mock(return_value=httpx.Response(200))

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
            mirror_path=str(mirror),
        )
        session.commit()

        config = AppConfig(
            project={"name": "security-test"},
            github={"search": {"enabled": False}},
            scope={"organizations": ["acme"]},
            acquisition={"enabled": False},
            scanning={"gitleaks": {"binary": str(fake_gitleaks_binary)}},
            validation={"enabled": True, "providers": {"github": {"enabled": True}}},
        )

        outcome = await run_scan(
            session,
            config,
            assessment_id=assessment.id,
            pepper=b"p" * 32,
            tmp_root=tmp_root,
        )
        assert outcome.findings_created == 1  # sanity: the scan actually ran
        assessment_id = assessment.id

    engine.dispose()

    # 1. The database FILE's raw bytes must never contain the plaintext secret.
    db_bytes = db_path.read_bytes()
    assert FAKE_SECRET.encode() not in db_bytes

    # 2. No file left anywhere under the scan's tmp directory contains it.
    for path in tmp_root.rglob("*"):
        if path.is_file():
            assert FAKE_SECRET.encode() not in path.read_bytes(), f"leaked in {path}"

    # 3. Captured log output never contains it -- validation's own logging
    #    (ValidationManager's failure-path log line) only ever includes
    #    provider/rule_id/attempt, never secret material.
    assert FAKE_SECRET not in caplog.text

    # Sanity: validation actually ran and confirmed the secret `active`.
    verify_engine = create_sqlite_engine(database_url)
    with create_session_factory(verify_engine)() as verify_session:
        findings = repo.findings_for_assessment(verify_session, assessment_id)
        assert len(findings) == 1
        assert findings[0].validation_status == "active"
        assert findings[0].severity == "critical"
        assert FAKE_SECRET not in (findings[0].redacted_match or "")
    verify_engine.dispose()
