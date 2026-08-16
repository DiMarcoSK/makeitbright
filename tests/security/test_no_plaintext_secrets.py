"""Security test: a plaintext secret found by the scanner must never reach
the database file, log output, or any file left on disk after a `scan` run
completes.

Unlike the column-level assertions in tests/unit/test_scanners_gitleaks.py
and tests/unit/test_scanners_manager.py, this test inspects the actual
SQLite database *file bytes* directly -- not just specific ORM columns --
so it would also catch a leak through a column nobody thought to check.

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
from makeitbright.scanners.manager import run_scan
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    apply_migrations,
    create_session_factory,
    create_sqlite_engine,
)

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


async def test_scan_never_persists_plaintext_secret_anywhere(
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

    # Route structlog through the real logging pipeline (redaction processor
    # included) so `caplog` can observe exactly what a real CLI invocation
    # would emit -- not the isolated `structlog.testing` capture, which
    # bypasses `configure_logging`'s processor chain entirely.
    configure_logging()
    caplog.set_level(logging.DEBUG)

    tmp_root = tmp_path / "scan-tmp"
    mirror_path = _bare_mirror(tmp_path)

    with session_factory() as session:
        assessment = repo.create_assessment(
            session, name="security-test", config_path="config.yaml", config_hash="sha256:x"
        )
        repository = repo.upsert_repository(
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
            scope={"organizations": ["acme"]},
            acquisition={"enabled": False},
            scanning={"gitleaks": {"binary": str(fake_gitleaks_binary)}},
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
        repository_id = repository.id

    engine.dispose()

    # 1. The database FILE's raw bytes -- not just specific ORM columns --
    #    must never contain the plaintext secret.
    db_bytes = db_path.read_bytes()
    assert FAKE_SECRET.encode() not in db_bytes

    # 2. No file left anywhere under the scan's tmp directory (the gitleaks
    #    report is supposed to be deleted after parsing) contains it either.
    for path in tmp_root.rglob("*"):
        if path.is_file():
            assert FAKE_SECRET.encode() not in path.read_bytes(), f"leaked in {path}"

    # 3. Captured log output (real structlog pipeline, redaction processor
    #    included) must never contain it.
    assert FAKE_SECRET not in caplog.text

    # Sanity: the finding really was persisted (this isn't a vacuous pass
    # because nothing happened) and its redacted display value differs from
    # the plaintext, but is still present in the DB.
    verify_engine = create_sqlite_engine(database_url)
    with create_session_factory(verify_engine)() as verify_session:
        findings = repo.findings_for_assessment(verify_session, assessment_id)
        assert len(findings) == 1
        assert findings[0].redacted_match is not None
        assert FAKE_SECRET not in findings[0].redacted_match
        assert findings[0].repository_id == repository_id
    verify_engine.dispose()
