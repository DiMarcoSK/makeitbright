"""Security test: a plaintext secret fetched from the GitHub API during a
content-mode scan must never reach the
database file, log output, or any file left on disk -- same guarantee as
tests/security/test_no_plaintext_secrets.py for the mirror-mode scan path,
extended to the new fetch-from-API-and-discard path (`scanners.manager.
_scan_repository_content`), which never writes the fetched patch text to
disk at all (unlike the mirror path's temp gitleaks report file).

Fake secret uses the `MIB_FAKE_SECRET_DO_NOT_USE` marker prefix, never a
real-looking credential.
"""

from __future__ import annotations

import json
import logging

import httpx
import pytest
import respx

from makeitbright.cli.app import configure_logging
from makeitbright.config.models import AppConfig
from makeitbright.scanners.manager import run_scan
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import apply_migrations, create_session_factory, create_sqlite_engine

GITHUB_API = "https://api.github.com"
FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-sk-proj-abcdefghijklmnopqrstuvwxyz123456"


def _gitleaks_entry() -> dict:
    # Shaped like a real `stdin`-mode report entry (empty File/Commit/
    # Author/Email/Date -- see scanners.gitleaks.GitleaksAdapter.scan_stdin).
    return {
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "StartLine": 1,
        "EndLine": 1,
        "Match": f'OPENAI_API_KEY = "{FAKE_SECRET}"',
        "Secret": FAKE_SECRET,
        "File": "",
        "Commit": "",
        "Entropy": 4.7,
        "Author": "",
        "Email": "",
        "Date": "",
        "Fingerprint": ":generic-api-key:1",
    }


@respx.mock
async def test_content_scan_never_persists_plaintext_secret_anywhere(
    tmp_path,
    fake_gitleaks_binary,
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
    sha = "a" * 40

    respx.get(f"{GITHUB_API}/repos/acme/backend/commits/{sha}").mock(
        return_value=httpx.Response(
            200,
            json={
                "sha": sha,
                "commit": {
                    "author": {
                        "name": "Jane Example",
                        "email": "jane@example.com",
                        "date": "2026-08-15T12:00:00Z",
                    }
                },
                "files": [
                    {
                        "filename": "config/settings.py",
                        "patch": f'+OPENAI_API_KEY = "{FAKE_SECRET}"',
                    }
                ],
            },
        )
    )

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
            mirror_path=None,
        )
        query = repo.upsert_search_query(
            session,
            assessment_id=assessment.id,
            search_type="commits",
            source_query='"sk-proj-"',
            expanded_query='"sk-proj-"',
        )
        repo.upsert_search_result(
            session,
            assessment_id=assessment.id,
            query_id=query.id,
            provider_result_key="key-1",
            repository_full_name="acme/backend",
            repository_owner="acme",
            repository_name="backend",
            commit_sha=sha,
        )
        session.commit()

        config = AppConfig(
            project={"name": "security-test"},
            github={"search": {"enabled": False}},
            scope={"mode": "discovery"},
            acquisition={"enabled": True, "strategy": "content"},
            scanning={"gitleaks": {"binary": str(fake_gitleaks_binary)}},
        )

        outcome = await run_scan(
            session,
            config,
            assessment_id=assessment.id,
            pepper=b"p" * 32,
            tmp_root=tmp_root,
            token="fake-test-token-do-not-use",
        )
        assert outcome.findings_created == 1  # sanity: the scan actually ran
        assessment_id = assessment.id

    engine.dispose()

    # 1. The database FILE's raw bytes must never contain the plaintext secret.
    db_bytes = db_path.read_bytes()
    assert FAKE_SECRET.encode() not in db_bytes

    # 2. No file left anywhere under the scan's tmp directory contains it --
    #    content-mode scans don't even write an intermediate report file to
    #    a location the caller controls the way the mirror path briefly
    #    does, but this asserts it regardless.
    for path in tmp_root.rglob("*"):
        if path.is_file():
            assert FAKE_SECRET.encode() not in path.read_bytes(), f"leaked in {path}"

    # 3. Captured log output never contains it.
    assert FAKE_SECRET not in caplog.text

    # Sanity: the finding really was persisted with a properly redacted
    # display value, and with context correctly backfilled from the GitHub
    # API response (not left empty the way raw `stdin`-mode output is).
    verify_engine = create_sqlite_engine(database_url)
    with create_session_factory(verify_engine)() as verify_session:
        findings = repo.findings_for_assessment(verify_session, assessment_id)
        assert len(findings) == 1
        assert findings[0].redacted_match is not None
        assert FAKE_SECRET not in findings[0].redacted_match
        assert findings[0].file_path == "config/settings.py"
        assert findings[0].commit_sha == sha
    verify_engine.dispose()
