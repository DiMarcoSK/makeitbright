"""Security test: a plaintext secret found by the scanner must never reach
the `notify` webhook payload, the database file, or logs. `notify`'s payload reuses `reporting.
aggregate.finding_public_fields` -- the same function `report` already uses
-- so this is really confirming that reuse holds, not testing a second
independent redaction implementation.

Fake secret uses the `MIB_FAKE_SECRET_DO_NOT_USE` marker prefix, never a
real-looking credential.
"""

from __future__ import annotations

import json
import logging
import socket
import subprocess
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from makeitbright.cli.app import app, configure_logging

runner = CliRunner()
FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-sk-proj-abcdefghijklmnopqrstuvwxyz123456"
WEBHOOK_URL = "https://hooks.example.com/incoming/abc"


def _gitleaks_entry() -> dict:
    return {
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


def _write_config(tmp_path: Path, *, gitleaks_binary: str) -> Path:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""\
version: 1
project:
  name: notify-security-test
github:
  search:
    enabled: false
scope:
  organizations: ["acme"]
  repository_allowlist: ["acme/backend"]
acquisition:
  enabled: false
scanning:
  enabled: true
  gitleaks:
    enabled: true
    binary: {gitleaks_binary}
storage:
  root: {storage_root.as_posix()}
alerting:
  enabled: true
  webhook_url: {WEBHOOK_URL}
  min_severity: low
  timeout_seconds: 5
  max_retries: 0
""",
        encoding="utf-8",
    )
    return config_path


def _bare_mirror(tmp_path: Path) -> Path:
    mirror = tmp_path / "mirror.git"
    subprocess.run(
        ["git", "init", "--quiet", "--bare", str(mirror)], check=True, capture_output=True
    )
    return mirror


def _seed_assessment_with_acquired_repository(config_path: Path, *, mirror_path: Path) -> str:
    from makeitbright.config.loader import config_hash, load_config
    from makeitbright.storage import repositories as repo
    from makeitbright.storage.db import (
        apply_migrations,
        create_session_factory,
        create_sqlite_engine,
    )

    app_config = load_config(config_path)
    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(app_config.storage.database_url)
    session_factory = create_session_factory(engine)
    with session_factory() as session:
        assessment = repo.create_assessment(
            session,
            name=app_config.project.name,
            config_path=str(config_path),
            config_hash=config_hash(app_config),
        )
        repo.mark_assessment_started(session, assessment.id)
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
        assessment_id = assessment.id
    engine.dispose()
    return assessment_id


def test_notify_payload_and_db_and_logs_never_contain_plaintext_secret(
    tmp_path: Path,
    fake_gitleaks_binary: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))

    def _fake_getaddrinfo(host: str, port: object) -> list[tuple]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    configure_logging()
    caplog.set_level(logging.DEBUG)

    config_path = _write_config(tmp_path, gitleaks_binary=str(fake_gitleaks_binary))
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))

    scan_result = runner.invoke(app, ["scan", "--config", str(config_path)])
    assert scan_result.exit_code == 0, scan_result.output

    with respx.mock:
        route = respx.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))
        notify_result = runner.invoke(app, ["notify", "--config", str(config_path), "--json"])
        assert notify_result.exit_code == 0, notify_result.output
        assert route.call_count == 1
        sent_body_bytes = route.calls.last.request.content

    # 1. The plaintext secret must never appear in the actual bytes sent
    #    over the wire to the webhook.
    assert FAKE_SECRET.encode() not in sent_body_bytes
    sent_body = json.loads(sent_body_bytes)
    assert sent_body["findings_count"] == 1
    assert FAKE_SECRET not in json.dumps(sent_body)

    # 2. The database file's raw bytes must never contain it either.
    db_path = tmp_path / "data" / "makeitbright.sqlite3"
    assert FAKE_SECRET.encode() not in db_path.read_bytes()

    # 3. Captured log output (scan + notify) never contains it.
    assert FAKE_SECRET not in caplog.text

    # 4. Captured CLI stdout (--json output, dry-run payload, etc.) never
    #    contains it either.
    assert FAKE_SECRET not in notify_result.stdout
    assert FAKE_SECRET not in scan_result.stdout
