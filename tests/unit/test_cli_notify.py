"""End-to-end CLI tests for `makeitbright notify`.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from makeitbright.cli.app import app

runner = CliRunner()
WEBHOOK_URL = "https://hooks.example.com/incoming/abc"
FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-sk-proj-abcdefghijklmnopqrstuvwxyz123456"


def _write_config(
    tmp_path: Path, *, alerting_enabled: bool = True, min_severity: str = "low"
) -> Path:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""\
version: 1
project:
  name: notify-cli-test
github:
  search:
    enabled: false
scope:
  organizations: ["acme"]
acquisition:
  enabled: false
scanning:
  enabled: false
storage:
  root: {storage_root.as_posix()}
alerting:
  enabled: {"true" if alerting_enabled else "false"}
  webhook_url: {WEBHOOK_URL if alerting_enabled else "null"}
  min_severity: {min_severity}
  timeout_seconds: 5
  max_retries: 1
""",
        encoding="utf-8",
    )
    return config_path


def _seed_finding(
    config_path: Path,
    *,
    canonical_fingerprint: str,
    severity: str = "high",
    triage_status: str | None = None,
) -> tuple[str, str]:
    """Returns `(assessment_id, finding_id)`."""
    from makeitbright.config.loader import config_hash, load_config
    from makeitbright.core.types import Severity
    from makeitbright.findings.normalize import NormalizedFinding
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
        assessment = repo.find_latest_assessment(session, config_path=str(config_path))
        if assessment is None:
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
                mirror_path=None,
            )
        repository = repo.find_repository(
            session, assessment_id=assessment.id, full_name="acme/backend"
        )
        assert repository is not None
        finding = repo.upsert_finding(
            session,
            assessment_id=assessment.id,
            canonical_fingerprint=canonical_fingerprint,
            scanner_fingerprints=[f"scfp-{canonical_fingerprint}"],
            normalized=NormalizedFinding(
                secret_fingerprint=f"sfp-{canonical_fingerprint}",
                scanner_fingerprint=f"scfp-{canonical_fingerprint}",
                scanner_name="gitleaks",
                repository_id=repository.id,
                repository_full_name=repository.full_name,
                repository_url=repository.canonical_url,
                commit_sha="a" * 40,
                commit_url=None,
                file_path="config/settings.py",
                line_start=1,
                line_end=1,
                rule_id="openai-api-key",
                rule_name="OpenAI API Key",
                severity=Severity(severity),
                author_name="Jane",
                author_email=None,
                commit_timestamp=None,
                redacted_match=f"{FAKE_SECRET[:8]}********",
                redaction_strategy="prefix_suffix",
            ),
        )
        if triage_status is not None:
            repo.update_finding_triage(
                session, finding.id, assessment_id=assessment.id, triage_status=triage_status
            )
        session.commit()
        assessment_id, finding_id = assessment.id, finding.id
    engine.dispose()
    return assessment_id, finding_id


@pytest.fixture(autouse=True)
def _fake_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """`send_webhook` resolves the host before sending -- point it at a
    harmless public-looking address for every test in this file."""

    def _fake_getaddrinfo(host: str, port: object) -> list[tuple]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)


def test_notify_disabled_exits_2(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path, alerting_enabled=False)
    result = runner.invoke(app, ["notify", "--config", str(config_path)])
    assert result.exit_code == 2


def test_notify_without_prior_search_exits_2(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    result = runner.invoke(app, ["notify", "--config", str(config_path)])
    assert result.exit_code == 2


def test_notify_dry_run_does_not_send_or_advance_cursor(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _seed_finding(config_path, canonical_fingerprint="cf1")

    with respx.mock:
        # No route registered -- a real send would fail this test.
        result = runner.invoke(app, ["notify", "--config", str(config_path), "--dry-run", "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["findings_count"] == 1

    # Cursor still unset -- a real notify afterward would still see this finding.
    from makeitbright.config.loader import load_config
    from makeitbright.storage import repositories as repo
    from makeitbright.storage.db import create_session_factory, create_sqlite_engine

    app_config = load_config(config_path)
    engine = create_sqlite_engine(app_config.storage.database_url)
    with create_session_factory(engine)() as session:
        assessment = repo.find_latest_assessment(session, config_path=str(config_path))
        assert assessment is not None
        assert assessment.last_notified_at is None
    engine.dispose()


def test_notify_sends_batch_and_advances_cursor(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _seed_finding(config_path, canonical_fingerprint="cf1")
    _seed_finding(config_path, canonical_fingerprint="cf2")

    with respx.mock:
        route = respx.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))
        result = runner.invoke(app, ["notify", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    assert route.call_count == 1  # one POST, batched
    sent_body = json.loads(route.calls.last.request.content)
    assert sent_body["findings_count"] == 2
    assert len(sent_body["findings"]) == 2

    payload = json.loads(result.stdout)
    assert payload["findings_count"] == 2
    assert payload["delivered"] is True

    # Second notify call: nothing new since the cursor advanced.
    with respx.mock:
        route2 = respx.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))
        second = runner.invoke(app, ["notify", "--config", str(config_path), "--json"])
    assert second.exit_code == 0, second.output
    assert json.loads(second.stdout)["findings_count"] == 0
    assert route2.call_count == 0  # nothing to send -- no POST made


def test_notify_excludes_false_positive_and_suppressed(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _seed_finding(config_path, canonical_fingerprint="cf-keep")
    _seed_finding(config_path, canonical_fingerprint="cf-fp", triage_status="false_positive")
    _seed_finding(config_path, canonical_fingerprint="cf-suppressed", triage_status="suppressed")

    with respx.mock:
        route = respx.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))
        result = runner.invoke(app, ["notify", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["findings_count"] == 1
    sent_body = json.loads(route.calls.last.request.content)
    assert len(sent_body["findings"]) == 1


def test_notify_below_min_severity_excluded(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path, min_severity="critical")
    _seed_finding(config_path, canonical_fingerprint="cf1", severity="high")

    with respx.mock:
        route = respx.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))
        result = runner.invoke(app, ["notify", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["findings_count"] == 0
    assert route.call_count == 0


def test_notify_failed_delivery_leaves_cursor_unchanged_and_exits_45(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _seed_finding(config_path, canonical_fingerprint="cf1")

    with respx.mock:
        respx.post(WEBHOOK_URL).mock(return_value=httpx.Response(500))
        result = runner.invoke(app, ["notify", "--config", str(config_path)])

    assert result.exit_code == 45, result.output

    from makeitbright.config.loader import load_config
    from makeitbright.storage import repositories as repo
    from makeitbright.storage.db import create_session_factory, create_sqlite_engine

    app_config = load_config(config_path)
    engine = create_sqlite_engine(app_config.storage.database_url)
    with create_session_factory(engine)() as session:
        assessment = repo.find_latest_assessment(session, config_path=str(config_path))
        assert assessment is not None
        assert assessment.last_notified_at is None
    engine.dispose()

    # Retry after the mocked failure -- the same finding is still pending.
    with respx.mock:
        route = respx.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))
        retry = runner.invoke(app, ["notify", "--config", str(config_path), "--json"])
    assert retry.exit_code == 0, retry.output
    assert json.loads(retry.stdout)["findings_count"] == 1
    assert route.call_count == 1
