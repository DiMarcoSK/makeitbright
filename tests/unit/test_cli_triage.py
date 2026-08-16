"""End-to-end CLI tests for `makeitbright triage list`/`triage set`.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from makeitbright.cli.app import app

runner = CliRunner()


def _write_config(tmp_path: Path) -> Path:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""\
version: 1
project:
  name: triage-cli-test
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
""",
        encoding="utf-8",
    )
    return config_path


def _seed_finding(config_path: Path, *, canonical_fingerprint: str = "cf1") -> tuple[str, str]:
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
        assessment = repo.create_assessment(
            session,
            name=app_config.project.name,
            config_path=str(config_path),
            config_hash=config_hash(app_config),
        )
        repo.mark_assessment_started(session, assessment.id)
        repository = repo.upsert_repository(
            session,
            assessment_id=assessment.id,
            owner="acme",
            name="backend",
            full_name="acme/backend",
            canonical_url="https://github.com/acme/backend",
            acquisition_status="acquired",
            mirror_path=None,
        )
        finding = repo.upsert_finding(
            session,
            assessment_id=assessment.id,
            canonical_fingerprint=canonical_fingerprint,
            scanner_fingerprints=["scfp1"],
            normalized=NormalizedFinding(
                secret_fingerprint="sfp1",
                scanner_fingerprint="scfp1",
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
                severity=Severity.MEDIUM,
                author_name="Jane",
                author_email=None,
                commit_timestamp=None,
                redacted_match="sk-***",
                redaction_strategy="prefix_suffix",
            ),
        )
        session.commit()
        assessment_id, finding_id = assessment.id, finding.id
    engine.dispose()
    return assessment_id, finding_id


def test_triage_list_without_prior_search_exits_2(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    result = runner.invoke(app, ["triage", "list", "--config", str(config_path)])
    assert result.exit_code == 2


def test_triage_list_shows_open_finding_by_default(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _seed_finding(config_path)

    result = runner.invoke(app, ["triage", "list", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert len(payload) == 1
    assert payload[0]["triage_status"] == "open"
    assert payload[0]["assigned_to"] is None


def test_triage_set_updates_status_assignee_note(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _assessment_id, finding_id = _seed_finding(config_path)

    result = runner.invoke(
        app,
        [
            "triage",
            "set",
            finding_id,
            "--config",
            str(config_path),
            "--status",
            "false_positive",
            "--assignee",
            "jane",
            "--note",
            "test fixture, not real",
            "--json",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["triage_status"] == "false_positive"
    assert payload["assigned_to"] == "jane"
    assert payload["triage_note"] == "test fixture, not real"
    assert payload["triaged_at"] is not None


def test_triage_set_is_idempotent_no_duplicate_row(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _assessment_id, finding_id = _seed_finding(config_path)

    for status in ("acknowledged", "false_positive"):
        result = runner.invoke(
            app,
            ["triage", "set", finding_id, "--config", str(config_path), "--status", status],
        )
        assert result.exit_code == 0, result.output

    list_result = runner.invoke(app, ["triage", "list", "--config", str(config_path), "--json"])
    payload = json.loads(list_result.stdout)
    assert len(payload) == 1
    assert payload[0]["triage_status"] == "false_positive"


def test_triage_set_unknown_finding_id_exits_2(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _seed_finding(config_path)

    result = runner.invoke(
        app,
        [
            "triage",
            "set",
            "fnd_does_not_exist",
            "--config",
            str(config_path),
            "--status",
            "open",
        ],
    )
    assert result.exit_code == 2


def test_triage_set_rejects_invalid_status_choice(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _assessment_id, finding_id = _seed_finding(config_path)

    result = runner.invoke(
        app,
        [
            "triage",
            "set",
            finding_id,
            "--config",
            str(config_path),
            "--status",
            "not-a-real-status",
        ],
    )
    assert result.exit_code != 0


def test_triage_list_status_filter(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _assessment_id, finding_id = _seed_finding(config_path)
    runner.invoke(
        app,
        ["triage", "set", finding_id, "--config", str(config_path), "--status", "suppressed"],
    )

    open_result = runner.invoke(
        app, ["triage", "list", "--config", str(config_path), "--status", "open", "--json"]
    )
    assert json.loads(open_result.stdout) == []

    suppressed_result = runner.invoke(
        app,
        ["triage", "list", "--config", str(config_path), "--status", "suppressed", "--json"],
    )
    payload = json.loads(suppressed_result.stdout)
    assert len(payload) == 1
    assert payload[0]["id"] == finding_id


def test_triage_false_positive_still_visible_in_report(tmp_path: Path) -> None:
    """ "Feito quando": triaging a finding
    never hides it from the audit-trail commands.
    """
    config_path = _write_config(tmp_path)
    _assessment_id, finding_id = _seed_finding(config_path)
    runner.invoke(
        app,
        [
            "triage",
            "set",
            finding_id,
            "--config",
            str(config_path),
            "--status",
            "false_positive",
        ],
    )

    report_result = runner.invoke(app, ["report", "--config", str(config_path), "--json"])
    assert report_result.exit_code == 0, report_result.output
    payload = json.loads(report_result.stdout)
    assert payload["findings_total"] == 1
    report_json = json.loads(Path(payload["output_path"]).read_text(encoding="utf-8"))
    assert report_json["findings_summary"]["total"] == 1
