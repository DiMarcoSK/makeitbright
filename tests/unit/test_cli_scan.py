"""End-to-end CLI tests for `makeitbright scan` and `makeitbright correlate`.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from makeitbright.cli.app import app

runner = CliRunner()
FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-sk-proj-abcdefghijklmnopqrstuvwxyz123456"


def _write_config(tmp_path: Path, *, gitleaks_binary: str, **scope_overrides: str) -> Path:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    scope_lines = "\n".join(f"  {k}: {v}" for k, v in scope_overrides.items())
    config_path.write_text(
        f"""\
version: 1
project:
  name: scan-cli-test
github:
  search:
    enabled: false
scope:
  organizations: ["acme"]
{scope_lines}
acquisition:
  enabled: false
scanning:
  enabled: true
  gitleaks:
    enabled: true
    binary: {gitleaks_binary}
storage:
  root: {storage_root.as_posix()}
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


def _seed_assessment_with_acquired_repository(
    config_path: Path, *, mirror_path: Path, full_name: str = "acme/backend"
) -> None:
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
    owner, name = full_name.split("/")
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
            owner=owner,
            name=name,
            full_name=full_name,
            canonical_url=f"https://github.com/{full_name}",
            acquisition_status="acquired",
            mirror_path=str(mirror_path),
        )
        session.commit()
    engine.dispose()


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


def test_scan_happy_path_exits_zero(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    config_path = _write_config(tmp_path, gitleaks_binary=str(fake_gitleaks_binary))
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))

    result = runner.invoke(app, ["scan", "--config", str(config_path)])

    assert result.exit_code == 0, result.output
    assert FAKE_SECRET not in result.output


def test_scan_json_output_never_contains_plaintext_secret(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    config_path = _write_config(tmp_path, gitleaks_binary=str(fake_gitleaks_binary))
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))

    result = runner.invoke(app, ["scan", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    assert FAKE_SECRET not in result.stdout
    payload = json.loads(result.stdout)
    assert payload["findings_created"] == 1
    assert payload["raw_findings_count"] == 1


def test_scan_without_prior_acquire_exits_2(tmp_path: Path, fake_gitleaks_binary: Path) -> None:
    config_path = _write_config(tmp_path, gitleaks_binary=str(fake_gitleaks_binary))
    result = runner.invoke(app, ["scan", "--config", str(config_path)])
    assert result.exit_code == 2


def test_scan_missing_binary_exits_30(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path, gitleaks_binary="mib-nonexistent-gitleaks")
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))

    result = runner.invoke(app, ["scan", "--config", str(config_path)])

    assert result.exit_code == 30


def test_scan_disabled_in_config_exits_2(tmp_path: Path, fake_gitleaks_binary: Path) -> None:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""\
version: 1
project:
  name: scan-cli-test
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
    result = runner.invoke(app, ["scan", "--config", str(config_path)])
    assert result.exit_code == 2


def test_scan_repository_failure_exits_10(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "2")
    config_path = _write_config(tmp_path, gitleaks_binary=str(fake_gitleaks_binary))
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))

    result = runner.invoke(app, ["scan", "--config", str(config_path)])

    assert result.exit_code == 10


def test_correlate_after_scan_marks_in_scope(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    config_path = _write_config(
        tmp_path, gitleaks_binary=str(fake_gitleaks_binary), repository_allowlist='["acme/backend"]'
    )
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))

    scan_result = runner.invoke(app, ["scan", "--config", str(config_path)])
    assert scan_result.exit_code == 0, scan_result.output

    result = runner.invoke(app, ["correlate", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["in_scope"] == 1
    assert payload["out_of_scope"] == 0


def test_correlate_without_prior_search_exits_2(tmp_path: Path, fake_gitleaks_binary: Path) -> None:
    config_path = _write_config(tmp_path, gitleaks_binary=str(fake_gitleaks_binary))
    result = runner.invoke(app, ["correlate", "--config", str(config_path)])
    assert result.exit_code == 2
