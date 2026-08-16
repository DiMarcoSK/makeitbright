"""End-to-end CLI tests for `makeitbright stats`.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from makeitbright.cli.app import app

runner = CliRunner()
GITHUB_API = "https://api.github.com"
FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-sk-proj-abcdefghijklmnopqrstuvwxyz123456"


def _write_config(tmp_path: Path, *, gitleaks_binary: str) -> Path:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""\
version: 1
project:
  name: stats-cli-test
github:
  search:
    enabled: false
scope:
  mode: discovery
acquisition:
  enabled: true
  strategy: content
  content_max_commits_per_repository: 5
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


def _seed_assessment_with_commit(
    config_path: Path, *, sha: str, full_name: str = "acme/backend"
) -> str:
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
            repository_full_name=full_name,
            repository_owner=owner,
            repository_name=name,
            commit_sha=sha,
        )
        session.commit()
        assessment_id = assessment.id
    engine.dispose()
    return assessment_id


def _commit_response(*, sha: str) -> dict:
    return {
        "sha": sha,
        "commit": {
            "author": {
                "name": "Jane Example",
                "email": "jane@example.com",
                "date": "2026-08-15T12:00:00Z",
            }
        },
        "files": [
            {"filename": "config/settings.py", "patch": f'+OPENAI_API_KEY = "{FAKE_SECRET}"'}
        ],
    }


def _gitleaks_entry() -> dict:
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


def test_stats_without_prior_search_exits_2(tmp_path: Path, fake_gitleaks_binary: Path) -> None:
    config_path = _write_config(tmp_path, gitleaks_binary=str(fake_gitleaks_binary))
    result = runner.invoke(app, ["stats", "--config", str(config_path)])
    assert result.exit_code == 2


@respx.mock
def test_stats_reports_aggregate_only_after_content_scan(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    monkeypatch.setenv("GITHUB_TOKEN", "fake-test-token-do-not-use")
    sha = "a" * 40
    config_path = _write_config(tmp_path, gitleaks_binary=str(fake_gitleaks_binary))
    _seed_assessment_with_commit(config_path, sha=sha)

    respx.get(f"{GITHUB_API}/repos/acme/backend/commits/{sha}").mock(
        return_value=httpx.Response(200, json=_commit_response(sha=sha))
    )

    scan_result = runner.invoke(app, ["scan", "--config", str(config_path)])
    assert scan_result.exit_code == 0, scan_result.output

    result = runner.invoke(app, ["stats", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    assert FAKE_SECRET not in result.stdout
    assert "acme/backend" not in result.stdout
    assert "config/settings.py" not in result.stdout
    payload = json.loads(result.stdout)
    assert payload["total_findings"] == 1
    assert payload["by_rule_id"] == {"generic-api-key": 1}
    assert payload["unique_repositories_scanned"] == 1


def test_stats_scan_missing_token_exits_40(tmp_path: Path, fake_gitleaks_binary: Path) -> None:
    config_path = _write_config(tmp_path, gitleaks_binary=str(fake_gitleaks_binary))
    _seed_assessment_with_commit(config_path, sha="b" * 40)

    result = runner.invoke(app, ["scan", "--config", str(config_path)])

    assert result.exit_code == 40
