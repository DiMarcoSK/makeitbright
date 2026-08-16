"""End-to-end CLI tests for `makeitbright report`, `status` and `run`.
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


def _write_config(
    tmp_path: Path,
    *,
    gitleaks_binary: str = "gitleaks",
    scanning_enabled: bool = True,
    **scope_overrides: str,
) -> Path:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    scope_lines = "\n".join(f"  {k}: {v}" for k, v in scope_overrides.items())
    config_path.write_text(
        f"""\
version: 1
project:
  name: run-cli-test
github:
  search:
    enabled: false
scope:
  organizations: ["acme"]
{scope_lines}
acquisition:
  enabled: false
scanning:
  enabled: {"true" if scanning_enabled else "false"}
  gitleaks:
    enabled: {"true" if scanning_enabled else "false"}
    binary: {gitleaks_binary}
storage:
  root: {storage_root.as_posix()}
reporting:
  output_dir: {(tmp_path / "reports").as_posix()}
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
            mirror_path=str(mirror_path),
        )
        session.commit()
        assessment_id = assessment.id
    engine.dispose()
    return assessment_id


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


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------


def test_report_rejects_unsupported_format(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    result = runner.invoke(app, ["report", "--config", str(config_path), "--format", "csv"])
    assert result.exit_code == 2


def test_report_without_prior_search_exits_2(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    result = runner.invoke(app, ["report", "--config", str(config_path)])
    assert result.exit_code == 2


def test_report_generates_evidence_and_json_report(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    config_path = _write_config(
        tmp_path,
        gitleaks_binary=str(fake_gitleaks_binary),
        repository_allowlist='["acme/backend"]',
    )
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))

    scan_result = runner.invoke(app, ["scan", "--config", str(config_path)])
    assert scan_result.exit_code == 0, scan_result.output
    correlate_result = runner.invoke(app, ["correlate", "--config", str(config_path)])
    assert correlate_result.exit_code == 0, correlate_result.output

    result = runner.invoke(app, ["report", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    assert FAKE_SECRET not in result.stdout
    payload = json.loads(result.stdout)
    assert payload["findings_total"] == 1
    assert payload["evidence_generated"] == 1
    output_path = Path(payload["output_path"])
    assert output_path.exists()
    report_json = json.loads(output_path.read_text(encoding="utf-8"))
    assert FAKE_SECRET not in json.dumps(report_json)
    assert report_json["findings_summary"]["by_relationship"] == {"in_scope": 1}


@pytest.mark.parametrize(
    ("format_flag", "expected_filename", "expected_snippet"),
    [
        ("html", "report.html", "<h1>makeitbright Assessment Report</h1>"),
        ("markdown", "report.md", "# makeitbright Assessment Report"),
    ],
)
def test_report_html_and_markdown_formats(
    tmp_path: Path,
    fake_gitleaks_binary: Path,
    monkeypatch: pytest.MonkeyPatch,
    format_flag: str,
    expected_filename: str,
    expected_snippet: str,
) -> None:
    """: `report --format html|markdown`
    writes a human-readable rendering of the same report data, with the
    fake secret nowhere in the output file.
    """
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    config_path = _write_config(
        tmp_path,
        gitleaks_binary=str(fake_gitleaks_binary),
        repository_allowlist='["acme/backend"]',
    )
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))

    scan_result = runner.invoke(app, ["scan", "--config", str(config_path)])
    assert scan_result.exit_code == 0, scan_result.output
    correlate_result = runner.invoke(app, ["correlate", "--config", str(config_path)])
    assert correlate_result.exit_code == 0, correlate_result.output

    result = runner.invoke(
        app, ["report", "--config", str(config_path), "--format", format_flag, "--json"]
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    output_path = Path(payload["output_path"])
    assert output_path.name == expected_filename
    assert output_path.exists()
    rendered = output_path.read_text(encoding="utf-8")
    assert FAKE_SECRET not in rendered
    assert expected_snippet in rendered
    assert "acme/backend" in rendered


def test_report_custom_output_dir(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "0")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", "[]")
    config_path = _write_config(tmp_path, gitleaks_binary=str(fake_gitleaks_binary))
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))
    assert runner.invoke(app, ["scan", "--config", str(config_path)]).exit_code == 0

    custom_dir = tmp_path / "custom-reports"
    result = runner.invoke(
        app, ["report", "--config", str(config_path), "--output-dir", str(custom_dir), "--json"]
    )
    assert result.exit_code == 0, result.output
    assert (custom_dir / "report.json").exists()


# --------------------------------------------------------------------------
# status
# --------------------------------------------------------------------------


def test_status_without_prior_search_exits_2(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    result = runner.invoke(app, ["status", "--config", str(config_path)])
    assert result.exit_code == 2


def test_status_reports_metrics_json(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))

    result = runner.invoke(app, ["status", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["unique_repositories"] == 1
    assert "disk_usage_bytes" in payload


# --------------------------------------------------------------------------
# run
# --------------------------------------------------------------------------


def test_run_dry_run_does_not_touch_database(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    result = runner.invoke(app, ["run", "--config", str(config_path), "--dry-run", "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["dry_run"] is True
    assert payload["stages"][0] == "search"
    assert not (tmp_path / "data").exists()


def test_run_invalid_stage_range_exits_2(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    result = runner.invoke(
        app, ["run", "--config", str(config_path), "--from-stage", "report", "--to-stage", "search"]
    )
    assert result.exit_code == 2


def test_run_full_pipeline_disabled_stages_completes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """search/acquisition/scanning all disabled -- exercises pure
    sequencing/bookkeeping without any GitHub API, git or gitleaks
    subprocess.
    """
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-token-do-not-use")
    config_path = _write_config(tmp_path, scanning_enabled=False)

    result = runner.invoke(app, ["run", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "completed"
    report_stage = next(s for s in payload["stages"] if s["stage"] == "report")
    output_path = Path(report_stage["detail"]["report_path"])
    assert output_path.exists()


def test_status_and_report_still_work_after_run_completes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression test: `run` marks the assessment `completed` -- `status`
    and `report` must still find it afterwards (they look up "the"
    assessment for this config, not specifically an unfinished one, unlike
    `search`/`run`'s own `--resume` reattachment logic).
    """
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-token-do-not-use")
    config_path = _write_config(tmp_path, scanning_enabled=False)

    run_result = runner.invoke(app, ["run", "--config", str(config_path), "--json"])
    assert run_result.exit_code == 0, run_result.output

    status_result = runner.invoke(app, ["status", "--config", str(config_path), "--json"])
    assert status_result.exit_code == 0, status_result.output
    assert json.loads(status_result.stdout)["status"] == "completed"

    report_result = runner.invoke(app, ["report", "--config", str(config_path), "--json"])
    assert report_result.exit_code == 0, report_result.output


def test_run_resume_reattaches_and_skips_completed_stage(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Simulates "interrupted mid-pipeline, resumed": `scan` runs first via
    its own command (standing in for a `run` that got interrupted right
    after the scan stage), then `run --resume --from-stage correlate`
    reattaches to the *same* assessment and finishes without re-scanning.
    """
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    config_path = _write_config(
        tmp_path,
        gitleaks_binary=str(fake_gitleaks_binary),
        repository_allowlist='["acme/backend"]',
    )
    assessment_id = _seed_assessment_with_acquired_repository(
        config_path, mirror_path=_bare_mirror(tmp_path)
    )

    scan_result = runner.invoke(app, ["scan", "--config", str(config_path)])
    assert scan_result.exit_code == 0, scan_result.output

    result = runner.invoke(
        app,
        [
            "run",
            "--config",
            str(config_path),
            "--from-stage",
            "correlate",
            "--to-stage",
            "report",
            "--resume",
            "--json",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["assessment_id"] == assessment_id
    assert payload["status"] == "completed"
    correlate_stage = next(s for s in payload["stages"] if s["stage"] == "correlate")
    assert correlate_stage["detail"]["in_scope"] == 1

    # Re-running `scan` again would be the "did it reprocess?" check --
    # gitleaks was only ever invoked once (by the standalone `scan` call
    # above), `run` never touched the `scan` stage since --from-stage was
    # correlate.
    report_stage = next(s for s in payload["stages"] if s["stage"] == "report")
    report_path = Path(report_stage["detail"]["report_path"])
    report_json = json.loads(report_path.read_text(encoding="utf-8"))
    assert report_json["findings_summary"]["total"] == 1


def _table_row_counts(config_path: Path) -> dict[str, int]:
    """Row count per table that a full `run` touches -- used to assert a
    re-run adds nothing.
    """
    from sqlalchemy import func, select

    from makeitbright.config.loader import load_config
    from makeitbright.storage import models
    from makeitbright.storage.db import create_session_factory, create_sqlite_engine

    app_config = load_config(config_path)
    engine = create_sqlite_engine(app_config.storage.database_url)
    session_factory = create_session_factory(engine)
    tables = [
        models.Assessment,
        models.SearchQuery,
        models.SearchResult,
        models.Repository,
        models.Commit,
        models.ScannerRun,
        models.RawFinding,
        models.Finding,
        models.FindingOccurrence,
    ]
    with session_factory() as session:
        counts = {
            table.__tablename__: session.scalar(select(func.count()).select_from(table))
            for table in tables
        }
    engine.dispose()
    return counts


def test_run_resume_twice_produces_no_duplicate_rows(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ "Feito quando": running `run --resume`
    twice in a row against unchanged upstream data produces zero new rows in
    any table the second time -- individual stages already guarantee this
    per-table via idempotent upserts on natural keys, but nothing
    asserted it end-to-end before this. This is the property that makes it
    safe for an external scheduler to call `run --resume` on an interval
     instead of a built-in daemon.
    """
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-token-do-not-use")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    config_path = _write_config(
        tmp_path,
        gitleaks_binary=str(fake_gitleaks_binary),
        repository_allowlist='["acme/backend"]',
    )
    _seed_assessment_with_acquired_repository(config_path, mirror_path=_bare_mirror(tmp_path))

    first = runner.invoke(app, ["run", "--config", str(config_path), "--resume", "--json"])
    assert first.exit_code == 0, first.output
    counts_after_first = _table_row_counts(config_path)
    # Sanity: the pipeline actually did something the first time, or a
    # "counts are equal" assertion below would be vacuously true.
    assert counts_after_first["findings"] == 1
    assert counts_after_first["scanner_runs"] == 1

    second = runner.invoke(app, ["run", "--config", str(config_path), "--resume", "--json"])
    assert second.exit_code == 0, second.output
    counts_after_second = _table_row_counts(config_path)

    assert counts_after_second == counts_after_first
