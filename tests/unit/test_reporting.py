"""Unit tests for makeitbright.reporting.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.core.types import Severity
from makeitbright.findings.normalize import NormalizedFinding
from makeitbright.reporting.aggregate import aggregate_report, aggregate_stats
from makeitbright.reporting.render import (
    render_html,
    render_json,
    render_markdown,
    write_html_report,
    write_json_report,
    write_markdown_report,
)
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    create_all_for_tests,
    create_session_factory,
    create_sqlite_engine,
)

FAKE_SECRET_REDACTED = "MIB_FAKE(redacted)-****abcd"


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    engine = create_sqlite_engine(f"sqlite:///{tmp_path / 'test.sqlite3'}")
    create_all_for_tests(engine)
    factory = create_session_factory(engine)
    with factory() as s:
        yield s
    engine.dispose()


@pytest.fixture
def assessment_id(session: Session) -> str:
    assessment = repo.create_assessment(
        session, name="test-assessment", config_path="config.yaml", config_hash="sha256:abc"
    )
    session.commit()
    return assessment.id


def _config() -> AppConfig:
    return AppConfig(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"organizations": ["acme"]},
        acquisition={"enabled": False},
        scanning={"enabled": False},
    )


def _seed_full_assessment(session: Session, assessment_id: str) -> tuple[str, str]:
    query = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query='"sk-proj-"',
        expanded_query='"sk-proj-"',
        status="completed",
    )
    repo.update_search_query_progress(session, query.id, result_count_delta=3, total_count=3)

    partial_query = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query='"github_pat_"',
        expanded_query='"github_pat_"',
        status="partial_complete",
    )
    repo.update_search_query_progress(
        session,
        partial_query.id,
        result_count_delta=1000,
        total_count=5000,
        incomplete_results=True,
    )

    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
        acquisition_status="acquired",
        mirror_path="/data/mirrors/backend.git",
    )

    normalized = NormalizedFinding(
        secret_fingerprint="hmac_sha256:" + "a" * 64,
        scanner_fingerprint="commitsha:file.py:rule-id:12",
        scanner_name="gitleaks",
        repository_id=repository.id,
        repository_full_name="acme/backend",
        repository_url="https://github.com/acme/backend",
        commit_sha="a" * 40,
        commit_url="https://github.com/acme/backend/commit/" + "a" * 40,
        file_path="config/settings.py",
        line_start=12,
        line_end=12,
        rule_id="openai-api-key",
        rule_name="OpenAI API Key",
        severity=Severity.CRITICAL,
        author_name="Jane Example",
        author_email="jane@example.com",
        commit_timestamp="2026-08-13T12:00:00Z",
        redacted_match=FAKE_SECRET_REDACTED,
        redaction_strategy="prefix_suffix",
    )
    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint="hmac_sha256:" + "b" * 64,
        scanner_fingerprints=[normalized.scanner_fingerprint],
        normalized=normalized,
    )
    repo.update_finding_relationship(session, finding.id, relationship="in_scope")
    session.commit()
    return repository.id, finding.id


def test_aggregate_report_shape_and_counts(session: Session, assessment_id: str) -> None:
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)

    assert report.assessment["id"] == assessment_id
    assert report.findings_summary["total"] == 1
    assert report.findings_summary["by_severity"] == {"critical": 1}
    assert report.findings_summary["by_relationship"] == {"in_scope": 1}
    assert report.repositories["unique_repositories"] == 1
    assert len(report.findings) == 1
    assert report.findings[0]["repository_full_name"] == "acme/backend"


def test_aggregate_report_surfaces_partial_complete_queries(
    session: Session, assessment_id: str
) -> None:
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)

    assert len(report.collection_limitations) == 1
    assert report.collection_limitations[0]["total_count"] == 5000


def test_aggregate_report_never_leaks_plaintext_secret(
    session: Session, assessment_id: str
) -> None:
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    rendered = render_json(report.to_dict())

    assert "Secret" not in rendered or FAKE_SECRET_REDACTED in rendered
    # Fingerprints must be truncated, not the full HMAC value.
    assert "a" * 64 not in rendered
    assert "b" * 64 not in rendered


def test_aggregate_report_fingerprints_are_truncated(session: Session, assessment_id: str) -> None:
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    secret_fp = report.findings[0]["secret_fingerprint"]
    assert len(secret_fp) < len("hmac_sha256:" + "a" * 64)


def test_write_json_report_produces_valid_json_file(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    output_path = write_json_report(report.to_dict(), tmp_path / "reports")

    assert output_path.exists()
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["assessment"]["id"] == assessment_id


def test_write_json_report_overwrites_previous_report(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None
    output_dir = tmp_path / "reports"

    report1 = aggregate_report(session, _config(), assessment=assessment)
    write_json_report(report1.to_dict(), output_dir)

    _seed_full_assessment(session, assessment_id)
    report2 = aggregate_report(session, _config(), assessment=assessment)
    output_path = write_json_report(report2.to_dict(), output_dir)

    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["findings_summary"]["total"] == 1


# --------------------------------------------------------------------------
# render_html / render_markdown
# --------------------------------------------------------------------------


def test_render_html_contains_all_report_sections(session: Session, assessment_id: str) -> None:
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    html = render_html(report.to_dict())

    for heading in (
        "Assessment",
        "Scope",
        "Methodology",
        "Collection Limitations",
        "Repositories",
        "Findings Summary",
        "Findings",
        "Evidence",
    ):
        assert f">{heading}<" in html
    assert "acme/backend" in html
    assert "config/settings.py" in html


def test_render_html_escapes_repository_controlled_script_tag(
    session: Session, assessment_id: str
) -> None:
    """Regression test for 's "Feito quando":
    a finding whose (repository-controlled) `file_path` contains a
    `<script>` tag must never reach the HTML output unescaped.
    """
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    payload = report.to_dict()
    payload["findings"][0]["file_path"] = "<script>alert('xss')</script>.py"
    payload["findings"][0]["repository_full_name"] = "<img src=x onerror=alert(1)>"

    html = render_html(payload)

    assert "<script>alert" not in html
    assert "<img src=x onerror" not in html
    assert "&lt;script&gt;" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


def test_render_markdown_contains_all_report_sections(session: Session, assessment_id: str) -> None:
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    markdown = render_markdown(report.to_dict())

    for heading in (
        "## Assessment",
        "## Scope",
        "## Methodology",
        "## Collection Limitations",
        "## Repositories",
        "## Findings Summary",
        "## Findings",
        "## Evidence",
    ):
        assert heading in markdown
    assert "acme/backend" in markdown
    assert "config/settings.py" in markdown


def test_render_markdown_escapes_pipe_in_table_cell(session: Session, assessment_id: str) -> None:
    """A `|` inside repository-controlled content (e.g. a file path) must
    not silently break the Markdown table it's rendered into.
    """
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    payload = report.to_dict()
    payload["findings"][0]["file_path"] = "weird|path.py"

    markdown = render_markdown(payload)

    assert "weird\\|path.py" in markdown
    # The findings table must still have one row per finding -- an
    # unescaped `|` would split it into extra (broken) cells.
    findings_table_lines = [
        line for line in markdown.splitlines() if line.startswith("|") and "weird" in line
    ]
    assert len(findings_table_lines) == 1


def test_render_html_and_markdown_never_leak_plaintext_secret(
    session: Session, assessment_id: str
) -> None:
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    payload = report.to_dict()

    html = render_html(payload)
    markdown = render_markdown(payload)

    for rendered in (html, markdown):
        assert "a" * 64 not in rendered
        assert "b" * 64 not in rendered
        assert FAKE_SECRET_REDACTED in rendered


def test_write_html_report_produces_file(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    output_path = write_html_report(report.to_dict(), tmp_path / "reports")

    assert output_path.name == "report.html"
    assert output_path.exists()
    assert "<html" in output_path.read_text(encoding="utf-8")


def test_write_markdown_report_produces_file(
    session: Session, assessment_id: str, tmp_path: Path
) -> None:
    _seed_full_assessment(session, assessment_id)
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    output_path = write_markdown_report(report.to_dict(), tmp_path / "reports")

    assert output_path.name == "report.md"
    assert output_path.exists()
    assert "# makeitbright Assessment Report" in output_path.read_text(encoding="utf-8")


def test_render_html_and_markdown_handle_zero_findings(
    session: Session, assessment_id: str
) -> None:
    """Empty-state rendering (no findings/evidence/collection limitations
    seeded yet) must not raise -- a fresh assessment with nothing scanned is
    a normal, not exceptional, state to render a report for.
    """
    assessment = repo.get_assessment(session, assessment_id)
    assert assessment is not None

    report = aggregate_report(session, _config(), assessment=assessment)
    payload = report.to_dict()

    html = render_html(payload)
    markdown = render_markdown(payload)

    assert "No findings." in html
    assert "No findings." in markdown


# --------------------------------------------------------------------------
# aggregate_stats
# --------------------------------------------------------------------------


def test_aggregate_stats_shape_and_counts(session: Session, assessment_id: str) -> None:
    repository_id, _finding_id = _seed_full_assessment(session, assessment_id)
    repo.upsert_scanner_run(
        session,
        repository_id=repository_id,
        scanner_name="gitleaks",
        scanner_version="8.30.1",
        scan_config_hash="cfg-hash",
        status="completed",
        finding_count=1,
    )
    session.commit()

    stats = aggregate_stats(session, assessment_id=assessment_id)

    assert stats["assessment_id"] == assessment_id
    assert stats["total_findings"] == 1
    assert stats["unique_repositories_scanned"] == 1
    assert stats["by_rule_id"] == {"openai-api-key": 1}
    assert stats["by_severity"] == {"critical": 1}
    assert "generated_at" in stats


def test_aggregate_stats_never_exposes_repository_or_file_identity(
    session: Session, assessment_id: str
) -> None:
    """The aggregate-only reporting contract this mode exists for: `stats`
    must never surface a specific repository, file, or author identity,
    under any input -- checked structurally against the exact seeded
    repository/file/author names, not just by key name.
    """
    _seed_full_assessment(session, assessment_id)

    stats = aggregate_stats(session, assessment_id=assessment_id)
    rendered = json.dumps(stats)

    assert "repository_full_name" not in rendered
    assert "file_path" not in rendered
    assert "acme/backend" not in rendered
    assert "config/settings.py" not in rendered
    assert "Jane Example" not in rendered
    assert "jane@example.com" not in rendered


def test_aggregate_stats_zero_findings(session: Session, assessment_id: str) -> None:
    stats = aggregate_stats(session, assessment_id=assessment_id)
    assert stats["total_findings"] == 0
    assert stats["unique_repositories_scanned"] == 0
    assert stats["by_rule_id"] == {}
    assert stats["by_severity"] == {}
