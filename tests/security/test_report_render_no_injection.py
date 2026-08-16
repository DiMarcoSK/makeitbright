"""Security test: a plaintext secret AND a repository-controlled HTML
injection payload must never reach the HTML/Markdown report renderers
unescaped -- extends tests/security/test_evidence_and_report_no_plaintext.py's
end-to-end pipeline coverage (`scan -> correlate -> evidence -> report`) to
the HTML/Markdown renderers.

Fake secret uses the `MIB_FAKE_SECRET_DO_NOT_USE` marker prefix, never a
real-looking credential.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from makeitbright.config.models import AppConfig
from makeitbright.correlation.engine import run_correlate
from makeitbright.evidence.generator import run_evidence
from makeitbright.reporting.aggregate import aggregate_report
from makeitbright.reporting.render import write_html_report, write_markdown_report
from makeitbright.scanners.manager import run_scan
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import apply_migrations, create_session_factory, create_sqlite_engine

FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-sk-proj-abcdefghijklmnopqrstuvwxyz123456"
MALICIOUS_FILE_PATH = "<script>alert(document.cookie)</script>/config.py"
MALICIOUS_AUTHOR = "Evil <img src=x onerror=alert(1)>"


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
        "File": MALICIOUS_FILE_PATH,
        "Commit": "a" * 40,
        "Entropy": 4.8,
        "Author": MALICIOUS_AUTHOR,
        "Email": "jane@example.com",
        "Date": "2026-08-13T12:00:00Z",
        "Fingerprint": f"{'a' * 40}:{MALICIOUS_FILE_PATH}:openai-api-key:12",
    }


async def test_html_and_markdown_reports_never_leak_plaintext_or_unescaped_html(
    tmp_path: Path,
    fake_gitleaks_binary: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))

    db_path = tmp_path / "makeitbright.sqlite3"
    database_url = f"sqlite:///{db_path}"
    apply_migrations(database_url)
    engine = create_sqlite_engine(database_url)
    session_factory = create_session_factory(engine)

    evidence_root = tmp_path / "evidence"
    reports_dir = tmp_path / "reports"
    mirror_path = _bare_mirror(tmp_path)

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
            mirror_path=str(mirror_path),
        )
        session.commit()

        config = AppConfig(
            project={"name": "security-test"},
            github={"search": {"enabled": False}},
            scope={"organizations": [], "repository_allowlist": ["acme/backend"]},
            acquisition={"enabled": False},
            scanning={"gitleaks": {"binary": str(fake_gitleaks_binary)}},
        )

        scan_outcome = await run_scan(
            session,
            config,
            assessment_id=assessment.id,
            pepper=b"p" * 32,
            tmp_root=tmp_path / "tmp",
        )
        assert scan_outcome.findings_created == 1  # sanity: the scan actually ran

        correlate_outcome = run_correlate(session, config, assessment_id=assessment.id)
        assert correlate_outcome.in_scope == 1  # sanity: allowlist matched

        evidence_outcome = run_evidence(
            session, config, assessment_id=assessment.id, evidence_root=evidence_root
        )
        assert evidence_outcome.evidence_generated == 1  # sanity: evidence was written

        report_data = aggregate_report(session, config, assessment=assessment).to_dict()
        html_path = write_html_report(report_data, reports_dir)
        markdown_path = write_markdown_report(report_data, reports_dir)

    engine.dispose()

    html_text = html_path.read_text(encoding="utf-8")
    markdown_text = markdown_path.read_text(encoding="utf-8")

    for rendered, label in ((html_text, "html"), (markdown_text, "markdown")):
        assert FAKE_SECRET not in rendered, f"plaintext secret leaked into {label} report"

    # HTML: the malicious file path/author must never appear as live markup.
    assert "<script>alert(document.cookie)</script>" not in html_text
    assert "<img src=x onerror=alert(1)>" not in html_text
    assert "&lt;script&gt;alert(document.cookie)&lt;/script&gt;" in html_text
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_text

    # Markdown: the malicious content is preserved as literal text (Markdown
    # has no script execution model), just not left free to corrupt table
    # structure with an unescaped `|` or embedded newline.
    assert MALICIOUS_FILE_PATH in markdown_text
