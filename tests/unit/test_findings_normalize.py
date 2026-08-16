"""Unit tests for makeitbright.findings.normalize.
"""

from __future__ import annotations

from makeitbright.core.types import Severity
from makeitbright.findings.normalize import DEFAULT_SCANNER_SEVERITY, normalize_raw_finding
from makeitbright.scanners.base import ScannerFinding
from makeitbright.storage.models import Repository


def _repository(**overrides: object) -> Repository:
    defaults: dict[str, object] = dict(
        id="repo_01ABC",
        assessment_id="asm_01ABC",
        owner="acme",
        name="backend",
        full_name="acme/backend",
        canonical_url="https://github.com/acme/backend",
    )
    defaults.update(overrides)
    return Repository(**defaults)  # type: ignore[arg-type]


def _scanner_finding(**overrides: object) -> ScannerFinding:
    defaults: dict[str, object] = dict(
        scanner_name="gitleaks",
        scanner_rule_id="openai-api-key",
        scanner_fingerprint="fp1",
        secret_fingerprint="hmac_sha256:abc",
        redacted_match="sk-proj-********",
        redaction_strategy="prefix_suffix",
        file_path="config/settings.py",
        line_start=12,
        line_end=12,
        commit_sha="a" * 40,
        author_name="Jane Example",
        author_email="jane@example.com",
        commit_timestamp="2026-08-13T12:00:00Z",
        entropy=4.8,
        description="OpenAI API Key",
    )
    defaults.update(overrides)
    return ScannerFinding(**defaults)  # type: ignore[arg-type]


def test_normalize_maps_fields_from_repository_and_raw_finding() -> None:
    repository = _repository()
    raw = _scanner_finding()

    normalized = normalize_raw_finding(raw, repository=repository)

    assert normalized.repository_id == "repo_01ABC"
    assert normalized.repository_full_name == "acme/backend"
    assert normalized.repository_url == "https://github.com/acme/backend"
    assert normalized.commit_url == f"https://github.com/acme/backend/commit/{'a' * 40}"
    assert normalized.rule_id == "openai-api-key"
    assert normalized.rule_name == "OpenAI API Key"
    assert normalized.file_path == "config/settings.py"
    assert normalized.line_start == 12
    assert normalized.author_email == "jane@example.com"
    assert normalized.redacted_match == "sk-proj-********"


def test_normalize_uses_default_conservative_severity() -> None:
    normalized = normalize_raw_finding(_scanner_finding(), repository=_repository())
    assert normalized.severity == DEFAULT_SCANNER_SEVERITY
    assert normalized.severity == Severity.MEDIUM


def test_normalize_commit_url_is_none_without_commit_sha() -> None:
    normalized = normalize_raw_finding(
        _scanner_finding(commit_sha=None), repository=_repository()
    )
    assert normalized.commit_sha is None
    assert normalized.commit_url is None
