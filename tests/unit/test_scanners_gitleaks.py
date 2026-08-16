"""Unit tests for makeitbright.scanners.gitleaks.

Fake-secret fixtures use the `MIB_FAKE_SECRET_DO_NOT_USE` marker prefix.
"""

from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path

import pytest

from makeitbright.config.models import GitleaksConfig
from makeitbright.scanners.base import ScannerFinding, ScanOptions
from makeitbright.scanners.gitleaks import (
    GitleaksAdapter,
    GitleaksNotInstalledError,
    GitleaksParseError,
    apply_finding_context,
    scan_config_hash,
)

FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-sk-proj-abcdefghijklmnopqrstuvwxyz123456"


def _gitleaks_entry(**overrides: object) -> dict:
    entry = {
        "RuleID": "openai-api-key",
        "Description": "OpenAI API Key",
        "StartLine": 12,
        "EndLine": 12,
        "Match": f'api_key = "{FAKE_SECRET}"',
        "Secret": FAKE_SECRET,
        "Line": f'api_key = "{FAKE_SECRET}"  # leaked',
        "File": "config/settings.py",
        "Commit": "a" * 40,
        "Entropy": 4.8,
        "Author": "Jane Example",
        "Email": "jane@example.com",
        "Date": "2026-08-13T12:00:00Z",
        "Fingerprint": f"{'a' * 40}:config/settings.py:openai-api-key:12",
    }
    entry.update(overrides)
    return entry


def test_scan_config_hash_is_deterministic() -> None:
    config = GitleaksConfig()
    assert scan_config_hash(config) == scan_config_hash(GitleaksConfig())


def test_scan_config_hash_changes_with_config() -> None:
    a = scan_config_hash(GitleaksConfig(scan_all_refs=True))
    b = scan_config_hash(GitleaksConfig(scan_all_refs=False))
    assert a != b


# --------------------------------------------------------------------------
# parse() -- no subprocess involved
# --------------------------------------------------------------------------


def test_parse_missing_file_returns_empty_list(tmp_path: Path) -> None:
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)
    assert adapter.parse(tmp_path / "does-not-exist.json") == []


def test_parse_empty_array_returns_empty_list(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    report.write_text("[]", encoding="utf-8")
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)
    assert adapter.parse(report) == []


def test_parse_malformed_json_raises_parse_error(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    report.write_text("not json", encoding="utf-8")
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)
    with pytest.raises(GitleaksParseError):
        adapter.parse(report)


# --------------------------------------------------------------------------
# extract_secrets --, the one narrow
# named exception to "never returns plaintext"
# --------------------------------------------------------------------------


def test_extract_secrets_missing_file_returns_empty_dict(tmp_path: Path) -> None:
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)
    assert adapter.extract_secrets(tmp_path / "does-not-exist.json") == {}


def test_extract_secrets_maps_fingerprint_to_plaintext(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps([_gitleaks_entry()]), encoding="utf-8")
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)

    secrets = adapter.extract_secrets(report)

    expected_fingerprint = f"{'a' * 40}:config/settings.py:openai-api-key:12"
    assert secrets == {expected_fingerprint: FAKE_SECRET}


def test_extract_secrets_key_matches_parsed_finding_scanner_fingerprint(tmp_path: Path) -> None:
    """The whole point of this function: its keys must line up exactly with
    `ScannerFinding.scanner_fingerprint` from `parse()` on the same report,
    so a caller can look one up by the other.
    """
    report = tmp_path / "report.json"
    report.write_text(json.dumps([_gitleaks_entry()]), encoding="utf-8")
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)

    findings = adapter.parse(report)
    secrets = adapter.extract_secrets(report)

    assert len(findings) == 1
    assert findings[0].scanner_fingerprint in secrets
    assert secrets[findings[0].scanner_fingerprint] == FAKE_SECRET


def test_extract_secrets_skips_entries_without_a_secret(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps([_gitleaks_entry(Secret="", Match="")]), encoding="utf-8")
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)
    assert adapter.extract_secrets(report) == {}


def test_parse_never_leaks_plaintext_secret(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps([_gitleaks_entry()]), encoding="utf-8")
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)

    findings = adapter.parse(report)
    assert len(findings) == 1
    finding = findings[0]

    assert FAKE_SECRET not in finding.redacted_match
    assert FAKE_SECRET not in json.dumps(finding.raw_json_redacted)
    assert "Secret" not in finding.raw_json_redacted
    assert "Match" not in finding.raw_json_redacted
    assert "Line" not in finding.raw_json_redacted
    assert finding.secret_fingerprint.startswith("hmac_sha256:")
    assert finding.redacted_match.startswith("MIB_FAKE")
    assert finding.redacted_match.endswith("3456")


def test_parse_fingerprint_is_stable_for_same_secret(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    entries = [_gitleaks_entry(), _gitleaks_entry(StartLine=99, EndLine=99)]
    report.write_text(json.dumps(entries), encoding="utf-8")
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)
    findings = adapter.parse(report)
    assert findings[0].secret_fingerprint == findings[1].secret_fingerprint


def test_parse_different_secrets_produce_different_fingerprints(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    entries = [
        _gitleaks_entry(Secret=FAKE_SECRET, Match=FAKE_SECRET),
        _gitleaks_entry(Secret=FAKE_SECRET + "-different", Match=FAKE_SECRET + "-different"),
    ]
    report.write_text(json.dumps(entries), encoding="utf-8")
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)
    findings = adapter.parse(report)
    assert findings[0].secret_fingerprint != findings[1].secret_fingerprint


def test_parse_maps_sdd_required_fields(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps([_gitleaks_entry()]), encoding="utf-8")
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)
    finding = adapter.parse(report)[0]

    assert finding.scanner_rule_id == "openai-api-key"
    assert finding.file_path == "config/settings.py"
    assert finding.line_start == 12
    assert finding.line_end == 12
    assert finding.commit_sha == "a" * 40
    assert finding.author_name == "Jane Example"
    assert finding.author_email == "jane@example.com"
    assert finding.commit_timestamp == "2026-08-13T12:00:00Z"
    assert finding.entropy == 4.8
    assert finding.scanner_fingerprint == f"{'a' * 40}:config/settings.py:openai-api-key:12"


def test_parse_falls_back_when_fingerprint_field_missing(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    entry = _gitleaks_entry()
    del entry["Fingerprint"]
    report.write_text(json.dumps([entry]), encoding="utf-8")
    adapter = GitleaksAdapter(GitleaksConfig(), pepper=b"p" * 32)
    finding = adapter.parse(report)[0]
    assert finding.scanner_fingerprint == f"{'a' * 40}:config/settings.py:openai-api-key:12"


# --------------------------------------------------------------------------
# version() / scan() -- real subprocess via a fake binary
# --------------------------------------------------------------------------


async def test_version_parses_output(
    fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_VERSION", "v8.18.4")
    adapter = GitleaksAdapter(GitleaksConfig(binary=str(fake_gitleaks_binary)), pepper=b"p" * 32)
    version = await adapter.version()
    assert version.version == "8.18.4"


async def test_version_missing_binary_returns_none() -> None:
    adapter = GitleaksAdapter(GitleaksConfig(binary="mib-nonexistent-gitleaks"), pepper=b"p" * 32)
    version = await adapter.version()
    assert version.version is None


def _argv_recording_binary(tmp_path: Path, *, name: str = "argv_recording_gitleaks") -> Path:
    """A fake `gitleaks` binary that records the exact argv it was invoked
    with (and, when stdin is piped, the exact bytes it received) to files
    under `tmp_path`, instead of producing a real report -- for regression
    tests asserting on the command line makeitbright builds.
    """
    argv_dump = tmp_path / f"{name}_argv.json"
    stdin_dump = tmp_path / f"{name}_stdin.txt"
    script_path = tmp_path / f"{name}.py"
    script_path.write_text(
        textwrap.dedent(f"""\
            import json, sys
            with open(r"{argv_dump}", "w", encoding="utf-8") as f:
                json.dump(sys.argv[1:], f)
            if not sys.stdin.isatty():
                data = sys.stdin.read()
                with open(r"{stdin_dump}", "w", encoding="utf-8") as f:
                    f.write(data)
            sys.exit(0)
        """),
        encoding="utf-8",
    )
    shim_path = tmp_path / f"{name}.cmd"
    shim_path.write_text(
        f'@echo off\r\n"{sys.executable}" "{script_path}" %*\r\n', encoding="utf-8"
    )
    return shim_path


async def test_scan_never_passes_redact_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression test for a real-binary finding: passing `--redact` at all
    -- even via `redact_percent` -- also redacts the report file's
    `Secret`/`Match` fields, breaking per-secret HMAC fingerprinting.
    `scan` must never emit `--redact` regardless of
    `GitleaksConfig.redact_percent`.
    """
    shim_path = _argv_recording_binary(tmp_path)
    adapter = GitleaksAdapter(
        GitleaksConfig(binary=str(shim_path), redact_percent=100), pepper=b"p" * 32
    )
    options = ScanOptions(output_path=tmp_path / "out.json", timeout_seconds=30)

    await adapter.scan(tmp_path, options)

    recorded_args = json.loads((tmp_path / "argv_recording_gitleaks_argv.json").read_text())
    assert not any(arg.startswith("--redact") for arg in recorded_args), recorded_args


async def test_scan_stdin_uses_stdin_subcommand_no_redact_no_positional_path(
    tmp_path: Path,
) -> None:
    """`scan_stdin` must use the `stdin` subcommand (not `git`), never pass
    `--redact` (same reasoning as `scan()`), and never append a positional
    path argument -- the content to scan comes in via stdin, not a path.
    """
    shim_path = _argv_recording_binary(tmp_path)
    adapter = GitleaksAdapter(GitleaksConfig(binary=str(shim_path)), pepper=b"p" * 32)
    options = ScanOptions(output_path=tmp_path / "out.json", timeout_seconds=30)

    await adapter.scan_stdin('OPENAI_API_KEY = "placeholder"\n', options)

    recorded_args = json.loads((tmp_path / "argv_recording_gitleaks_argv.json").read_text())
    assert recorded_args[0] == "stdin"
    assert not any(arg.startswith("--redact") for arg in recorded_args)
    assert not any(arg == str(tmp_path) for arg in recorded_args)


async def test_scan_stdin_pipes_content_via_stdin_not_argv_or_disk(tmp_path: Path) -> None:
    """The scanned content must reach the subprocess only via stdin -- never
    as a CLI argument (would leak into process listings) and never written
    to an intermediate file makeitbright itself creates.
    """
    shim_path = _argv_recording_binary(tmp_path)
    adapter = GitleaksAdapter(GitleaksConfig(binary=str(shim_path)), pepper=b"p" * 32)
    options = ScanOptions(output_path=tmp_path / "out.json", timeout_seconds=30)
    content = f'OPENAI_API_KEY = "{FAKE_SECRET}"\n'

    await adapter.scan_stdin(content, options)

    recorded_args = json.loads((tmp_path / "argv_recording_gitleaks_argv.json").read_text())
    assert not any(FAKE_SECRET in arg for arg in recorded_args)
    stdin_received = (tmp_path / "argv_recording_gitleaks_stdin.txt").read_text()
    assert stdin_received == content


async def test_scan_no_findings_exit_0(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "0")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", "[]")
    adapter = GitleaksAdapter(GitleaksConfig(binary=str(fake_gitleaks_binary)), pepper=b"p" * 32)
    options = ScanOptions(output_path=tmp_path / "out.json", timeout_seconds=30)

    result = await adapter.scan(tmp_path, options)

    assert result.status == "completed"
    assert adapter.parse(options.output_path) == []


async def test_scan_findings_exit_1(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    adapter = GitleaksAdapter(GitleaksConfig(binary=str(fake_gitleaks_binary)), pepper=b"p" * 32)
    options = ScanOptions(output_path=tmp_path / "out.json", timeout_seconds=30)

    result = await adapter.scan(tmp_path, options)

    assert result.status == "completed"
    findings = adapter.parse(options.output_path)
    assert len(findings) == 1


async def test_scan_unexpected_exit_code_is_failed(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "2")
    adapter = GitleaksAdapter(GitleaksConfig(binary=str(fake_gitleaks_binary)), pepper=b"p" * 32)
    options = ScanOptions(output_path=tmp_path / "out.json", timeout_seconds=30)

    result = await adapter.scan(tmp_path, options)

    assert result.status == "failed"
    assert result.error_message is not None
    assert "2" in result.error_message


async def test_scan_stdin_findings_are_parsed(
    tmp_path: Path, fake_gitleaks_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv(
        "MIB_FAKE_GITLEAKS_REPORT",
        json.dumps([_gitleaks_entry(File="", Commit="", Author="", Email="", Date="")]),
    )
    adapter = GitleaksAdapter(GitleaksConfig(binary=str(fake_gitleaks_binary)), pepper=b"p" * 32)
    options = ScanOptions(output_path=tmp_path / "out.json", timeout_seconds=30)

    result = await adapter.scan_stdin("irrelevant -- fake binary ignores stdin", options)

    assert result.status == "completed"
    findings = adapter.parse(options.output_path)
    assert len(findings) == 1
    assert findings[0].file_path is None  # stdin mode: not yet backfilled


def _stdin_style_finding(**overrides: object) -> ScannerFinding:
    """A `ScannerFinding` shaped like what `parse()` produces from a real
    `stdin`-mode report: `File`/`Commit`/`Author`/`Email`/`Date` all empty,
    per `GitleaksAdapter.scan_stdin`'s docstring.
    """
    defaults: dict[str, object] = dict(
        scanner_name="gitleaks",
        scanner_rule_id="generic-api-key",
        scanner_fingerprint=":generic-api-key:1",
        secret_fingerprint="hmac_sha256:abc",
        redacted_match="sk-proj-********",
        redaction_strategy="prefix_suffix",
        file_path=None,
        line_start=1,
        line_end=1,
        commit_sha=None,
        author_name=None,
        author_email=None,
        commit_timestamp=None,
        entropy=4.7,
        description="Generic API Key",
        raw_json_redacted={},
    )
    defaults.update(overrides)
    return ScannerFinding(**defaults)  # type: ignore[arg-type]


def test_apply_finding_context_backfills_empty_fields() -> None:
    finding = _stdin_style_finding()

    enriched = apply_finding_context(
        finding,
        file_path="config/settings.py",
        commit_sha="a" * 40,
        author_name="Jane Example",
        author_email="jane@example.com",
        commit_timestamp="2026-08-15T12:00:00Z",
    )

    assert enriched.file_path == "config/settings.py"
    assert enriched.commit_sha == "a" * 40
    assert enriched.author_name == "Jane Example"
    assert enriched.author_email == "jane@example.com"
    assert enriched.commit_timestamp == "2026-08-15T12:00:00Z"


def test_apply_finding_context_does_not_overwrite_populated_fields() -> None:
    finding = _stdin_style_finding(file_path="already/set.py", author_name="Existing Author")

    enriched = apply_finding_context(
        finding,
        file_path="different/path.py",
        commit_sha="b" * 40,
        author_name="Different Author",
        author_email="different@example.com",
        commit_timestamp="2026-08-15T12:00:00Z",
    )

    assert enriched.file_path == "already/set.py"
    assert enriched.author_name == "Existing Author"


def test_apply_finding_context_always_rebuilds_scanner_fingerprint() -> None:
    """Gitleaks' own `Fingerprint` field is present-but-incomplete in
    `stdin` mode (e.g. `":rule-id:1"`) -- see the function's docstring for
    why this must be unconditional, not just a fill-in-if-missing.
    """
    finding = _stdin_style_finding(scanner_fingerprint=":generic-api-key:1", line_start=7)

    enriched = apply_finding_context(
        finding,
        file_path="config/settings.py",
        commit_sha="a" * 40,
        author_name=None,
        author_email=None,
        commit_timestamp=None,
    )

    assert enriched.scanner_fingerprint == f"{'a' * 40}:config/settings.py:generic-api-key:7"


def test_apply_finding_context_gives_distinct_fingerprints_for_distinct_files() -> None:
    """The concrete bug this function fixes: two different files hitting
    the same rule at the same in-diff line number must not collide.
    """
    finding_a = _stdin_style_finding(scanner_fingerprint=":generic-api-key:1")
    finding_b = _stdin_style_finding(scanner_fingerprint=":generic-api-key:1")

    enriched_a = apply_finding_context(
        finding_a,
        file_path="a.py",
        commit_sha="a" * 40,
        author_name=None,
        author_email=None,
        commit_timestamp=None,
    )
    enriched_b = apply_finding_context(
        finding_b,
        file_path="b.py",
        commit_sha="a" * 40,
        author_name=None,
        author_email=None,
        commit_timestamp=None,
    )

    assert enriched_a.scanner_fingerprint != enriched_b.scanner_fingerprint


async def test_scan_missing_binary_raises(tmp_path: Path) -> None:
    adapter = GitleaksAdapter(GitleaksConfig(binary="mib-nonexistent-gitleaks"), pepper=b"p" * 32)
    options = ScanOptions(output_path=tmp_path / "out.json", timeout_seconds=30)
    with pytest.raises(GitleaksNotInstalledError):
        await adapter.scan(tmp_path, options)
