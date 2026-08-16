"""Shared pytest fixtures for makeitbright's unit tests."""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

import pytest

# Reads args itself rather than depending on any makeitbright code, so it
# stays a faithful stand-in for a real external binary. Windows-only (`.cmd`
# shim) -- matches this repo's dev/test environment.
_FAKE_GITLEAKS_SCRIPT = textwrap.dedent("""\
    import os
    import sys

    args = sys.argv[1:]
    if args[:1] == ["version"]:
        print(os.environ.get("MIB_FAKE_GITLEAKS_VERSION", "v8.18.4"))
        sys.exit(0)

    report_path = None
    for i, a in enumerate(args):
        if a == "--report-path":
            report_path = args[i + 1]

    report_json = os.environ.get("MIB_FAKE_GITLEAKS_REPORT")
    if report_path and report_json is not None:
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report_json)

    sys.exit(int(os.environ.get("MIB_FAKE_GITLEAKS_EXIT_CODE", "0")))
""")


@pytest.fixture
def fake_gitleaks_binary(tmp_path: Path) -> Path:
    """A fake `gitleaks` executable (a `.cmd` shim invoking a small Python
    script) for tests that exercise `scanners.gitleaks.GitleaksAdapter`'s
    real subprocess plumbing without a real Gitleaks binary installed (none
    is available in this dev environment).

    Controlled via environment variables the test sets with `monkeypatch`:
    - `MIB_FAKE_GITLEAKS_REPORT`: JSON text written to `--report-path`.
    - `MIB_FAKE_GITLEAKS_EXIT_CODE`: process exit code (default 0).
    - `MIB_FAKE_GITLEAKS_VERSION`: output for the `version` subcommand.
    """
    script_path = tmp_path / "fake_gitleaks.py"
    script_path.write_text(_FAKE_GITLEAKS_SCRIPT, encoding="utf-8")

    shim_path = tmp_path / "fake_gitleaks.cmd"
    shim_path.write_text(
        f'@echo off\r\n"{sys.executable}" "{script_path}" %*\r\n', encoding="utf-8"
    )
    return shim_path
