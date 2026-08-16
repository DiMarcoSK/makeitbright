"""Unit tests for makeitbright.config.validation. These are the
environment-dependent checks Pydantic cannot do on its own -- see that
module's docstring.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from makeitbright.config.models import AppConfig
from makeitbright.config.validation import validate_config


def _config(tmp_path: Path, **overrides: object) -> AppConfig:
    # `storage.root` always points inside the test's tmp_path: `validate_config`
    # creates this directory as a side effect of its writability probe, and
    # must never touch the real repository working directory.
    base = {
        "project": {"name": "test-assessment"},
        "github": {"search": {"enabled": False, "queries": []}},
        "scope": {"organizations": ["acme"]},
        "acquisition": {"enabled": False},
        "scanning": {"enabled": False},
        "storage": {"root": tmp_path / "data"},
    }
    base.update(overrides)
    return AppConfig(**base)


def test_missing_token_env_reported_when_search_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    config = _config(
        tmp_path, github={"search": {"enabled": True, "queries": [{"id": "q1", "query": "x"}]}}
    )
    result = validate_config(config)
    assert not result.valid
    assert any(issue.code == "missing_token_env" for issue in result.errors)


def test_token_env_present_no_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-value-for-test-only")
    config = _config(
        tmp_path, github={"search": {"enabled": True, "queries": [{"id": "q1", "query": "x"}]}}
    )
    result = validate_config(config)
    assert not any(issue.code == "missing_token_env" for issue in result.errors)


def test_token_env_check_skipped_when_search_disabled(tmp_path: Path) -> None:
    config = _config(tmp_path, github={"search": {"enabled": False, "queries": []}})
    result = validate_config(config)
    assert not any(issue.code == "missing_token_env" for issue in result.errors)


def test_missing_scanner_binary_reported(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        scanning={
            "enabled": True,
            "gitleaks": {"enabled": True, "binary": "definitely-not-a-real-binary-xyz"},
            "trufflehog": {"enabled": False},
            "custom": {"enabled": False},
        },
    )
    result = validate_config(config)
    assert any(
        issue.code == "missing_scanner_binary" and issue.path == "scanning.gitleaks.binary"
        for issue in result.errors
    )


def test_scanner_binary_check_skipped_when_scanning_disabled(tmp_path: Path) -> None:
    config = _config(tmp_path, scanning={"enabled": False})
    result = validate_config(config)
    assert not any(issue.code == "missing_scanner_binary" for issue in result.errors)


def test_git_binary_present_on_this_machine_no_error(tmp_path: Path) -> None:
    config = _config(tmp_path, acquisition={"enabled": True, "git_binary": "git"})
    result = validate_config(config)
    assert not any(issue.code == "missing_git_binary" for issue in result.errors)


def test_missing_git_binary_reported(tmp_path: Path) -> None:
    config = _config(
        tmp_path, acquisition={"enabled": True, "git_binary": "definitely-not-real-git-xyz"}
    )
    result = validate_config(config)
    assert any(issue.code == "missing_git_binary" for issue in result.errors)


def test_regex_timeout_smoke_test_passes_for_normal_rule(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        scanning={
            "enabled": True,
            "gitleaks": {"enabled": False},
            "trufflehog": {"enabled": False},
            "custom": {
                "enabled": True,
                "regex_timeout_ms": 200,
                "rules": [
                    {
                        "id": "openai-project-key",
                        "name": "OpenAI Project API Key",
                        "regex": r"\bsk-proj-[A-Za-z0-9_-]{20,}\b",
                        "secret_type": "api_key",
                    }
                ],
            },
        },
    )
    result = validate_config(config)
    assert not any(issue.code in ("regex_timeout", "regex_error") for issue in result.errors)


def test_disabled_custom_rule_is_not_smoke_tested(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        scanning={
            "enabled": True,
            "gitleaks": {"enabled": False},
            "trufflehog": {"enabled": False},
            "custom": {
                "enabled": True,
                "rules": [
                    {
                        "id": "disabled-rule",
                        "name": "Disabled",
                        "regex": r"\bsk-proj-[A-Za-z0-9_-]{20,}\b",
                        "secret_type": "api_key",
                        "enabled": False,
                    }
                ],
            },
        },
    )
    result = validate_config(config)
    assert result.valid


def test_storage_root_writable_creates_dir_and_reports_no_error(tmp_path: Path) -> None:
    target = tmp_path / "does" / "not" / "exist" / "yet"
    config = _config(tmp_path, storage={"root": target})
    result = validate_config(config)
    assert not any(issue.code == "storage_root_not_writable" for issue in result.errors)
    assert target.is_dir()


def test_valid_result_has_no_errors(tmp_path: Path) -> None:
    config = _config(tmp_path)
    result = validate_config(config)
    assert result.valid
    assert result.errors == []
