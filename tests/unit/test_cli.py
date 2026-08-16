"""End-to-end CLI tests for `init` and `validate-config` via Typer's CliRunner.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from makeitbright.cli.app import app

runner = CliRunner()

# A config with every environment-dependent stage disabled, so `validate-config`
# never depends on this machine having git/gitleaks installed or GITHUB_TOKEN
# set -- keeps these tests hermetic (see test_config_validation.py for the
# environment-check behavior itself).
_HERMETIC_VALID_YAML = """\
version: 1
project:
  name: hermetic-test
github:
  search:
    enabled: false
    queries: []
scope:
  organizations: ["acme"]
acquisition:
  enabled: false
scanning:
  enabled: false
storage:
  root: {storage_root}
"""

_INVALID_YAML = """\
version: 1
project:
  name: bad-test
scope:
  mode: cautious
"""  # no scope indicator at all -> fails ScopeConfig validation


def test_init_creates_config_file_and_storage_root(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    storage_root = tmp_path / "data"

    result = runner.invoke(
        app,
        ["init", "--output", str(config_path), "--storage-root", str(storage_root)],
    )

    assert result.exit_code == 0, result.output
    assert config_path.exists()
    assert storage_root.is_dir()


def test_init_refuses_to_overwrite_without_force(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("not-touched", encoding="utf-8")

    result = runner.invoke(app, ["init", "--output", str(config_path)])

    assert result.exit_code == 2
    assert config_path.read_text(encoding="utf-8") == "not-touched"


def test_init_overwrites_with_force(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("not-touched", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "init",
            "--output",
            str(config_path),
            "--storage-root",
            str(tmp_path / "data"),
            "--force",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "not-touched" not in config_path.read_text(encoding="utf-8")


def test_init_output_is_accepted_by_validate_config(tmp_path: Path) -> None:
    """The template `init` writes must itself pass schema validation -- this
    is M1's "Feito quando" acceptance criterion.
    Environment checks (scanner binaries, GITHUB_TOKEN) are not asserted here
    since they depend on the machine `init` runs on.
    """
    config_path = tmp_path / "config.yaml"
    storage_root = tmp_path / "data"
    init_result = runner.invoke(
        app,
        ["init", "--output", str(config_path), "--storage-root", str(storage_root)],
    )
    assert init_result.exit_code == 0, init_result.output

    from makeitbright.config.loader import load_config

    load_config(config_path)  # raises ConfigError if the template is not schema-valid


def test_validate_config_hermetic_valid_config_exits_zero(tmp_path: Path) -> None:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        _HERMETIC_VALID_YAML.format(storage_root=storage_root.as_posix()), encoding="utf-8"
    )

    result = runner.invoke(app, ["validate-config", "--config", str(config_path)])

    assert result.exit_code == 0, result.output


def test_validate_config_json_output_is_valid_json(tmp_path: Path) -> None:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        _HERMETIC_VALID_YAML.format(storage_root=storage_root.as_posix()), encoding="utf-8"
    )

    result = runner.invoke(app, ["validate-config", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["valid"] is True
    assert payload["config_hash"].startswith("sha256:")
    assert payload["errors"] == []


def test_validate_config_invalid_schema_exits_2(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(_INVALID_YAML, encoding="utf-8")

    result = runner.invoke(app, ["validate-config", "--config", str(config_path)])

    assert result.exit_code == 2


def test_validate_config_missing_file_exits_2(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["validate-config", "--config", str(tmp_path / "does-not-exist.yaml")]
    )
    assert result.exit_code == 2


def test_validate_config_invalid_yaml_json_output(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(_INVALID_YAML, encoding="utf-8")

    result = runner.invoke(
        app, ["validate-config", "--config", str(config_path), "--json"]
    )

    # Schema errors are raised before JSON assembly (ConfigError), so exit
    # code must still be 2 even though --json was requested.
    assert result.exit_code == 2


def test_validate_config_environment_errors_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A schema-valid config that fails an environment check (missing
    scanner binary) must still exit 2, with diagnostics printed exactly once.
    """
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""\
version: 1
project:
  name: env-fail-test
github:
  search:
    enabled: true
    queries:
      - id: q1
        query: '"sk-proj-"'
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

    result = runner.invoke(app, ["validate-config", "--config", str(config_path)])

    assert result.exit_code == 2
    assert result.output.count("missing_token_env") == 1
