"""Unit tests for makeitbright.config.loader."""

from __future__ import annotations

from pathlib import Path

import pytest

from makeitbright.config.loader import config_hash, load_config
from makeitbright.config.models import AppConfig
from makeitbright.core.errors import ConfigError

_MINIMAL_YAML = """\
version: 1
project:
  name: test-assessment
github:
  search:
    queries:
      - id: q1
        query: '"sk-proj-"'
scope:
  organizations: ["acme"]
storage:
  root: ./data
"""


def _write(tmp_path: Path, content: str, name: str = "config.yaml") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def test_load_config_missing_file_raises_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml")


def test_load_config_empty_file_raises_config_error(tmp_path: Path) -> None:
    path = _write(tmp_path, "")
    with pytest.raises(ConfigError, match="empty"):
        load_config(path)


def test_load_config_invalid_yaml_raises_config_error(tmp_path: Path) -> None:
    path = _write(tmp_path, "project: [unclosed")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(path)


def test_load_config_non_mapping_top_level_raises_config_error(tmp_path: Path) -> None:
    path = _write(tmp_path, "- just\n- a\n- list\n")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(path)


def test_load_config_schema_error_raises_config_error(tmp_path: Path) -> None:
    path = _write(tmp_path, "version: 1\nproject:\n  name: x\n")  # missing scope indicators
    with pytest.raises(ConfigError):
        load_config(path)


def test_load_config_valid_minimal_yaml(tmp_path: Path) -> None:
    path = _write(tmp_path, _MINIMAL_YAML)
    config = load_config(path)
    assert isinstance(config, AppConfig)
    assert config.project.name == "test-assessment"


def test_load_config_normalizes_relative_storage_root(tmp_path: Path) -> None:
    subdir = tmp_path / "nested"
    subdir.mkdir()
    path = _write(subdir, _MINIMAL_YAML)
    config = load_config(path)
    assert config.storage.root.is_absolute()
    assert config.storage.root == (subdir / "data").resolve()


def test_load_config_normalizes_relative_database_url(tmp_path: Path) -> None:
    subdir = tmp_path / "nested"
    subdir.mkdir()
    path = _write(subdir, _MINIMAL_YAML)
    config = load_config(path)
    assert config.storage.database_url == (
        f"sqlite:///{(subdir / 'data' / 'makeitbright.sqlite3').resolve().as_posix()}"
    )


def test_load_config_leaves_absolute_database_url_untouched(tmp_path: Path) -> None:
    absolute_db = (tmp_path / "elsewhere.sqlite3").resolve().as_posix()
    yaml_content = _MINIMAL_YAML + f"  database_url: sqlite:///{absolute_db}\n"
    path = _write(tmp_path, yaml_content)
    config = load_config(path)
    assert config.storage.database_url == f"sqlite:///{absolute_db}"


def test_load_config_leaves_non_sqlite_database_url_untouched(tmp_path: Path) -> None:
    yaml_content = _MINIMAL_YAML + "  database_url: postgresql://localhost/mib\n"
    path = _write(tmp_path, yaml_content)
    config = load_config(path)
    assert config.storage.database_url == "postgresql://localhost/mib"


def test_load_config_expands_env_var_reference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIB_TEST_ORG", "expanded-org")
    yaml_content = _MINIMAL_YAML.replace(
        'organizations: ["acme"]', 'organizations: ["${MIB_TEST_ORG}"]'
    )
    path = _write(tmp_path, yaml_content)
    config = load_config(path)
    assert config.scope.organizations == ["expanded-org"]


def test_load_config_leaves_unset_env_var_reference_literal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MIB_DEFINITELY_UNSET", raising=False)
    yaml_content = _MINIMAL_YAML.replace(
        'organizations: ["acme"]', 'organizations: ["${MIB_DEFINITELY_UNSET}"]'
    )
    path = _write(tmp_path, yaml_content)
    config = load_config(path)
    assert config.scope.organizations == ["${MIB_DEFINITELY_UNSET}"]


def test_config_hash_is_deterministic(tmp_path: Path) -> None:
    path = _write(tmp_path, _MINIMAL_YAML)
    config_a = load_config(path)
    config_b = load_config(path)
    assert config_hash(config_a) == config_hash(config_b)


def test_config_hash_changes_when_config_changes(tmp_path: Path) -> None:
    path_a = _write(tmp_path, _MINIMAL_YAML, name="a.yaml")
    path_b = _write(
        tmp_path,
        _MINIMAL_YAML.replace("test-assessment", "different-assessment"),
        name="b.yaml",
    )
    assert config_hash(load_config(path_a)) != config_hash(load_config(path_b))


def test_config_hash_has_sha256_prefix(tmp_path: Path) -> None:
    path = _write(tmp_path, _MINIMAL_YAML)
    value = config_hash(load_config(path))
    assert value.startswith("sha256:")
    assert len(value.split(":", 1)[1]) == 64
