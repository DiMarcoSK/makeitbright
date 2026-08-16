"""Load a YAML config into a validated `AppConfig`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from makeitbright.config.models import AppConfig
from makeitbright.core.errors import ConfigError

_ENV_REF_PATTERN = re.compile(
    r"\$\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)\}|\$(?P<bare>[A-Za-z_][A-Za-z0-9_]*)"
)


def _expand_env_refs(value: Any) -> Any:
    """Recursively expand ``${VAR}`` / ``$VAR`` references in string leaves.

    An unset variable is left as the literal reference rather than becoming
    an empty string, so a typo'd env var surfaces as an obviously broken
    value (e.g. a literal ``${TYPO}`` in a path) instead of silently
    vanishing.
    """
    if isinstance(value, str):

        def _sub(match: re.Match[str]) -> str:
            name = match.group("braced") or match.group("bare")
            return os.environ.get(name, match.group(0))

        return _ENV_REF_PATTERN.sub(_sub, value)
    if isinstance(value, dict):
        return {k: _expand_env_refs(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env_refs(v) for v in value]
    return value


def load_config(path: Path) -> AppConfig:
    """Load, expand and validate a YAML config file.

    Raises `ConfigError` (CLI exit code 2) on a missing file, invalid YAML,
    or a schema/pure-data validation failure. Environment-dependent checks
    (scanner binaries, token env var presence, ...) are *not* performed here
    -- see `config.validation.validate_config`.
    """
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"config file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    if raw is None:
        raise ConfigError(f"config file is empty: {path}")
    if not isinstance(raw, dict):
        raise ConfigError(f"config file must contain a YAML mapping at the top level: {path}")

    expanded = _expand_env_refs(raw)
    try:
        config = AppConfig.model_validate(expanded)
    except ValidationError as exc:
        raise ConfigError(f"invalid configuration in {path}:\n{exc}") from exc

    return _normalize_paths(config, base_dir=path.resolve().parent)


_SQLITE_FILE_PREFIX = "sqlite:///"


def _normalize_sqlite_url(database_url: str, *, base_dir: Path) -> str:
    """Resolve a relative ``sqlite:///path`` URL against `base_dir`.

    Left untouched if it isn't a file-based sqlite URL, is already absolute,
    or points at ``:memory:``. Without this, `storage.database_url` would
    stay resolved relative to whatever the process's current working
    directory happens to be at connection time, instead of the config file's
    directory like every other path in this schema.
    """
    if not database_url.startswith(_SQLITE_FILE_PREFIX):
        return database_url
    path_part = database_url[len(_SQLITE_FILE_PREFIX) :]
    if not path_part or path_part == ":memory:" or Path(path_part).is_absolute():
        return database_url
    resolved = (base_dir / path_part).resolve()
    return f"{_SQLITE_FILE_PREFIX}{resolved.as_posix()}"


def _normalize_paths(config: AppConfig, *, base_dir: Path) -> AppConfig:
    """Resolve storage/reporting/logging paths relative to the config file's
    directory, so the same config behaves the same regardless of the
    caller's current working directory.
    """
    storage_updates: dict[str, Any] = {}
    if not config.storage.root.is_absolute():
        storage_updates["root"] = (base_dir / config.storage.root).resolve()
    normalized_db_url = _normalize_sqlite_url(config.storage.database_url, base_dir=base_dir)
    if normalized_db_url != config.storage.database_url:
        storage_updates["database_url"] = normalized_db_url

    updates: dict[str, Any] = {}
    if storage_updates:
        updates["storage"] = config.storage.model_copy(update=storage_updates)
    if not config.reporting.output_dir.is_absolute():
        updates["reporting"] = config.reporting.model_copy(
            update={"output_dir": (base_dir / config.reporting.output_dir).resolve()}
        )
    if not config.logging.file.is_absolute():
        updates["logging"] = config.logging.model_copy(
            update={"file": (base_dir / config.logging.file).resolve()}
        )
    return config.model_copy(update=updates) if updates else config


def config_hash(config: AppConfig) -> str:
    """Compute a stable content hash of `config`.

    Used to detect material config changes across `run --resume` invocations.
    """
    payload = config.model_dump(mode="json")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
