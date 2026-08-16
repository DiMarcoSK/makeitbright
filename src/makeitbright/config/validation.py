"""Environment-dependent config checks that require I/O.

Pure-data rules (regex compiles, thresholds ordered, retain_unredacted
forbidden, ...) already ran as Pydantic validators inside `config.models`
by the time an `AppConfig` exists at all -- see that module's docstring for
the split rationale. This module only covers what Pydantic cannot check on
its own: does the token env var actually have a value, is the scanner binary
on PATH, does a custom regex survive a real timeout smoke test, is the
storage root actually writable.

Unlike `load_config`, this never raises -- it collects every problem into a
`ValidationResult` so `makeitbright validate-config` can report all of them
in a single pass instead of failing fast on the first one.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from typing import Literal

from makeitbright.config.models import AppConfig

try:
    import regex as _regex
except ImportError:  # pragma: no cover - `regex` is a required dependency; defensive only
    _regex = None

IssueLevel = Literal["error", "warning"]

# Long enough to give a pathological regex a real chance to blow up, short
# enough to keep `validate-config` fast for the common case.
_SMOKE_TEST_STRING = "a" * 200 + "!"


@dataclass(frozen=True)
class ValidationIssue:
    level: IssueLevel
    code: str
    message: str
    path: str


@dataclass
class ValidationResult:
    errors: list[ValidationIssue] = field(default_factory=list)
    warnings: list[ValidationIssue] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not self.errors


def validate_config(config: AppConfig) -> ValidationResult:
    """Run every environment-dependent check against an already schema-valid
    `AppConfig` and return the aggregated result.
    """
    result = ValidationResult()
    _check_token_env(config, result)
    _check_binaries(config, result)
    _check_custom_regex_timeouts(config, result)
    _check_storage_writable(config, result)
    return result


def _check_token_env(config: AppConfig, result: ValidationResult) -> None:
    if not config.github.search.enabled:
        return
    var = config.github.auth.token_env
    if not os.environ.get(var):
        result.errors.append(
            ValidationIssue(
                level="error",
                code="missing_token_env",
                message=(
                    f"github.search.enabled=true but environment variable {var!r} "
                    "(github.auth.token_env) is not set"
                ),
                path="github.auth.token_env",
            )
        )


def _check_binaries(config: AppConfig, result: ValidationResult) -> None:
    if config.acquisition.enabled and shutil.which(config.acquisition.git_binary) is None:
        result.errors.append(
            ValidationIssue(
                level="error",
                code="missing_git_binary",
                message=f"git binary {config.acquisition.git_binary!r} was not found on PATH",
                path="acquisition.git_binary",
            )
        )
    if not config.scanning.enabled:
        return
    if config.scanning.gitleaks.enabled and shutil.which(config.scanning.gitleaks.binary) is None:
        result.errors.append(
            ValidationIssue(
                level="error",
                code="missing_scanner_binary",
                message=f"scanner binary {config.scanning.gitleaks.binary!r} was not found on PATH",
                path="scanning.gitleaks.binary",
            )
        )
    if (
        config.scanning.trufflehog.enabled
        and shutil.which(config.scanning.trufflehog.binary) is None
    ):
        result.errors.append(
            ValidationIssue(
                level="error",
                code="missing_scanner_binary",
                message=(
                    f"scanner binary {config.scanning.trufflehog.binary!r} was not found on PATH"
                ),
                path="scanning.trufflehog.binary",
            )
        )


def _check_custom_regex_timeouts(config: AppConfig, result: ValidationResult) -> None:
    if not (config.scanning.enabled and config.scanning.custom.enabled):
        return
    if _regex is None:  # pragma: no cover - defensive, `regex` is a required dependency
        result.warnings.append(
            ValidationIssue(
                level="warning",
                code="regex_module_unavailable",
                message=(
                    "the third-party 'regex' package is unavailable; "
                    "skipping timeout smoke test"
                ),
                path="scanning.custom",
            )
        )
        return

    timeout_seconds = config.scanning.custom.regex_timeout_ms / 1000
    for rule in config.scanning.custom.rules:
        if not rule.enabled:
            continue
        rule_path = f"scanning.custom.rules[{rule.id}].regex"
        try:
            pattern = _regex.compile(rule.regex)
            pattern.search(_SMOKE_TEST_STRING, timeout=timeout_seconds)
        except TimeoutError:
            result.errors.append(
                ValidationIssue(
                    level="error",
                    code="regex_timeout",
                    message=(
                        f"custom rule {rule.id!r} did not complete within "
                        f"{config.scanning.custom.regex_timeout_ms}ms against a smoke-test "
                        "string; the pattern may be vulnerable to catastrophic backtracking"
                    ),
                    path=rule_path,
                )
            )
        except Exception as exc:  # defensive: unexpected engine error on an already-compiled regex
            result.errors.append(
                ValidationIssue(
                    level="error",
                    code="regex_error",
                    message=f"custom rule {rule.id!r} regex failed its timeout smoke test: {exc}",
                    path=rule_path,
                )
            )


def _check_storage_writable(config: AppConfig, result: ValidationResult) -> None:
    """Verify `storage.root` is writable by creating it (side effect, shared
    with what `acquire`/`scan` would need anyway) and probing with a throwaway
    file.
    """
    root = config.storage.root
    try:
        root.mkdir(parents=True, exist_ok=True)
        probe = root / ".mib_write_probe"
        probe.touch()
        probe.unlink()
    except OSError as exc:
        result.errors.append(
            ValidationIssue(
                level="error",
                code="storage_root_not_writable",
                message=f"storage.root {root} is not writable: {exc}",
                path="storage.root",
            )
        )
