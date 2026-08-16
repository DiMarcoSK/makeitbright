"""Unit tests for makeitbright.core.errors and the CLI exit-code mapping."""

from __future__ import annotations

import pytest
import typer

from makeitbright.cli.app import handle_errors
from makeitbright.core.errors import (
    ConfigError,
    DependencyMissingError,
    GitHubAPIError,
    MakeItBrightError,
    PartialCompletionError,
    ScannerError,
    ScopeSecurityViolationError,
    StorageError,
)


@pytest.mark.parametrize(
    ("exc_class", "expected_code"),
    [
        (ConfigError, 2),
        (PartialCompletionError, 10),
        (ScopeSecurityViolationError, 20),
        (DependencyMissingError, 30),
        (GitHubAPIError, 40),
        (StorageError, 50),
        (ScannerError, 60),
    ],
)
def test_error_classes_carry_documented_exit_codes(
    exc_class: type[MakeItBrightError], expected_code: int
) -> None:
    assert exc_class("boom").exit_code == expected_code


def test_exit_code_can_be_overridden_per_instance() -> None:
    assert ConfigError("boom", exit_code=99).exit_code == 99


def test_handle_errors_maps_makeitbright_error_to_its_exit_code() -> None:
    @handle_errors
    def failing() -> None:
        raise StorageError("disk full")

    with pytest.raises(typer.Exit) as excinfo:
        failing()
    assert excinfo.value.exit_code == 50


def test_handle_errors_maps_unexpected_exception_to_70() -> None:
    @handle_errors
    def failing() -> None:
        raise RuntimeError("unexpected")

    with pytest.raises(typer.Exit) as excinfo:
        failing()
    assert excinfo.value.exit_code == 70


def test_handle_errors_passes_through_explicit_typer_exit() -> None:
    @handle_errors
    def failing() -> None:
        raise typer.Exit(code=13)

    with pytest.raises(typer.Exit) as excinfo:
        failing()
    assert excinfo.value.exit_code == 13


def test_handle_errors_returns_value_on_success() -> None:
    @handle_errors
    def succeeding() -> str:
        return "ok"

    assert succeeding() == "ok"
