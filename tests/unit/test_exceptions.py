"""Unit tests for makeitbright.security.exceptions."""

from __future__ import annotations

from makeitbright.security.exceptions import format_exception_safe


def test_format_exception_safe_includes_exception_type_and_message() -> None:
    try:
        raise ValueError("something went wrong")
    except ValueError as exc:
        formatted = format_exception_safe(exc)
    assert "ValueError" in formatted
    assert "something went wrong" in formatted


def test_format_exception_safe_redacts_embedded_secret() -> None:
    try:
        raise RuntimeError("failed to auth with token ghp_abcdefghijklmnopqrstuvwxyzABCDEF12")
    except RuntimeError as exc:
        formatted = format_exception_safe(exc)
    assert "ghp_" not in formatted
    assert "********" in formatted


def test_format_exception_safe_traceback_is_opt_in() -> None:
    try:
        raise ValueError("boom")
    except ValueError as exc:
        without_tb = format_exception_safe(exc)
        with_tb = format_exception_safe(exc, include_traceback=True)
    assert "Traceback" not in without_tb
    assert len(with_tb) > len(without_tb)
