"""Unit tests for makeitbright.security.paths."""

from __future__ import annotations

from pathlib import Path

import pytest

from makeitbright.core.errors import ScopeSecurityViolationError
from makeitbright.security.paths import ensure_within, safe_mkdir, safe_touch_restricted


def test_ensure_within_allows_relative_child_path(tmp_path: Path) -> None:
    result = ensure_within(tmp_path, Path("subdir/file.txt"))
    assert result == (tmp_path / "subdir" / "file.txt").resolve()


def test_ensure_within_rejects_parent_traversal(tmp_path: Path) -> None:
    with pytest.raises(ScopeSecurityViolationError):
        ensure_within(tmp_path, Path("../../etc/passwd"))


def test_ensure_within_rejects_absolute_path_outside_base(tmp_path: Path) -> None:
    outside = tmp_path.parent / "definitely-outside"
    with pytest.raises(ScopeSecurityViolationError):
        ensure_within(tmp_path, outside)


def test_ensure_within_allows_absolute_path_inside_base(tmp_path: Path) -> None:
    inside = tmp_path / "nested" / "file.txt"
    result = ensure_within(tmp_path, inside)
    assert result == inside.resolve()


def test_safe_mkdir_creates_nested_directories(tmp_path: Path) -> None:
    target = tmp_path / "a" / "b" / "c"
    result = safe_mkdir(target)
    assert result.is_dir()


def test_safe_mkdir_is_idempotent(tmp_path: Path) -> None:
    target = tmp_path / "a"
    safe_mkdir(target)
    safe_mkdir(target)  # must not raise
    assert target.is_dir()


def test_safe_touch_restricted_creates_and_truncates(tmp_path: Path) -> None:
    target = tmp_path / "secret_file"
    target_dir_created = tmp_path / "nested" / "secret_file"

    safe_touch_restricted(target)
    assert target.exists()
    assert target.read_bytes() == b""

    safe_touch_restricted(target_dir_created)
    assert target_dir_created.exists()
