"""Path safety: containment checks and restrictive directory/file creation.

Used anywhere a path is derived from untrusted input (repository names, scan
output filenames, config values) before that path is read or written.
"""

from __future__ import annotations

import os
from pathlib import Path

from makeitbright.core.errors import ScopeSecurityViolationError


def ensure_within(base: Path, target: Path) -> Path:
    """Resolve `target` (relative to `base` if not absolute) and ensure the
    result stays inside `base`. Raises `ScopeSecurityViolationError` (exit 20)
    on any traversal attempt, e.g. via ``..`` segments or symlinks.
    """
    base_resolved = base.resolve()
    candidate_resolved = (base / target).resolve()
    try:
        candidate_resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise ScopeSecurityViolationError(
            f"path {target!s} escapes required root {base!s}"
        ) from exc
    return candidate_resolved


def safe_mkdir(path: Path, *, mode: int = 0o700) -> Path:
    """Create `path` (and parents) with best-effort restrictive permissions.

    On POSIX this enforces mode 0700. On Windows, POSIX permission bits are
    largely meaningless to the filesystem, so this is best effort only --
    callers running on Windows should not assume isolation from other
    local accounts.
    """
    path.mkdir(parents=True, exist_ok=True, mode=mode)
    if os.name == "posix":
        try:
            path.chmod(mode)
        except OSError:
            pass
    return path


def safe_touch_restricted(path: Path, *, mode: int = 0o600) -> Path:
    """Create (or truncate) a file with best-effort restrictive permissions,
    for sensitive single-purpose files such as an assessment's HMAC pepper.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    os.close(fd)
    if os.name == "posix":
        try:
            path.chmod(mode)
        except OSError:
            pass
    return path
