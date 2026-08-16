"""Git subprocess wrapper + mirror clone/update.

Every mirror is cloned into a temporary path first and atomically moved into
place only after the subprocess exits 0 -- integrity verification
(`git/acquisition.py`) runs on the moved final path and undoes the move on
failure. An existing *final* mirror path from a fully-successful prior run is
trusted as already-verified; a *temporary* path is never trusted and is
always removed rather than reused.
"""

from __future__ import annotations

import asyncio
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

import structlog

from makeitbright.git.safety import GIT_SAFETY_ARGS, sanitized_git_env

logger = structlog.get_logger(__name__)

# Long enough to be useful for a post-mortem, short enough to keep
# `repository_acquisitions.stdout_redacted`/`stderr_redacted` bounded.
_OUTPUT_TRUNCATE_CHARS = 4000


class GitCommandError(Exception):
    """A git subprocess could not be run at all, or timed out. A non-zero
    *exit code* is not this -- `_run_git`/`run_git_command` return a
    `GitCommandResult` for that; callers decide what a given command's exit
    code means. Carries raw (not redacted) stdout/stderr -- redaction
    happens once, at the storage boundary
    (`storage.repositories.upsert_repository_acquisition`), consistent with
    the rest of the codebase.
    """

    def __init__(self, message: str, *, stdout: str = "", stderr: str = "") -> None:
        super().__init__(message)
        self.stdout = stdout
        self.stderr = stderr


@dataclass(frozen=True)
class GitCommandResult:
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int


async def run_git_command(
    args: list[str], *, cwd: Path | None = None, timeout_seconds: float, git_binary: str = "git"
) -> GitCommandResult:
    """Run a git subprocess with argument-array-only invocation, a sanitized
    environment, and hooks disabled.
    """
    start = time.monotonic()
    full_args = [git_binary, *GIT_SAFETY_ARGS, *args]
    try:
        process = await asyncio.create_subprocess_exec(
            *full_args,
            cwd=str(cwd) if cwd else None,
            env=sanitized_git_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        # Covers both a missing git binary (`FileNotFoundError`) and a
        # missing/invalid `cwd` (`NotADirectoryError` on Windows,
        # `FileNotFoundError` on POSIX) -- either way, the subprocess never
        # started, which is the same "could not run this command" outcome.
        raise GitCommandError(f"could not start git {' '.join(args)}: {exc}") from exc

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            process.communicate(), timeout=timeout_seconds
        )
    except TimeoutError:
        process.kill()
        await process.wait()
        raise GitCommandError(f"git {' '.join(args)} timed out after {timeout_seconds}s") from None

    duration_ms = int((time.monotonic() - start) * 1000)
    stdout = stdout_bytes.decode("utf-8", errors="replace")[:_OUTPUT_TRUNCATE_CHARS]
    stderr = stderr_bytes.decode("utf-8", errors="replace")[:_OUTPUT_TRUNCATE_CHARS]
    return GitCommandResult(
        returncode=process.returncode or 0, stdout=stdout, stderr=stderr, duration_ms=duration_ms
    )


@dataclass(frozen=True)
class AcquisitionAttemptResult:
    """Outcome of one clone/update attempt (`status` is one of
    `acquired`/`acquisition_failed`).
    """

    status: str
    mirror_path: str | None
    duration_ms: int
    error_class: str | None
    error_message: str | None
    stdout: str
    stderr: str


async def get_git_version(git_binary: str = "git") -> str | None:
    try:
        result = await run_git_command(["--version"], timeout_seconds=10, git_binary=git_binary)
    except GitCommandError:
        return None
    return result.stdout.strip() or None


def _cleanup_temp(temp_path: Path) -> None:
    if temp_path.exists():
        shutil.rmtree(temp_path, ignore_errors=True)


async def clone_mirror(
    *, clone_url: str, temp_path: Path, final_path: Path, git_binary: str, timeout_seconds: float
) -> AcquisitionAttemptResult:
    """`git clone --mirror <clone_url> <temp_path>`, then atomically move to
    `final_path` on success. `temp_path` must not already exist --
    callers are responsible for removing any stale leftover from a prior
    killed attempt first (`git/acquisition.py: _acquire_repository` does
    this), since an existing temp path is never trusted here either.
    """
    temp_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = await run_git_command(
            ["clone", "--mirror", "--", clone_url, str(temp_path)],
            timeout_seconds=timeout_seconds,
            git_binary=git_binary,
        )
    except GitCommandError as exc:
        _cleanup_temp(temp_path)
        return AcquisitionAttemptResult(
            status="acquisition_failed",
            mirror_path=None,
            duration_ms=0,
            error_class=type(exc).__name__,
            error_message=str(exc),
            stdout=exc.stdout,
            stderr=exc.stderr,
        )

    if result.returncode != 0:
        _cleanup_temp(temp_path)
        return AcquisitionAttemptResult(
            status="acquisition_failed",
            mirror_path=None,
            duration_ms=result.duration_ms,
            error_class="GitCloneFailed",
            error_message=f"git clone exited {result.returncode}",
            stdout=result.stdout,
            stderr=result.stderr,
        )

    final_path.parent.mkdir(parents=True, exist_ok=True)
    if final_path.exists():
        # Never trust a pre-existing final path when we're about to replace
        # it with a fresh clone -- "Existing incomplete final
        # paths are never trusted; verify before reuse" (the caller already
        # decided a fresh clone, rather than `update_mirror`, was needed).
        shutil.rmtree(final_path)
    shutil.move(str(temp_path), str(final_path))

    return AcquisitionAttemptResult(
        status="acquired",
        mirror_path=str(final_path),
        duration_ms=result.duration_ms,
        error_class=None,
        error_message=None,
        stdout=result.stdout,
        stderr=result.stderr,
    )


async def update_mirror(
    *, mirror_path: Path, git_binary: str, timeout_seconds: float, prune: bool = True
) -> AcquisitionAttemptResult:
    """`git remote update [--prune]` against an existing mirror.
    """
    args = ["remote", "update"]
    if prune:
        args.append("--prune")
    try:
        result = await run_git_command(
            args, cwd=mirror_path, timeout_seconds=timeout_seconds, git_binary=git_binary
        )
    except GitCommandError as exc:
        return AcquisitionAttemptResult(
            status="acquisition_failed",
            mirror_path=str(mirror_path),
            duration_ms=0,
            error_class=type(exc).__name__,
            error_message=str(exc),
            stdout=exc.stdout,
            stderr=exc.stderr,
        )

    if result.returncode != 0:
        return AcquisitionAttemptResult(
            status="acquisition_failed",
            mirror_path=str(mirror_path),
            duration_ms=result.duration_ms,
            error_class="GitUpdateFailed",
            error_message=f"git remote update exited {result.returncode}",
            stdout=result.stdout,
            stderr=result.stderr,
        )

    return AcquisitionAttemptResult(
        status="acquired",
        mirror_path=str(mirror_path),
        duration_ms=result.duration_ms,
        error_class=None,
        error_message=None,
        stdout=result.stdout,
        stderr=result.stderr,
    )
