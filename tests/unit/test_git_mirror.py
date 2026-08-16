"""Unit tests for makeitbright.git.mirror.

Exercises real `git` subprocesses against local filesystem fixture repos --
no network involved, matching the milestone's "clone de um repo Git local
(fixture) funciona" requirement.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from makeitbright.git.mirror import (
    GitCommandError,
    clone_mirror,
    get_git_version,
    run_git_command,
    update_mirror,
)


def _init_source_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "--quiet", str(path)], check=True, capture_output=True)
    (path / "file.txt").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "."], check=True, capture_output=True)
    subprocess.run(
        [
            "git", "-C", str(path),
            "-c", "user.email=test@example.com", "-c", "user.name=Test",
            "commit", "--quiet", "-m", "init",
        ],
        check=True,
        capture_output=True,
    )
    return path


def _add_commit(path: Path, name: str) -> None:
    (path / name).write_text("more\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "."], check=True, capture_output=True)
    subprocess.run(
        [
            "git", "-C", str(path),
            "-c", "user.email=test@example.com", "-c", "user.name=Test",
            "commit", "--quiet", "-m", name,
        ],
        check=True,
        capture_output=True,
    )


async def test_run_git_command_returns_result_for_known_repo(tmp_path: Path) -> None:
    repo = _init_source_repo(tmp_path / "source")
    result = await run_git_command(["log", "--oneline"], cwd=repo, timeout_seconds=30)
    assert result.returncode == 0
    assert "init" in result.stdout


async def test_run_git_command_missing_binary_raises() -> None:
    with pytest.raises(GitCommandError, match="could not start"):
        await run_git_command(["--version"], timeout_seconds=10, git_binary="mib-nonexistent-git")


async def test_run_git_command_timeout_raises(tmp_path: Path) -> None:
    repo = _init_source_repo(tmp_path / "source")
    with pytest.raises(GitCommandError, match="timed out"):
        # `git log` completes instantly, but an absurdly small timeout still
        # forces the timeout path deterministically without needing a
        # subprocess that hangs on purpose.
        await run_git_command(["log"], cwd=repo, timeout_seconds=1e-9)


async def test_get_git_version_returns_version_string() -> None:
    version = await get_git_version()
    assert version is not None
    assert "git version" in version.lower()


async def test_get_git_version_missing_binary_returns_none() -> None:
    assert await get_git_version("mib-nonexistent-git") is None


async def test_clone_mirror_creates_bare_mirror(tmp_path: Path) -> None:
    source = _init_source_repo(tmp_path / "source")
    temp_path = tmp_path / "tmp" / "clone-1"
    final_path = tmp_path / "mirrors" / "acme" / "backend.git"

    result = await clone_mirror(
        clone_url=str(source), temp_path=temp_path, final_path=final_path,
        git_binary="git", timeout_seconds=60,
    )

    assert result.status == "acquired"
    assert result.mirror_path == str(final_path)
    assert final_path.exists()
    assert not temp_path.exists()  # moved, not copied

    verify = await run_git_command(
        ["rev-parse", "--is-bare-repository"], cwd=final_path, timeout_seconds=30
    )
    assert verify.stdout.strip() == "true"


async def test_clone_mirror_bad_source_leaves_no_temp_or_final(tmp_path: Path) -> None:
    temp_path = tmp_path / "tmp" / "clone-1"
    final_path = tmp_path / "mirrors" / "acme" / "missing.git"

    result = await clone_mirror(
        clone_url=str(tmp_path / "does-not-exist"),
        temp_path=temp_path, final_path=final_path,
        git_binary="git", timeout_seconds=30,
    )

    assert result.status == "acquisition_failed"
    assert not temp_path.exists()
    assert not final_path.exists()


async def test_update_mirror_fetches_new_commits(tmp_path: Path) -> None:
    source = _init_source_repo(tmp_path / "source")
    temp_path = tmp_path / "tmp" / "clone-1"
    final_path = tmp_path / "mirrors" / "acme" / "backend.git"
    await clone_mirror(
        clone_url=str(source), temp_path=temp_path, final_path=final_path,
        git_binary="git", timeout_seconds=60,
    )

    _add_commit(source, "second.txt")

    result = await update_mirror(mirror_path=final_path, git_binary="git", timeout_seconds=60)

    assert result.status == "acquired"
    log = await run_git_command(
        ["log", "--oneline", "--all"], cwd=final_path, timeout_seconds=30
    )
    assert "second.txt" in log.stdout


async def test_update_mirror_nonexistent_path_fails(tmp_path: Path) -> None:
    result = await update_mirror(
        mirror_path=tmp_path / "nope.git", git_binary="git", timeout_seconds=30
    )
    assert result.status == "acquisition_failed"
