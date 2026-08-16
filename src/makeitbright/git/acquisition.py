"""Integrity verification + repository acquisition stage orchestration.

`run_acquire` never raises for a single repository's failure -- each
repository's exceptions/non-zero exits are caught, recorded on its own
`repository_acquisitions` row, and reflected in `repositories.acquisition_status`,
so one bad repository doesn't abort the others. This mirrors how
`github.search.run_search` isolates one query's failure from the rest.
"""

from __future__ import annotations

import asyncio
import shutil
from dataclasses import dataclass
from pathlib import Path

import structlog
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.git.mirror import (
    AcquisitionAttemptResult,
    clone_mirror,
    get_git_version,
    run_git_command,
    update_mirror,
)
from makeitbright.git.safety import mirror_path as safe_mirror_path
from makeitbright.git.safety import temp_clone_path
from makeitbright.storage import repositories as repo
from makeitbright.storage.models import Repository

logger = structlog.get_logger(__name__)


@dataclass
class AcquireOutcome:
    repositories_seen: int = 0
    acquired: int = 0
    updated: int = 0
    failed: int = 0
    too_large: int = 0
    skipped: int = 0


async def verify_mirror(
    mirror_path: Path, *, git_binary: str, deep: bool = False
) -> tuple[bool, str]:
    """`git rev-parse --is-bare-repository`, `git fsck`, `git show-ref`.
    Returns `(ok, detail)` rather than raising for a failed check -- only
    an environment problem (missing git binary, timeout) raises, as
    `GitCommandError` from `run_git_command`.
    """
    is_bare = await run_git_command(
        ["rev-parse", "--is-bare-repository"],
        cwd=mirror_path,
        timeout_seconds=30,
        git_binary=git_binary,
    )
    if is_bare.returncode != 0 or is_bare.stdout.strip() != "true":
        return False, "not a bare repository"

    fsck_args = ["fsck", "--full"] if deep else ["fsck", "--connectivity-only"]
    fsck = await run_git_command(
        fsck_args, cwd=mirror_path, timeout_seconds=300, git_binary=git_binary
    )
    if fsck.returncode != 0:
        return False, f"git fsck failed: {fsck.stderr[:300]}"

    show_ref = await run_git_command(
        ["show-ref"], cwd=mirror_path, timeout_seconds=30, git_binary=git_binary
    )
    # `show-ref` exits 1 with empty output for a valid *empty* repository
    # (0 refs) -- that's not corruption, so only treat other exit codes as
    # a failure.
    if show_ref.returncode not in (0, 1):
        return False, f"git show-ref failed: {show_ref.stderr[:300]}"

    return True, "ok"


async def run_acquire(
    session: Session,
    config: AppConfig,
    *,
    assessment_id: str,
    mirrors_root: Path,
    tmp_root: Path,
    resume: bool = True,
    repository_full_name: str | None = None,
    max_repositories: int | None = None,
) -> AcquireOutcome:
    outcome = AcquireOutcome()
    if not config.acquisition.enabled:
        logger.warning("acquire_disabled", enabled=False)
        return outcome

    if config.acquisition.strategy == "content":
        # Discovery/threat-intel mode :
        # nothing is pre-acquired -- `scan` fetches and scans only the
        # specific commits a search query already matched, via the GitHub
        # API, lazily. There is nothing for `acquire` to do here beyond
        # marking repositories ready for that lazy fetch.
        return await _acquire_content_mode(
            session,
            assessment_id=assessment_id,
            resume=resume,
            repository_full_name=repository_full_name,
            max_repositories=max_repositories,
        )

    if not config.acquisition.mirror:
        # `acquisition.mirror=false` has no other acquisition mode for
        # `strategy="mirror"` -- treated the same as `enabled=false`.
        logger.warning("acquire_disabled", enabled=config.acquisition.enabled, mirror=False)
        return outcome

    git_binary = config.acquisition.git_binary
    git_version = await get_git_version(git_binary)

    if repository_full_name is not None:
        row = repo.find_repository(
            session, assessment_id=assessment_id, full_name=repository_full_name
        )
        repositories = [row] if row is not None else []
    else:
        repositories = repo.repositories_queued_for_acquisition(
            session, assessment_id=assessment_id
        )

    max_size_kb = config.scope.max_repository_size_mb * 1024
    processed = 0

    for repository in repositories:
        if max_repositories is not None and processed >= max_repositories:
            break
        outcome.repositories_seen += 1
        processed += 1

        already_acquired = resume and repository.acquisition_status == "acquired"
        if already_acquired and not config.acquisition.update_existing:
            outcome.skipped += 1
            logger.info("acquire_skip_already_acquired", full_name=repository.full_name)
            continue

        if repository.size_kb is not None and repository.size_kb > max_size_kb:
            repo.update_repository_acquisition(
                session, repository.id, acquisition_status="too_large"
            )
            session.commit()
            outcome.too_large += 1
            logger.warning(
                "acquire_too_large", full_name=repository.full_name, size_kb=repository.size_kb
            )
            continue

        repo.update_repository_acquisition(session, repository.id, acquisition_status="acquiring")
        session.commit()

        status, action = await _acquire_repository(
            session,
            repository,
            config=config,
            git_binary=git_binary,
            git_version=git_version,
            mirrors_root=mirrors_root,
            tmp_root=tmp_root,
        )

        if status == "acquired":
            if action == "updated":
                outcome.updated += 1
            else:
                outcome.acquired += 1
        else:
            outcome.failed += 1

        logger.info(
            "acquire_repository_completed",
            full_name=repository.full_name,
            status=status,
            action=action,
        )

    return outcome


async def _acquire_content_mode(
    session: Session,
    *,
    assessment_id: str,
    resume: bool,
    repository_full_name: str | None,
    max_repositories: int | None,
) -> AcquireOutcome:
    """`acquisition.strategy="content"` acquisition: no clone, no network or
    disk work at all -- just mark each queued repository `acquired` with no
    `mirror_path`, so `scan` (`scanners.manager.run_scan`, content branch)
    picks it up via the same `repositories_ready_for_scan` query the mirror
    strategy uses.
    """
    outcome = AcquireOutcome()
    if repository_full_name is not None:
        row = repo.find_repository(
            session, assessment_id=assessment_id, full_name=repository_full_name
        )
        repositories = [row] if row is not None else []
    else:
        repositories = repo.repositories_queued_for_acquisition(
            session, assessment_id=assessment_id
        )

    processed = 0
    for repository in repositories:
        if max_repositories is not None and processed >= max_repositories:
            break
        outcome.repositories_seen += 1
        processed += 1

        if resume and repository.acquisition_status == "acquired":
            outcome.skipped += 1
            continue

        repo.update_repository_acquisition(
            session, repository.id, acquisition_status="acquired", mirror_path=None
        )
        session.commit()
        outcome.acquired += 1
        logger.info(
            "acquire_repository_completed", full_name=repository.full_name, status="acquired"
        )

    return outcome


async def _acquire_repository(
    session: Session,
    repository: Repository,
    *,
    config: AppConfig,
    git_binary: str,
    git_version: str | None,
    mirrors_root: Path,
    tmp_root: Path,
) -> tuple[str, str]:
    """Clone (or update) `repository`, verify it, retry on failure per
    `acquisition.retries`.
    Every attempt gets its own `repository_acquisitions` row; only the
    final attempt's outcome updates
    `repositories.acquisition_status`/`mirror_path`.

    Returns `(final_status, action)` where `action` is `"acquired"` (fresh
    clone) or `"updated"` (existing mirror refreshed).
    """
    final_path = safe_mirror_path(mirrors_root, repository.full_name)
    action = (
        "updated"
        if (final_path.exists() and repository.mirror_path == str(final_path))
        else "acquired"
    )

    retries = config.acquisition.retries
    attempt_index = 0
    result: AcquisitionAttemptResult

    while True:
        attempt_index += 1
        attempt_number = repo.next_acquisition_attempt(session, repository.id)

        if action == "updated":
            result = await update_mirror(
                mirror_path=final_path,
                git_binary=git_binary,
                timeout_seconds=config.acquisition.fetch_timeout_seconds,
                prune=config.acquisition.prune,
            )
        else:
            temp_path = temp_clone_path(tmp_root, repository.id, attempt_number)
            if temp_path.exists():
                shutil.rmtree(temp_path, ignore_errors=True)
            clone_url = repository.clone_url or f"https://github.com/{repository.full_name}.git"
            result = await clone_mirror(
                clone_url=clone_url,
                temp_path=temp_path,
                final_path=final_path,
                git_binary=git_binary,
                timeout_seconds=config.acquisition.clone_timeout_seconds,
            )

        if result.status == "acquired":
            deep_check = config.acquisition.integrity_check == "full"
            ok, detail = await verify_mirror(final_path, git_binary=git_binary, deep=deep_check)
            if not ok:
                shutil.rmtree(final_path, ignore_errors=True)
                result = AcquisitionAttemptResult(
                    status="acquisition_failed",
                    mirror_path=None,
                    duration_ms=result.duration_ms,
                    error_class="IntegrityCheckFailed",
                    error_message=detail,
                    stdout=result.stdout,
                    stderr=result.stderr,
                )

        repo.upsert_repository_acquisition(
            session,
            repository_id=repository.id,
            attempt=attempt_number,
            status=result.status,
            mirror_path=result.mirror_path,
            git_version=git_version,
            duration_ms=result.duration_ms,
            error_class=result.error_class,
            error_message=result.error_message,
            stdout=result.stdout,
            stderr=result.stderr,
        )
        session.commit()

        if result.status == "acquired" or attempt_index > retries:
            break

        backoff_seconds = min(2**attempt_index, 30)
        logger.warning(
            "acquire_retry",
            full_name=repository.full_name,
            attempt=attempt_index,
            backoff_seconds=backoff_seconds,
            error=result.error_message,
        )
        await asyncio.sleep(backoff_seconds)

    repo.update_repository_acquisition(
        session, repository.id, acquisition_status=result.status, mirror_path=result.mirror_path
    )
    session.commit()
    return result.status, action
