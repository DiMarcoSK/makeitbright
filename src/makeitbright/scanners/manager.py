"""`ScannerManager`: orchestrates configured scanner adapters against
acquired repository mirrors, then normalizes and dedups whatever they find.

v0.1 wires in Gitleaks only (`scanning.gitleaks`) -- TruffleHog and the
custom regex scanner are out of v0.1 scope entirely. The manager
abstraction still exists and is used for this one scanner today so adding
the next one later doesn't require restructuring this module or anything
downstream of it -- scanners are replaceable adapters.

Never aborts the whole stage for one repository's failure: a scan or parse
failure is recorded on that repository's `scanner_runs` row and counted in
`ScanOutcome.repositories_failed`, and the loop moves on -- same isolation
principle as `github.search.run_search`/`git.acquisition.run_acquire`.

`config.acquisition.strategy == "content"` takes a completely different path here:
instead of scanning an already-acquired mirror on disk, it fetches each
already-collected commit's changed-file patches from the GitHub API on
demand, scans each one via `GitleaksAdapter.scan_stdin` (never writing the
fetched plaintext to disk), and discards the fetched content immediately
after parsing -- same "never persist plaintext" principle as the mirror
path's temp report file, applied one step earlier.

`config.validation.enabled` runs opt-in
secret-liveness validation inline, in both scan strategies, in the same
narrow window the Gitleaks report file is briefly kept before cleanup --
see `ValidationManager` and `GitleaksAdapter.extract_secrets` for why this
can't be a separate, later-runnable stage (the plaintext is gone by then).
Barred entirely from `scope.mode: discovery` at config-validation time
(`config.models.AppConfig._validation_barred_in_discovery_mode`).
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

import structlog
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.core.errors import GitHubAPIError
from makeitbright.findings.dedup import persist_raw_finding
from makeitbright.github.client import GitHubClient
from makeitbright.github.rate_limit import RateLimiter
from makeitbright.scanners.base import ScannerFinding, ScanOptions
from makeitbright.scanners.gitleaks import (
    GitleaksAdapter,
    GitleaksNotInstalledError,
    GitleaksParseError,
    apply_finding_context,
    scan_config_hash,
)
from makeitbright.storage import repositories as repo
from makeitbright.storage.models import Repository
from makeitbright.validation.manager import ValidationManager

logger = structlog.get_logger(__name__)


@dataclass
class ScanOutcome:
    repositories_seen: int = 0
    repositories_scanned: int = 0
    repositories_skipped: int = 0
    repositories_failed: int = 0
    raw_findings_count: int = 0
    findings_created: int = 0
    findings_updated: int = 0


async def run_scan(
    session: Session,
    config: AppConfig,
    *,
    assessment_id: str,
    pepper: bytes,
    tmp_root: Path,
    resume: bool = True,
    repository_full_name: str | None = None,
    scanner_filter: str | None = None,
    token: str | None = None,
) -> ScanOutcome:
    """`token` is only required for `config.acquisition.strategy ==
    "content"` -- the mirror strategy
    needs no GitHub API access at scan time. Requiring it unconditionally
    at the CLI/command layer (not here) mirrors how `search`/`collect`
    already validate token presence before calling their stage runner.
    """
    outcome = ScanOutcome()
    if not config.scanning.enabled or not config.scanning.gitleaks.enabled:
        return outcome
    if scanner_filter is not None and scanner_filter != "gitleaks":
        return outcome
    if shutil.which(config.scanning.gitleaks.binary) is None:
        raise GitleaksNotInstalledError(
            f"scanner binary {config.scanning.gitleaks.binary!r} "
            "(scanning.gitleaks.binary) was not found on PATH"
        )

    adapter = GitleaksAdapter(config.scanning.gitleaks, pepper=pepper)
    config_hash = scan_config_hash(config.scanning.gitleaks)

    if repository_full_name is not None:
        row = repo.find_repository(
            session, assessment_id=assessment_id, full_name=repository_full_name
        )
        repositories = [row] if row is not None else []
    else:
        repositories = repo.repositories_ready_for_scan(session, assessment_id=assessment_id)

    validation_manager = ValidationManager(config.validation) if config.validation.enabled else None
    try:
        if config.acquisition.strategy == "content":
            assert token is not None, "token is required for acquisition.strategy='content'"
            async with GitHubClient(
                token=token,
                endpoint=config.github.auth.endpoint,
                user_agent=config.github.auth.user_agent,
                timeout_seconds=config.github.timeouts.metadata_seconds,
                rate_limiter=RateLimiter(
                    max(1, config.github.rate_limits.core_requests_per_hour // 60),
                    jitter=config.github.rate_limits.jitter,
                ),
                max_retries=config.github.rate_limits.max_retries,
                base_backoff_seconds=config.github.rate_limits.base_backoff_seconds,
                max_backoff_seconds=config.github.rate_limits.max_backoff_seconds,
            ) as client:
                for repository in repositories:
                    await _scan_repository_content_loop(
                        session,
                        adapter,
                        config,
                        client=client,
                        repository=repository,
                        assessment_id=assessment_id,
                        pepper=pepper,
                        tmp_root=tmp_root,
                        resume=resume,
                        scan_config_hash=config_hash,
                        outcome=outcome,
                        validation_manager=validation_manager,
                    )
            return outcome

        for repository in repositories:
            outcome.repositories_seen += 1

            if repository.mirror_path is None:
                logger.warning("scan_skip_no_mirror", full_name=repository.full_name)
                outcome.repositories_skipped += 1
                continue

            if resume:
                existing_run = repo.find_completed_scanner_run(
                    session,
                    repository_id=repository.id,
                    scanner_name=adapter.name,
                    scan_config_hash=config_hash,
                )
                if existing_run is not None:
                    logger.info("scan_skip_already_scanned", full_name=repository.full_name)
                    outcome.repositories_skipped += 1
                    continue

            result = await _scan_one_repository(
                session,
                adapter,
                config,
                repository=repository,
                assessment_id=assessment_id,
                pepper=pepper,
                tmp_root=tmp_root,
                scan_config_hash=config_hash,
                validation_manager=validation_manager,
            )

            if result is None:
                outcome.repositories_failed += 1
                continue

            raw_count, created, updated = result
            outcome.repositories_scanned += 1
            outcome.raw_findings_count += raw_count
            outcome.findings_created += created
            outcome.findings_updated += updated

        return outcome
    finally:
        if validation_manager is not None:
            await validation_manager.aclose()


async def _scan_one_repository(
    session: Session,
    adapter: GitleaksAdapter,
    config: AppConfig,
    *,
    repository: Repository,
    assessment_id: str,
    pepper: bytes,
    tmp_root: Path,
    scan_config_hash: str,
    validation_manager: ValidationManager | None = None,
) -> tuple[int, int, int] | None:
    """Returns `(raw_findings_count, findings_created, findings_updated)`,
    or `None` if the scan or parse failed.
    """
    assert repository.mirror_path is not None
    mirror_path = Path(repository.mirror_path)
    tmp_root.mkdir(parents=True, exist_ok=True)
    # `repository.id` is our own generated ULID -- safe to use directly in a
    # filename (contrast `git.safety.mirror_path`, which sanitizes
    # GitHub-controlled owner/repo names).
    output_path = tmp_root / f"gitleaks-{repository.id}.json"

    options = ScanOptions(
        output_path=output_path,
        timeout_seconds=config.scanning.gitleaks.timeout_seconds,
        scan_all_refs=config.scanning.gitleaks.scan_all_refs,
    )

    scan_result = await adapter.scan(mirror_path, options)
    version = await adapter.version()
    scanner_version = version.version or "unknown"

    if scan_result.status != "completed":
        logger.error(
            "scan_repository_failed",
            full_name=repository.full_name,
            error=scan_result.error_message,
        )
        repo.upsert_scanner_run(
            session,
            repository_id=repository.id,
            scanner_name=adapter.name,
            scanner_version=scanner_version,
            scan_config_hash=scan_config_hash,
            status="failed",
            duration_ms=scan_result.duration_ms,
            error_message=scan_result.error_message,
            stdout=scan_result.stdout,
            stderr=scan_result.stderr,
        )
        session.commit()
        _cleanup(output_path)
        return None

    try:
        raw_findings = adapter.parse(output_path)
    except GitleaksParseError as exc:
        logger.error("scan_parse_failed", full_name=repository.full_name, error=str(exc))
        repo.upsert_scanner_run(
            session,
            repository_id=repository.id,
            scanner_name=adapter.name,
            scanner_version=scanner_version,
            scan_config_hash=scan_config_hash,
            status="parse_failed",
            duration_ms=scan_result.duration_ms,
            error_message=str(exc),
        )
        session.commit()
        _cleanup(output_path)
        return None

    # Extracted (only when validation is enabled) from the same report file
    # before it's deleted below -- see `GitleaksAdapter.extract_secrets`
    # docstring for the narrow, named exception this is to "never returns
    # plaintext". Discarded once this function's persistence loop finishes.
    secrets_by_fingerprint: dict[str, str] = (
        adapter.extract_secrets(output_path) if validation_manager is not None else {}
    )

    # The report file only ever holds plaintext transiently -- once parsed
    # (fingerprinted + redacted into `ScannerFinding`s), it must not
    # outlive this function.
    _cleanup(output_path)

    scanner_run = repo.upsert_scanner_run(
        session,
        repository_id=repository.id,
        scanner_name=adapter.name,
        scanner_version=scanner_version,
        scan_config_hash=scan_config_hash,
        status="completed",
        duration_ms=scan_result.duration_ms,
        finding_count=len(raw_findings),
        stdout=scan_result.stdout,
        stderr=scan_result.stderr,
    )
    session.commit()

    created = 0
    updated = 0
    for raw in raw_findings:
        repo.upsert_raw_finding(
            session,
            scanner_run_id=scanner_run.id,
            repository_id=repository.id,
            scanner_name=raw.scanner_name,
            scanner_rule_id=raw.scanner_rule_id,
            scanner_fingerprint=raw.scanner_fingerprint,
            raw_json=raw.raw_json_redacted,
        )
        validation_status = await _validate_one(
            validation_manager,
            secret_value=secrets_by_fingerprint.get(raw.scanner_fingerprint),
            rule_id=raw.scanner_rule_id,
            repository_full_name=repository.full_name,
        )
        is_new = persist_raw_finding(
            session,
            raw,
            repository=repository,
            assessment_id=assessment_id,
            pepper=pepper,
            validation_status=validation_status,
        )
        if is_new:
            created += 1
        else:
            updated += 1
    session.commit()
    del secrets_by_fingerprint

    logger.info(
        "scan_repository_completed",
        full_name=repository.full_name,
        raw_findings=len(raw_findings),
        findings_created=created,
        findings_updated=updated,
    )
    return len(raw_findings), created, updated


async def _scan_repository_content_loop(
    session: Session,
    adapter: GitleaksAdapter,
    config: AppConfig,
    *,
    client: GitHubClient,
    repository: Repository,
    assessment_id: str,
    pepper: bytes,
    tmp_root: Path,
    resume: bool,
    scan_config_hash: str,
    outcome: ScanOutcome,
    validation_manager: ValidationManager | None = None,
) -> None:
    """Resume-skip check + `ScanOutcome` bookkeeping for one repository's
    content-mode scan -- the content
    equivalent of the resume-check block in `run_scan`'s mirror-mode loop.
    """
    outcome.repositories_seen += 1

    if resume:
        existing_run = repo.find_completed_scanner_run(
            session,
            repository_id=repository.id,
            scanner_name=adapter.name,
            scan_config_hash=scan_config_hash,
        )
        if existing_run is not None:
            logger.info("scan_skip_already_scanned", full_name=repository.full_name)
            outcome.repositories_skipped += 1
            return

    raw_count, created, updated = await _scan_repository_content(
        session,
        adapter,
        config,
        client=client,
        repository=repository,
        assessment_id=assessment_id,
        pepper=pepper,
        tmp_root=tmp_root,
        scan_config_hash=scan_config_hash,
        validation_manager=validation_manager,
    )
    outcome.repositories_scanned += 1
    outcome.raw_findings_count += raw_count
    outcome.findings_created += created
    outcome.findings_updated += updated


async def _scan_repository_content(
    session: Session,
    adapter: GitleaksAdapter,
    config: AppConfig,
    *,
    client: GitHubClient,
    repository: Repository,
    assessment_id: str,
    pepper: bytes,
    tmp_root: Path,
    scan_config_hash: str,
    validation_manager: ValidationManager | None = None,
) -> tuple[int, int, int]:
    """Fetch and scan up to `acquisition.content_max_commits_per_repository`
    already-collected commits for `repository`, one Gitleaks `stdin` call
    per changed file -- scanning each
    file separately, rather than concatenating a commit's files into one
    call, keeps `file_path`/line numbers correctly attributed per file
    (Gitleaks reports line numbers relative to whatever text it was given).

    Note: because the scanned text is a *diff* (unified patch format, `+`/
    `-`/context lines and `@@` hunk headers), a content-mode finding's
    `line_start` is a position within that diff, not the real file's line
    number the way a mirror-mode (`git`) scan reports it -- an accepted
    precision trade-off for this mode, consistent with the aggregate-only reporting `stats`
    produces for it (exact line numbers are never surfaced there anyway).

    A failure fetching or scanning one commit/file is logged and skipped,
    never aborts the repository's scan -- same per-item isolation principle
    used throughout this module and `git.acquisition`/`github.search`.
    """
    owner, _sep, name = repository.full_name.partition("/")
    shas = repo.distinct_commit_shas(
        session, assessment_id=assessment_id, repository_full_name=repository.full_name
    )[: config.acquisition.content_max_commits_per_repository]

    version = await adapter.version()
    scanner_version = version.version or "unknown"
    tmp_root.mkdir(parents=True, exist_ok=True)

    enriched_findings: list[ScannerFinding] = []
    # Keyed by the *final* (post-`apply_finding_context`) scanner_fingerprint
    # -- that function unconditionally rewrites it, so this dict is built
    # alongside `enriched_findings` rather than looked up from it later.
    validation_status_by_fingerprint: dict[str, str] = {}
    file_index = 0

    for sha in shas:
        try:
            commit_data = await client.get_commit(owner, name, sha)
        except GitHubAPIError as exc:
            logger.warning(
                "scan_content_commit_fetch_failed",
                full_name=repository.full_name,
                sha=sha,
                error=str(exc),
            )
            continue
        if commit_data is None:
            continue  # 404 -- commit no longer reachable, not a failure

        commit_author = (commit_data.get("commit") or {}).get("author") or {}
        author_name = commit_author.get("name")
        author_email = commit_author.get("email")
        commit_timestamp = commit_author.get("date")

        for file_entry in commit_data.get("files") or []:
            patch = file_entry.get("patch")
            file_path = file_entry.get("filename")
            if not patch or not file_path:
                # GitHub omits `patch` for binary files and very large diffs
                # -- nothing to scan for those.
                continue

            file_index += 1
            output_path = tmp_root / f"gitleaks-{repository.id}-{sha[:12]}-{file_index}.json"
            options = ScanOptions(
                output_path=output_path,
                timeout_seconds=config.scanning.gitleaks.timeout_seconds,
            )
            scan_result = await adapter.scan_stdin(patch, options)
            if scan_result.status != "completed":
                logger.warning(
                    "scan_content_file_failed",
                    full_name=repository.full_name,
                    sha=sha,
                    file_path=file_path,
                    error=scan_result.error_message,
                )
                _cleanup(output_path)
                continue

            try:
                findings = adapter.parse(output_path)
            except GitleaksParseError as exc:
                logger.warning(
                    "scan_content_file_parse_failed",
                    full_name=repository.full_name,
                    sha=sha,
                    file_path=file_path,
                    error=str(exc),
                )
                _cleanup(output_path)
                continue

            # Extracted (only when validation is enabled) from this file's
            # report, keyed by the *pre*-`apply_finding_context` fingerprint
            # `parse()` just used -- before the file's report is deleted
            # below. Discarded once this file's findings are processed.
            secrets_by_fingerprint: dict[str, str] = (
                adapter.extract_secrets(output_path) if validation_manager is not None else {}
            )
            _cleanup(output_path)

            for finding in findings:
                validation_status = await _validate_one(
                    validation_manager,
                    secret_value=secrets_by_fingerprint.get(finding.scanner_fingerprint),
                    rule_id=finding.scanner_rule_id,
                    repository_full_name=repository.full_name,
                )
                enriched = apply_finding_context(
                    finding,
                    file_path=file_path,
                    commit_sha=sha,
                    author_name=author_name,
                    author_email=author_email,
                    commit_timestamp=commit_timestamp,
                )
                enriched_findings.append(enriched)
                validation_status_by_fingerprint[enriched.scanner_fingerprint] = validation_status
            del secrets_by_fingerprint

    scanner_run = repo.upsert_scanner_run(
        session,
        repository_id=repository.id,
        scanner_name=adapter.name,
        scanner_version=scanner_version,
        scan_config_hash=scan_config_hash,
        status="completed",
        finding_count=len(enriched_findings),
    )
    session.commit()

    created = 0
    updated = 0
    for raw in enriched_findings:
        repo.upsert_raw_finding(
            session,
            scanner_run_id=scanner_run.id,
            repository_id=repository.id,
            scanner_name=raw.scanner_name,
            scanner_rule_id=raw.scanner_rule_id,
            scanner_fingerprint=raw.scanner_fingerprint,
            raw_json=raw.raw_json_redacted,
        )
        is_new = persist_raw_finding(
            session,
            raw,
            repository=repository,
            assessment_id=assessment_id,
            pepper=pepper,
            validation_status=validation_status_by_fingerprint.get(
                raw.scanner_fingerprint, "not_attempted"
            ),
        )
        if is_new:
            created += 1
        else:
            updated += 1
    session.commit()

    logger.info(
        "scan_repository_completed",
        full_name=repository.full_name,
        raw_findings=len(enriched_findings),
        findings_created=created,
        findings_updated=updated,
        mode="content",
    )
    return len(enriched_findings), created, updated


async def _validate_one(
    validation_manager: ValidationManager | None,
    *,
    secret_value: str | None,
    rule_id: str,
    repository_full_name: str,
) -> str:
    """`ValidationManager.validate` when there's both a manager and a secret
    to hand it, else `"not_attempted"` -- shared by the mirror- and
    content-mode persistence loops so both apply the exact same "no
    validator, no secret found for this fingerprint" fallback.
    """
    if validation_manager is None or secret_value is None:
        return "not_attempted"
    result = await validation_manager.validate(
        rule_id=rule_id, secret_value=secret_value, repository_full_name=repository_full_name
    )
    return result.status


def _cleanup(output_path: Path) -> None:
    output_path.unlink(missing_ok=True)
