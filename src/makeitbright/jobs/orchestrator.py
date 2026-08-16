"""Full-pipeline orchestration for `makeitbright run`.

Every stage function this module calls (`github.search.run_search`, ...,
`evidence.generator.run_evidence`, `reporting`) is already independently
idempotent and internally resumable (M3-M8) -- the orchestrator's own job is
purely sequencing: record one `job_step` per stage against a single `run`
`job_run`, stop at the requested `--from-stage`/`--to-stage` range, and stop
early (gracefully) on a cancellation request or a stage failure, without
running any stage past the point of failure.

v0.1 resume model: `cli.commands.run` reattaches to the most recent
incomplete assessment for this config (`storage.repositories.
find_resumable_assessment`) and this module re-invokes every requested
stage with that stage's own `resume=True`. Because every stage's
persistence is upsert-based, re-running an
already-completed stage on the next `--resume` is a cheap no-op pass over
already-persisted rows, not a full redo -- there is no separate
"was this whole job_run's step already completed" short-circuit on top of
that, since it would only save that one cheap pass at the cost of a second
bookkeeping layer.
"""

from __future__ import annotations

import asyncio
import dataclasses
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.core.errors import DependencyMissingError, GitHubAPIError, MakeItBrightError
from makeitbright.correlation.engine import run_correlate
from makeitbright.evidence.generator import run_evidence
from makeitbright.git.acquisition import run_acquire
from makeitbright.github.collect import run_collect
from makeitbright.github.deduplicate import run_deduplicate
from makeitbright.github.search import run_search
from makeitbright.jobs.stages import stages_between
from makeitbright.jobs.state import PipelineOutcome, StageOutcome
from makeitbright.reporting.aggregate import aggregate_report
from makeitbright.reporting.render import write_json_report
from makeitbright.scanners.gitleaks import GitleaksNotInstalledError
from makeitbright.scanners.manager import run_scan
from makeitbright.storage import repositories as repo

logger = structlog.get_logger(__name__)


def _run_stage(
    stage: str,
    session: Session,
    config: AppConfig,
    *,
    assessment_id: str,
    token: str | None,
    pepper: bytes,
    mirrors_root: Path,
    tmp_root: Path,
    evidence_root: Path,
    reports_dir: Path,
    resume: bool,
) -> tuple[str, dict[str, Any]]:
    """Run one stage and return `(status, detail)`. Raises a
    `MakeItBrightError` (or lets one propagate) for anything that should
    stop the whole pipeline with a specific exit code -- the orchestrator
    loop is what catches and records it.
    """
    if stage == "search":
        if not config.github.search.enabled:
            return "completed", {"skipped": "github.search.enabled=false"}
        if not token:
            raise GitHubAPIError(
                f"environment variable {config.github.auth.token_env!r} "
                "(github.auth.token_env) is not set"
            )
        outcomes = asyncio.run(
            run_search(session, config, assessment_id=assessment_id, token=token, resume=resume)
        )
        any_failed = any(o.status == "failed" for o in outcomes)
        any_partial = any(o.status == "partial_complete" for o in outcomes)
        status = "failed" if any_failed else "partial_complete" if any_partial else "completed"
        return status, {"queries": [dataclasses.asdict(o) for o in outcomes]}

    if stage == "collect":
        if not token:
            raise GitHubAPIError(
                f"environment variable {config.github.auth.token_env!r} "
                "(github.auth.token_env) is not set"
            )
        collect_outcome = asyncio.run(
            run_collect(session, config, assessment_id=assessment_id, token=token, resume=resume)
        )
        status = (
            "partial_complete"
            if (collect_outcome.repositories_failed or collect_outcome.commits_failed)
            else "completed"
        )
        return status, dataclasses.asdict(collect_outcome)

    if stage == "deduplicate":
        dedup_outcome = run_deduplicate(session, config, assessment_id=assessment_id)
        return "completed", dataclasses.asdict(dedup_outcome)

    if stage == "acquire":
        if not config.acquisition.enabled:
            return "completed", {"skipped": "acquisition.enabled=false"}
        if shutil.which(config.acquisition.git_binary) is None:
            raise DependencyMissingError(
                f"git binary {config.acquisition.git_binary!r} (acquisition.git_binary) "
                "was not found on PATH"
            )
        acquire_outcome = asyncio.run(
            run_acquire(
                session,
                config,
                assessment_id=assessment_id,
                mirrors_root=mirrors_root,
                tmp_root=tmp_root,
                resume=resume,
            )
        )
        status = "partial_complete" if acquire_outcome.failed else "completed"
        return status, dataclasses.asdict(acquire_outcome)

    if stage == "scan":
        if not config.scanning.enabled:
            return "completed", {"skipped": "scanning.enabled=false"}
        gitleaks_missing = config.scanning.gitleaks.enabled and (
            shutil.which(config.scanning.gitleaks.binary) is None
        )
        if gitleaks_missing:
            raise DependencyMissingError(
                f"scanner binary {config.scanning.gitleaks.binary!r} "
                "(scanning.gitleaks.binary) was not found on PATH"
            )
        if config.acquisition.strategy == "content" and not token:
            raise GitHubAPIError(
                f"environment variable {config.github.auth.token_env!r} "
                "(github.auth.token_env) is not set -- required for "
                "acquisition.strategy='content'"
            )
        try:
            scan_outcome = asyncio.run(
                run_scan(
                    session,
                    config,
                    assessment_id=assessment_id,
                    pepper=pepper,
                    tmp_root=tmp_root,
                    resume=resume,
                    token=token,
                )
            )
        except GitleaksNotInstalledError as exc:
            raise DependencyMissingError(str(exc)) from exc
        status = "partial_complete" if scan_outcome.repositories_failed else "completed"
        return status, dataclasses.asdict(scan_outcome)

    if stage == "correlate":
        correlate_outcome = run_correlate(session, config, assessment_id=assessment_id)
        return "completed", dataclasses.asdict(correlate_outcome)

    if stage == "evidence":
        evidence_outcome = run_evidence(
            session, config, assessment_id=assessment_id, evidence_root=evidence_root
        )
        status = "partial_complete" if evidence_outcome.evidence_failed else "completed"
        return status, dataclasses.asdict(evidence_outcome)

    if stage == "report":
        assessment = repo.get_assessment(session, assessment_id)
        if assessment is None:
            raise MakeItBrightError(f"unknown assessment_id: {assessment_id!r}", exit_code=50)
        report_data = aggregate_report(session, config, assessment=assessment)
        output_path = write_json_report(report_data.to_dict(), reports_dir)
        return "completed", {"report_path": str(output_path)}

    raise MakeItBrightError(f"unknown pipeline stage {stage!r}", exit_code=2)


def run_pipeline(
    session: Session,
    config: AppConfig,
    *,
    assessment_id: str,
    job_run_id: str,
    from_stage: str,
    to_stage: str,
    resume: bool = True,
    token: str | None,
    pepper: bytes,
    mirrors_root: Path,
    tmp_root: Path,
    evidence_root: Path,
    reports_dir: Path,
    should_cancel: Callable[[], bool] = lambda: False,
) -> PipelineOutcome:
    """Run every stage from `from_stage` to `to_stage` inclusive, in order.

    Stops immediately (without starting the next stage) on the first stage
    failure or the first cancellation check that returns true -- never
    partially runs a stage past a cancellation request.
    """
    outcome = PipelineOutcome(assessment_id=assessment_id, job_run_id=job_run_id)
    stages = stages_between(from_stage, to_stage)

    for stage in stages:
        if should_cancel():
            repo.update_job_step_status(
                session, job_run_id=job_run_id, stage=stage, status="cancelled"
            )
            session.commit()
            outcome.stages.append(StageOutcome(stage=stage, status="cancelled"))
            logger.warning("run_pipeline_cancelled", stage=stage)
            break

        repo.update_job_step_status(
            session,
            job_run_id=job_run_id,
            stage=stage,
            status="running",
            mark_started=True,
            increment_attempt=True,
        )
        session.commit()
        logger.info("run_stage_started", stage=stage)

        try:
            status, detail = _run_stage(
                stage,
                session,
                config,
                assessment_id=assessment_id,
                token=token,
                pepper=pepper,
                mirrors_root=mirrors_root,
                tmp_root=tmp_root,
                evidence_root=evidence_root,
                reports_dir=reports_dir,
                resume=resume,
            )
        except Exception as exc:
            session.rollback()
            repo.update_job_step_status(
                session,
                job_run_id=job_run_id,
                stage=stage,
                status="failed",
                error_class=type(exc).__name__,
                error_message=str(exc),
                mark_completed=True,
            )
            session.commit()
            outcome.stages.append(
                StageOutcome(stage=stage, status="failed", detail={"error": str(exc)})
            )
            outcome.error = exc
            logger.error("run_stage_failed", stage=stage, error_class=type(exc).__name__)
            break

        repo.update_job_step_status(
            session, job_run_id=job_run_id, stage=stage, status=status, mark_completed=True
        )
        session.commit()
        outcome.stages.append(StageOutcome(stage=stage, status=status, detail=detail))
        logger.info("run_stage_completed", stage=stage, status=status)

    return outcome
