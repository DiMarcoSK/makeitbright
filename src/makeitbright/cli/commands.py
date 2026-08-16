"""CLI command implementations for `init` and `validate-config`. Registered
onto the Typer app in `cli.app`.

Plain functions with no dependency on `cli.app` itself, so `cli.app` can
import this module without creating a circular import: `app.py` imports
`commands`, wraps each function in `handle_errors`, and attaches it with
`app.command(...)`.
"""

from __future__ import annotations

import asyncio
import dataclasses
import os
import shutil
import signal
from pathlib import Path
from typing import Any

import typer
import yaml
from sqlalchemy.orm import Session

from makeitbright.alerting.webhook import send_webhook
from makeitbright.cli.output import (
    acquire_outcome_table,
    collect_outcome_table,
    console,
    correlate_outcome_table,
    deduplicate_outcome_table,
    error_console,
    evidence_outcome_table,
    notify_outcome_table,
    print_error,
    print_json,
    print_success,
    print_warning,
    run_outcome_table,
    scan_outcome_table,
    search_outcomes_table,
    stats_table,
    status_table,
    triage_finding_table,
    triage_list_table,
    validation_table,
)
from makeitbright.config.loader import config_hash, load_config
from makeitbright.config.models import AppConfig
from makeitbright.config.validation import validate_config
from makeitbright.core.errors import (
    ConfigError,
    DependencyMissingError,
    GitHubAPIError,
    MakeItBrightError,
    PartialCompletionError,
)
from makeitbright.core.time import utc_now_iso
from makeitbright.core.types import TriageStatus
from makeitbright.correlation.engine import run_correlate
from makeitbright.evidence.generator import run_evidence
from makeitbright.git.acquisition import run_acquire
from makeitbright.github.collect import run_collect
from makeitbright.github.deduplicate import run_deduplicate
from makeitbright.github.search import run_search
from makeitbright.jobs.orchestrator import run_pipeline
from makeitbright.jobs.stages import stages_between
from makeitbright.reporting.aggregate import (
    aggregate_report,
    aggregate_stats,
    finding_public_fields,
)
from makeitbright.reporting.render import (
    write_html_report,
    write_json_report,
    write_markdown_report,
)
from makeitbright.scanners.gitleaks import GitleaksNotInstalledError
from makeitbright.scanners.manager import run_scan
from makeitbright.security.fingerprint import load_or_create_pepper
from makeitbright.security.paths import safe_mkdir
from makeitbright.storage import layout
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import apply_migrations, create_session_factory, create_sqlite_engine
from makeitbright.storage.models import Assessment
from makeitbright.storage.repositories import (
    create_assessment,
    create_job_run,
    find_latest_assessment,
    find_resumable_assessment,
    mark_assessment_completed,
    mark_assessment_started,
    update_job_run_status,
)


def _require_assessment(session: Session, config_path: Path) -> Assessment:
    """Look up the assessment for `config_path`.

    Uses `find_latest_assessment` (not `find_resumable_assessment`) so this
    still finds an assessment a prior `run` already marked `completed` --
    `status`/`report`/`correlate`/... are meant to keep working against a
    finished assessment, not just an in-progress one. Raises `ConfigError`
    (exit 2) with an actionable message rather than proceeding against
    nothing.
    """
    assessment = find_latest_assessment(session, config_path=str(config_path))
    if assessment is None:
        raise ConfigError(
            f"no assessment found for config {config_path} -- run 'makeitbright search' first"
        )
    return assessment


# Mirrors the full reference example config exactly, with `{project_name}`
# and `{storage_root}` as the only two `init`-time substitutions. Kept as a
# literal template (rather than dumping `AppConfig().model_dump()`) so the
# generated file keeps the section grouping and comments a human would write
# by hand.
_EXAMPLE_CONFIG_TEMPLATE = """\
version: 1

project:
  name: {project_name}
  description: Authorized public GitHub secret exposure assessment
  operator: appsec-team
  tags: ["quarterly", "public-github"]

github:
  auth:
    token_env: GITHUB_TOKEN
    endpoint: https://api.github.com
    user_agent: makeitbright/0.1
  search:
    enabled: true
    default_types: ["commits"]
    queries:
      - id: openai-project-keys
        type: commits
        query: '"sk-proj-"'
        enabled: true
        partition:
          strategy: auto
      - id: github-pats
        type: commits
        query: '"github_pat_"'
        enabled: true
    import_files: []
    per_page: 100
    max_results_per_query: 1000
    fail_on_incomplete: false
    partitioning:
      enabled: true
      strategies: ["organization", "repository", "date", "term"]
      date_window_days: 30
  rate_limits:
    search_requests_per_minute: 25
    code_search_requests_per_minute: 8
    core_requests_per_hour: 4500
    max_retries: 5
    base_backoff_seconds: 2
    max_backoff_seconds: 300
    jitter: true
  timeouts:
    request_seconds: 30
    metadata_seconds: 30

scope:
  mode: cautious
  organizations: ["example-org"]
  domains: ["example.com"]
  emails: []
  usernames: []
  company_names: []
  project_names: []
  package_names: []
  repository_allowlist: []
  repository_denylist: []
  owner_denylist: []
  include_forks: false
  include_archived: true
  report_out_of_scope: true
  max_repositories: 5000
  max_repository_size_mb: 2048
  max_total_mirror_size_gb: 500
  max_scan_duration_per_repo_seconds: 3600
  max_total_scan_duration_seconds: 86400

acquisition:
  enabled: true
  mirror: true
  update_existing: true
  clone_timeout_seconds: 1800
  fetch_timeout_seconds: 1800
  retries: 3
  git_binary: git
  fetch_lfs: false
  recurse_submodules: false
  integrity_check: connectivity
  prune: true
  strategy: mirror
  content_max_commits_per_repository: 5

scanning:
  enabled: true
  scanner_order: ["gitleaks", "trufflehog", "custom"]
  max_file_size_mb: 10
  max_scanner_output_mb: 512
  gitleaks:
    enabled: true
    binary: gitleaks
    config_path: null
    scan_all_refs: true
    redact_percent: 100
    timeout_seconds: 3600
    extra_args: []
  trufflehog:
    enabled: false
    binary: trufflehog
    scan_bare: true
    verification: false
    timeout_seconds: 3600
    include_detectors: []
    exclude_detectors: []
    extra_args: []
  custom:
    enabled: true
    regex_timeout_ms: 100
    rules:
      - id: openai-project-key
        name: OpenAI Project API Key
        description: Detects OpenAI project-scoped API keys
        regex: '\\bsk-proj-[A-Za-z0-9_-]{{20,}}\\b'
        secret_type: api_key
        provider: openai
        severity: critical
        confidence: 0.95
        enabled: true
        validator: null
        redaction:
          strategy: prefix_suffix
          prefix: 8
          suffix: 4

validation:
  enabled: false
  default_timeout_seconds: 10
  max_retries: 1
  # Opt-in per provider. Not allowed when
  # scope.mode=discovery -- never validate a third party's found credential.
  providers:
    aws:
      enabled: false
    github:
      enabled: false
    stripe:
      enabled: false

correlation:
  enabled: true
  thresholds:
    out_of_scope_max: 24
    potentially_related_min: 25
    confirmed_related_min: 50
    in_scope_min: 75
  weights:
    repository_allowlist: 50
    organization_match: 35
    repository_name_project_match: 20
    exact_email_match: 30
    domain_match: 20
    username_match: 20
    secret_format_valid: 10
    active_validation: 25

deduplication:
  secret_fingerprint: hmac_sha256
  canonical_strategy: secret_rule_repository
  cross_scanner_merge: true
  cross_fork_merge: conservative

storage:
  root: {storage_root}
  database_url: sqlite:///./data/makeitbright.sqlite3
  raw_retention: true
  sqlite:
    wal: true
    busy_timeout_ms: 5000

reporting:
  output_dir: ./reports
  formats: ["json", "csv", "html", "markdown"]
  pdf:
    enabled: false
    engine: weasyprint
  include_queries: true
  redact_queries: false
  include_out_of_scope_summary: true
  include_evidence_appendix: true

logging:
  level: INFO
  format: console
  file: ./data/logs/makeitbright.log
  redact: true
  quiet: false
  verbose: false

concurrency:
  github_requests: 4
  repository_acquisition: 2
  scanners: 2
  scanner_parse_workers: 2

retention:
  raw_git_mirrors_days: 30
  search_results_days: 365
  normalized_findings_days: 365
  evidence_days: 365
  reports_days: 365
  logs_days: 90
  tmp_days: 7

security:
  restrict_file_permissions: true
  retain_unredacted_scanner_output: false
  allow_secret_plaintext_export: false
  max_redacted_context_chars: 240
  crash_safe_exceptions: true

alerting:
  enabled: false
  # Must be https://; rejected if it resolves to a loopback/private/
  # link-local/reserved address.
  webhook_url: null
  min_severity: medium
  timeout_seconds: 10
  max_retries: 2
"""


def init(
    output: Path = typer.Option(
        Path("config.yaml"), "--output", help="Path to write the starter config file."
    ),
    storage_root: Path = typer.Option(
        Path("./data"), "--storage-root", help="Root directory for assessment data."
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing config file."),
) -> None:
    """Create a starter config file and the storage root directory."""
    if output.exists() and not force:
        raise ConfigError(f"{output} already exists; pass --force to overwrite")

    project_name = output.stem
    content = _EXAMPLE_CONFIG_TEMPLATE.format(
        project_name=project_name,
        storage_root=storage_root.as_posix(),
    )

    # Fail loudly here rather than write a config that `validate-config` would
    # immediately reject -- this template is meant to always be valid.
    try:
        AppConfig.model_validate(yaml.safe_load(content))
    except Exception as exc:  # pragma: no cover - guards against template/schema drift
        raise ConfigError(f"internal error: generated starter config is invalid: {exc}") from exc

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(content, encoding="utf-8")
    safe_mkdir(storage_root)

    print_success(f"wrote {output}")
    print_success(f"created storage root {storage_root}")
    console.print(
        f"Next: set the GITHUB_TOKEN environment variable and run "
        f"'makeitbright validate-config --config {output}'."
    )


def validate_config_cmd(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Validate a config file: schema, environment references, scanners and paths."""
    app_config = load_config(config)  # raises ConfigError (exit 2) on schema issues
    result = validate_config(app_config)

    if json_output:
        print_json(
            {
                "valid": result.valid,
                "config_hash": config_hash(app_config),
                "errors": [issue.__dict__ for issue in result.errors],
                "warnings": [issue.__dict__ for issue in result.warnings],
            }
        )
    else:
        if result.errors or result.warnings:
            console.print(validation_table(result.errors, result.warnings))
        if result.valid:
            print_success(f"{config} is valid (config_hash={config_hash(app_config)})")
        else:
            error_console.print(
                f"[bold red]{config} is invalid[/bold red] ({len(result.errors)} error(s))"
            )

    if not result.valid:
        # Diagnostics were already printed above; exit without printing again.
        raise typer.Exit(code=2)


def search(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    query_id: str | None = typer.Option(
        None, "--query-id", help="Run only the query with this id from github.search.queries."
    ),
    resume: bool = typer.Option(
        True,
        "--resume/--no-resume",
        help=(
            "Reattach to the most recent incomplete assessment for this config "
            "instead of starting a new one."
        ),
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Run GitHub commit search and persist raw results."""
    app_config = load_config(config)
    if not app_config.github.search.enabled:
        raise ConfigError("github.search.enabled=false in the config -- nothing to search")

    token_env = app_config.github.auth.token_env
    token = os.environ.get(token_env)
    if not token:
        raise GitHubAPIError(
            f"environment variable {token_env!r} (github.auth.token_env) is not set"
        )

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = (
                find_resumable_assessment(session, config_path=str(config)) if resume else None
            )
            if assessment is None:
                assessment = create_assessment(
                    session,
                    name=app_config.project.name,
                    config_path=str(config),
                    config_hash=config_hash(app_config),
                    operator_label=app_config.project.operator or None,
                )
                mark_assessment_started(session, assessment.id)
                session.commit()

            job_run = create_job_run(
                session,
                assessment_id=assessment.id,
                command="search",
                config_hash=config_hash(app_config),
            )
            update_job_run_status(session, job_run.id, status="running", mark_started=True)
            session.commit()

            try:
                outcomes = asyncio.run(
                    run_search(
                        session,
                        app_config,
                        assessment_id=assessment.id,
                        token=token,
                        resume=resume,
                        query_id_filter=query_id,
                    )
                )
            except Exception as exc:
                update_job_run_status(
                    session,
                    job_run.id,
                    status="failed",
                    error_message=str(exc),
                    mark_completed=True,
                )
                session.commit()
                raise

            if query_id is not None and not outcomes:
                raise ConfigError(
                    f"no enabled query with id {query_id!r} found in github.search.queries"
                )

            any_failed = any(o.status == "failed" for o in outcomes)
            any_partial = any(o.status == "partial_complete" for o in outcomes)
            final_status = (
                "failed" if any_failed else "partial_complete" if any_partial else "completed"
            )
            update_job_run_status(session, job_run.id, status=final_status, mark_completed=True)
            session.commit()
    finally:
        engine.dispose()

    if json_output:
        print_json(
            {
                "assessment_id": assessment.id,
                "job_run_id": job_run.id,
                "status": final_status,
                "queries": [
                    {
                        "query_id": o.query_config_id,
                        "status": o.status,
                        "result_count": o.result_count,
                        "total_count": o.total_count,
                        "incomplete_results": o.incomplete_results,
                    }
                    for o in outcomes
                ],
            }
        )
    else:
        console.print(search_outcomes_table(outcomes))
        print_success(f"assessment {assessment.id}: {final_status}")

    if any_failed:
        failed_count = sum(1 for o in outcomes if o.status == "failed")
        raise GitHubAPIError(f"{failed_count} of {len(outcomes)} quer(y/ies) failed")
    if any_partial:
        partial_count = sum(1 for o in outcomes if o.status == "partial_complete")
        raise PartialCompletionError(
            f"{partial_count} of {len(outcomes)} quer(y/ies) incomplete "
            "(GitHub result-window or ranking limits)"
        )


def collect(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    resume: bool = typer.Option(
        True,
        "--resume/--no-resume",
        help="Skip repositories/commits already collected by a previous run.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Fetch repository and commit metadata for search results."""
    app_config = load_config(config)

    token_env = app_config.github.auth.token_env
    token = os.environ.get(token_env)
    if not token:
        raise GitHubAPIError(
            f"environment variable {token_env!r} (github.auth.token_env) is not set"
        )

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)

            job_run = create_job_run(
                session,
                assessment_id=assessment.id,
                command="collect",
                config_hash=config_hash(app_config),
            )
            update_job_run_status(session, job_run.id, status="running", mark_started=True)
            session.commit()

            try:
                outcome = asyncio.run(
                    run_collect(
                        session, app_config, assessment_id=assessment.id, token=token, resume=resume
                    )
                )
            except Exception as exc:
                update_job_run_status(
                    session,
                    job_run.id,
                    status="failed",
                    error_message=str(exc),
                    mark_completed=True,
                )
                session.commit()
                raise

            any_failed = outcome.repositories_failed > 0 or outcome.commits_failed > 0
            final_status = "partial_complete" if any_failed else "completed"
            update_job_run_status(session, job_run.id, status=final_status, mark_completed=True)
            session.commit()
    finally:
        engine.dispose()

    if json_output:
        print_json(
            {
                "assessment_id": assessment.id,
                "job_run_id": job_run.id,
                "status": final_status,
                **dataclasses.asdict(outcome),
            }
        )
    else:
        console.print(collect_outcome_table(outcome))
        print_success(f"assessment {assessment.id}: {final_status}")

    if any_failed:
        raise PartialCompletionError(
            f"{outcome.repositories_failed} repositor(y/ies) and {outcome.commits_failed} "
            "commit(s) failed to collect"
        )


def deduplicate(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Build the repository acquisition work queue via a scope allow/deny
    prefilter."""
    app_config = load_config(config)

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)

            job_run = create_job_run(
                session,
                assessment_id=assessment.id,
                command="deduplicate",
                config_hash=config_hash(app_config),
            )
            update_job_run_status(session, job_run.id, status="running", mark_started=True)
            session.commit()

            try:
                outcome = run_deduplicate(session, app_config, assessment_id=assessment.id)
            except Exception as exc:
                update_job_run_status(
                    session,
                    job_run.id,
                    status="failed",
                    error_message=str(exc),
                    mark_completed=True,
                )
                session.commit()
                raise

            update_job_run_status(session, job_run.id, status="completed", mark_completed=True)
            session.commit()
    finally:
        engine.dispose()

    if json_output:
        print_json(
            {
                "assessment_id": assessment.id,
                "job_run_id": job_run.id,
                "status": "completed",
                **dataclasses.asdict(outcome),
            }
        )
    else:
        console.print(deduplicate_outcome_table(outcome))
        print_success(
            f"assessment {assessment.id}: {outcome.queued} repositor(y/ies) queued for acquisition"
        )


def acquire(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    repository: str | None = typer.Option(
        None, "--repository", help="Only acquire this OWNER/REPO, regardless of queue status."
    ),
    resume: bool = typer.Option(
        True,
        "--resume/--no-resume",
        help="Skip repositories already acquired (unless acquisition.update_existing).",
    ),
    max_repositories: int | None = typer.Option(
        None, "--max-repositories", help="Stop after acquiring this many repositories."
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Clone/update Git mirrors for queued repositories."""
    app_config = load_config(config)
    if not app_config.acquisition.enabled:
        raise ConfigError("acquisition.enabled=false in the config -- nothing to acquire")
    if shutil.which(app_config.acquisition.git_binary) is None:
        raise DependencyMissingError(
            f"git binary {app_config.acquisition.git_binary!r} (acquisition.git_binary) "
            "was not found on PATH"
        )

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)

            job_run = create_job_run(
                session,
                assessment_id=assessment.id,
                command="acquire",
                config_hash=config_hash(app_config),
            )
            update_job_run_status(session, job_run.id, status="running", mark_started=True)
            session.commit()

            mirrors_dir = layout.mirrors_root(app_config.storage.root, assessment.id)
            tmp_dir = layout.tmp_root(app_config.storage.root, assessment.id)

            try:
                outcome = asyncio.run(
                    run_acquire(
                        session,
                        app_config,
                        assessment_id=assessment.id,
                        mirrors_root=mirrors_dir,
                        tmp_root=tmp_dir,
                        resume=resume,
                        repository_full_name=repository,
                        max_repositories=max_repositories,
                    )
                )
            except Exception as exc:
                update_job_run_status(
                    session,
                    job_run.id,
                    status="failed",
                    error_message=str(exc),
                    mark_completed=True,
                )
                session.commit()
                raise

            if repository is not None and outcome.repositories_seen == 0:
                raise ConfigError(
                    f"no repository {repository!r} found for this assessment "
                    "-- run 'makeitbright collect'/'deduplicate' first"
                )

            final_status = "partial_complete" if outcome.failed else "completed"
            update_job_run_status(session, job_run.id, status=final_status, mark_completed=True)
            session.commit()
    finally:
        engine.dispose()

    if json_output:
        print_json(
            {
                "assessment_id": assessment.id,
                "job_run_id": job_run.id,
                "status": final_status,
                **dataclasses.asdict(outcome),
            }
        )
    else:
        console.print(acquire_outcome_table(outcome))
        print_success(f"assessment {assessment.id}: {final_status}")

    if outcome.failed:
        raise PartialCompletionError(f"{outcome.failed} repositor(y/ies) failed to acquire")


def scan(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    scanner: str | None = typer.Option(
        None, "--scanner", help="Only run this scanner (only 'gitleaks' exists in v0.1)."
    ),
    repository: str | None = typer.Option(None, "--repository", help="Only scan this OWNER/REPO."),
    resume: bool = typer.Option(
        True, "--resume/--no-resume", help="Skip repositories already scanned with this config."
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Run enabled scanners against acquired mirrors."""
    app_config = load_config(config)
    if not app_config.scanning.enabled:
        raise ConfigError("scanning.enabled=false in the config -- nothing to scan")
    gitleaks_missing = app_config.scanning.gitleaks.enabled and (
        shutil.which(app_config.scanning.gitleaks.binary) is None
    )
    if gitleaks_missing:
        raise DependencyMissingError(
            f"scanner binary {app_config.scanning.gitleaks.binary!r} "
            "(scanning.gitleaks.binary) was not found on PATH"
        )

    # `acquisition.strategy="content"`
    # fetches each commit's changed files from the GitHub API at scan time
    # -- the mirror strategy needs no token here at all.
    token: str | None = None
    if app_config.acquisition.strategy == "content":
        token_env = app_config.github.auth.token_env
        token = os.environ.get(token_env)
        if not token:
            raise GitHubAPIError(
                f"environment variable {token_env!r} (github.auth.token_env) is not set "
                "-- required for acquisition.strategy='content'"
            )

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)

            job_run = create_job_run(
                session,
                assessment_id=assessment.id,
                command="scan",
                config_hash=config_hash(app_config),
            )
            update_job_run_status(session, job_run.id, status="running", mark_started=True)
            session.commit()

            pepper_file = layout.pepper_path(app_config.storage.root, assessment.id)
            pepper = load_or_create_pepper(pepper_file)
            tmp_dir = layout.tmp_root(app_config.storage.root, assessment.id)

            try:
                outcome = asyncio.run(
                    run_scan(
                        session,
                        app_config,
                        assessment_id=assessment.id,
                        pepper=pepper,
                        tmp_root=tmp_dir,
                        resume=resume,
                        repository_full_name=repository,
                        scanner_filter=scanner,
                        token=token,
                    )
                )
            except GitleaksNotInstalledError as exc:
                update_job_run_status(
                    session,
                    job_run.id,
                    status="failed",
                    error_message=str(exc),
                    mark_completed=True,
                )
                session.commit()
                raise DependencyMissingError(str(exc)) from exc
            except Exception as exc:
                update_job_run_status(
                    session,
                    job_run.id,
                    status="failed",
                    error_message=str(exc),
                    mark_completed=True,
                )
                session.commit()
                raise

            if repository is not None and outcome.repositories_seen == 0:
                raise ConfigError(
                    f"no repository {repository!r} found for this assessment "
                    "-- run 'makeitbright acquire' first"
                )

            final_status = "partial_complete" if outcome.repositories_failed else "completed"
            update_job_run_status(session, job_run.id, status=final_status, mark_completed=True)
            session.commit()
    finally:
        engine.dispose()

    if json_output:
        print_json(
            {
                "assessment_id": assessment.id,
                "job_run_id": job_run.id,
                "status": final_status,
                **dataclasses.asdict(outcome),
            }
        )
    else:
        console.print(scan_outcome_table(outcome))
        print_success(f"assessment {assessment.id}: {final_status}")

    if outcome.repositories_failed:
        raise PartialCompletionError(
            f"{outcome.repositories_failed} repositor(y/ies) failed to scan"
        )


def correlate(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Run scope correlation over normalized findings."""
    app_config = load_config(config)

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)

            job_run = create_job_run(
                session,
                assessment_id=assessment.id,
                command="correlate",
                config_hash=config_hash(app_config),
            )
            update_job_run_status(session, job_run.id, status="running", mark_started=True)
            session.commit()

            try:
                outcome = run_correlate(session, app_config, assessment_id=assessment.id)
            except Exception as exc:
                update_job_run_status(
                    session,
                    job_run.id,
                    status="failed",
                    error_message=str(exc),
                    mark_completed=True,
                )
                session.commit()
                raise

            update_job_run_status(session, job_run.id, status="completed", mark_completed=True)
            session.commit()
    finally:
        engine.dispose()

    if json_output:
        print_json(
            {
                "assessment_id": assessment.id,
                "job_run_id": job_run.id,
                "status": "completed",
                **dataclasses.asdict(outcome),
            }
        )
    else:
        console.print(correlate_outcome_table(outcome))
        print_success(
            f"assessment {assessment.id}: {outcome.in_scope} in_scope, "
            f"{outcome.out_of_scope} out_of_scope"
        )


# Format -> (writer, output filename). Kept as a module-level constant
# rather than an if/elif chain in `report()` so adding a format later is a
# one-line addition here, not a new branch. CSV and PDF stay
# unmapped -- rejected the same way an unknown format string is.
_REPORT_WRITERS: dict[str, tuple[Any, str]] = {
    "json": (write_json_report, "report.json"),
    "html": (write_html_report, "report.html"),
    "markdown": (write_markdown_report, "report.md"),
}


def report(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    format: str = typer.Option(
        "json", "--format", help="Report format: 'json', 'html', or 'markdown'."
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        help="Directory to write the report into (default: reporting.output_dir).",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Generate the assessment report.

    Generates evidence for any `in_scope` finding that doesn't have it yet
    before aggregating -- `report` is the only CLI entry point that runs the
    `evidence` stage, there is no standalone `evidence` command.
    """
    if format not in _REPORT_WRITERS:
        supported = ", ".join(sorted(_REPORT_WRITERS))
        raise ConfigError(f"--format {format!r} is not supported (choose one of: {supported})")
    writer, default_filename = _REPORT_WRITERS[format]

    app_config = load_config(config)

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)

            job_run = create_job_run(
                session,
                assessment_id=assessment.id,
                command="report",
                config_hash=config_hash(app_config),
            )
            update_job_run_status(session, job_run.id, status="running", mark_started=True)
            session.commit()

            try:
                evidence_dir = layout.evidence_root(app_config.storage.root, assessment.id)
                evidence_outcome = run_evidence(
                    session, app_config, assessment_id=assessment.id, evidence_root=evidence_dir
                )
                report_data = aggregate_report(session, app_config, assessment=assessment)
                target_dir = (
                    output_dir if output_dir is not None else app_config.reporting.output_dir
                )
                output_path = writer(report_data.to_dict(), target_dir, filename=default_filename)
            except Exception as exc:
                update_job_run_status(
                    session,
                    job_run.id,
                    status="failed",
                    error_message=str(exc),
                    mark_completed=True,
                )
                session.commit()
                raise

            update_job_run_status(session, job_run.id, status="completed", mark_completed=True)
            session.commit()
    finally:
        engine.dispose()

    if json_output:
        print_json(
            {
                "assessment_id": assessment.id,
                "job_run_id": job_run.id,
                "status": "completed",
                "output_path": str(output_path),
                "findings_total": report_data.findings_summary["total"],
                "evidence_generated": evidence_outcome.evidence_generated,
            }
        )
    else:
        console.print(evidence_outcome_table(evidence_outcome))
        print_success(f"wrote report to {output_path}")


def status(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Show assessment progress metrics."""
    app_config = load_config(config)

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)
            metrics = {
                "assessment_id": assessment.id,
                "status": assessment.status,
                "started_at": assessment.started_at,
                "completed_at": assessment.completed_at,
                "search_query_status_counts": repo.search_query_status_counts(
                    session, assessment.id
                ),
                "search_results_collected": repo.count_search_results_for_assessment(
                    session, assessment.id
                ),
                "unique_repositories": len(
                    repo.distinct_repository_full_names(session, assessment.id)
                ),
                "repository_acquisition_status_counts": repo.repository_acquisition_status_counts(
                    session, assessment.id
                ),
                "scanner_run_status_counts": repo.scanner_run_status_counts(session, assessment.id),
                "findings_by_severity": repo.finding_severity_counts(session, assessment.id),
                "findings_by_status": repo.finding_status_counts(session, assessment.id),
                "findings_by_relationship": repo.finding_relationship_counts(
                    session, assessment.id
                ),
                "disk_usage_bytes": layout.disk_usage_bytes(
                    layout.assessment_root(app_config.storage.root, assessment.id)
                ),
            }
    finally:
        engine.dispose()

    if json_output:
        print_json(metrics)
    else:
        console.print(status_table(metrics))


def stats(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Show aggregate-only findings statistics for discovery/threat-intel
    mode -- counts by rule and severity only, never a specific
    repository/file/owner. Distinct from the `report`/`status` pair:
    `report` is finding-level detail for an authorized assessment of a
    known org; this is for the unscoped sweep, where naming a third
    party's repository is exactly what the aggregate-only reporting
    contract exists to avoid.
    """
    app_config = load_config(config)

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)
            result = aggregate_stats(session, assessment_id=assessment.id)
    finally:
        engine.dispose()

    if json_output:
        print_json(result)
    else:
        console.print(stats_table(result))


# --------------------------------------------------------------------------
# triage
# --------------------------------------------------------------------------


def _finding_triage_fields(finding: Any) -> dict[str, Any]:
    """Fields `triage list`/`triage set` show -- already-safe-to-print
    columns (same redaction guarantees as `reporting.aggregate.
    finding_public_fields`), built while the session is still open so
    rendering afterward never touches a detached ORM instance.
    """
    return {
        "id": finding.id,
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "repository_full_name": finding.repository_full_name,
        "triage_status": finding.triage_status,
        "assigned_to": finding.assigned_to,
        "triage_note": finding.triage_note,
        "triaged_at": finding.triaged_at,
    }


def triage_list(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    status: TriageStatus | None = typer.Option(None, "--status", help="Filter by triage status."),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """List findings with their triage disposition."""
    app_config = load_config(config)

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)
            findings = repo.findings_for_triage_list(
                session, assessment.id, status_filter=status.value if status else None
            )
            results = [_finding_triage_fields(f) for f in findings]
    finally:
        engine.dispose()

    if json_output:
        print_json(results)
    else:
        console.print(triage_list_table(results))


def triage_set(
    finding_id: str = typer.Argument(..., help="Finding id to update."),
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    status: TriageStatus = typer.Option(..., "--status", help="New triage status."),
    assignee: str | None = typer.Option(
        None, "--assignee", help="Free-text owner for this finding."
    ),
    note: str | None = typer.Option(None, "--note", help="Free-text triage note."),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Set a finding's triage status/assignee/note. Idempotent -- setting
    the same finding again updates it in place, never creates a duplicate.
    `false_positive`/`suppressed` findings are excluded from `notify`'s
    payload going forward, but stay fully visible in
    `report`/`stats`/`triage list`."""
    app_config = load_config(config)

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)
            finding = repo.update_finding_triage(
                session,
                finding_id,
                assessment_id=assessment.id,
                triage_status=status.value,
                assigned_to=assignee,
                note=note,
            )
            if finding is None:
                raise ConfigError(
                    f"no finding with id {finding_id!r} in assessment {assessment.id!r}"
                )
            result = _finding_triage_fields(finding)
            session.commit()
    finally:
        engine.dispose()

    if json_output:
        print_json(result)
    else:
        console.print(triage_finding_table(result))


# --------------------------------------------------------------------------
# notify
# --------------------------------------------------------------------------


def notify(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Print the payload that would be sent without sending it."
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
) -> None:
    """Alert a configured webhook about findings new since the last
    successful `notify`. Not part of the
    original command set.

    Selects findings created after `assessments.last_notified_at` (or all,
    on the first `notify`) at or above `alerting.min_severity`, excluding
    anything already triaged `false_positive`/`suppressed` (M15). Sends one
    POST containing the whole batch -- atomic with respect to the cursor:
    either the batch is delivered and `last_notified_at` advances past all
    of it, or nothing advances and the next scheduled `notify` retries the
    same set. Zero qualifying findings still advances the cursor (nothing
    to send, but the checkpoint still moves) and exits 0.
    """
    app_config = load_config(config)
    if not app_config.alerting.enabled:
        raise ConfigError("alerting.enabled=false in the config -- nothing to notify")
    assert app_config.alerting.webhook_url is not None  # enforced by config validation

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            assessment = _require_assessment(session, config)
            findings = repo.findings_for_notification(
                session,
                assessment.id,
                since=assessment.last_notified_at,
                min_severity=app_config.alerting.min_severity,
            )
            payload = {
                "assessment_id": assessment.id,
                "generated_at": utc_now_iso(),
                "findings_count": len(findings),
                "findings": [finding_public_fields(f) for f in findings],
            }

            if dry_run:
                # The payload itself -- not a summary -- is the useful
                # output of a dry run, so it's always printed (as JSON,
                # there being no more useful "human" rendering of an
                # arbitrary webhook body) regardless of `--json`.
                if not json_output:
                    console.print(
                        f"Would send {len(findings)} finding(s) to "
                        f"{app_config.alerting.webhook_url}:"
                    )
                print_json(payload)
                return

            if findings:
                asyncio.run(
                    send_webhook(
                        app_config.alerting.webhook_url,
                        payload,
                        timeout_seconds=app_config.alerting.timeout_seconds,
                        max_retries=app_config.alerting.max_retries,
                    )
                )
            # Zero qualifying findings still advances the cursor -- nothing
            # to send, but this checkpoint still "happened" (module
            # docstring above).
            repo.mark_assessment_notified(session, assessment.id)
            session.commit()

            result = {
                "assessment_id": assessment.id,
                "findings_count": len(findings),
                "delivered": True,
                "dry_run": False,
            }
    finally:
        engine.dispose()

    if json_output:
        print_json(result)
    else:
        console.print(notify_outcome_table(result))


def run(
    config: Path = typer.Option(..., "--config", help="Path to the YAML config file."),
    from_stage: str = typer.Option("search", "--from-stage", help="First stage to run."),
    to_stage: str = typer.Option("report", "--to-stage", help="Last stage to run."),
    resume: bool = typer.Option(
        True,
        "--resume/--no-resume",
        help=(
            "Reattach to the most recent assessment for this config, whether it's still "
            "in progress or already completed (safe to call on a schedule; use "
            "--no-resume to force a brand-new assessment)."
        ),
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Print the stage plan without running anything."
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON output."),
    quiet: bool = typer.Option(
        False, "--quiet", help="Suppress progress output (final status is always printed)."
    ),
    verbose: bool = typer.Option(
        False, "--verbose", help="Enable debug-level logging (never includes secrets)."
    ),
) -> None:
    """Run the full pipeline end to end.

    Each stage is delegated to its own already-idempotent runner
    (`jobs.orchestrator.run_pipeline`) -- `--resume` reattaches to the most
    recent assessment for this config (`storage.repositories.
    find_latest_assessment`, regardless of status) and re-invokes every
    requested stage with `resume=True`, so both "interrupted mid-pipeline,
    re-run with --resume" and "already
    completed, run again later on a schedule" end up at the same safe,
    non-duplicating place: every stage's persistence is upsert-based on
    natural keys scoped to this one `assessment_id`.
    """
    # Deferred import: `cli.app` imports this module at load time, so a
    # module-level `from makeitbright.cli.app import configure_logging`
    # here would be a circular import. By the time `run()` is actually
    # called, `cli.app` has finished loading, so a call-time import is safe.
    from makeitbright.cli.app import configure_logging

    app_config = load_config(config)

    try:
        stages = stages_between(from_stage, to_stage)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc

    if dry_run:
        if json_output:
            print_json({"stages": stages, "dry_run": True})
        else:
            console.print(f"Would run stages: {', '.join(stages)}")
        return

    configure_logging(
        app_config.logging.model_copy(
            update={
                "quiet": app_config.logging.quiet or quiet,
                "verbose": app_config.logging.verbose or verbose,
                "level": "DEBUG" if verbose else app_config.logging.level,
            }
        )
    )

    # `scan` also needs a token when `acquisition.strategy="content"` --
    # fetched here regardless so it
    # reaches `run_pipeline` even for a scan-only `--from-stage`/`--to-stage`
    # range; the orchestrator's own scan-stage check still raises if it's
    # required and missing.
    token: str | None = None
    needs_token = "search" in stages or "collect" in stages or "scan" in stages
    if needs_token:
        token = os.environ.get(app_config.github.auth.token_env)
        if not token and app_config.github.search.enabled:
            raise GitHubAPIError(
                f"environment variable {app_config.github.auth.token_env!r} "
                "(github.auth.token_env) is not set"
            )

    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(
        app_config.storage.database_url,
        wal=app_config.storage.sqlite.wal,
        busy_timeout_ms=app_config.storage.sqlite.busy_timeout_ms,
    )
    session_factory = create_session_factory(engine)

    # Graceful SIGINT/SIGTERM handling: flip a flag `jobs.orchestrator.run_pipeline` checks
    # between stages, rather than dying mid-write. SIGTERM registration can
    # fail on some platforms (notably certain Windows Python builds) -- best
    # effort, SIGINT alone (Ctrl+C) still works either way.
    cancel_requested = False

    def _request_cancel(signum: int, frame: object) -> None:
        nonlocal cancel_requested
        cancel_requested = True

    previous_sigint = signal.signal(signal.SIGINT, _request_cancel)
    previous_sigterm = None
    try:
        previous_sigterm = signal.signal(signal.SIGTERM, _request_cancel)
    except (ValueError, OSError, AttributeError):
        previous_sigterm = None

    try:
        with session_factory() as session:
            # `find_latest_assessment` (not `find_resumable_assessment`)
            # deliberately: a
            # scheduled `run --resume` calling this repeatedly must reattach to
            # the same assessment even after a prior run already completed
            # it -- every stage's persistence is upsert-based on natural
            # keys scoped to `assessment_id`, so
            # starting a *new* assessment on every scheduled invocation
            # would silently defeat that idempotency (each run would
            # re-discover and re-persist everything under a fresh
            # `assessment_id`, and M14's planned `notify` cursor would never
            # see a finding as "already alerted"). `--no-resume` still
            # starts a genuinely new assessment on demand. `search`'s own
            # standalone `--resume` keeps the narrower `find_resumable_
            # assessment` behavior (interruption-resume only) -- out of
            # scope for this milestone, noted here so the asymmetry is
            # deliberate, not overlooked.
            assessment = (
                find_latest_assessment(session, config_path=str(config)) if resume else None
            )
            if assessment is None:
                assessment = create_assessment(
                    session,
                    name=app_config.project.name,
                    config_path=str(config),
                    config_hash=config_hash(app_config),
                    operator_label=app_config.project.operator or None,
                )
                mark_assessment_started(session, assessment.id)
                session.commit()

            job_run = create_job_run(
                session,
                assessment_id=assessment.id,
                command="run",
                config_hash=config_hash(app_config),
            )
            update_job_run_status(session, job_run.id, status="running", mark_started=True)
            session.commit()

            pepper = load_or_create_pepper(
                layout.pepper_path(app_config.storage.root, assessment.id)
            )
            mirrors_dir = layout.mirrors_root(app_config.storage.root, assessment.id)
            tmp_dir = layout.tmp_root(app_config.storage.root, assessment.id)
            evidence_dir = layout.evidence_root(app_config.storage.root, assessment.id)

            pipeline_outcome = run_pipeline(
                session,
                app_config,
                assessment_id=assessment.id,
                job_run_id=job_run.id,
                from_stage=from_stage,
                to_stage=to_stage,
                resume=resume,
                token=token,
                pepper=pepper,
                mirrors_root=mirrors_dir,
                tmp_root=tmp_dir,
                evidence_root=evidence_dir,
                reports_dir=app_config.reporting.output_dir,
                should_cancel=lambda: cancel_requested,
            )

            update_job_run_status(
                session, job_run.id, status=pipeline_outcome.final_status, mark_completed=True
            )
            if pipeline_outcome.final_status == "completed":
                mark_assessment_completed(session, assessment.id)
            session.commit()
    finally:
        signal.signal(signal.SIGINT, previous_sigint)
        if previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)
        engine.dispose()

    if json_output:
        print_json(pipeline_outcome.to_dict())
    elif not quiet:
        console.print(run_outcome_table(pipeline_outcome))

    if pipeline_outcome.final_status == "completed":
        if not json_output:
            print_success(f"assessment {assessment.id}: completed")
        return

    if pipeline_outcome.final_status == "failed":
        print_error(f"assessment {assessment.id}: failed")
    else:
        print_warning(f"assessment {assessment.id}: {pipeline_outcome.final_status}")

    if pipeline_outcome.error is not None:
        error = pipeline_outcome.error
        if isinstance(error, MakeItBrightError):
            raise error
        raise PartialCompletionError(f"pipeline stopped: {error}")
    raise PartialCompletionError(
        f"pipeline did not complete all requested stages (status={pipeline_outcome.final_status})"
    )
