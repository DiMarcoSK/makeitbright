"""Console/JSON rendering helpers shared by CLI commands.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from rich.console import Console
from rich.table import Table

if TYPE_CHECKING:
    from makeitbright.correlation.engine import CorrelateOutcome
    from makeitbright.evidence.generator import EvidenceOutcome
    from makeitbright.git.acquisition import AcquireOutcome
    from makeitbright.github.collect import CollectOutcome
    from makeitbright.github.deduplicate import DeduplicateOutcome
    from makeitbright.github.search import SearchQueryOutcome
    from makeitbright.jobs.state import PipelineOutcome
    from makeitbright.scanners.manager import ScanOutcome

console = Console()
error_console = Console(stderr=True)


def print_json(data: Any) -> None:
    """Print `data` as indented, sorted JSON on stdout."""
    print(json.dumps(data, indent=2, sort_keys=True, default=str))


def print_error(message: str) -> None:
    error_console.print(f"[bold red]Error:[/bold red] {message}")


def print_warning(message: str) -> None:
    error_console.print(f"[bold yellow]Warning:[/bold yellow] {message}")


def print_success(message: str) -> None:
    console.print(f"[bold green]OK:[/bold green] {message}")


def validation_table(errors: Iterable[Any], warnings: Iterable[Any]) -> Table:
    """Render `ValidationIssue` lists (errors first) as a Rich table."""
    table = Table(title="Configuration Validation")
    table.add_column("Level")
    table.add_column("Code")
    table.add_column("Path")
    table.add_column("Message")
    for issue in errors:
        table.add_row("[bold red]error[/bold red]", issue.code, issue.path, issue.message)
    for issue in warnings:
        table.add_row("[bold yellow]warning[/bold yellow]", issue.code, issue.path, issue.message)
    return table


_STATUS_COLOR = {
    "completed": "bold green",
    "partial_complete": "bold yellow",
    "failed": "bold red",
}


def search_outcomes_table(outcomes: Iterable[SearchQueryOutcome]) -> Table:
    """Render `search` command outcomes, one row per query."""
    table = Table(title="Search Results")
    table.add_column("Query")
    table.add_column("Status")
    table.add_column("Results")
    table.add_column("Total Count")
    table.add_column("Incomplete")
    for outcome in outcomes:
        color = _STATUS_COLOR.get(outcome.status, "white")
        table.add_row(
            outcome.query_config_id,
            f"[{color}]{outcome.status}[/{color}]",
            str(outcome.result_count),
            str(outcome.total_count) if outcome.total_count is not None else "-",
            "yes" if outcome.incomplete_results else "no",
        )
    return table


def _metrics_table(title: str, rows: Iterable[tuple[str, object]]) -> Table:
    """Render a simple metric/value table -- shared shape for the `collect`,
    `deduplicate` and `acquire` command summaries, none of which have a
    natural one-row-per-item table the way `search`/queries do.
    """
    table = Table(title=title)
    table.add_column("Metric")
    table.add_column("Count", justify="right")
    for label, value in rows:
        table.add_row(label, str(value))
    return table


def collect_outcome_table(outcome: CollectOutcome) -> Table:
    """Render `collect` command results."""
    return _metrics_table(
        "Collect Results",
        [
            ("Repositories seen", outcome.repositories_seen),
            ("Repositories collected", outcome.repositories_collected),
            ("Repositories removed/unavailable", outcome.repositories_removed),
            ("Repositories failed", outcome.repositories_failed),
            ("Commits collected", outcome.commits_collected),
            ("Commits failed", outcome.commits_failed),
        ],
    )


def deduplicate_outcome_table(outcome: DeduplicateOutcome) -> Table:
    """Render `deduplicate` command results."""
    return _metrics_table(
        "Deduplicate Results",
        [
            ("Repositories evaluated", outcome.repositories_evaluated),
            ("In scope", outcome.in_scope),
            ("Out of scope", outcome.out_of_scope),
            ("Queued for acquisition", outcome.queued),
            ("Skipped", outcome.skipped),
        ],
    )


def acquire_outcome_table(outcome: AcquireOutcome) -> Table:
    """Render `acquire` command results."""
    return _metrics_table(
        "Acquire Results",
        [
            ("Repositories seen", outcome.repositories_seen),
            ("Acquired (new clone)", outcome.acquired),
            ("Updated (existing mirror)", outcome.updated),
            ("Too large (skipped)", outcome.too_large),
            ("Already acquired (skipped)", outcome.skipped),
            ("Failed", outcome.failed),
        ],
    )


def scan_outcome_table(outcome: ScanOutcome) -> Table:
    """Render `scan` command results."""
    return _metrics_table(
        "Scan Results",
        [
            ("Repositories seen", outcome.repositories_seen),
            ("Repositories scanned", outcome.repositories_scanned),
            ("Repositories skipped", outcome.repositories_skipped),
            ("Repositories failed", outcome.repositories_failed),
            ("Raw findings", outcome.raw_findings_count),
            ("Findings created", outcome.findings_created),
            ("Findings updated (new occurrence)", outcome.findings_updated),
        ],
    )


def correlate_outcome_table(outcome: CorrelateOutcome) -> Table:
    """Render `correlate` command results."""
    return _metrics_table(
        "Correlate Results",
        [
            ("Findings evaluated", outcome.findings_evaluated),
            ("In scope", outcome.in_scope),
            ("Out of scope", outcome.out_of_scope),
        ],
    )


def evidence_outcome_table(outcome: EvidenceOutcome) -> Table:
    """Render evidence generation results, part of `report`."""
    return _metrics_table(
        "Evidence Results",
        [
            ("In-scope findings evaluated", outcome.findings_evaluated),
            ("Evidence generated", outcome.evidence_generated),
            ("Evidence failed", outcome.evidence_failed),
        ],
    )


def status_table(metrics: dict[str, Any]) -> Table:
    """Render `status` command metrics."""
    table = Table(title=f"Assessment Status: {metrics['assessment_id']}")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    table.add_row("Status", str(metrics["status"]))
    table.add_row("Started", str(metrics["started_at"] or "-"))
    table.add_row("Completed", str(metrics["completed_at"] or "-"))
    table.add_row("Search results collected", str(metrics["search_results_collected"]))
    table.add_row("Unique repositories", str(metrics["unique_repositories"]))
    for status_name, count in metrics["search_query_status_counts"].items():
        table.add_row(f"Queries: {status_name}", str(count))
    for status_name, count in metrics["repository_acquisition_status_counts"].items():
        table.add_row(f"Repositories: {status_name}", str(count))
    for status_name, count in metrics["scanner_run_status_counts"].items():
        table.add_row(f"Scanner runs: {status_name}", str(count))
    for severity, count in metrics["findings_by_severity"].items():
        table.add_row(f"Findings: {severity}", str(count))
    for relationship, count in metrics["findings_by_relationship"].items():
        table.add_row(f"Findings: {relationship}", str(count))
    table.add_row("Disk usage (bytes)", str(metrics["disk_usage_bytes"]))
    return table


def stats_table(stats: dict[str, Any]) -> Table:
    """Render `stats` command output -- aggregate counts only, same as
    the JSON shape: never a repository/file/owner identity."""
    table = Table(title=f"Discovery Stats: {stats['assessment_id']}")
    table.add_column("Metric")
    table.add_column("Count", justify="right")
    table.add_row("Total findings", str(stats["total_findings"]))
    table.add_row("Unique repositories scanned", str(stats["unique_repositories_scanned"]))
    for rule_id, count in stats["by_rule_id"].items():
        table.add_row(f"Rule: {rule_id}", str(count))
    for severity, count in stats["by_severity"].items():
        table.add_row(f"Severity: {severity}", str(count))
    return table


def run_outcome_table(outcome: PipelineOutcome) -> Table:
    """Render `run` command per-stage results."""
    table = Table(title=f"Pipeline Run: {outcome.assessment_id}")
    table.add_column("Stage")
    table.add_column("Status")
    for stage in outcome.stages:
        color = _STATUS_COLOR.get(stage.status, "white" if stage.status != "failed" else "bold red")
        table.add_row(stage.stage, f"[{color}]{stage.status}[/{color}]")
    return table


def triage_list_table(findings: Iterable[dict[str, Any]]) -> Table:
    """Render `triage list` -- only
    already-safe-to-print fields (same ones `report`/`status` already show),
    no new leak surface. Takes plain dicts (the same shape `--json` prints),
    not ORM `Finding` instances, matching `stats_table`/`status_table` --
    the command builds these while the DB session is still open, then
    renders after it closes.
    """
    table = Table(title="Triage")
    table.add_column("ID")
    table.add_column("Rule")
    table.add_column("Severity")
    table.add_column("Repository")
    table.add_column("Triage status")
    table.add_column("Assigned to")
    for finding in findings:
        table.add_row(
            finding["id"],
            finding["rule_id"],
            finding["severity"],
            finding["repository_full_name"],
            finding["triage_status"],
            finding["assigned_to"] or "-",
        )
    return table


def triage_finding_table(finding: dict[str, Any]) -> Table:
    """Render the single-finding result of `triage set`."""
    table = Table(title=f"Finding {finding['id']}")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Triage status", finding["triage_status"])
    table.add_row("Assigned to", finding["assigned_to"] or "-")
    table.add_row("Note", finding["triage_note"] or "-")
    table.add_row("Triaged at", finding["triaged_at"] or "-")
    return table


def notify_outcome_table(outcome: dict[str, Any]) -> Table:
    """Render `notify` -- counts only,
    same shape as the `--json` output, never a finding's redacted detail
    (that already went out in the webhook payload itself; the console
    summary is just "what happened").
    """
    table = Table(title=f"Notify: {outcome['assessment_id']}")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    table.add_row("Findings sent", str(outcome["findings_count"]))
    table.add_row("Delivered", "yes" if outcome["delivered"] else "no")
    table.add_row("Dry run", "yes" if outcome["dry_run"] else "no")
    return table
