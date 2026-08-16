"""Report data aggregation.

Pulls everything a report needs from the database into one plain,
JSON-serializable structure -- `reporting.render` is the only thing that
turns this into an actual file, so a future CSV/HTML/Markdown renderer reuses this module unchanged.

v0.1 only fills in the "technical" fields JSON format needs
(Assessment Scope, Methodology, Key Findings, Risk Overview, Technical
Appendix, Evidence) -- the narrative "Executive"/"Business Impact" sections
of the full HTML/Markdown report are out of scope until those renderers
exist.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.core.time import utc_now_iso
from makeitbright.security.fingerprint import short_fingerprint
from makeitbright.storage import repositories as repo
from makeitbright.storage.models import Assessment, SearchQuery


@dataclass
class ReportData:
    generated_at: str
    assessment: dict[str, Any]
    scope: dict[str, Any]
    methodology: dict[str, Any]
    collection_limitations: list[dict[str, Any]]
    repositories: dict[str, Any]
    findings_summary: dict[str, Any]
    findings: list[dict[str, Any]]
    evidence: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def finding_public_fields(finding: Any) -> dict[str, Any]:
    """Fields safe to put in a report -- deliberately a subset of every `findings` column
    rather than a full row dump, so a new internal-only column added later
    doesn't leak into reports by accident.

    Public (no leading underscore) since :
    `alerting`'s webhook payload reuses this exact function for the same
    reason `report` does -- one place decides what's safe to send outward,
    not two independently-maintained copies.
    """
    return {
        "id": finding.id,
        "repository_full_name": finding.repository_full_name,
        "repository_url": finding.repository_url,
        "commit_sha": finding.commit_sha,
        "commit_url": finding.commit_url,
        "file_path": finding.file_path,
        "line_start": finding.line_start,
        "line_end": finding.line_end,
        "rule_id": finding.rule_id,
        "rule_name": finding.rule_name,
        "secret_type": finding.secret_type,
        "provider": finding.provider,
        "severity": finding.severity,
        "relationship": finding.relationship,
        "status": finding.status,
        "validation_status": finding.validation_status,
        "secret_fingerprint": short_fingerprint(finding.secret_fingerprint),
        "canonical_fingerprint": short_fingerprint(finding.canonical_fingerprint),
        "redacted_match": finding.redacted_match,
        "first_seen_at": finding.first_seen_at,
        "last_seen_at": finding.last_seen_at,
        "author_name": finding.author_name,
        "author_email_redacted": finding.author_email_redacted,
        "author_email_domain": finding.author_email_domain,
        "commit_timestamp": finding.commit_timestamp,
        "evidence_ids": finding.evidence_ids,
    }


def aggregate_report(session: Session, config: AppConfig, *, assessment: Assessment) -> ReportData:
    assessment_id = assessment.id

    query_counts = repo.search_query_status_counts(session, assessment_id)
    acquisition_counts = repo.repository_acquisition_status_counts(session, assessment_id)
    scanner_counts = repo.scanner_run_status_counts(session, assessment_id)
    severity_counts = repo.finding_severity_counts(session, assessment_id)
    relationship_counts = repo.finding_relationship_counts(session, assessment_id)
    status_counts = repo.finding_status_counts(session, assessment_id)

    findings = repo.findings_for_assessment(session, assessment_id)
    evidence_records = repo.evidence_for_assessment(session, assessment_id)

    partial_queries = [
        q for q in session_search_queries(session, assessment_id) if q.status == "partial_complete"
    ]

    return ReportData(
        generated_at=utc_now_iso(),
        assessment={
            "id": assessment.id,
            "name": assessment.name,
            "status": assessment.status,
            "operator_label": assessment.operator_label,
            "config_hash": assessment.config_hash,
            "started_at": assessment.started_at,
            "completed_at": assessment.completed_at,
        },
        scope={
            "mode": config.scope.mode,
            "organizations": config.scope.organizations,
            "domains": config.scope.domains,
            "usernames": config.scope.usernames,
            "repository_allowlist": config.scope.repository_allowlist,
            "repository_denylist": config.scope.repository_denylist,
            "owner_denylist": config.scope.owner_denylist,
            "include_forks": config.scope.include_forks,
            "include_archived": config.scope.include_archived,
        },
        methodology={
            "queries": [
                {
                    "query_id": q.id,
                    "status": q.status,
                    "result_count": q.result_count,
                    "total_count": q.total_count,
                    "incomplete_results": q.incomplete_results,
                }
                for q in session_search_queries(session, assessment_id)
            ]
            if config.reporting.include_queries
            else [],
            "search_query_status_counts": query_counts,
            "scanners": ["gitleaks"],
            "scanner_run_status_counts": scanner_counts,
            "total_search_results": repo.count_search_results_for_assessment(
                session, assessment_id
            ),
        },
        collection_limitations=[
            {
                "query_id": q.id,
                "expanded_query": q.expanded_query if not config.reporting.redact_queries else "",
                "total_count": q.total_count,
                "result_count": q.result_count,
            }
            for q in partial_queries
        ],
        repositories={
            "unique_repositories": len(repo.distinct_repository_full_names(session, assessment_id)),
            "acquisition_status_counts": acquisition_counts,
        },
        findings_summary={
            "total": len(findings),
            "by_severity": severity_counts,
            "by_relationship": relationship_counts,
            "by_status": status_counts,
        },
        findings=[finding_public_fields(f) for f in findings],
        evidence=[
            {
                "id": e.id,
                "finding_id": e.finding_id,
                "repository_full_name": e.repository_full_name,
                "commit_url": e.commit_url,
                "evidence_dir": e.evidence_dir,
                "correlation_reasons": e.correlation_reasons_json,
            }
            for e in evidence_records
        ]
        if config.reporting.include_evidence_appendix
        else [],
    )


def session_search_queries(session: Session, assessment_id: str) -> list[SearchQuery]:
    """Thin wrapper kept local to this module (rather than adding yet
    another one-off accessor to `storage.repositories`) since a report is
    the only consumer that needs every `search_queries` row, not just an
    aggregate count.
    """
    stmt = (
        select(SearchQuery).filter_by(assessment_id=assessment_id).order_by(SearchQuery.created_at)
    )
    return list(session.scalars(stmt).all())


def aggregate_stats(session: Session, *, assessment_id: str) -> dict[str, Any]:
    """Aggregate-only stats for discovery/threat-intel mode
     -- deliberately narrow. Every field
    here is a grouped count; nothing here ever pulls a raw
    `repository_full_name`/`file_path`/`author_*` value, so a third party's
    identity can't leak through this path even by accident (unlike
    `aggregate_report` above, which is finding-level detail by design for
    the authorized-assessment mode this function is *not* for).

    `by_secret_type` isn't included: `findings.normalize` doesn't populate
    `Finding.secret_type` (Gitleaks has no such field, and nothing derives
    one from `rule_id` yet) -- it would always be an empty breakdown today.
    `by_rule_id` is the real classification axis for now (Gitleaks rule
    names like `aws-access-key`/`stripe-access-token` already carry
    provider signal on their own).
    """
    severity_counts = repo.finding_severity_counts(session, assessment_id)
    return {
        "assessment_id": assessment_id,
        "generated_at": utc_now_iso(),
        "total_findings": sum(severity_counts.values()),
        "unique_repositories_scanned": repo.unique_scanned_repository_count(session, assessment_id),
        "by_rule_id": repo.finding_rule_id_counts(session, assessment_id),
        "by_severity": severity_counts,
    }
