"""Evidence generation for in-scope findings.

Only findings `correlate` marked `relationship="in_scope"` get evidence
 -- everything this module reads
(`Finding`, `FindingOccurrence`, `RawFinding.raw_json_redacted`,
`CorrelationReason`) was already redacted before it reached the database, so
`run_evidence` never touches plaintext secret material; it only assembles
and escapes already-safe fields into the evidence shape.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import structlog
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.evidence.store import write_evidence
from makeitbright.security.redaction import escape_html
from makeitbright.storage import repositories as repo
from makeitbright.storage.models import Finding, Repository

logger = structlog.get_logger(__name__)


@dataclass
class EvidenceOutcome:
    findings_evaluated: int = 0
    evidence_generated: int = 0
    evidence_failed: int = 0


def _mirror_path_hash(repository: Repository | None) -> str | None:
    """SHA-256 of the local mirror path, never the path itself -- lets an
    operator with local disk access confirm which mirror a piece of
    evidence came from without the hash leaking any filesystem layout to a
    report reader.
    """
    if repository is None or not repository.mirror_path:
        return None
    return hashlib.sha256(repository.mirror_path.encode("utf-8")).hexdigest()


def _redacted_context(finding: Finding) -> str:
    """Build the `context.redacted.txt` body from fields already redacted at
    the DB boundary. Every field that could carry attacker-controlled
    repository content (`file_path`, `rule_name`, `author_name`) is escaped
    again here -- defense in depth on top of the redaction/escaping
    `storage.repositories.upsert_finding` already applies.
    """
    lines = [
        f"repository: {escape_html(finding.repository_full_name)}",
        f"file: {escape_html(finding.file_path) if finding.file_path else '(unknown)'}",
        f"line: {finding.line_start if finding.line_start is not None else '(unknown)'}",
        f"commit: {finding.commit_sha or '(unknown)'}",
        f"rule: {escape_html(finding.rule_id)}"
        + (f" ({escape_html(finding.rule_name)})" if finding.rule_name else ""),
        f"author: {escape_html(finding.author_name) if finding.author_name else '(unknown)'}"
        + (f" <{finding.author_email_redacted}>" if finding.author_email_redacted else ""),
        f"redacted_match: {finding.redacted_match or '(unavailable)'}",
    ]
    return "\n".join(lines) + "\n"


def _scanner_json(session: Session, finding: Finding) -> dict:
    """The redacted raw scanner entry behind this finding, if still on file
    (`raw_findings.raw_json_redacted`); falls back to a minimal summary built
    from the finding's own fields when the raw row is unavailable (e.g.
    pruned by retention) so evidence generation never fails just because the
    raw record is gone.
    """
    scanner_name = "gitleaks"  # v0.1 only ever has one scanner
    for candidate_fingerprint in finding.scanner_fingerprints:
        raw = repo.raw_finding_for_scanner_fingerprint(
            session,
            repository_id=finding.repository_id,
            scanner_fingerprint=candidate_fingerprint,
        )
        if raw is not None:
            return {
                "scanner_name": raw.scanner_name,
                "scanner_rule_id": raw.scanner_rule_id,
                "scanner_fingerprint": raw.scanner_fingerprint,
                **(raw.raw_json_redacted or {}),
            }
    return {
        "scanner_name": scanner_name,
        "scanner_rule_id": finding.rule_id,
        "note": "raw scanner output unavailable",
    }


def _generate_one(
    session: Session, finding: Finding, *, assessment_id: str, evidence_root: Path
) -> None:
    repository = session.get(Repository, finding.repository_id)
    reasons = repo.correlation_reasons_for_finding(session, finding.id)
    occurrences = repo.occurrences_for_finding(session, finding.id)
    scanner_name = occurrences[0].scanner_name if occurrences else "gitleaks"

    evidence_row = repo.upsert_evidence(
        session,
        assessment_id=assessment_id,
        finding_id=finding.id,
        evidence_type="commit_line_context",
        repository_full_name=finding.repository_full_name,
        repository_url=finding.repository_url,
        commit_sha=finding.commit_sha,
        commit_url=finding.commit_url,
        file_path=finding.file_path,
        line_start=finding.line_start,
        line_end=finding.line_end,
        commit_timestamp=finding.commit_timestamp,
        author_email_redacted=finding.author_email_redacted,
        scanner_name=scanner_name,
        rule_id=finding.rule_id,
        secret_fingerprint=finding.secret_fingerprint,
        redacted_context=_redacted_context(finding),
        evidence_dir=finding.id,
        correlation_reasons=[r.reason_type for r in reasons],
        mirror_path_hash=_mirror_path_hash(repository),
    )
    session.commit()

    evidence_json = {
        "id": evidence_row.id,
        "assessment_id": assessment_id,
        "finding_id": finding.id,
        "evidence_type": evidence_row.evidence_type,
        "repository_full_name": finding.repository_full_name,
        "repository_url": finding.repository_url,
        "commit_sha": finding.commit_sha,
        "commit_url": finding.commit_url,
        "file_path": finding.file_path,
        "line_start": finding.line_start,
        "line_end": finding.line_end,
        "commit_timestamp": finding.commit_timestamp,
        "author_email_redacted": finding.author_email_redacted,
        "scanner": scanner_name,
        "rule_id": finding.rule_id,
        "secret_fingerprint": finding.secret_fingerprint,
        "redacted_context": evidence_row.redacted_context,
        "correlation_reasons": [r.reason_type for r in reasons],
        "integrity": {
            "mirror_path_hash": evidence_row.mirror_path_hash,
            "object_id": evidence_row.object_id,
            "generated_at": evidence_row.generated_at,
        },
    }

    write_evidence(
        evidence_root,
        finding.id,
        evidence_json=evidence_json,
        context_text=evidence_row.redacted_context,
        scanner_json=_scanner_json(session, finding),
    )

    repo.add_finding_evidence_id(session, finding.id, evidence_row.id)
    session.commit()


def run_evidence(
    session: Session,
    config: AppConfig,
    *,
    assessment_id: str,
    evidence_root: Path,
) -> EvidenceOutcome:
    """Generate evidence for every `in_scope` finding of this assessment
    . Never aborts the whole stage
    for one finding's failure -- same isolation principle as every other
    stage runner (`github.search.run_search`, `scanners.manager.run_scan`,
    ...).
    """
    outcome = EvidenceOutcome()
    if not config.reporting.include_evidence_appendix:
        return outcome

    findings = repo.findings_by_relationship(
        session, assessment_id=assessment_id, relationship="in_scope"
    )
    for finding in findings:
        outcome.findings_evaluated += 1
        try:
            _generate_one(
                session, finding, assessment_id=assessment_id, evidence_root=evidence_root
            )
            outcome.evidence_generated += 1
        except Exception:
            session.rollback()
            logger.warning("evidence_generation_failed", finding_id=finding.id, exc_info=True)
            outcome.evidence_failed += 1
    return outcome
