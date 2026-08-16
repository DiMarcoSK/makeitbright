"""Raw scanner finding -> normalized finding field mapping.

v0.1 simplifications:
- No weighted correlation score: `correlation_score`/`final_confidence`
  stay `None` until M7's binary `correlate` stage sets `relationship`
  directly instead of computing a score.
- No exposure lifecycle analysis: `introduced_commit_sha`/
  `removed_commit_sha`/`still_present_default_branch` stay unset --
  `first_seen_at`/`last_seen_at`/`first_seen_commit_sha`/
  `last_seen_commit_sha` are still tracked (best-effort min/max over
  occurrences in `storage.repositories.extend_finding_seen_range`), which
  needs no git-history topology analysis.
- Fixed conservative severity: see `DEFAULT_SCANNER_SEVERITY` below.
"""

from __future__ import annotations

from dataclasses import dataclass

from makeitbright.core.types import Severity
from makeitbright.scanners.base import ScannerFinding
from makeitbright.storage.models import Repository

# Gitleaks doesn't report a severity or confidence per finding -- neither
# has a source column to map from, and the
# full `final_severity = max(rule_default_severity, scanner_severity, ...)`
# formula needs inputs (per-rule
# severity config, active validation, lifecycle adjustment) v0.1 doesn't
# compute. Every Gitleaks finding gets this fixed, deliberately
# conservative default instead of a fabricated score -- surfaced plainly so
# a human reviews it, never silently downgraded to "low".
DEFAULT_SCANNER_SEVERITY = Severity.MEDIUM


@dataclass(frozen=True)
class NormalizedFinding:
    """Fields needed to upsert one `findings` row plus the
    `finding_occurrences` row for the specific location that produced it
    . Not every Sec. 6 field is
    populated in v0.1 -- see module docstring.
    """

    secret_fingerprint: str
    scanner_fingerprint: str
    scanner_name: str
    repository_id: str
    repository_full_name: str
    repository_url: str
    commit_sha: str | None
    commit_url: str | None
    file_path: str | None
    line_start: int | None
    line_end: int | None
    rule_id: str
    rule_name: str | None
    severity: Severity
    author_name: str | None
    author_email: str | None
    commit_timestamp: str | None
    redacted_match: str
    redaction_strategy: str
    # Set by `findings.dedup.persist_raw_finding` when validation is enabled
    # , never by this function -- Gitleaks
    # gives no validation signal, so every finding starts `"not_attempted"`
    # here and is only overridden by the caller that actually ran a
    # `SecretValidator` against it.
    validation_status: str = "not_attempted"


def normalize_raw_finding(raw: ScannerFinding, *, repository: Repository) -> NormalizedFinding:
    commit_url = f"{repository.canonical_url}/commit/{raw.commit_sha}" if raw.commit_sha else None
    return NormalizedFinding(
        secret_fingerprint=raw.secret_fingerprint,
        scanner_fingerprint=raw.scanner_fingerprint,
        scanner_name=raw.scanner_name,
        repository_id=repository.id,
        repository_full_name=repository.full_name,
        repository_url=repository.canonical_url,
        commit_sha=raw.commit_sha,
        commit_url=commit_url,
        file_path=raw.file_path,
        line_start=raw.line_start,
        line_end=raw.line_end,
        rule_id=raw.scanner_rule_id,
        rule_name=raw.description,
        severity=DEFAULT_SCANNER_SEVERITY,
        author_name=raw.author_name,
        author_email=raw.author_email,
        commit_timestamp=raw.commit_timestamp,
        redacted_match=raw.redacted_match,
        redaction_strategy=raw.redaction_strategy,
    )
