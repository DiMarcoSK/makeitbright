"""SQLAlchemy 2 declarative models.

Only the tables needed through v0.1 are defined here -- see
: `assessments`, `search_queries`, `search_results`,
`repositories`, `commits`, `job_runs`, `job_steps`; M5 adds
`repository_acquisitions`; M6 adds `scanner_runs`, `raw_findings`,
`findings`, `finding_occurrences`; M7 adds `correlation_reasons`; M8 adds
`evidence`.

Timestamps are stored as ISO-8601 UTC strings (`core.time.utc_now_iso`)
rather than a native SQL datetime type. SQLite has no real datetime type --
SQLAlchemy's `DateTime` on SQLite round-trips through the sqlite3 driver as
*naive* datetimes, silently dropping the tzinfo every model in this codebase
otherwise treats as mandatory (`core.time.utc_now` always returns aware UTC).
Storing the same ISO-8601 string representation used throughout every
JSON schema in the project sidesteps that footgun entirely and keeps
`raw_json`/reports byte-for-byte consistent with what's in the DB.
"""

from __future__ import annotations

from sqlalchemy import JSON, Boolean, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.orm import relationship as orm_relationship

from makeitbright.core.time import utc_now_iso
from makeitbright.core.types import new_id


class Base(DeclarativeBase):
    pass


class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("asm"))
    name: Mapped[str] = mapped_column(String, nullable=False)
    config_path: Mapped[str] = mapped_column(String, nullable=False)
    config_hash: Mapped[str] = mapped_column(String, nullable=False)
    started_at: Mapped[str | None] = mapped_column(String, nullable=True)
    completed_at: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    operator_label: Mapped[str | None] = mapped_column(String, nullable=True)
    # `last_notified_at`: cursor for `notify` -- findings with
    # `created_at` after this are "new since the last successful alert".
    # Only advances after a 2xx webhook response (or when there was nothing
    # to send); a failed delivery leaves it untouched so the next scheduled
    # `notify` retries the same set.
    last_notified_at: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)
    updated_at: Mapped[str] = mapped_column(
        String, nullable=False, default=utc_now_iso, onupdate=utc_now_iso
    )

    search_queries: Mapped[list[SearchQuery]] = orm_relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )
    search_results: Mapped[list[SearchResult]] = orm_relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )
    repositories: Mapped[list[Repository]] = orm_relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )
    commits: Mapped[list[Commit]] = orm_relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )
    job_runs: Mapped[list[JobRun]] = orm_relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )


class SearchQuery(Base):
    __tablename__ = "search_queries"
    __table_args__ = (
        UniqueConstraint(
            "assessment_id",
            "search_type",
            "expanded_query",
            "partition_key",
            name="uq_search_query_identity",
        ),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("sq"))
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False
    )
    search_type: Mapped[str] = mapped_column(String, nullable=False)
    source_query: Mapped[str] = mapped_column(String, nullable=False)
    expanded_query: Mapped[str] = mapped_column(String, nullable=False)
    partition_strategy: Mapped[str | None] = mapped_column(String, nullable=True)
    # Empty string (not NULL) when the query isn't partitioned: SQLite treats
    # every NULL as distinct for uniqueness purposes, which would silently
    # break the idempotent-upsert guarantee this unique constraint exists for.
    partition_key: Mapped[str] = mapped_column(String, nullable=False, default="")
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    total_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    incomplete_results: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    result_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    warning_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_page_completed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)
    updated_at: Mapped[str] = mapped_column(
        String, nullable=False, default=utc_now_iso, onupdate=utc_now_iso
    )

    assessment: Mapped[Assessment] = orm_relationship(back_populates="search_queries")
    search_results: Mapped[list[SearchResult]] = orm_relationship(
        back_populates="query", cascade="all, delete-orphan"
    )


class SearchResult(Base):
    __tablename__ = "search_results"
    __table_args__ = (
        UniqueConstraint("query_id", "provider_result_key", name="uq_search_result_identity"),
        Index("ix_search_results_repository_full_name", "repository_full_name"),
        Index("ix_search_results_commit_sha", "commit_sha"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("sr"))
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False
    )
    query_id: Mapped[str] = mapped_column(
        ForeignKey("search_queries.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String, nullable=False, default="github")
    provider_result_key: Mapped[str] = mapped_column(String, nullable=False)
    repository_full_name: Mapped[str] = mapped_column(String, nullable=False)
    repository_owner: Mapped[str] = mapped_column(String, nullable=False)
    repository_name: Mapped[str] = mapped_column(String, nullable=False)
    commit_sha: Mapped[str | None] = mapped_column(String, nullable=True)
    html_url: Mapped[str | None] = mapped_column(String, nullable=True)
    api_url: Mapped[str | None] = mapped_column(String, nullable=True)
    score: Mapped[float | None] = mapped_column(nullable=True)
    # Must already be redacted by the time it reaches this column -- enforced
    # by `storage.repositories.upsert_search_result`, not left to callers.
    raw_json_redacted: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    fetched_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)

    assessment: Mapped[Assessment] = orm_relationship(back_populates="search_results")
    query: Mapped[SearchQuery] = orm_relationship(back_populates="search_results")


class Repository(Base):
    __tablename__ = "repositories"
    __table_args__ = (
        UniqueConstraint("assessment_id", "provider", "full_name", name="uq_repository_identity"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("repo"))
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String, nullable=False, default="github")
    owner: Mapped[str] = mapped_column(String, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    full_name: Mapped[str] = mapped_column(String, nullable=False)
    canonical_url: Mapped[str] = mapped_column(String, nullable=False)
    clone_url: Mapped[str | None] = mapped_column(String, nullable=True)
    default_branch: Mapped[str | None] = mapped_column(String, nullable=True)
    visibility: Mapped[str | None] = mapped_column(String, nullable=True)
    is_private: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_fork: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_archived: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_disabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    parent_full_name: Mapped[str | None] = mapped_column(String, nullable=True)
    source_full_name: Mapped[str | None] = mapped_column(String, nullable=True)
    size_kb: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scope_status: Mapped[str] = mapped_column(String, nullable=False, default="discovered")
    acquisition_status: Mapped[str] = mapped_column(String, nullable=False, default="discovered")
    mirror_path: Mapped[str | None] = mapped_column(String, nullable=True)
    metadata_json_redacted: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)
    updated_at: Mapped[str] = mapped_column(
        String, nullable=False, default=utc_now_iso, onupdate=utc_now_iso
    )

    assessment: Mapped[Assessment] = orm_relationship(back_populates="repositories")
    commits: Mapped[list[Commit]] = orm_relationship(
        back_populates="repository", cascade="all, delete-orphan"
    )
    acquisitions: Mapped[list[RepositoryAcquisition]] = orm_relationship(
        back_populates="repository", cascade="all, delete-orphan"
    )
    scanner_runs: Mapped[list[ScannerRun]] = orm_relationship(
        back_populates="repository", cascade="all, delete-orphan"
    )
    findings: Mapped[list[Finding]] = orm_relationship(
        back_populates="repository", cascade="all, delete-orphan"
    )


class Commit(Base):
    __tablename__ = "commits"
    __table_args__ = (
        UniqueConstraint("repository_id", "sha", name="uq_commit_identity"),
        Index("ix_commits_sha", "sha"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("cmt"))
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False
    )
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False
    )
    sha: Mapped[str] = mapped_column(String, nullable=False)
    html_url: Mapped[str | None] = mapped_column(String, nullable=True)
    author_name: Mapped[str | None] = mapped_column(String, nullable=True)
    author_email_redacted: Mapped[str | None] = mapped_column(String, nullable=True)
    author_email_domain: Mapped[str | None] = mapped_column(String, nullable=True)
    author_date: Mapped[str | None] = mapped_column(String, nullable=True)
    committer_name: Mapped[str | None] = mapped_column(String, nullable=True)
    committer_email_redacted: Mapped[str | None] = mapped_column(String, nullable=True)
    committer_email_domain: Mapped[str | None] = mapped_column(String, nullable=True)
    committer_date: Mapped[str | None] = mapped_column(String, nullable=True)
    message_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json_redacted: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Commits are immutable historical facts once recorded -- no `updated_at`.
    created_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)

    assessment: Mapped[Assessment] = orm_relationship(back_populates="commits")
    repository: Mapped[Repository] = orm_relationship(back_populates="commits")


class RepositoryAcquisition(Base):
    """One clone/update attempt for a repository.

    A retried attempt gets its own row (`attempt` increments) rather than
    overwriting the previous one -- the table is a log of every attempt, not
    just the latest; `repositories.acquisition_status`/`mirror_path` (set by
    `storage.repositories.update_repository_acquisition`) carry the current
    state derived from the most recent attempt.
    """

    __tablename__ = "repository_acquisitions"
    __table_args__ = (
        UniqueConstraint("repository_id", "attempt", name="uq_repository_acquisition_identity"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("acq"))
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False
    )
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    started_at: Mapped[str | None] = mapped_column(String, nullable=True)
    completed_at: Mapped[str | None] = mapped_column(String, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    git_version: Mapped[str | None] = mapped_column(String, nullable=True)
    mirror_path: Mapped[str | None] = mapped_column(String, nullable=True)
    error_class: Mapped[str | None] = mapped_column(String, nullable=True)
    error_message_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    stdout_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    stderr_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)

    repository: Mapped[Repository] = orm_relationship(back_populates="acquisitions")


class ScannerRun(Base):
    """One scanner invocation against one repository mirror.

    `scan_config_hash` is not listed as a column in the original design
    sketch but *is* referenced by that sketch's own unique constraint --
    added here so the constraint can actually exist. Without it, changing
    `scanning.gitleaks.*` between runs (e.g. `scan_all_refs`) would silently
    collide with a `scanner_runs` row from a differently-configured run of
    the same scanner version and get skipped on `--resume` instead of
    re-scanning.
    """

    __tablename__ = "scanner_runs"
    __table_args__ = (
        UniqueConstraint(
            "repository_id",
            "scanner_name",
            "scanner_version",
            "scan_config_hash",
            name="uq_scanner_run_identity",
        ),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("scan"))
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False
    )
    scanner_name: Mapped[str] = mapped_column(String, nullable=False)
    scanner_version: Mapped[str] = mapped_column(String, nullable=False, default="unknown")
    scan_config_hash: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    started_at: Mapped[str | None] = mapped_column(String, nullable=True)
    completed_at: Mapped[str | None] = mapped_column(String, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    raw_output_path: Mapped[str | None] = mapped_column(String, nullable=True)
    redacted_output_path: Mapped[str | None] = mapped_column(String, nullable=True)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)

    repository: Mapped[Repository] = orm_relationship(back_populates="scanner_runs")
    raw_findings: Mapped[list[RawFinding]] = orm_relationship(
        back_populates="scanner_run", cascade="all, delete-orphan"
    )


class RawFinding(Base):
    """One raw scanner finding, already redacted before this row exists.
    The scanner-facing domain object with the same real-world meaning is
    `scanners.base.ScannerFinding` (distinct name to avoid clashing with
    this ORM class in the same import surface).
    """

    __tablename__ = "raw_findings"
    __table_args__ = (
        UniqueConstraint("scanner_run_id", "scanner_fingerprint", name="uq_raw_finding_identity"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("raw"))
    scanner_run_id: Mapped[str] = mapped_column(
        ForeignKey("scanner_runs.id", ondelete="CASCADE"), nullable=False
    )
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False
    )
    scanner_name: Mapped[str] = mapped_column(String, nullable=False)
    scanner_rule_id: Mapped[str] = mapped_column(String, nullable=False)
    scanner_fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    raw_json_redacted: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    normalized_status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    created_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)

    scanner_run: Mapped[ScannerRun] = orm_relationship(back_populates="raw_findings")


class Finding(Base):
    """Normalized finding. Not every Sec. 6 field is populated in v0.1 -- see
    `findings.normalize` module docstring for exactly which ones and why.
    """

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("assessment_id", "canonical_fingerprint", name="uq_finding_identity"),
        Index("ix_findings_assessment_severity", "assessment_id", "severity"),
        Index("ix_findings_repository_id", "repository_id"),
        Index("ix_findings_secret_fingerprint", "secret_fingerprint"),
        Index("ix_findings_canonical_fingerprint", "canonical_fingerprint"),
        Index("ix_findings_relationship", "relationship"),
        Index("ix_findings_status", "status"),
        Index("ix_findings_validation_status", "validation_status"),
        Index("ix_findings_triage_status", "triage_status"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("fnd"))
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False
    )
    canonical_fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    secret_fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    # One entry per scanner that has ever reported this canonical secret --
    # a single-element list in v0.1 (Gitleaks only), maintained so
    # cross-scanner merge (v0.2, TruffleHog/custom) needs no schema change.
    scanner_fingerprints: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False
    )
    repository_full_name: Mapped[str] = mapped_column(String, nullable=False)
    repository_url: Mapped[str] = mapped_column(String, nullable=False)
    commit_sha: Mapped[str | None] = mapped_column(String, nullable=True)
    commit_url: Mapped[str | None] = mapped_column(String, nullable=True)
    ref_name: Mapped[str | None] = mapped_column(String, nullable=True)
    file_path: Mapped[str | None] = mapped_column(String, nullable=True)
    line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rule_id: Mapped[str] = mapped_column(String, nullable=False)
    rule_name: Mapped[str | None] = mapped_column(String, nullable=True)
    secret_type: Mapped[str | None] = mapped_column(String, nullable=True)
    provider: Mapped[str | None] = mapped_column(String, nullable=True)
    severity: Mapped[str] = mapped_column(String, nullable=False, default="medium")
    base_confidence: Mapped[float | None] = mapped_column(nullable=True)
    scanner_confidence: Mapped[float | None] = mapped_column(nullable=True)
    # Weighted 0-100 scoring is the M7-in-v0.2 upgrade -- v0.1's
    # `correlate` sets `relationship` directly and leaves these null.
    correlation_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    final_confidence: Mapped[float | None] = mapped_column(nullable=True)
    relationship: Mapped[str] = mapped_column(String, nullable=False, default="discovered")
    status: Mapped[str] = mapped_column(String, nullable=False, default="detected")
    validation_status: Mapped[str] = mapped_column(String, nullable=False, default="unknown")
    # Best-effort min/max over occurrences (`storage.repositories.extend_finding_seen_range`)
    # -- not the full topology-aware lifecycle analysis of, which
    # is out of v0.1 scope.
    first_seen_commit_sha: Mapped[str | None] = mapped_column(String, nullable=True)
    first_seen_at: Mapped[str | None] = mapped_column(String, nullable=True)
    last_seen_commit_sha: Mapped[str | None] = mapped_column(String, nullable=True)
    last_seen_at: Mapped[str | None] = mapped_column(String, nullable=True)
    introduced_commit_sha: Mapped[str | None] = mapped_column(String, nullable=True)
    removed_commit_sha: Mapped[str | None] = mapped_column(String, nullable=True)
    still_present_default_branch: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    author_name: Mapped[str | None] = mapped_column(String, nullable=True)
    author_email_redacted: Mapped[str | None] = mapped_column(String, nullable=True)
    author_email_domain: Mapped[str | None] = mapped_column(String, nullable=True)
    committer_name: Mapped[str | None] = mapped_column(String, nullable=True)
    committer_email_redacted: Mapped[str | None] = mapped_column(String, nullable=True)
    commit_timestamp: Mapped[str | None] = mapped_column(String, nullable=True)
    # Our own display redaction (e.g. "sk-proj-********abcd") -- never the
    # scanner's raw `Secret`/`Match` field.
    redacted_match: Mapped[str | None] = mapped_column(String, nullable=True)
    redaction_strategy: Mapped[str | None] = mapped_column(String, nullable=True)
    # Populated starting M8 (evidence/generator.py) -- empty list until then.
    evidence_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # CLI-only case management -- a
    # distinct axis from `status`/`relationship`/`validation_status` above:
    # what the AppSec team has decided to *do* about this finding, not what
    # the secret's exposure/scope/liveness state is (core.types.TriageStatus
    # for the allowed values). `false_positive`/`suppressed` are excluded
    # from `notify`'s payload (M14) but never hidden from `report`/`stats`.
    triage_status: Mapped[str] = mapped_column(String, nullable=False, default="open")
    assigned_to: Mapped[str | None] = mapped_column(String, nullable=True)
    triage_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    triaged_at: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)
    updated_at: Mapped[str] = mapped_column(
        String, nullable=False, default=utc_now_iso, onupdate=utc_now_iso
    )

    repository: Mapped[Repository] = orm_relationship(back_populates="findings")
    occurrences: Mapped[list[FindingOccurrence]] = orm_relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    correlation_reasons: Mapped[list[CorrelationReason]] = orm_relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    evidence: Mapped[list[Evidence]] = orm_relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class FindingOccurrence(Base):
    """One place a finding's secret was seen: a specific repository, commit,
    file and line, found by a specific scanner. The same canonical finding accumulates one row
    per distinct location -- this is what lets `findings` stay one row per
    unique secret while still preserving every place it showed up.

    `commit_sha`/`file_path`/`line_start` are NOT NULL with empty/zero
    sentinels rather than nullable, for the same reason as
    `SearchQuery.partition_key`/`JobStep.entity_type` (see those models'
    comments): SQLite treats every NULL as distinct, which would silently
    break this table's whole reason for having a unique constraint.
    """

    __tablename__ = "finding_occurrences"
    __table_args__ = (
        UniqueConstraint(
            "finding_id",
            "repository_id",
            "commit_sha",
            "file_path",
            "line_start",
            "scanner_name",
            name="uq_finding_occurrence_identity",
        ),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("occ"))
    finding_id: Mapped[str] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False
    )
    commit_sha: Mapped[str] = mapped_column(String, nullable=False, default="")
    ref_name: Mapped[str | None] = mapped_column(String, nullable=True)
    file_path: Mapped[str] = mapped_column(String, nullable=False, default="")
    line_start: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scanner_name: Mapped[str] = mapped_column(String, nullable=False)
    scanner_run_id: Mapped[str | None] = mapped_column(
        ForeignKey("scanner_runs.id", ondelete="SET NULL"), nullable=True
    )
    first_detected_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)

    finding: Mapped[Finding] = orm_relationship(back_populates="occurrences")


class CorrelationReason(Base):
    """One explainable reason behind a finding's correlation decision --
    no correlation score may change without a reason row to explain it.

    Unique by `(finding_id, reason_type)` -- not in the original column
    list, added so `makeitbright correlate` re-run is idempotent (upsert
    instead of a growing duplicate trail), same "prefer deterministic IDs
    and idempotent writes" rationale as every other upsert table in this
    module.
    """

    __tablename__ = "correlation_reasons"
    __table_args__ = (
        UniqueConstraint("finding_id", "reason_type", name="uq_correlation_reason_identity"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("cr"))
    finding_id: Mapped[str] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    reason_type: Mapped[str] = mapped_column(String, nullable=False)
    weight: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    matched_indicator_type: Mapped[str | None] = mapped_column(String, nullable=True)
    matched_indicator_value_redacted: Mapped[str | None] = mapped_column(String, nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)

    finding: Mapped[Finding] = orm_relationship(back_populates="correlation_reasons")


class Evidence(Base):
    """One redacted evidence record for an in-scope finding.

    A row here is the DB-side index/summary of what `evidence.store` writes
    to disk under ``evidence/{finding_id}/`` (`evidence.json`,
    `context.redacted.txt`, `scanner.redacted.json`) -- `evidence_dir` holds
    that relative directory name so callers never need to re-derive it.
    Unique by `finding_id` alone: v0.1 generates exactly one evidence record
    per finding (`evidence_type="commit_line_context"` always), so this is
    also this table's natural idempotency key for a re-run.

    `object_id` is left null in v0.1 -- computing it needs a mirror-path
    lookup + git subprocess call the roadmap explicitly allows deferring.
    The column exists now so no migration is needed when that's added.
    """

    __tablename__ = "evidence"
    __table_args__ = (UniqueConstraint("finding_id", name="uq_evidence_finding"),)

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("evd"))
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    evidence_type: Mapped[str] = mapped_column(
        String, nullable=False, default="commit_line_context"
    )
    repository_full_name: Mapped[str] = mapped_column(String, nullable=False)
    repository_url: Mapped[str] = mapped_column(String, nullable=False)
    commit_sha: Mapped[str | None] = mapped_column(String, nullable=True)
    commit_url: Mapped[str | None] = mapped_column(String, nullable=True)
    file_path: Mapped[str | None] = mapped_column(String, nullable=True)
    line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    commit_timestamp: Mapped[str | None] = mapped_column(String, nullable=True)
    author_email_redacted: Mapped[str | None] = mapped_column(String, nullable=True)
    scanner_name: Mapped[str | None] = mapped_column(String, nullable=True)
    rule_id: Mapped[str | None] = mapped_column(String, nullable=True)
    secret_fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    redacted_context: Mapped[str] = mapped_column(Text, nullable=False)
    correlation_reasons_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    mirror_path_hash: Mapped[str | None] = mapped_column(String, nullable=True)
    object_id: Mapped[str | None] = mapped_column(String, nullable=True)
    evidence_dir: Mapped[str] = mapped_column(String, nullable=False)
    generated_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)
    created_at: Mapped[str] = mapped_column(String, nullable=False, default=utc_now_iso)

    finding: Mapped[Finding] = orm_relationship(back_populates="evidence")


class JobRun(Base):
    __tablename__ = "job_runs"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("job"))
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False
    )
    command: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    started_at: Mapped[str | None] = mapped_column(String, nullable=True)
    completed_at: Mapped[str | None] = mapped_column(String, nullable=True)
    config_hash: Mapped[str] = mapped_column(String, nullable=False)
    error_message_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)

    assessment: Mapped[Assessment] = orm_relationship(back_populates="job_runs")
    job_steps: Mapped[list[JobStep]] = orm_relationship(
        back_populates="job_run", cascade="all, delete-orphan"
    )


class JobStep(Base):
    __tablename__ = "job_steps"
    __table_args__ = (
        UniqueConstraint(
            "job_run_id", "stage", "entity_type", "entity_id", name="uq_job_step_identity"
        ),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("step"))
    job_run_id: Mapped[str] = mapped_column(
        ForeignKey("job_runs.id", ondelete="CASCADE"), nullable=False
    )
    stage: Mapped[str] = mapped_column(String, nullable=False)
    # Empty string (not NULL) for stage-level steps with no single entity --
    # same NULL-uniqueness rationale as SearchQuery.partition_key above.
    entity_type: Mapped[str] = mapped_column(String, nullable=False, default="")
    entity_id: Mapped[str] = mapped_column(String, nullable=False, default="")
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    lease_owner: Mapped[str | None] = mapped_column(String, nullable=True)
    lease_expires_at: Mapped[str | None] = mapped_column(String, nullable=True)
    started_at: Mapped[str | None] = mapped_column(String, nullable=True)
    completed_at: Mapped[str | None] = mapped_column(String, nullable=True)
    next_retry_at: Mapped[str | None] = mapped_column(String, nullable=True)
    error_class: Mapped[str | None] = mapped_column(String, nullable=True)
    error_message_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)

    job_run: Mapped[JobRun] = orm_relationship(back_populates="job_steps")
