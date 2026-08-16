"""HMAC canonical fingerprint computation + finding/occurrence persistence
with dedup.
"""

from __future__ import annotations

import dataclasses

from sqlalchemy.orm import Session

from makeitbright.core.types import Severity
from makeitbright.findings.normalize import normalize_raw_finding
from makeitbright.scanners.base import ScannerFinding
from makeitbright.security.fingerprint import fingerprint as hmac_fingerprint
from makeitbright.storage import repositories as repo
from makeitbright.storage.models import Repository


def compute_canonical_fingerprint(
    secret_fingerprint: str, *, rule_id: str, repository_id: str, pepper: bytes
) -> str:
    """`deduplication.canonical_strategy=secret_rule_repository` -- the only
    strategy `config.models.DeduplicationConfig` allows in v0.1: the same
    secret value is a *different* finding if it appears under a different
    rule or in a different repository. Re-hashed through HMAC again (rather
    than just concatenating `secret_fingerprint` in the clear) so the
    canonical key doesn't leak any more structure than the fingerprint
    already does.
    """
    basis = f"{secret_fingerprint}:{rule_id}:{repository_id}"
    return hmac_fingerprint(basis, pepper)


def persist_raw_finding(
    session: Session,
    raw: ScannerFinding,
    *,
    repository: Repository,
    assessment_id: str,
    pepper: bytes,
    validation_status: str = "not_attempted",
) -> bool:
    """Upsert `raw` as a `findings` row plus a `finding_occurrences` row for
    this specific location. Returns `True` if a *new* finding was created,
    `False` if an existing finding (same `canonical_fingerprint`) gained a
    new occurrence instead.

    `validation_status` is whatever
    `scanners.manager` already got back from `ValidationManager.validate`
    for this raw finding -- this function never touches secret material
    itself, only the resulting status string. `validation_status=="active"`
    bumps severity to `critical`, the one deliberately narrow hook into
    severity this milestone builds
    -- not the full weighted correlation engine, which stays out of scope.
    """
    canonical_fingerprint = compute_canonical_fingerprint(
        raw.secret_fingerprint,
        rule_id=raw.scanner_rule_id,
        repository_id=repository.id,
        pepper=pepper,
    )
    normalized = normalize_raw_finding(raw, repository=repository)
    if validation_status == "active":
        normalized = dataclasses.replace(
            normalized, validation_status=validation_status, severity=Severity.CRITICAL
        )
    else:
        normalized = dataclasses.replace(normalized, validation_status=validation_status)

    existing = repo.find_finding_by_canonical_fingerprint(
        session, assessment_id=assessment_id, canonical_fingerprint=canonical_fingerprint
    )
    scanner_fingerprints = set(existing.scanner_fingerprints) if existing else set()
    scanner_fingerprints.add(raw.scanner_fingerprint)

    finding = repo.upsert_finding(
        session,
        assessment_id=assessment_id,
        canonical_fingerprint=canonical_fingerprint,
        scanner_fingerprints=sorted(scanner_fingerprints),
        normalized=normalized,
    )
    repo.upsert_finding_occurrence(
        session,
        finding_id=finding.id,
        repository_id=repository.id,
        commit_sha=normalized.commit_sha or "",
        file_path=normalized.file_path or "",
        line_start=normalized.line_start or 0,
        line_end=normalized.line_end,
        scanner_name=normalized.scanner_name,
        ref_name=None,
    )
    repo.extend_finding_seen_range(
        session, finding.id, commit_sha=normalized.commit_sha, timestamp=normalized.commit_timestamp
    )
    return existing is None
