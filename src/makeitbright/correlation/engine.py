"""Minimal scope correlation over normalized findings.

v0.1 makes a binary `relationship` decision per finding -- `in_scope` or
`out_of_scope`, never `potentially_related`/`confirmed_related` -- by
checking, in priority order:

1. Repository or owner denylisted -> `out_of_scope`.
2. Repository allowlisted -> `in_scope` (forced, highest priority).
3. Repository owner matches a configured `scope.organizations` entry ->
   `in_scope`.
4. Commit author/committer email domain matches a configured `scope.domains`
   entry -> `in_scope` ("Author/committer domain matches configured
   domain", +20 in the full model).
5. None of the above -> `out_of_scope`.

This deliberately does *not* read `repositories.scope_status` (set by
`github.deduplicate`, M4): that decision gates whether a repository was
worth *acquiring*, a different question from whether a *finding* inside it
should be *reported* as in-scope. A repository can be acquired because it
isn't denylisted, yet still produce only out-of-scope findings here if
nothing ties it to the assessed organization.

Every decision writes exactly one `correlation_reasons` row --
`weight` values match the scoring table even though v0.1 never
sums them into a score, so the table's vocabulary doesn't need to change
when the full weighted engine lands in v0.2.
"""

from __future__ import annotations

from dataclasses import dataclass

import structlog
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig, ScopeConfig
from makeitbright.correlation.indicators import (
    is_owner_denylisted,
    is_repository_allowlisted,
    is_repository_denylisted,
    matches_organization,
    matching_domain,
)
from makeitbright.storage import repositories as repo
from makeitbright.storage.models import Finding

logger = structlog.get_logger(__name__)


@dataclass
class CorrelateOutcome:
    findings_evaluated: int = 0
    in_scope: int = 0
    out_of_scope: int = 0


@dataclass(frozen=True)
class _Decision:
    relationship: str
    reason_type: str
    weight: int
    description: str
    matched_indicator_type: str | None = None
    matched_indicator_value: str | None = None


def run_correlate(session: Session, config: AppConfig, *, assessment_id: str) -> CorrelateOutcome:
    outcome = CorrelateOutcome()
    for finding in repo.findings_for_assessment(session, assessment_id):
        outcome.findings_evaluated += 1
        decision = _decide(finding, config.scope)

        repo.update_finding_relationship(session, finding.id, relationship=decision.relationship)
        repo.upsert_correlation_reason(
            session,
            finding_id=finding.id,
            reason_type=decision.reason_type,
            weight=decision.weight,
            description=decision.description,
            matched_indicator_type=decision.matched_indicator_type,
            matched_indicator_value=decision.matched_indicator_value,
        )
        session.commit()

        if decision.relationship == "in_scope":
            outcome.in_scope += 1
        else:
            outcome.out_of_scope += 1

        logger.info(
            "correlate_finding_decided",
            finding_id=finding.id,
            repository_full_name=finding.repository_full_name,
            relationship=decision.relationship,
            reason_type=decision.reason_type,
        )

    return outcome


def _decide(finding: Finding, scope: ScopeConfig) -> _Decision:
    full_name = finding.repository_full_name
    owner = full_name.partition("/")[0]

    if is_repository_denylisted(full_name, scope):
        return _Decision(
            relationship="out_of_scope",
            reason_type="repository_denylist",
            weight=0,
            description=f"repository {full_name!r} is explicitly denylisted",
            matched_indicator_type="repository",
            matched_indicator_value=full_name,
        )
    if is_owner_denylisted(owner, scope):
        return _Decision(
            relationship="out_of_scope",
            reason_type="owner_denylist",
            weight=0,
            description=f"repository owner {owner!r} is explicitly denylisted",
            matched_indicator_type="owner",
            matched_indicator_value=owner,
        )
    if is_repository_allowlisted(full_name, scope):
        return _Decision(
            relationship="in_scope",
            reason_type="repository_allowlist",
            weight=50,
            description=f"repository {full_name!r} is explicitly allowlisted",
            matched_indicator_type="repository",
            matched_indicator_value=full_name,
        )
    if matches_organization(owner, scope):
        return _Decision(
            relationship="in_scope",
            reason_type="organization_match",
            weight=35,
            description=f"repository owner {owner!r} matches an authorized organization",
            matched_indicator_type="organization",
            matched_indicator_value=owner,
        )
    domain = matching_domain(finding.author_email_domain, scope=scope)
    if domain:
        return _Decision(
            relationship="in_scope",
            reason_type="domain_match",
            weight=20,
            description=f"commit author email domain matches configured domain {domain!r}",
            matched_indicator_type="domain",
            matched_indicator_value=domain,
        )

    return _Decision(
        relationship="out_of_scope",
        reason_type="no_match",
        weight=0,
        description=(
            f"no scope indicator (allowlist, organization or domain) matched repository "
            f"{full_name!r}"
        ),
    )
