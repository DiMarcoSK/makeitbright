"""Scope indicator matching.

v0.1 implements only the "minimal" subset keeps
in scope: binary allow/deny on repository/owner, plus organization and
domain membership as same-strength positive signals -- no weighted scoring
across the full indicator set (emails, usernames, company/project/package
names) yet, that's the M7-in-v0.2 upgrade.

This is the single authoritative definition of "denylisted"/"allowlisted"
in the codebase -- `github.deduplicate` (the M4 acquisition-queue prefilter)
and `correlation.engine` (the M7 finding-relationship decision) both import
from here rather than keeping their own copies, so the two decisions can
never silently drift apart on what a denylist entry means.
"""

from __future__ import annotations

from makeitbright.config.models import ScopeConfig


def normalize(value: str) -> str:
    return value.strip().lower()


def is_repository_denylisted(full_name: str, scope: ScopeConfig) -> bool:
    return normalize(full_name) in {normalize(x) for x in scope.repository_denylist}


def is_owner_denylisted(owner: str, scope: ScopeConfig) -> bool:
    return normalize(owner) in {normalize(x) for x in scope.owner_denylist}


def is_repository_allowlisted(full_name: str, scope: ScopeConfig) -> bool:
    return normalize(full_name) in {normalize(x) for x in scope.repository_allowlist}


def matches_organization(owner: str, scope: ScopeConfig) -> bool:
    return normalize(owner) in {normalize(x) for x in scope.organizations}


def matching_domain(*email_domains: str | None, scope: ScopeConfig) -> str | None:
    """Return the first configured domain that
    matches one of `email_domains`, or `None` if none do.
    """
    configured = {normalize(x) for x in scope.domains}
    for domain in email_domains:
        if domain and normalize(domain) in configured:
            return domain
    return None
