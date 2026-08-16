"""Unit tests for makeitbright.correlation.indicators.
"""

from __future__ import annotations

from makeitbright.config.models import ScopeConfig
from makeitbright.correlation.indicators import (
    is_owner_denylisted,
    is_repository_allowlisted,
    is_repository_denylisted,
    matches_organization,
    matching_domain,
)


def _scope(**overrides: object) -> ScopeConfig:
    defaults: dict[str, object] = dict(organizations=["acme"])
    defaults.update(overrides)
    return ScopeConfig(**defaults)  # type: ignore[arg-type]


def test_repository_denylist_is_case_insensitive() -> None:
    scope = _scope(repository_denylist=["Acme/Secret"])
    assert is_repository_denylisted("acme/secret", scope) is True
    assert is_repository_denylisted("acme/other", scope) is False


def test_owner_denylist_is_case_insensitive() -> None:
    scope = _scope(owner_denylist=["Contoso"])
    assert is_owner_denylisted("contoso", scope) is True
    assert is_owner_denylisted("acme", scope) is False


def test_repository_allowlist_is_case_insensitive() -> None:
    scope = _scope(repository_allowlist=["Acme/Backend"])
    assert is_repository_allowlisted("acme/backend", scope) is True
    assert is_repository_allowlisted("acme/frontend", scope) is False


def test_matches_organization_is_case_insensitive() -> None:
    scope = _scope(organizations=["Acme"])
    assert matches_organization("acme", scope) is True
    assert matches_organization("other", scope) is False


def test_matching_domain_returns_first_match() -> None:
    scope = _scope(domains=["example.com"])
    assert matching_domain("other.com", "example.com", scope=scope) == "example.com"


def test_matching_domain_none_when_no_match() -> None:
    scope = _scope(domains=["example.com"])
    assert matching_domain("other.com", None, scope=scope) is None


def test_matching_domain_ignores_none_entries() -> None:
    scope = _scope(domains=["example.com"])
    assert matching_domain(None, None, scope=scope) is None
