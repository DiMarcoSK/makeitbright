"""Unit tests for makeitbright.config.models."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from makeitbright.config.models import AppConfig, CustomRuleConfig


def _minimal_kwargs(**overrides: object) -> dict:
    base = {
        "project": {"name": "test-assessment"},
        "github": {"search": {"queries": [{"id": "q1", "query": '"sk-proj-"'}]}},
        "scope": {"organizations": ["acme"]},
    }
    base.update(overrides)
    return base


def test_minimal_valid_config_builds() -> None:
    config = AppConfig(**_minimal_kwargs())
    assert config.version == 1
    assert config.project.name == "test-assessment"


def test_unknown_top_level_field_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AppConfig(**_minimal_kwargs(totally_made_up_field=True))


def test_unsupported_version_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AppConfig(**_minimal_kwargs(version=2))


def test_scope_requires_at_least_one_indicator_when_not_discovery() -> None:
    with pytest.raises(ValidationError, match="scope"):
        AppConfig(**_minimal_kwargs(scope={"mode": "cautious"}))


def test_scope_discovery_mode_bypasses_indicator_requirement() -> None:
    config = AppConfig(**_minimal_kwargs(scope={"mode": "discovery"}))
    assert config.scope.mode == "discovery"


def test_scope_allowlist_alone_satisfies_indicator_requirement() -> None:
    config = AppConfig(
        **_minimal_kwargs(scope={"repository_allowlist": ["acme/backend"]})
    )
    assert config.scope.repository_allowlist == ["acme/backend"]


def test_search_enabled_requires_query_or_import_file() -> None:
    with pytest.raises(ValidationError, match="github.search"):
        AppConfig(**_minimal_kwargs(github={"search": {"enabled": True, "queries": []}}))


def test_search_disabled_does_not_require_queries() -> None:
    config = AppConfig(**_minimal_kwargs(github={"search": {"enabled": False, "queries": []}}))
    assert config.github.search.enabled is False


def test_search_import_files_alone_satisfies_requirement() -> None:
    config = AppConfig(
        **_minimal_kwargs(
            github={"search": {"enabled": True, "queries": [], "import_files": ["export.json"]}}
        )
    )
    assert config.github.search.import_files


def test_duplicate_query_ids_rejected() -> None:
    with pytest.raises(ValidationError, match="unique"):
        AppConfig(
            **_minimal_kwargs(
                github={
                    "search": {
                        "queries": [
                            {"id": "dup", "query": "a"},
                            {"id": "dup", "query": "b"},
                        ]
                    }
                }
            )
        )


def test_retain_unredacted_scanner_output_forbidden() -> None:
    with pytest.raises(ValidationError, match="forbidden"):
        AppConfig(**_minimal_kwargs(security={"retain_unredacted_scanner_output": True}))


def test_validation_enabled_requires_providers() -> None:
    with pytest.raises(ValidationError, match="providers"):
        AppConfig(**_minimal_kwargs(validation={"enabled": True, "providers": {}}))


def test_validation_enabled_with_providers_is_accepted() -> None:
    config = AppConfig(
        **_minimal_kwargs(validation={"enabled": True, "providers": {"github": {"enabled": True}}})
    )
    assert config.validation.enabled is True
    assert config.validation.providers.github.enabled is True
    assert config.validation.providers.aws.enabled is False


def test_validation_providers_rejects_unknown_provider_name() -> None:
    # `providers` is a real typed schema (aws/github/stripe only), not an
    # open `dict[str, Any]`.
    with pytest.raises(ValidationError):
        AppConfig(
            **_minimal_kwargs(
                validation={"enabled": True, "providers": {"openai": {"enabled": True}}}
            )
        )


def test_validation_barred_in_discovery_mode() -> None:
    with pytest.raises(ValidationError, match="discovery"):
        AppConfig(
            **_minimal_kwargs(
                scope={"mode": "discovery"},
                validation={"enabled": True, "providers": {"github": {"enabled": True}}},
            )
        )


def test_validation_disabled_is_allowed_in_discovery_mode() -> None:
    config = AppConfig(**_minimal_kwargs(scope={"mode": "discovery"}))
    assert config.validation.enabled is False


def test_alerting_webhook_url_must_be_https() -> None:
    with pytest.raises(ValidationError, match="https"):
        AppConfig(
            **_minimal_kwargs(
                alerting={"enabled": True, "webhook_url": "http://hooks.example.com/x"}
            )
        )


def test_alerting_webhook_url_rejects_localhost() -> None:
    with pytest.raises(ValidationError, match="blocked"):
        AppConfig(
            **_minimal_kwargs(alerting={"enabled": True, "webhook_url": "https://localhost/x"})
        )


def test_alerting_webhook_url_rejects_loopback_ip() -> None:
    with pytest.raises(ValidationError, match="blocked"):
        AppConfig(
            **_minimal_kwargs(alerting={"enabled": True, "webhook_url": "https://127.0.0.1/x"})
        )


def test_alerting_webhook_url_rejects_private_ip() -> None:
    with pytest.raises(ValidationError, match="blocked"):
        AppConfig(
            **_minimal_kwargs(alerting={"enabled": True, "webhook_url": "https://10.0.0.5/x"})
        )


def test_alerting_webhook_url_accepts_public_https() -> None:
    config = AppConfig(
        **_minimal_kwargs(
            alerting={"enabled": True, "webhook_url": "https://hooks.example.com/incoming/x"}
        )
    )
    assert config.alerting.enabled is True


def test_alerting_enabled_requires_webhook_url() -> None:
    with pytest.raises(ValidationError, match="webhook_url"):
        AppConfig(**_minimal_kwargs(alerting={"enabled": True}))


def test_alerting_disabled_by_default() -> None:
    config = AppConfig(**_minimal_kwargs())
    assert config.alerting.enabled is False
    assert config.alerting.webhook_url is None


def test_correlation_thresholds_must_be_ordered() -> None:
    with pytest.raises(ValidationError, match="thresholds"):
        AppConfig(
            **_minimal_kwargs(
                correlation={
                    "thresholds": {
                        "out_of_scope_max": 50,
                        "potentially_related_min": 25,
                        "confirmed_related_min": 50,
                        "in_scope_min": 75,
                    }
                }
            )
        )


def test_storage_root_rejects_path_traversal() -> None:
    with pytest.raises(ValidationError, match=r"\.\."):
        AppConfig(**_minimal_kwargs(storage={"root": "../../outside"}))


def test_token_env_must_look_like_env_var_name() -> None:
    with pytest.raises(ValidationError):
        AppConfig(**_minimal_kwargs(github={"auth": {"token_env": "not-an-env-var"}}))


def test_github_endpoint_must_be_http() -> None:
    with pytest.raises(ValidationError):
        AppConfig(**_minimal_kwargs(github={"auth": {"endpoint": "ftp://example.com"}}))


def test_scanner_order_rejects_duplicates() -> None:
    with pytest.raises(ValidationError, match="duplicate"):
        AppConfig(
            **_minimal_kwargs(scanning={"scanner_order": ["gitleaks", "gitleaks", "custom"]})
        )


def test_custom_rule_invalid_regex_rejected() -> None:
    with pytest.raises(ValidationError, match="regex"):
        CustomRuleConfig(id="bad", name="Bad", regex="(unclosed", secret_type="api_key")


def test_custom_rule_valid_regex_accepted() -> None:
    rule = CustomRuleConfig(
        id="ok", name="OK", regex=r"\bsk-proj-[A-Za-z0-9_-]{20,}\b", secret_type="api_key"
    )
    assert rule.severity.value == "medium"


def test_custom_rule_validator_alias_and_field_name_both_work() -> None:
    from_alias = CustomRuleConfig(
        id="a", name="A", regex="abc", secret_type="api_key", validator=None
    )
    from_field = CustomRuleConfig(
        id="b", name="B", regex="abc", secret_type="api_key", validator_name="my_validator"
    )
    assert from_alias.validator_name is None
    assert from_field.validator_name == "my_validator"
