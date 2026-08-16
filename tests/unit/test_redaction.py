"""Unit tests for makeitbright.security.redaction."""

from __future__ import annotations

from makeitbright.security.redaction import (
    RedactionStrategy,
    Redactor,
    redact_json,
    redact_secret,
    redact_text,
)


def test_redact_secret_full_strategy_returns_fixed_mask() -> None:
    assert redact_secret("sk-proj-abcdef123456", RedactionStrategy.FULL) == "********"


def test_redact_secret_fixed_length_strategy_returns_fixed_mask() -> None:
    assert redact_secret("anything", RedactionStrategy.FIXED_LENGTH) == "********"


def test_redact_secret_typed_strategy() -> None:
    assert redact_secret("abc", RedactionStrategy.TYPED, secret_type="openai_api_key") == (
        "<redacted:openai_api_key>"
    )
    assert redact_secret("abc", RedactionStrategy.TYPED) == "<redacted:secret>"


def test_redact_secret_prefix_suffix_strategy() -> None:
    secret = "sk-proj-abcdefghijklmnop"
    result = redact_secret(secret, RedactionStrategy.PREFIX_SUFFIX, prefix=8, suffix=4)
    assert result == "sk-proj-********mnop"


def test_redact_secret_accepts_string_strategy_value() -> None:
    assert redact_secret("x", "full") == "********"


def test_redact_text_masks_known_secret_shapes() -> None:
    text = "found key sk-proj-abcdefghijklmnopqrstuv in commit"
    redacted = redact_text(text)
    assert "sk-proj-" not in redacted
    assert "********" in redacted


def test_redact_text_masks_github_pat() -> None:
    text = "token=ghp_abcdefghijklmnopqrstuvwxyzABCDEF12"
    assert "ghp_" not in redact_text(text)


def test_redact_text_masks_aws_key() -> None:
    text = "AKIA1234567890ABCDEF is the access key"
    assert "AKIA1234567890ABCDEF" not in redact_text(text)


def test_redact_text_leaves_unrelated_text_untouched() -> None:
    text = "this is a perfectly normal log line with no secrets"
    assert redact_text(text) == text


def test_redact_json_masks_sensitive_keys_regardless_of_value_shape() -> None:
    payload = {"password": "hunter2", "note": "fine"}
    result = redact_json(payload)
    assert result["password"] == "********"
    assert result["note"] == "fine"


def test_redact_json_recurses_into_nested_structures() -> None:
    payload = {"outer": {"api_key": "sk-proj-abcdefghijklmnop", "list": ["ghp_" + "a" * 30]}}
    result = redact_json(payload)
    assert result["outer"]["api_key"] == "********"
    assert "ghp_" not in result["outer"]["list"][0]


def test_redactor_facade_matches_module_functions() -> None:
    redactor = Redactor()
    assert redactor.redact_secret("x", RedactionStrategy.FULL) == redact_secret(
        "x", RedactionStrategy.FULL
    )
    assert redactor.redact_text("plain") == redact_text("plain")
    assert redactor.redact_json({"a": 1}) == redact_json({"a": 1})
