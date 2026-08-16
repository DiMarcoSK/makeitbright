"""Unit tests for makeitbright.core.types."""

from __future__ import annotations

import pytest

from makeitbright.core.types import Severity, max_severity, new_id, new_ulid


def test_new_ulid_is_26_chars_and_crockford_base32() -> None:
    value = new_ulid()
    assert len(value) == 26
    assert value == value.upper()
    assert set(value) <= set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")


def test_new_ulid_is_unique_across_calls() -> None:
    values = {new_ulid() for _ in range(100)}
    assert len(values) == 100


def test_new_ulid_is_roughly_sortable_by_time() -> None:
    # ULID only guarantees ordering by its millisecond timestamp prefix, not
    # sub-millisecond ordering (the random tail is unordered) -- sleep across
    # a millisecond boundary before comparing.
    import time

    a = new_ulid()
    time.sleep(0.005)
    b = new_ulid()
    assert a < b


def test_new_id_prefixes_and_underscores() -> None:
    identifier = new_id("asm")
    assert identifier.startswith("asm_")
    assert len(identifier) == len("asm_") + 26


def test_new_id_rejects_empty_or_non_alnum_prefix() -> None:
    with pytest.raises(ValueError):
        new_id("")
    with pytest.raises(ValueError):
        new_id("bad-prefix")


def test_max_severity_orders_correctly() -> None:
    assert max_severity(Severity.LOW, Severity.CRITICAL, Severity.INFO) == Severity.CRITICAL
    assert max_severity(Severity.INFO) == Severity.INFO


def test_max_severity_requires_at_least_one_argument() -> None:
    with pytest.raises(ValueError):
        max_severity()
