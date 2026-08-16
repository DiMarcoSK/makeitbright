"""Unit tests for makeitbright.security.fingerprint."""

from __future__ import annotations

from pathlib import Path

import pytest

from makeitbright.security.fingerprint import (
    PEPPER_BYTES,
    fingerprint,
    generate_pepper,
    load_or_create_pepper,
    short_fingerprint,
)


def test_generate_pepper_has_expected_length() -> None:
    assert len(generate_pepper()) == PEPPER_BYTES


def test_generate_pepper_is_random() -> None:
    assert generate_pepper() != generate_pepper()


def test_fingerprint_is_stable_for_same_secret_and_pepper() -> None:
    pepper = generate_pepper()
    assert fingerprint("sk-proj-abc123", pepper) == fingerprint("sk-proj-abc123", pepper)


def test_fingerprint_differs_for_different_pepper() -> None:
    a = fingerprint("same-secret", generate_pepper())
    b = fingerprint("same-secret", generate_pepper())
    assert a != b


def test_fingerprint_differs_for_different_secret() -> None:
    pepper = generate_pepper()
    assert fingerprint("secret-a", pepper) != fingerprint("secret-b", pepper)


def test_fingerprint_format() -> None:
    value = fingerprint("x", generate_pepper())
    assert value.startswith("hmac_sha256:")
    digest = value.split(":", 1)[1]
    assert len(digest) == 64  # sha256 hex digest length
    int(digest, 16)  # must be valid hex


def test_short_fingerprint_truncates_to_requested_length() -> None:
    value = fingerprint("x", generate_pepper())
    assert len(short_fingerprint(value)) == 12
    assert len(short_fingerprint(value, length=6)) == 6
    assert value.endswith(short_fingerprint(value, length=64))


def test_load_or_create_pepper_persists_across_calls(tmp_path: Path) -> None:
    pepper_path = tmp_path / "pepper.bin"
    first = load_or_create_pepper(pepper_path)
    second = load_or_create_pepper(pepper_path)
    assert first == second
    assert pepper_path.exists()


def test_load_or_create_pepper_rejects_corrupt_file(tmp_path: Path) -> None:
    pepper_path = tmp_path / "pepper.bin"
    pepper_path.write_bytes(b"too-short")
    with pytest.raises(ValueError):
        load_or_create_pepper(pepper_path)
