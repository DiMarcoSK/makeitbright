"""HMAC-SHA256 fingerprinting with a per-assessment pepper.

Fingerprints let the rest of the system deduplicate and correlate secrets
across commits and scanners without ever storing the plaintext value. The
pepper is generated once per assessment and never reused across assessments;
deleting it makes future same-secret matching for that assessment impossible
 -- callers should warn before removing it.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path

from makeitbright.security.paths import safe_touch_restricted

PEPPER_BYTES = 32
_FINGERPRINT_PREFIX = "hmac_sha256:"


def generate_pepper() -> bytes:
    """Generate a new random pepper."""
    return os.urandom(PEPPER_BYTES)


def fingerprint(secret: str, pepper: bytes) -> str:
    """Compute a stable HMAC-SHA256 fingerprint for `secret`, prefixed with
    the algorithm name.
    """
    digest = hmac.new(pepper, secret.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{_FINGERPRINT_PREFIX}{digest}"


def short_fingerprint(fingerprint_value: str, length: int = 12) -> str:
    """Truncate a fingerprint for display in reports.
    """
    digest = fingerprint_value.split(":", 1)[-1]
    return digest[:length]


def load_or_create_pepper(path: Path) -> bytes:
    """Load the pepper stored at `path`, generating and persisting one on
    first use. Stored as raw bytes with best-effort restrictive permissions.
    """
    if path.exists():
        data = path.read_bytes()
        if len(data) != PEPPER_BYTES:
            raise ValueError(f"pepper file {path} has unexpected length {len(data)}")
        return data
    pepper = generate_pepper()
    safe_touch_restricted(path)
    path.write_bytes(pepper)
    return pepper
