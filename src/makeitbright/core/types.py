"""Shared type aliases, the severity vocabulary and identifier generation.

`Severity` lives here (rather than in the not-yet-built `findings` module)
because it is already needed by `config.models` (custom scanner rules carry a
severity) and will be reused as-is once `findings/models.py` exists. Putting
shared vocabulary in `core` avoids a forward dependency from `config` onto
`findings`.
"""

from __future__ import annotations

import os
import time
from enum import StrEnum

PathLike = str | os.PathLike[str]
JSONValue = None | bool | int | float | str | list["JSONValue"] | dict[str, "JSONValue"]
JSONObject = dict[str, JSONValue]


class Severity(StrEnum):
    """Finding/rule severity, ordered from least to most severe."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def max_severity(*severities: Severity) -> Severity:
    """Return the highest-ranked severity, per the enum's declared ordering.

    Used by the (future) severity-calculation logic:
    ``final_severity = max(rule_default_severity, scanner_severity, ...)``.
    """
    if not severities:
        raise ValueError("max_severity() requires at least one Severity")
    return max(severities, key=lambda s: _SEVERITY_ORDER[s])


def severity_at_least(candidate: Severity, minimum: Severity) -> bool:
    """`candidate` is at or above `minimum` in the ordering.

    Severity is stored as a plain string column (`findings.severity`), so a
    SQL `>=` comparison would sort alphabetically, not by real severity --
    callers needing a SQL filter compute the qualifying set in Python with this
    and pass it to `.in_` instead.
    """
    return _SEVERITY_ORDER[candidate] >= _SEVERITY_ORDER[minimum]


class TriageStatus(StrEnum):
    """CLI-only case-management disposition of a finding -- a distinct axis
    from `Finding.status` (exposure lifecycle:
    detected/historically_exposed/still_present/...) and
    `Finding.relationship` (scope classification): this is "what has the
    AppSec team decided to do about it," not "is the secret still live" or
    "does it belong to our org."
    """

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    FALSE_POSITIVE = "false_positive"
    SUPPRESSED = "suppressed"
    REMEDIATED = "remediated"


# Crockford base32: excludes I, L, O, U to avoid transcription ambiguity.
_CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _encode_crockford(value: int, length: int) -> str:
    chars = []
    for _ in range(length):
        value, rem = divmod(value, 32)
        chars.append(_CROCKFORD_ALPHABET[rem])
    return "".join(reversed(chars))


def new_ulid() -> str:
    """Generate a 26-character ULID: 48-bit millisecond timestamp + 80 bits
    of randomness, Crockford base32 encoded.

    ULIDs sort lexicographically by creation time, which keeps IDs like
    ``asm_01H...`` / ``fnd_01H...`` roughly ordered on disk and in indexes
    without a separate auto-increment column.
    """
    timestamp_ms = time.time_ns() // 1_000_000
    randomness = int.from_bytes(os.urandom(10), "big")
    return _encode_crockford(timestamp_ms, 10) + _encode_crockford(randomness, 16)


def new_id(prefix: str) -> str:
    """Generate a prefixed identifier, e.g. ``new_id("asm")`` -> ``asm_01J...``."""
    if not prefix or not prefix.isalnum():
        raise ValueError(f"id prefix must be a non-empty alphanumeric string, got {prefix!r}")
    return f"{prefix}_{new_ulid()}"
