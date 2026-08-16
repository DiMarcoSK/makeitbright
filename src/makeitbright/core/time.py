"""UTC-aware time helpers used across storage, logging and reporting.

All timestamps persisted or reported by makeitbright are UTC; naive datetimes
are treated as a bug magnet and converted explicitly wherever they might
appear (e.g. values coming from third-party libraries).
"""

from __future__ import annotations

import time
from datetime import UTC, datetime


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(UTC)


def to_iso(dt: datetime) -> str:
    """Format `dt` as an ISO-8601 UTC timestamp, e.g. ``2026-08-13T12:00:00Z``.

    Naive datetimes are assumed to already be UTC; aware datetimes are
    converted. This matches the timestamp format used throughout every
    JSON schema in the project.
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def utc_now_iso() -> str:
    """Shorthand for ``to_iso(utc_now())``."""
    return to_iso(utc_now())


def monotonic_ms() -> int:
    """Monotonic clock reading in milliseconds, for duration measurements.

    Never use this for wall-clock/persisted timestamps -- it has no fixed
    epoch and is only meaningful as a difference between two readings.
    """
    return time.monotonic_ns() // 1_000_000


def parse_iso(value: str | None) -> datetime | None:
    """Best-effort parse of a third-party timestamp string (e.g. a
    scanner's commit `Date` field) into an aware UTC datetime. Never
    raises -- returns `None` for anything that doesn't parse, which callers
    treat as "no usable timestamp" rather than an error.
    """
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
