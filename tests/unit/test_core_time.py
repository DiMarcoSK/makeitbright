"""Unit tests for makeitbright.core.time."""

from __future__ import annotations

from datetime import datetime, timezone

from makeitbright.core.time import monotonic_ms, parse_iso, to_iso, utc_now, utc_now_iso


def test_utc_now_is_timezone_aware() -> None:
    now = utc_now()
    assert now.tzinfo is not None
    assert now.utcoffset().total_seconds() == 0


def test_to_iso_formats_naive_datetime_as_utc_with_z_suffix() -> None:
    naive = datetime(2026, 8, 13, 12, 0, 0)
    assert to_iso(naive) == "2026-08-13T12:00:00Z"


def test_to_iso_converts_aware_non_utc_datetime() -> None:
    from datetime import timedelta

    tz = timezone(timedelta(hours=-3))
    aware = datetime(2026, 8, 13, 9, 0, 0, tzinfo=tz)
    assert to_iso(aware) == "2026-08-13T12:00:00Z"


def test_utc_now_iso_matches_z_suffix_format() -> None:
    value = utc_now_iso()
    assert value.endswith("Z")
    assert "T" in value


def test_monotonic_ms_is_non_decreasing() -> None:
    a = monotonic_ms()
    b = monotonic_ms()
    assert b >= a


def test_parse_iso_z_suffix() -> None:
    dt = parse_iso("2026-08-13T12:00:00Z")
    assert dt is not None
    assert dt.tzinfo is not None
    assert dt.utcoffset().total_seconds() == 0
    assert (dt.year, dt.month, dt.day, dt.hour) == (2026, 8, 13, 12)


def test_parse_iso_numeric_offset() -> None:
    dt = parse_iso("2026-08-13T09:00:00-03:00")
    assert dt is not None
    assert to_iso(dt) == "2026-08-13T12:00:00Z"


def test_parse_iso_none_input_returns_none() -> None:
    assert parse_iso(None) is None


def test_parse_iso_empty_string_returns_none() -> None:
    assert parse_iso("") is None


def test_parse_iso_garbage_returns_none_without_raising() -> None:
    assert parse_iso("not-a-date") is None
