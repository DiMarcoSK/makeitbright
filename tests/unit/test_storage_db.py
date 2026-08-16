"""Unit tests for makeitbright.storage.db."""

from __future__ import annotations

from pathlib import Path

from makeitbright.storage.db import create_sqlite_engine, ensure_sqlite_parent_dir


def test_ensure_sqlite_parent_dir_creates_missing_directory(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "dir" / "db.sqlite3"
    ensure_sqlite_parent_dir(f"sqlite:///{db_path}")
    assert db_path.parent.is_dir()


def test_ensure_sqlite_parent_dir_noop_for_memory_url() -> None:
    ensure_sqlite_parent_dir("sqlite:///:memory:")  # must not raise


def test_ensure_sqlite_parent_dir_noop_for_non_sqlite_url() -> None:
    ensure_sqlite_parent_dir("postgresql://localhost/db")  # must not raise


def test_engine_sets_required_pragmas(tmp_path: Path) -> None:
    db_path = tmp_path / "pragma_test.sqlite3"
    engine = create_sqlite_engine(f"sqlite:///{db_path}", wal=True, busy_timeout_ms=1234)
    with engine.connect() as conn:
        foreign_keys = conn.exec_driver_sql("PRAGMA foreign_keys").scalar()
        journal_mode = conn.exec_driver_sql("PRAGMA journal_mode").scalar()
        synchronous = conn.exec_driver_sql("PRAGMA synchronous").scalar()
        busy_timeout = conn.exec_driver_sql("PRAGMA busy_timeout").scalar()
    assert foreign_keys == 1
    assert str(journal_mode).lower() == "wal"
    assert synchronous == 1  # NORMAL
    assert busy_timeout == 1234
    engine.dispose()


def test_engine_wal_disabled_when_requested(tmp_path: Path) -> None:
    db_path = tmp_path / "no_wal.sqlite3"
    engine = create_sqlite_engine(f"sqlite:///{db_path}", wal=False)
    with engine.connect() as conn:
        journal_mode = conn.exec_driver_sql("PRAGMA journal_mode").scalar()
    assert str(journal_mode).lower() != "wal"
    engine.dispose()


def test_engine_creates_parent_directory(tmp_path: Path) -> None:
    db_path = tmp_path / "deep" / "path" / "db.sqlite3"
    engine = create_sqlite_engine(f"sqlite:///{db_path}")
    with engine.connect():
        pass
    assert db_path.parent.is_dir()
    engine.dispose()
