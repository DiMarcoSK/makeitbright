"""SQLite engine setup and migration execution.

Application code should reach the database only through `apply_migrations`
(Alembic-driven, versioned) -- never through ad-hoc `Base.metadata.create_all`
at runtime, so schema changes stay auditable and reproducible across
assessments. `create_all_for_tests` exists purely to keep unit tests for the
ORM/upsert layer fast and independent of the migration chain; production code
must not call it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

_SQLITE_PREFIX = "sqlite:///"


def ensure_sqlite_parent_dir(database_url: str) -> None:
    """For file-based ``sqlite:///path`` URLs, create the parent directory
    before a connection is attempted (SQLite does not do this itself).
    In-memory URLs (``sqlite:///:memory:`` / ``sqlite://``) are a no-op.
    """
    if not database_url.startswith(_SQLITE_PREFIX):
        return
    path_part = database_url[len(_SQLITE_PREFIX) :]
    if not path_part or path_part == ":memory:":
        return
    Path(path_part).parent.mkdir(parents=True, exist_ok=True)


def create_sqlite_engine(
    database_url: str,
    *,
    wal: bool = True,
    busy_timeout_ms: int = 5000,
    echo: bool = False,
) -> Engine:
    """Create a SQLite engine with the pragmas required by :
    ``foreign_keys=ON``, ``journal_mode=WAL`` (optional), ``busy_timeout``,
    ``synchronous=NORMAL``.

    Pragmas are set on every new DBAPI connection via an event listener --
    they are per-connection state in SQLite (`journal_mode` is persisted in
    the file, but re-asserting it is a harmless no-op).
    """
    ensure_sqlite_parent_dir(database_url)
    engine = create_engine(database_url, echo=echo, future=True)

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            if wal:
                cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
            cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


def apply_migrations(database_url: str, *, revision: str = "head") -> None:
    """Run Alembic migrations up to `revision` (default: the latest) against
    `database_url`.

    Builds an Alembic `Config` programmatically, pointing `script_location`
    at the `storage/migrations` directory that ships alongside this module,
    so this works the same whether makeitbright is run from a repo checkout
    or an installed package -- no reliance on a repo-root `alembic.ini` at
    runtime.
    """
    # Imported lazily: alembic's `command`/`config` modules are only needed
    # on this path, not by every process that imports `storage.db`.
    from alembic import command
    from alembic.config import Config

    ensure_sqlite_parent_dir(database_url)
    migrations_dir = Path(__file__).resolve().parent / "migrations"
    cfg = Config()
    cfg.set_main_option("script_location", str(migrations_dir))
    cfg.set_main_option("sqlalchemy.url", database_url)
    command.upgrade(cfg, revision)


def create_all_for_tests(engine: Engine) -> None:
    """Create every table directly from the ORM metadata, bypassing Alembic.

    Test-only shortcut: production code must call `apply_migrations` instead
    so the schema stays defined by versioned migrations.
    """
    from makeitbright.storage.models import Base

    Base.metadata.create_all(engine)
