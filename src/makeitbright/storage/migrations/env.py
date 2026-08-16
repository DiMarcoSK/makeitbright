"""Alembic environment.

Used two ways:
  - `alembic upgrade/downgrade/revision ...` from the repo root during
    development (reads `sqlalchemy.url` from `alembic.ini`).
  - `makeitbright.storage.db.apply_migrations` at runtime, which builds a
    `Config` programmatically (script_location pointing here, sqlalchemy.url
    set to the assessment's actual database) -- no ini file involved.

Either way, `target_metadata` is `storage.models.Base.metadata`, so
`alembic revision --autogenerate` reflects the ORM models directly.
"""

from __future__ import annotations

from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from makeitbright.storage.models import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        # `render_as_batch` lets Alembic emulate ALTER TABLE on SQLite (via
        # copy-and-swap) since SQLite's own ALTER support is very limited --
        # needed for any migration after this one that isn't a plain CREATE.
        context.configure(
            connection=connection, target_metadata=target_metadata, render_as_batch=True
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
