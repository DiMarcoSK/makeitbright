"""Integration test: Alembic migrations applied against a real SQLite file.

Slower than the unit suite (spins up Alembic's migration runner for real, no
mocking) -- that's the point: this is the one place that proves
`apply_migrations()` produces a schema the ORM layer can actually use.
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import inspect

from makeitbright.storage import repositories as repo
from makeitbright.storage.db import apply_migrations, create_session_factory, create_sqlite_engine

_EXPECTED_TABLES = {
    "assessments",
    "search_queries",
    "search_results",
    "repositories",
    "commits",
    "job_runs",
    "job_steps",
    "repository_acquisitions",
    "scanner_runs",
    "raw_findings",
    "findings",
    "finding_occurrences",
    "correlation_reasons",
    "evidence",
    "alembic_version",
}


def test_apply_migrations_creates_all_tables(tmp_path: Path) -> None:
    db_path = tmp_path / "migrated.sqlite3"
    apply_migrations(f"sqlite:///{db_path}")

    engine = create_sqlite_engine(f"sqlite:///{db_path}")
    tables = set(inspect(engine).get_table_names())
    engine.dispose()

    assert _EXPECTED_TABLES <= tables


def test_apply_migrations_is_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "migrated_twice.sqlite3"
    url = f"sqlite:///{db_path}"
    apply_migrations(url)
    apply_migrations(url)  # must not raise or duplicate anything

    engine = create_sqlite_engine(url)
    tables = set(inspect(engine).get_table_names())
    engine.dispose()
    assert _EXPECTED_TABLES <= tables


def test_migrated_schema_supports_full_upsert_roundtrip(tmp_path: Path) -> None:
    """Proves the Alembic-created schema is actually usable by the ORM layer,
    not just structurally present -- exercises the same code path
    `storage.repositories` unit tests do, but against a migrated DB.
    """
    db_path = tmp_path / "roundtrip.sqlite3"
    apply_migrations(f"sqlite:///{db_path}")

    engine = create_sqlite_engine(f"sqlite:///{db_path}")
    factory = create_session_factory(engine)
    with factory() as session:
        assessment = repo.create_assessment(
            session, name="migrated-assessment", config_path="c.yaml", config_hash="sha256:x"
        )
        query = repo.upsert_search_query(
            session,
            assessment_id=assessment.id,
            search_type="commits",
            source_query="q",
            expanded_query="q",
        )
        result = repo.upsert_search_result(
            session,
            assessment_id=assessment.id,
            query_id=query.id,
            provider_result_key="commit:1",
            repository_full_name="acme/backend",
            repository_owner="acme",
            repository_name="backend",
        )
        repository = repo.upsert_repository(
            session,
            assessment_id=assessment.id,
            owner="acme",
            name="backend",
            full_name="acme/backend",
            canonical_url="https://github.com/acme/backend",
        )
        commit = repo.upsert_commit(
            session, assessment_id=assessment.id, repository_id=repository.id, sha="a" * 40
        )
        session.commit()

        assert repo.get_assessment(session, assessment.id) is not None
        assert repo.count_search_results(session, query.id) == 1
        assert repo.count_commits(session, repository.id) == 1
        assert result.query_id == query.id
        assert commit.repository_id == repository.id
    engine.dispose()
