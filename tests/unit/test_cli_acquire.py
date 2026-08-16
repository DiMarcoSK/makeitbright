"""End-to-end CLI tests for `makeitbright acquire`.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from makeitbright.cli.app import app

runner = CliRunner()


def _init_source_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "--quiet", str(path)], check=True, capture_output=True)
    (path / "file.txt").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "."], check=True, capture_output=True)
    subprocess.run(
        [
            "git", "-C", str(path),
            "-c", "user.email=test@example.com", "-c", "user.name=Test",
            "commit", "--quiet", "-m", "init",
        ],
        check=True,
        capture_output=True,
    )
    return path


def _write_config(tmp_path: Path) -> Path:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""\
version: 1
project:
  name: acquire-cli-test
github:
  search:
    enabled: false
scope:
  organizations: ["acme"]
acquisition:
  enabled: true
  retries: 0
scanning:
  enabled: false
storage:
  root: {storage_root.as_posix()}
""",
        encoding="utf-8",
    )
    return config_path


def _seed_assessment_with_queued_repository(config_path: Path, *, clone_url: str) -> None:
    """Reach into storage directly to set up a `deduplicate`-queued
    repository -- CLI tests for `collect`/`deduplicate` already cover
    building this state through the earlier stages; this test focuses on
    `acquire` alone.
    """
    from makeitbright.config.loader import config_hash, load_config
    from makeitbright.storage import repositories as repo
    from makeitbright.storage.db import (
        apply_migrations,
        create_session_factory,
        create_sqlite_engine,
    )

    app_config = load_config(config_path)
    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(app_config.storage.database_url)
    session_factory = create_session_factory(engine)
    with session_factory() as session:
        assessment = repo.create_assessment(
            session,
            name=app_config.project.name,
            config_path=str(config_path),
            config_hash=config_hash(app_config),
        )
        repo.mark_assessment_started(session, assessment.id)
        repo.upsert_repository(
            session,
            assessment_id=assessment.id,
            owner="acme",
            name="backend",
            full_name="acme/backend",
            canonical_url=clone_url,
            clone_url=clone_url,
            acquisition_status="acquire_queued",
        )
        session.commit()
    engine.dispose()


def test_acquire_happy_path_exits_zero(tmp_path: Path) -> None:
    source = _init_source_repo(tmp_path / "source")
    config_path = _write_config(tmp_path)
    _seed_assessment_with_queued_repository(config_path, clone_url=str(source))

    result = runner.invoke(app, ["acquire", "--config", str(config_path)])

    assert result.exit_code == 0, result.output


def test_acquire_json_output_is_valid_json(tmp_path: Path) -> None:
    source = _init_source_repo(tmp_path / "source")
    config_path = _write_config(tmp_path)
    _seed_assessment_with_queued_repository(config_path, clone_url=str(source))

    result = runner.invoke(app, ["acquire", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "completed"
    assert payload["acquired"] == 1


def test_acquire_without_prior_search_exits_2(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)

    result = runner.invoke(app, ["acquire", "--config", str(config_path)])

    assert result.exit_code == 2


def test_acquire_disabled_in_config_exits_2(tmp_path: Path) -> None:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""\
version: 1
project:
  name: acquire-cli-test
github:
  search:
    enabled: false
scope:
  organizations: ["acme"]
acquisition:
  enabled: false
scanning:
  enabled: false
storage:
  root: {storage_root.as_posix()}
""",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["acquire", "--config", str(config_path)])

    assert result.exit_code == 2


def test_acquire_missing_git_binary_exits_30(tmp_path: Path) -> None:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""\
version: 1
project:
  name: acquire-cli-test
github:
  search:
    enabled: false
scope:
  organizations: ["acme"]
acquisition:
  enabled: true
  git_binary: mib-nonexistent-git
scanning:
  enabled: false
storage:
  root: {storage_root.as_posix()}
""",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["acquire", "--config", str(config_path)])

    assert result.exit_code == 30


def test_acquire_repository_failure_exits_10(tmp_path: Path) -> None:
    config_path = _write_config(tmp_path)
    _seed_assessment_with_queued_repository(config_path, clone_url=str(tmp_path / "does-not-exist"))

    result = runner.invoke(app, ["acquire", "--config", str(config_path)])

    assert result.exit_code == 10


def test_acquire_max_repositories_limits_processing(tmp_path: Path) -> None:
    from makeitbright.config.loader import config_hash, load_config
    from makeitbright.storage import repositories as repo
    from makeitbright.storage.db import (
        apply_migrations,
        create_session_factory,
        create_sqlite_engine,
    )

    source_a = _init_source_repo(tmp_path / "source-a")
    source_b = _init_source_repo(tmp_path / "source-b")
    config_path = _write_config(tmp_path)

    app_config = load_config(config_path)
    apply_migrations(app_config.storage.database_url)
    engine = create_sqlite_engine(app_config.storage.database_url)
    session_factory = create_session_factory(engine)
    with session_factory() as session:
        assessment = repo.create_assessment(
            session,
            name=app_config.project.name,
            config_path=str(config_path),
            config_hash=config_hash(app_config),
        )
        repo.mark_assessment_started(session, assessment.id)
        for full_name, clone_url in (("acme/a", str(source_a)), ("acme/b", str(source_b))):
            owner, name = full_name.split("/")
            repo.upsert_repository(
                session,
                assessment_id=assessment.id,
                owner=owner,
                name=name,
                full_name=full_name,
                canonical_url=clone_url,
                clone_url=clone_url,
                acquisition_status="acquire_queued",
            )
        session.commit()
    engine.dispose()

    result = runner.invoke(
        app, ["acquire", "--config", str(config_path), "--max-repositories", "1", "--json"]
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["repositories_seen"] == 1
