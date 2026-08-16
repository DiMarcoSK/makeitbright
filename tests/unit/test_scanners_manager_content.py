"""Unit tests for makeitbright.scanners.manager's content-mode scan path.

Uses `fake_gitleaks_binary` (tests/conftest.py) for the scanner subprocess
and `respx` for the GitHub
commit-fetch API calls -- no real mirror, no real GitHub, matching the
existing `test_scanners_manager.py`/`test_github_collect.py` conventions.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.scanners.manager import run_scan
from makeitbright.storage import repositories as repo
from makeitbright.storage.db import (
    create_all_for_tests,
    create_session_factory,
    create_sqlite_engine,
)

GITHUB_API = "https://api.github.com"
FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-sk-proj-abcdefghijklmnopqrstuvwxyz123456"


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    engine = create_sqlite_engine(f"sqlite:///{tmp_path / 'test.sqlite3'}")
    create_all_for_tests(engine)
    factory = create_session_factory(engine)
    with factory() as s:
        yield s
    engine.dispose()


@pytest.fixture
def assessment_id(session: Session) -> str:
    assessment = repo.create_assessment(
        session, name="test-assessment", config_path="config.yaml", config_hash="sha256:abc"
    )
    session.commit()
    return assessment.id


def _config(*, binary: str, max_commits: int = 5) -> AppConfig:
    return AppConfig(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"mode": "discovery"},
        acquisition={
            "enabled": True,
            "strategy": "content",
            "content_max_commits_per_repository": max_commits,
        },
        scanning={"gitleaks": {"binary": binary}},
    )


def _seed_repository_with_commits(
    session: Session, assessment_id: str, *, shas: list[str], full_name: str = "acme/backend"
) -> str:
    owner, name = full_name.split("/")
    repository = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner=owner,
        name=name,
        full_name=full_name,
        canonical_url=f"https://github.com/{full_name}",
        acquisition_status="acquired",
        mirror_path=None,
    )
    query = repo.upsert_search_query(
        session,
        assessment_id=assessment_id,
        search_type="commits",
        source_query='"sk-proj-"',
        expanded_query='"sk-proj-"',
    )
    for i, sha in enumerate(shas):
        repo.upsert_search_result(
            session,
            assessment_id=assessment_id,
            query_id=query.id,
            provider_result_key=f"key-{i}",
            repository_full_name=full_name,
            repository_owner=owner,
            repository_name=name,
            commit_sha=sha,
        )
    session.commit()
    return repository.id


def _gitleaks_entry() -> dict:
    # Shaped like a real `stdin`-mode report entry: File/Commit/Author/
    # Email/Date all empty (GitleaksAdapter.scan_stdin's documented gap).
    return {
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "StartLine": 1,
        "EndLine": 1,
        "Match": f'OPENAI_API_KEY = "{FAKE_SECRET}"',
        "Secret": FAKE_SECRET,
        "File": "",
        "Commit": "",
        "Entropy": 4.7,
        "Author": "",
        "Email": "",
        "Date": "",
        "Fingerprint": ":generic-api-key:1",
    }


def _commit_response(*, sha: str, files: list[dict]) -> dict:
    return {
        "sha": sha,
        "commit": {
            "author": {
                "name": "Jane Example",
                "email": "jane@example.com",
                "date": "2026-08-15T12:00:00Z",
            }
        },
        "files": files,
    }


async def test_scan_content_mode_creates_finding_with_api_backfilled_context(
    session: Session, assessment_id: str, fake_gitleaks_binary: Path, tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    sha = "a" * 40
    _seed_repository_with_commits(session, assessment_id, shas=[sha])

    with respx.mock:
        respx.get(f"{GITHUB_API}/repos/acme/backend/commits/{sha}").mock(
            return_value=httpx.Response(
                200,
                json=_commit_response(
                    sha=sha,
                    files=[
                        {
                            "filename": "config/settings.py",
                            "patch": f'+OPENAI_API_KEY = "{FAKE_SECRET}"',
                        }
                    ],
                ),
            )
        )
        outcome = await run_scan(
            session,
            _config(binary=str(fake_gitleaks_binary)),
            assessment_id=assessment_id,
            pepper=b"p" * 32,
            tmp_root=tmp_path / "tmp",
            token="fake-test-token",
        )

    assert outcome.repositories_scanned == 1
    assert outcome.findings_created == 1

    findings = repo.findings_for_assessment(session, assessment_id)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.file_path == "config/settings.py"
    assert finding.commit_sha == sha
    assert finding.author_name == "Jane Example"
    assert FAKE_SECRET not in (finding.redacted_match or "")


async def test_scan_content_mode_respects_commit_cap(
    session: Session, assessment_id: str, fake_gitleaks_binary: Path, tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "0")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", "[]")
    shas = [f"{i:040d}".replace("0", str(i % 10)) for i in range(1, 6)]  # 5 distinct fake SHAs
    _seed_repository_with_commits(session, assessment_id, shas=shas)

    with respx.mock:
        route = respx.get(url__regex=rf"{GITHUB_API}/repos/acme/backend/commits/.*").mock(
            return_value=httpx.Response(200, json=_commit_response(sha=shas[0], files=[]))
        )
        await run_scan(
            session,
            _config(binary=str(fake_gitleaks_binary), max_commits=2),
            assessment_id=assessment_id,
            pepper=b"p" * 32,
            tmp_root=tmp_path / "tmp",
            token="fake-test-token",
        )

    assert route.call_count == 2


async def test_scan_content_mode_skips_files_without_patch(
    session: Session, assessment_id: str, fake_gitleaks_binary: Path, tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    sha = "b" * 40
    _seed_repository_with_commits(session, assessment_id, shas=[sha])

    with respx.mock:
        respx.get(f"{GITHUB_API}/repos/acme/backend/commits/{sha}").mock(
            return_value=httpx.Response(
                200,
                # No "patch" key -- e.g. a binary file or oversized diff.
                json=_commit_response(sha=sha, files=[{"filename": "assets/logo.png"}]),
            )
        )
        outcome = await run_scan(
            session,
            _config(binary=str(fake_gitleaks_binary)),
            assessment_id=assessment_id,
            pepper=b"p" * 32,
            tmp_root=tmp_path / "tmp",
            token="fake-test-token",
        )

    assert outcome.repositories_scanned == 1
    assert outcome.raw_findings_count == 0


async def test_scan_content_mode_validation_bumps_severity(
    session: Session, assessment_id: str, fake_gitleaks_binary: Path, tmp_path: Path, monkeypatch
) -> None:
    """Content mode's validation wiring is separate code from mirror mode's
    -- the per-file secret lookup has to
    use the *pre*-`apply_finding_context` fingerprint. Uses `cautious` scope
    (not `discovery`, which bars validation entirely) since content-mode
    acquisition and validation are orthogonal config choices.
    """
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv(
        "MIB_FAKE_GITLEAKS_REPORT",
        json.dumps(
            [
                {
                    "RuleID": "stripe-access-token",
                    "Description": "Stripe Access Token",
                    "StartLine": 1,
                    "EndLine": 1,
                    "Match": f'STRIPE_KEY = "{FAKE_SECRET}"',
                    "Secret": FAKE_SECRET,
                    "File": "",
                    "Commit": "",
                    "Entropy": 4.7,
                    "Author": "",
                    "Email": "",
                    "Date": "",
                    "Fingerprint": ":stripe-access-token:1",
                }
            ]
        ),
    )
    sha = "d" * 40
    _seed_repository_with_commits(session, assessment_id, shas=[sha])
    config = AppConfig(
        project={"name": "test"},
        github={"search": {"enabled": False}},
        scope={"organizations": ["acme"]},
        acquisition={"enabled": True, "strategy": "content"},
        scanning={"gitleaks": {"binary": str(fake_gitleaks_binary)}},
        validation={"enabled": True, "providers": {"stripe": {"enabled": True}}},
    )

    with respx.mock:
        respx.get(f"{GITHUB_API}/repos/acme/backend/commits/{sha}").mock(
            return_value=httpx.Response(
                200,
                json=_commit_response(
                    sha=sha,
                    files=[
                        {
                            "filename": "billing/stripe.py",
                            "patch": f'+STRIPE_KEY = "{FAKE_SECRET}"',
                        }
                    ],
                ),
            )
        )
        respx.get("https://api.stripe.com/v1/balance").mock(return_value=httpx.Response(200))
        outcome = await run_scan(
            session,
            config,
            assessment_id=assessment_id,
            pepper=b"p" * 32,
            tmp_root=tmp_path / "tmp",
            token="fake-test-token",
        )

    assert outcome.findings_created == 1
    finding = repo.findings_for_assessment(session, assessment_id)[0]
    assert finding.validation_status == "active"
    assert finding.severity == "critical"
    assert finding.file_path == "billing/stripe.py"


async def test_scan_content_mode_never_writes_fetched_patch_to_disk(
    session: Session, assessment_id: str, fake_gitleaks_binary: Path, tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_EXIT_CODE", "1")
    monkeypatch.setenv("MIB_FAKE_GITLEAKS_REPORT", json.dumps([_gitleaks_entry()]))
    sha = "c" * 40
    _seed_repository_with_commits(session, assessment_id, shas=[sha])
    tmp_root = tmp_path / "tmp"

    with respx.mock:
        respx.get(f"{GITHUB_API}/repos/acme/backend/commits/{sha}").mock(
            return_value=httpx.Response(
                200,
                json=_commit_response(
                    sha=sha,
                    files=[
                        {
                            "filename": "config/settings.py",
                            "patch": f'+OPENAI_API_KEY = "{FAKE_SECRET}"',
                        }
                    ],
                ),
            )
        )
        await run_scan(
            session,
            _config(binary=str(fake_gitleaks_binary)),
            assessment_id=assessment_id,
            pepper=b"p" * 32,
            tmp_root=tmp_root,
            token="fake-test-token",
        )

    for path in tmp_root.rglob("*"):
        if path.is_file():
            assert FAKE_SECRET.encode() not in path.read_bytes(), f"leaked in {path}"
