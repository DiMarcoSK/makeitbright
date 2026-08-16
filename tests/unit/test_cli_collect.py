"""End-to-end CLI tests for `makeitbright collect` and `makeitbright
deduplicate`.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from makeitbright.cli.app import app

runner = CliRunner()
GITHUB_API = "https://api.github.com"
SEARCH_URL = f"{GITHUB_API}/search/commits"


def _search_page(*, items: list[dict]) -> httpx.Response:
    body = {"total_count": len(items), "incomplete_results": False, "items": items}
    return httpx.Response(200, json=body)


def _search_item(sha: str, *, full_name: str = "acme/backend") -> dict:
    owner, name = full_name.split("/")
    return {
        "sha": sha,
        "url": f"{GITHUB_API}/repos/{full_name}/commits/{sha}",
        "html_url": f"https://github.com/{full_name}/commit/{sha}",
        "score": 1.0,
        "commit": {"message": "fix bug"},
        "repository": {"full_name": full_name, "name": name, "owner": {"login": owner}},
    }


def _write_config(tmp_path: Path, **scope_overrides: str) -> Path:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    scope_lines = "\n".join(f"  {k}: {v}" for k, v in scope_overrides.items())
    config_path.write_text(
        f"""\
version: 1
project:
  name: collect-cli-test
github:
  search:
    enabled: true
    queries:
      - id: q1
        query: '"sk-proj-"'
  rate_limits:
    search_requests_per_minute: 6000
    core_requests_per_hour: 36000000
    max_retries: 1
    base_backoff_seconds: 1
    max_backoff_seconds: 1
scope:
  organizations: ["acme"]
{scope_lines}
acquisition:
  enabled: false
scanning:
  enabled: false
storage:
  root: {storage_root.as_posix()}
""",
        encoding="utf-8",
    )
    return config_path


def _run_search(config_path: Path, *, sha: str = "a" * 40) -> None:
    respx.get(SEARCH_URL).mock(return_value=_search_page(items=[_search_item(sha)]))
    result = runner.invoke(app, ["search", "--config", str(config_path)])
    assert result.exit_code == 0, result.output


@respx.mock
def test_collect_happy_path_exits_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    config_path = _write_config(tmp_path)
    _run_search(config_path)

    respx.get(f"{GITHUB_API}/repos/acme/backend").mock(
        return_value=httpx.Response(
            200, json={"full_name": "acme/backend", "name": "backend", "owner": {"login": "acme"}}
        )
    )
    respx.get(url__regex=rf"{GITHUB_API}/repos/acme/backend/commits/.*").mock(
        return_value=httpx.Response(200, json={"sha": "a" * 40, "commit": {}})
    )

    result = runner.invoke(app, ["collect", "--config", str(config_path)])

    assert result.exit_code == 0, result.output


@respx.mock
def test_collect_json_output_is_valid_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    config_path = _write_config(tmp_path)
    _run_search(config_path)

    respx.get(f"{GITHUB_API}/repos/acme/backend").mock(
        return_value=httpx.Response(
            200, json={"full_name": "acme/backend", "name": "backend", "owner": {"login": "acme"}}
        )
    )
    respx.get(url__regex=rf"{GITHUB_API}/repos/acme/backend/commits/.*").mock(
        return_value=httpx.Response(200, json={"sha": "a" * 40, "commit": {}})
    )

    result = runner.invoke(app, ["collect", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "completed"
    assert payload["repositories_collected"] == 1
    assert payload["commits_collected"] == 1


def test_collect_without_prior_search_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    config_path = _write_config(tmp_path)

    result = runner.invoke(app, ["collect", "--config", str(config_path)])

    assert result.exit_code == 2


def test_collect_missing_token_env_exits_40(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    config_path = _write_config(tmp_path)

    result = runner.invoke(app, ["collect", "--config", str(config_path)])

    assert result.exit_code == 40


@respx.mock
def test_collect_repository_failure_exits_10(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    config_path = _write_config(tmp_path)
    _run_search(config_path)

    respx.get(f"{GITHUB_API}/repos/acme/backend").mock(return_value=httpx.Response(500))

    result = runner.invoke(app, ["collect", "--config", str(config_path)])

    assert result.exit_code == 10


@respx.mock
def test_deduplicate_queues_in_scope_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    config_path = _write_config(tmp_path, repository_allowlist='["acme/backend"]')
    _run_search(config_path)

    respx.get(f"{GITHUB_API}/repos/acme/backend").mock(
        return_value=httpx.Response(
            200, json={"full_name": "acme/backend", "name": "backend", "owner": {"login": "acme"}}
        )
    )
    respx.get(url__regex=rf"{GITHUB_API}/repos/acme/backend/commits/.*").mock(
        return_value=httpx.Response(200, json={"sha": "a" * 40, "commit": {}})
    )
    collect_result = runner.invoke(app, ["collect", "--config", str(config_path)])
    assert collect_result.exit_code == 0, collect_result.output

    result = runner.invoke(app, ["deduplicate", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["in_scope"] == 1
    assert payload["queued"] == 1


def test_deduplicate_without_prior_search_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    config_path = _write_config(tmp_path)

    result = runner.invoke(app, ["deduplicate", "--config", str(config_path)])

    assert result.exit_code == 2
