"""End-to-end CLI tests for `makeitbright search`.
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


def _page(*, total_count: int, items: list[dict], incomplete: bool = False) -> httpx.Response:
    return httpx.Response(
        200, json={"total_count": total_count, "incomplete_results": incomplete, "items": items}
    )


def _item(sha: str) -> dict:
    return {
        "sha": sha,
        "url": f"https://api.github.com/repos/acme/backend/commits/{sha}",
        "html_url": f"https://github.com/acme/backend/commit/{sha}",
        "score": 1.0,
        "commit": {"message": "fix bug"},
        "repository": {"full_name": "acme/backend", "name": "backend", "owner": {"login": "acme"}},
    }


def _write_config(tmp_path: Path, *, search_enabled: bool = True) -> Path:
    storage_root = tmp_path / "data"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""\
version: 1
project:
  name: search-cli-test
github:
  search:
    enabled: {"true" if search_enabled else "false"}
    queries:
      - id: q1
        query: '"sk-proj-"'
  rate_limits:
    search_requests_per_minute: 6000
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
    return config_path


@respx.mock
def test_search_happy_path_exits_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    respx.get(SEARCH_URL).mock(return_value=_page(total_count=1, items=[_item("a" * 40)]))
    config_path = _write_config(tmp_path)

    result = runner.invoke(app, ["search", "--config", str(config_path)])

    assert result.exit_code == 0, result.output


@respx.mock
def test_search_json_output_is_valid_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    respx.get(SEARCH_URL).mock(return_value=_page(total_count=1, items=[_item("b" * 40)]))
    config_path = _write_config(tmp_path)

    result = runner.invoke(app, ["search", "--config", str(config_path), "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "completed"
    assert payload["queries"][0]["query_id"] == "q1"
    assert payload["queries"][0]["result_count"] == 1
    assert payload["assessment_id"].startswith("asm_")


def test_search_missing_token_env_exits_40(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    config_path = _write_config(tmp_path)

    result = runner.invoke(app, ["search", "--config", str(config_path)])

    assert result.exit_code == 40


def test_search_disabled_in_config_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    config_path = _write_config(tmp_path, search_enabled=False)

    result = runner.invoke(app, ["search", "--config", str(config_path)])

    assert result.exit_code == 2


@respx.mock
def test_search_unknown_query_id_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    respx.get(SEARCH_URL).mock(return_value=_page(total_count=0, items=[]))
    config_path = _write_config(tmp_path)

    result = runner.invoke(app, ["search", "--config", str(config_path), "--query-id", "nope"])

    assert result.exit_code == 2


@respx.mock
def test_search_incomplete_results_exits_10(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    respx.get(SEARCH_URL).mock(
        return_value=_page(total_count=1, items=[_item("c" * 40)], incomplete=True)
    )
    config_path = _write_config(tmp_path)

    result = runner.invoke(app, ["search", "--config", str(config_path)])

    assert result.exit_code == 10


@respx.mock
def test_search_github_auth_failure_exits_40(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    respx.get(SEARCH_URL).mock(return_value=httpx.Response(401))
    config_path = _write_config(tmp_path)

    result = runner.invoke(app, ["search", "--config", str(config_path)])

    assert result.exit_code == 40


@respx.mock
def test_search_resume_reattaches_to_same_assessment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    route = respx.get(SEARCH_URL).mock(return_value=_page(total_count=1, items=[_item("d" * 40)]))
    config_path = _write_config(tmp_path)

    first = runner.invoke(app, ["search", "--config", str(config_path), "--json"])
    assert first.exit_code == 0, first.output
    first_assessment_id = json.loads(first.stdout)["assessment_id"]
    assert route.call_count == 1

    second = runner.invoke(app, ["search", "--config", str(config_path), "--json"])
    assert second.exit_code == 0, second.output
    second_assessment_id = json.loads(second.stdout)["assessment_id"]

    assert second_assessment_id == first_assessment_id
    assert route.call_count == 1  # query already completed, not re-run


@respx.mock
def test_search_missing_config_file_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    result = runner.invoke(app, ["search", "--config", str(tmp_path / "nope.yaml")])
    assert result.exit_code == 2
