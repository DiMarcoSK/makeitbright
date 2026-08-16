"""Report rendering.

`render_json`/`render_html`/`render_markdown` all take a plain dict
(`ReportData.to_dict`) rather than the dataclass directly, so they share
the exact same aggregated structure -- `reporting.aggregate` is the only
place that decides what a report contains, this module only decides how it
looks. CSV and PDF stay out of scope.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jinja2

from makeitbright.security.paths import safe_mkdir
from makeitbright.security.redaction import escape_html

_TEMPLATES_DIR = Path(__file__).parent / "templates"


def render_json(report: dict[str, Any]) -> str:
    """Serialize a report dict to indented JSON text. `sort_keys=True` keeps
    output byte-for-byte stable across runs with identical data, which
    matters for anyone diffing two reports.
    """
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)


def write_json_report(
    report: dict[str, Any], output_dir: Path, *, filename: str = "report.json"
) -> Path:
    """Write `report` as `{output_dir}/{filename}` and return the path.
    Overwrites any previous report at that path -- reports aren't
    append-only artifacts, re-running `report` is expected to refresh them.
    """
    safe_mkdir(output_dir)
    output_path = output_dir / filename
    output_path.write_text(render_json(report), encoding="utf-8")
    return output_path


def _html_finalize(value: Any) -> Any:
    """Jinja2 `finalize` hook: every `{{ }}` expression in report.html.j2
    passes through here before being written out. Escapes via the same
    central `security.redaction.escape_html` evidence generation already
    uses -- applied blanket to every rendered value rather than
    trusting each template line to remember to call it, so a
    repository-controlled string (file path, author name, rule name, ...)
    can never reach the page unescaped by omission. Non-string values
    (counts, booleans) pass through untouched.
    """
    if isinstance(value, str):
        return escape_html(value)
    return value


def _markdown_finalize(value: Any) -> Any:
    """Jinja2 `finalize` hook for report.md.j2. Markdown has no script
    injection risk the way HTML does, but an unescaped `|` or an embedded
    newline inside a table cell (a file path, commit message fragment,
    author name -- all repository-controlled) silently corrupts the table
    structure for every row after it. Applied blanket for the same
    "don't rely on every template line remembering" reason as
    `_html_finalize`.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", "")
    return value


def _environment(*, finalize: Any) -> jinja2.Environment:
    # `autoescape=False`: escaping is done centrally via the `finalize` hook
    # above (which calls into `security.redaction`), not Jinja's own
    # MarkupSafe mechanism -- one redaction boundary for the whole project,
    # not two independently-maintained ones.
    return jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=False,
        finalize=finalize,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_html(report: dict[str, Any]) -> str:
    """Render `report` (a `ReportData.to_dict()`) as a self-contained HTML
    page.
    """
    env = _environment(finalize=_html_finalize)
    template = env.get_template("report.html.j2")
    return template.render(report=report)


def write_html_report(
    report: dict[str, Any], output_dir: Path, *, filename: str = "report.html"
) -> Path:
    safe_mkdir(output_dir)
    output_path = output_dir / filename
    output_path.write_text(render_html(report), encoding="utf-8")
    return output_path


def render_markdown(report: dict[str, Any]) -> str:
    """Render `report` as a Markdown document."""
    env = _environment(finalize=_markdown_finalize)
    template = env.get_template("report.md.j2")
    return template.render(report=report)


def write_markdown_report(
    report: dict[str, Any], output_dir: Path, *, filename: str = "report.md"
) -> Path:
    safe_mkdir(output_dir)
    output_path = output_dir / filename
    output_path.write_text(render_markdown(report), encoding="utf-8")
    return output_path
