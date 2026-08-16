"""Unit tests for makeitbright.git.safety.
"""

from __future__ import annotations

from pathlib import Path

from makeitbright.git.safety import (
    GIT_SAFETY_ARGS,
    mirror_path,
    mirror_slug,
    sanitized_git_env,
    slugify,
    temp_clone_path,
)


def test_slugify_replaces_unsafe_chars() -> None:
    assert slugify("company a/backend!") == "company_a_backend_"


def test_slugify_strips_leading_and_trailing_dots() -> None:
    assert slugify("..") == "_"
    assert slugify("...hidden") == "hidden"


def test_slugify_empty_falls_back_to_underscore() -> None:
    assert slugify("") == "_"


def test_slugify_slashes_become_underscores_not_collapsed() -> None:
    assert slugify("///") == "___"


def test_mirror_slug_includes_short_hash() -> None:
    slug = mirror_slug("company-a/backend")
    assert slug.startswith("backend-")
    assert len(slug) == len("backend-") + 8


def test_mirror_slug_differs_across_owners_for_same_repo_name() -> None:
    assert mirror_slug("company-a/backend") != mirror_slug("company-b/backend")


def test_mirror_path_matches_sdd_layout(tmp_path: Path) -> None:
    path = mirror_path(tmp_path, "Company-A/Backend")
    assert path.parent == tmp_path / "github.com" / "company-a"
    assert path.name.startswith("backend-")
    assert path.name.endswith(".git")


def test_mirror_path_neutralizes_traversal_attempt(tmp_path: Path) -> None:
    """`slugify`'s dot-stripping neutralizes a `..` owner/repo segment
    before it ever reaches `ensure_within`;
    `ensure_within` is the actual security boundary and would raise
    `ScopeSecurityViolationError` if slugify ever let something dangerous
    through. Either way, the result can never escape `tmp_path` --
    `relative_to` raises `ValueError` here if it ever did.
    """
    path = mirror_path(tmp_path, "../../etc/passwd")
    path.relative_to(tmp_path)


def test_temp_clone_path_stays_within_root(tmp_path: Path) -> None:
    path = temp_clone_path(tmp_path, "repo_01ABC", 1)
    assert path.parent == tmp_path
    assert path.name == "clone-repo_01ABC-1"


def test_temp_clone_path_neutralizes_traversal_attempt(tmp_path: Path) -> None:
    path = temp_clone_path(tmp_path, "..", 1)
    path.relative_to(tmp_path)


def test_sanitized_git_env_disables_prompts() -> None:
    env = sanitized_git_env()
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_ASKPASS"] == ""
    assert env["GCM_INTERACTIVE"] == "Never"
    assert env["GIT_LFS_SKIP_SMUDGE"] == "1"


def test_git_safety_args_disable_hooks() -> None:
    assert GIT_SAFETY_ARGS[0] == "-c"
    assert GIT_SAFETY_ARGS[1].startswith("core.hooksPath=")
