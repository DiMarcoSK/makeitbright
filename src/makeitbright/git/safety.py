"""Safe filesystem paths and subprocess environment for Git operations.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from makeitbright.security.paths import ensure_within

_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]")

# `-c core.hooksPath=<devnull>` is applied to *every* git subprocess this
# package runs -- `os.devnull` is cross-platform (`/dev/null` on POSIX,
# `nul` on Windows). A bare mirror clone never populates a working tree in
# the first place, so this is defense in depth against a hook a future
# code path might otherwise trigger, not a gap in what `--mirror` already
# does.
GIT_SAFETY_ARGS: tuple[str, ...] = ("-c", f"core.hooksPath={os.devnull}")


def slugify(value: str) -> str:
    """Replace every character outside `[A-Za-z0-9._-]` with `_`, and strip
    leading/trailing dots so a value can never collapse to `.`/`..` on its
    own. Never derive a filesystem path from
    search terms or secrets -- callers must only pass owner/repo names and
    makeitbright's own generated IDs through this.

    This alone is a best-effort defense, not the actual security boundary --
    `mirror_path`/`temp_clone_path` below always additionally verify the
    result stays inside the given root via `security.paths.ensure_within`,
    which is what actually blocks a traversal attempt.
    """
    slug = _UNSAFE_CHARS.sub("_", value).strip(".")
    return slug or "_"


def mirror_slug(full_name: str) -> str:
    """`{repo_slug}-{short_hash}`.

    The hash is derived from the full `owner/repo` string so that even if a
    future layout change ever flattened the owner directory, two
    same-named repos under different owners would still end up
    distinguishable -- today's layout also nests by owner (see
    `mirror_path`), so this is defense in depth more than a strict
    necessity today.
    """
    _owner, _, name = full_name.partition("/")
    digest = hashlib.sha256(full_name.encode("utf-8")).hexdigest()[:8]
    return f"{slugify(name or full_name)}-{digest}"


def mirror_path(mirrors_root: Path, full_name: str, *, provider: str = "github.com") -> Path:
    """Mirror directory path for `full_name` under `mirrors_root`:
    ``mirrors/github.com/{owner_slug}/{repo_slug}-{hash}.git/``.

    Raises `ScopeSecurityViolationError` (exit 20) if the computed path
    would ever escape `mirrors_root` -- see `ensure_within`.
    """
    owner, _, _name = full_name.partition("/")
    owner_slug = slugify(owner.lower())
    slug = mirror_slug(full_name.lower())
    relative = Path(provider) / owner_slug / f"{slug}.git"
    return ensure_within(mirrors_root, relative)


def temp_clone_path(tmp_root: Path, repository_id: str, attempt: int) -> Path:
    """Temporary clone destination: `tmp/clone-{repo_id}-{attempt}/`.
    `repository_id` is always our own generated ULID in practice, but this
    still slugifies and validates it -- cheap insurance against ever being
    called with something else.
    """
    relative = Path(f"clone-{slugify(repository_id)}-{attempt}")
    return ensure_within(tmp_root, relative)


def sanitized_git_env() -> dict[str, str]:
    """Environment for Git subprocesses: interactive prompts disabled, LFS
    smudge filters disabled by default.

    A token, if ever needed, must be supplied by the caller through some
    other mechanism (e.g. embedded in an authenticated clone URL or a
    credential helper) -- never added here as a plain env var read back into
    a CLI argument. v0.1 only ever clones public repositories, so no token is
    threaded through at all yet.
    """
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = ""
    env["GCM_INTERACTIVE"] = "Never"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    return env
