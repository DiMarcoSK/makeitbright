"""Per-assessment data directory layout.

`storage.root` in config is one shared root across every assessment; this
module maps it to the per-assessment subtree lays out:

```text
data/
  assessments/
    {assessment_id}/
      mirrors/
      raw/
        {scanner}/
      tmp/
      pepper.bin
```

`db/` is deliberately not covered here -- the original design sketched one
SQLite file per assessment, but M2 chose a single shared
`storage.database_url` for every assessment instead, distinguished by the
`assessment_id` foreign key on every row, to keep `--resume` lookups
simple. That decision predates this module and isn't revisited here --
`mirrors/`/`tmp/`/`raw/`/`evidence/`/`reports/` are new as of M5/M6/M8/M9
and have no such precedent to follow, so they get the same per-assessment
nesting directly.
"""

from __future__ import annotations

from pathlib import Path


def disk_usage_bytes(path: Path) -> int:
    """Best-effort recursive size of everything under `path`. Never raises:
    a file that disappears or becomes unreadable mid-walk (e.g. a
    concurrent job pruning tmp/) is simply skipped rather than aborting
    the whole `status` command.
    """
    if not path.exists():
        return 0
    total = 0
    for entry in path.rglob("*"):
        try:
            if entry.is_file():
                total += entry.stat().st_size
        except OSError:
            continue
    return total


def assessment_root(storage_root: Path, assessment_id: str) -> Path:
    return storage_root / "assessments" / assessment_id


def mirrors_root(storage_root: Path, assessment_id: str) -> Path:
    return assessment_root(storage_root, assessment_id) / "mirrors"


def tmp_root(storage_root: Path, assessment_id: str) -> Path:
    return assessment_root(storage_root, assessment_id) / "tmp"


def raw_root(storage_root: Path, assessment_id: str) -> Path:
    return assessment_root(storage_root, assessment_id) / "raw"


def raw_scanner_dir(storage_root: Path, assessment_id: str, scanner_name: str) -> Path:
    """Directory for one scanner's redacted raw reports. `scanner_name` is
    never attacker/config-controlled in v0.1 -- it's always
    `ScannerAdapter.name`, a literal string owned by
    our own adapter code (`"gitleaks"`), not derived from repository names,
    search terms or any other untrusted input -- so no slug/traversal
    sanitization is needed here (contrast `git.safety.mirror_path`, which
    does need it because repository owner/name genuinely come from GitHub).
    """
    return raw_root(storage_root, assessment_id) / scanner_name


def pepper_path(storage_root: Path, assessment_id: str) -> Path:
    """Per-assessment HMAC pepper file. Created on first use by
    `security.fingerprint.load_or_create_pepper`.
    """
    return assessment_root(storage_root, assessment_id) / "pepper.bin"


def evidence_root(storage_root: Path, assessment_id: str) -> Path:
    """Root for redacted per-finding evidence. `evidence.store.write_evidence`
    creates the per-finding subdirectory under this root.
    """
    return assessment_root(storage_root, assessment_id) / "evidence"


def reports_root(storage_root: Path, assessment_id: str) -> Path:
    """Root for generated reports."""
    return assessment_root(storage_root, assessment_id) / "reports"
