"""`ScannerAdapter` interface + shared scanner-domain types.

v0.1 deviates slightly from the originally-sketched interface
(``scan(repo: Repository, mirror_path: Path, scan_options: ScanOptions)``):
adapters here take a plain `mirror_path` rather than the `storage.models`
ORM `Repository`, so `scanners/` stays decoupled from `storage/` the same
way the rest of the "replaceable adapter" principle asks normalization to
stay decoupled from which scanner produced a finding. `scanners.manager` is the only module that
bridges the two.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol


@dataclass(frozen=True)
class ScannerVersion:
    name: str
    version: str | None
    raw: str | None = None


@dataclass(frozen=True)
class ScanOptions:
    """Cross-scanner options for one `scan()` call. Scanner-specific
    settings (Gitleaks' `redact_percent`/`config_path`/`extra_args`, ...)
    are owned by each adapter's own typed config instead of being crammed
    in here -- see `GitleaksAdapter.__init__`.
    """

    output_path: Path
    timeout_seconds: float
    scan_all_refs: bool = True


@dataclass(frozen=True)
class ScannerRunResult:
    """Outcome of one `ScannerAdapter.scan()` call -- the subprocess half,
    before any parsing.
    """

    status: str  # "completed" | "failed"
    scanner_name: str
    duration_ms: int
    output_path: Path
    error_message: str | None = None
    stdout: str = ""
    stderr: str = ""


@dataclass(frozen=True)
class ScannerFinding:
    """One raw finding as returned by `ScannerAdapter.parse()` -- the
    scanner-agnostic shape `findings.normalize` maps into the
    normalized schema (named to avoid clashing with the `storage.models`
    ORM class `RawFinding`, which represents the same real-world thing at
    the persistence layer).

    Never carries the plaintext secret past construction: `secret_fingerprint`
    (HMAC) and `redacted_match` (display-safe) are both already computed by
    the time this object exists -- nothing downstream of `parse()` ever
    needs, or gets, the actual secret value.
    """

    scanner_name: str
    scanner_rule_id: str
    scanner_fingerprint: str
    secret_fingerprint: str
    redacted_match: str
    redaction_strategy: str
    file_path: str | None
    line_start: int | None
    line_end: int | None
    commit_sha: str | None
    author_name: str | None
    # Plaintext email -- not a secret itself, redacted at the storage
    # boundary like `storage.repositories.upsert_commit` already does for
    # commit author/committer emails.
    author_email: str | None
    commit_timestamp: str | None
    entropy: float | None
    description: str | None
    # Everything else from the scanner's raw entry, already stripped of
    # plaintext-secret-bearing fields and passed through `redact_json` --
    # safe to persist as `raw_findings.raw_json_redacted` as-is.
    raw_json_redacted: dict[str, Any] = field(default_factory=dict)


class ScannerAdapter(Protocol):
    name: str

    async def version(self) -> ScannerVersion: ...

    async def scan(self, mirror_path: Path, options: ScanOptions) -> ScannerRunResult: ...

    def parse(self, raw_output: Path) -> list[ScannerFinding]: ...
