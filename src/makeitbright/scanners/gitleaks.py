"""Gitleaks scanner adapter.

This module never passes `--redact` to Gitleaks at all. Validated against a
real installed Gitleaks 8.30.1 binary: contrary to Gitleaks' own
`--redact` flag description ("redact secrets from logs and stdout"),
passing `--redact` at *any* nonzero value -- including via
`GitleaksConfig.redact_percent` -- redacted the `Secret`/`Match` fields
inside the `--report-path` JSON report too, not just stdout. Only omitting
the flag entirely produced a report with real plaintext.

That distinction matters here specifically: `parse` needs the real
`Secret` value to compute a correct, distinct HMAC fingerprint per secret
(`security.fingerprint.fingerprint`) -- with every `Secret` collapsed to
the literal string `"REDACTED"`, every finding under the same rule in the
same repository would hash to the *same* `secret_fingerprint`, silently
merging genuinely different secrets into one `findings` row
(canonical_fingerprint = `secret_fingerprint:rule_id:repository_id`).
`GitleaksConfig.redact_percent` still exists as a config field but is intentionally unused below.

Console/log safety doesn't depend on that flag either way: Gitleaks' stdout
and stderr are captured via a pipe (`asyncio.subprocess.PIPE`), never
inherited by a real terminal, and are redacted (`security.redaction.
redact_text`) before ever being persisted (only on a *failure*, folded into
`scanner_runs.error_message_redacted` -- see `scanners.manager`). `parse`
reads the plaintext report from a restricted temp path, computes each
secret's HMAC fingerprint and our own redacted display string from it, and
returns `ScannerFinding`s that never carry the plaintext again -- nothing
downstream of `parse` ever sees it, and the report file itself is
deleted by the caller once parsing succeeds.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from makeitbright.config.models import GitleaksConfig
from makeitbright.scanners.base import ScannerFinding, ScannerRunResult, ScannerVersion, ScanOptions
from makeitbright.security.fingerprint import fingerprint as hmac_fingerprint
from makeitbright.security.redaction import RedactionStrategy, redact_json, redact_secret

_OUTPUT_TRUNCATE_CHARS = 4000
# Fields that carry the plaintext secret (or enough context to reconstruct
# it) in a Gitleaks report entry -- stripped before anything derived from an
# entry is persisted or logged.
_PLAINTEXT_KEYS = frozenset({"Secret", "Match", "Line"})
_VERSION_PATTERN = re.compile(r"v?(\d+\.\d+\.\d+)")


def _scanner_fingerprint(entry: dict[str, Any]) -> str:
    """Gitleaks' own `Fingerprint` field when present, else a fallback built
    from the entry's own commit/file/rule/line fields. Shared by
    `_to_scanner_finding` and `extract_secrets` so both compute the same key
    for the same entry (`extract_secrets`' plaintext lookup must match
    exactly what `parse()` puts on each `ScannerFinding.scanner_fingerprint`).
    """
    return str(entry.get("Fingerprint") or "") or (
        f"{entry.get('Commit', '')}:{entry.get('File', '')}:"
        f"{entry.get('RuleID', '')}:{entry.get('StartLine', '')}"
    )


class GitleaksNotInstalledError(Exception):
    """The Gitleaks binary could not be started at all. Distinguished from
    a scan *failure* so `scanners.manager` can map it to
    `DependencyMissingError` (exit 30) instead of a per-repository scanner
    failure (exit 60)."""


class GitleaksParseError(Exception):
    """Gitleaks' JSON report could not be read/parsed."""


def scan_config_hash(config: GitleaksConfig) -> str:
    """Stable content hash of the Gitleaks config fields that affect scan
    *output*. Mirrors
    `config.loader.config_hash`'s approach for the same reason: stable,
    sorted JSON hashed with SHA-256.
    """
    payload = config.model_dump(mode="json")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class GitleaksAdapter:
    name = "gitleaks"

    def __init__(self, config: GitleaksConfig, *, pepper: bytes) -> None:
        self._config = config
        self._pepper = pepper

    async def version(self) -> ScannerVersion:
        try:
            _returncode, stdout, stderr = await _run(
                [self._config.binary, "version"], timeout_seconds=10
            )
        except (OSError, TimeoutError):
            return ScannerVersion(name=self.name, version=None, raw=None)
        raw = (stdout or stderr).strip()
        match = _VERSION_PATTERN.search(raw)
        version = match.group(1) if match else None
        return ScannerVersion(name=self.name, version=version, raw=raw or None)

    async def scan(self, mirror_path: Path, options: ScanOptions) -> ScannerRunResult:
        args = [
            self._config.binary,
            "git",
            "--no-banner",
            "--no-color",
            # Deliberately no `--redact` -- see module docstring: passing it
            # at all redacts the report file's `Secret`/`Match` fields too
            # (validated against a real Gitleaks 8.30.1 binary), which would
            # break per-secret HMAC fingerprinting below.
            "--report-format",
            "json",
            "--report-path",
            str(options.output_path),
        ]
        if self._config.config_path is not None:
            args.extend(["--config", str(self._config.config_path)])
        if options.scan_all_refs:
            args.append("--log-opts=--all")
        args.extend(self._config.extra_args)
        args.append(str(mirror_path))

        return await self._run_and_interpret(args, options)

    async def scan_stdin(self, content: str, options: ScanOptions) -> ScannerRunResult:
        """Scan `content` (already-fetched commit/file text, never written to
        disk) via `gitleaks stdin` instead of `gitleaks git <mirror_path>`.

        Same exit-code/timeout/report-path handling as `scan` -- only the
        subcommand and how the target is supplied differ. Note (validated
        empirically against Gitleaks 8.30.1): report entries from `stdin`
        mode always have empty `File`/`Commit`/`Author`/`Email`/`Date`
        fields -- callers must backfill those via `apply_finding_context`
        after `parse`, using metadata from wherever `content` came from.
        """
        args = [
            self._config.binary,
            "stdin",
            "--no-banner",
            "--no-color",
            "--report-format",
            "json",
            "--report-path",
            str(options.output_path),
        ]
        if self._config.config_path is not None:
            args.extend(["--config", str(self._config.config_path)])
        args.extend(self._config.extra_args)

        return await self._run_and_interpret(args, options, input_data=content.encode("utf-8"))

    async def _run_and_interpret(
        self, args: list[str], options: ScanOptions, *, input_data: bytes | None = None
    ) -> ScannerRunResult:
        options.output_path.parent.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        try:
            returncode, stdout, stderr = await _run(
                args, timeout_seconds=options.timeout_seconds, input_data=input_data
            )
        except OSError as exc:
            raise GitleaksNotInstalledError(
                f"could not start gitleaks ({self._config.binary!r}): {exc}"
            ) from exc
        except TimeoutError:
            duration_ms = int((time.monotonic() - start) * 1000)
            return ScannerRunResult(
                status="failed",
                scanner_name=self.name,
                duration_ms=duration_ms,
                output_path=options.output_path,
                error_message=f"gitleaks timed out after {options.timeout_seconds}s",
            )

        duration_ms = int((time.monotonic() - start) * 1000)
        # Gitleaks exit codes: 0 = no leaks,
        # 1 = leaks found, anything else is a real execution error.
        if returncode not in (0, 1):
            return ScannerRunResult(
                status="failed",
                scanner_name=self.name,
                duration_ms=duration_ms,
                output_path=options.output_path,
                error_message=f"gitleaks exited {returncode}",
                stdout=stdout,
                stderr=stderr,
            )

        return ScannerRunResult(
            status="completed",
            scanner_name=self.name,
            duration_ms=duration_ms,
            output_path=options.output_path,
            stdout=stdout,
            stderr=stderr,
        )

    def parse(self, raw_output: Path) -> list[ScannerFinding]:
        """Parse Gitleaks' JSON report. A missing file or an empty array are
        both "no findings", not an error -- Gitleaks versions differ on
        whether a clean scan even writes a report file.
        """
        if not raw_output.exists():
            return []
        try:
            data = json.loads(raw_output.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise GitleaksParseError(
                f"could not parse gitleaks report {raw_output}: {exc}"
            ) from exc
        if not data:
            return []
        return [self._to_scanner_finding(entry) for entry in data]

    def extract_secrets(self, raw_output: Path) -> dict[str, str]:
        """Map `scanner_fingerprint -> plaintext secret`, read from the same
        not-yet-deleted report file `parse` reads.

        This is the one narrow, explicitly-named exception to `parse`'s
        "never carries the plaintext secret past construction" rule --
        `scanners.manager` calls this only when `validation.enabled`, only in
        the same window `_scan_one_repository`/`_scan_repository_content`
        already keep the report file alive before cleanup, and only to feed
        `ValidationManager.validate` immediately. Callers MUST discard the
        returned dict as soon as validation for this scan is done, and MUST
        NOT log, persist, or otherwise pass its values beyond that one call.
        """
        if not raw_output.exists():
            return {}
        try:
            data = json.loads(raw_output.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not data:
            return {}
        result: dict[str, str] = {}
        for entry in data:
            secret = entry.get("Secret") or entry.get("Match") or ""
            if not secret:
                continue
            result[_scanner_fingerprint(entry)] = secret
        return result

    def _to_scanner_finding(self, entry: dict[str, Any]) -> ScannerFinding:
        secret = entry.get("Secret") or entry.get("Match") or ""
        secret_fingerprint = hmac_fingerprint(secret, self._pepper) if secret else ""
        redacted_match = (
            redact_secret(secret, RedactionStrategy.PREFIX_SUFFIX) if secret else "********"
        )

        scanner_fingerprint = _scanner_fingerprint(entry)

        redacted_entry = {k: v for k, v in entry.items() if k not in _PLAINTEXT_KEYS}
        redacted_entry = redact_json(redacted_entry)

        return ScannerFinding(
            scanner_name=self.name,
            scanner_rule_id=str(entry.get("RuleID", "")),
            scanner_fingerprint=scanner_fingerprint,
            secret_fingerprint=secret_fingerprint,
            redacted_match=redacted_match,
            redaction_strategy=RedactionStrategy.PREFIX_SUFFIX.value,
            file_path=entry.get("File") or None,
            line_start=entry.get("StartLine"),
            line_end=entry.get("EndLine"),
            commit_sha=entry.get("Commit") or None,
            author_name=entry.get("Author") or None,
            author_email=entry.get("Email") or None,
            commit_timestamp=entry.get("Date") or None,
            entropy=entry.get("Entropy"),
            description=entry.get("Description") or None,
            raw_json_redacted=redacted_entry,
        )


def apply_finding_context(
    finding: ScannerFinding,
    *,
    file_path: str | None,
    commit_sha: str | None,
    author_name: str | None,
    author_email: str | None,
    commit_timestamp: str | None,
) -> ScannerFinding:
    """Backfill the fields `gitleaks stdin` never populates (`File`/`Commit`/
    `Author`/`Email`/`Date` all come back empty in that mode -- see
    `GitleaksAdapter.scan_stdin` docstring) from context the caller already
    has. Field-by-field: only fills in
    values `finding` doesn't already have, so this is also safe to call on a
    `git`-mode finding that already has everything.

    Also *always* rebuilds `scanner_fingerprint`, unconditionally (not just
    when missing): in `stdin` mode Gitleaks' own `Fingerprint` field is
    present but incomplete (empty `Commit`/`File`, e.g. `":rule-id:12"`,
    validated empirically against Gitleaks 8.30.1) -- `_to_scanner_finding`'s
    `entry.get("Fingerprint") or (fallback)` never reaches the fallback
    because that incomplete string is still truthy. Left as-is, two
    different files/commits hitting the same rule at the same in-diff line
    number would collide on `raw_findings`'s `(scanner_run_id,
    scanner_fingerprint)` uniqueness within one scan. This function is only
    ever called for content-mode findings, so it's safe to always override.
    """
    return dataclasses.replace(
        finding,
        file_path=finding.file_path or file_path,
        commit_sha=finding.commit_sha or commit_sha,
        author_name=finding.author_name or author_name,
        author_email=finding.author_email or author_email,
        commit_timestamp=finding.commit_timestamp or commit_timestamp,
        scanner_fingerprint=f"{commit_sha}:{file_path}:{finding.scanner_rule_id}:{finding.line_start}",
    )


async def _run(
    args: list[str], *, timeout_seconds: float, input_data: bytes | None = None
) -> tuple[int, str, str]:
    """Minimal argument-array-only subprocess runner. Separate from `git.mirror.run_git_command` --
    that one bakes in Git-specific safety args/env; Gitleaks needs neither.

    `input_data`, when given, is written to the subprocess's stdin and
    never touches disk (used by `GitleaksAdapter.scan_stdin` to scan
    already-fetched commit content without writing it to a temp file first).
    """
    process = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if input_data is not None else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            process.communicate(input=input_data), timeout=timeout_seconds
        )
    except TimeoutError:
        process.kill()
        await process.wait()
        raise
    stdout = stdout_bytes.decode("utf-8", errors="replace")[:_OUTPUT_TRUNCATE_CHARS]
    stderr = stderr_bytes.decode("utf-8", errors="replace")[:_OUTPUT_TRUNCATE_CHARS]
    return process.returncode or 0, stdout, stderr
