"""Base exception hierarchy carrying CLI exit codes.

Every exception raised by makeitbright that should terminate a CLI command
with a specific, meaningful exit code should subclass `MakeItBrightError`.
Unrelated/unexpected exceptions are caught by the CLI's generic handler and
mapped to exit code 70 (see `makeitbright.cli.app.handle_errors`).
"""

from __future__ import annotations


class MakeItBrightError(Exception):
    """Base class for all makeitbright errors that carry a CLI exit code."""

    exit_code: int = 70

    def __init__(self, message: str, *, exit_code: int | None = None) -> None:
        super().__init__(message)
        if exit_code is not None:
            self.exit_code = exit_code


class ConfigError(MakeItBrightError):
    """Invalid CLI arguments or configuration."""

    exit_code = 2


class PartialCompletionError(MakeItBrightError):
    """A stage completed with partial results."""

    exit_code = 10


class ScopeSecurityViolationError(MakeItBrightError):
    """A scope or security policy was violated, e.g. a path traversal attempt."""

    exit_code = 20


class DependencyMissingError(MakeItBrightError):
    """A required external dependency (git, gitleaks, trufflehog, ...) is
    missing."""

    exit_code = 30


class GitHubAPIError(MakeItBrightError):
    """A GitHub API request or authentication failed."""

    exit_code = 40


class AlertingError(MakeItBrightError):
    """Delivery to the configured alerting webhook failed after retries, or
    its resolved target address was blocked. Distinct from
    `GitHubAPIError` (GitHub-specific) and `ScannerError` (subprocess-
    specific) -- a third-party webhook target doesn't fit either."""

    exit_code = 45


class StorageError(MakeItBrightError):
    """A local storage (database/filesystem) operation failed."""

    exit_code = 50


class ScannerError(MakeItBrightError):
    """A scanner subprocess failed."""

    exit_code = 60


class InternalError(MakeItBrightError):
    """An unexpected internal error."""

    exit_code = 70
