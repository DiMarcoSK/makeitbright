"""Central redaction service.

This is the *only* place in the codebase that should decide how a secret, or
a string that might contain one, gets turned into something safe to log,
store for display, or print to a report. Every other module imports from
here rather than rolling its own masking.
"""

from __future__ import annotations

import html
import re
from collections.abc import Mapping, MutableMapping
from enum import StrEnum
from typing import Any

_FIXED_MASK = "********"


class RedactionStrategy(StrEnum):
    """Redaction strategies from."""

    FULL = "full"
    PREFIX_SUFFIX = "prefix_suffix"
    FIXED_LENGTH = "fixed_length"
    TYPED = "typed"


# High-signal secret-shaped patterns redacted from free text/logs by default.
# This is a coarse safety net for the logging/exception boundary -- it is not
# a substitute for scanner-based detection (that lives in `scanners/` and
# `config.scanning.custom`, added in later milestones).
_DEFAULT_TEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-proj-[A-Za-z0-9_-]{10,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),  # JWT-shaped
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{10,}"),
)

_SENSITIVE_KEY_PATTERN = re.compile(
    r"(?i)(secret|password|passwd|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"authorization|credential|client[_-]?secret|bearer)"
)


def redact_secret(
    secret: str,
    strategy: RedactionStrategy | str = RedactionStrategy.FULL,
    *,
    prefix: int = 8,
    suffix: int = 4,
    secret_type: str | None = None,
) -> str:
    """Redact a *known* secret value per the configured strategy."""
    strategy = RedactionStrategy(strategy)
    if strategy in (RedactionStrategy.FULL, RedactionStrategy.FIXED_LENGTH):
        return _FIXED_MASK
    if strategy is RedactionStrategy.TYPED:
        return f"<redacted:{secret_type or 'secret'}>"
    # PREFIX_SUFFIX
    head = secret[:prefix]
    tail = secret[-suffix:] if suffix and len(secret) > prefix else ""
    return f"{head}{_FIXED_MASK}{tail}"


def redact_email(email: str) -> str:
    """Redact an email address to its display form, e.g.
    ``j***@example.com``. Falls back to a full mask for anything that doesn't
    look like ``local@domain``.
    """
    local, sep, domain = email.partition("@")
    if not sep or not local or not domain:
        return _FIXED_MASK
    return f"{local[0]}***@{domain}"


def email_domain(email: str) -> str | None:
    """Extract the domain from an email address, or `None` if it doesn't
    look like one. Used to populate ``*_email_domain`` columns without retaining the local part.
    """
    _local, sep, domain = email.partition("@")
    return domain.lower() if sep and domain else None


def redact_text(text: str, *, extra_patterns: tuple[re.Pattern[str], ...] = ()) -> str:
    """Replace secret-shaped substrings in free text with a fixed mask.

    Safety net for logs/exceptions/reports -- never raises on unmatched input.
    """
    redacted = text
    for pattern in (*_DEFAULT_TEXT_PATTERNS, *extra_patterns):
        redacted = pattern.sub(_FIXED_MASK, redacted)
    return redacted


def escape_html(text: str) -> str:
    """Escape HTML/XML special characters in untrusted free text (repository
    content: file paths, author names, commit messages, rule names, ...)
    before it is written into any report or evidence file a browser or
    Markdown renderer might later open. `quote=True` also escapes `"`/`'` so the same
    output is safe inside an HTML attribute, not just text content.
    """
    return html.escape(text, quote=True)


def redact_json(value: Any, *, _key: str | None = None) -> Any:
    """Recursively redact a JSON-like structure (dict/list/str/scalars).

    String values under a sensitive-looking key (password, token, secret, ...)
    are fully masked regardless of content; every other string is passed
    through `redact_text` to catch embedded secret-shaped substrings.
    """
    if isinstance(value, dict):
        return {k: redact_json(v, _key=k) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_json(v, _key=_key) for v in value]
    if isinstance(value, str):
        if _key is not None and _SENSITIVE_KEY_PATTERN.search(_key):
            return _FIXED_MASK
        return redact_text(value)
    return value


class Redactor:
    """Object-oriented façade over the module-level helpers. Prefer the module-level
    functions in new code; this exists for call sites that want an injectable
    dependency (e.g. for testing with a stub).
    """

    def redact_text(self, text: str) -> str:
        return redact_text(text)

    def redact_json(self, obj: Any) -> Any:
        return redact_json(obj)

    def redact_secret(
        self,
        secret: str,
        strategy: RedactionStrategy | str = RedactionStrategy.FULL,
        **kwargs: Any,
    ) -> str:
        return redact_secret(secret, strategy, **kwargs)


def structlog_redaction_processor(
    logger: Any, method_name: str, event_dict: MutableMapping[str, Any]
) -> Mapping[str, Any]:
    """structlog processor that redacts every field of an event dict before
    it reaches a renderer. Wired into `cli.app.configure_logging` so no call
    site has to remember to redact by hand.
    """
    return redact_json(event_dict)
