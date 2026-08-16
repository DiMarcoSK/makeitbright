"""Secret-safe exception formatting.

Any exception whose message might reach a log line, console output or crash
report must be rendered through `format_exception_safe` first, so a secret
that happened to end up inside an exception message (e.g. from a third-party
library) never reaches an unredacted sink.
"""

from __future__ import annotations

import traceback

from makeitbright.security.redaction import redact_text


def format_exception_safe(exc: BaseException, *, include_traceback: bool = False) -> str:
    """Render `exc` as a string with secret-shaped substrings redacted."""
    message = f"{type(exc).__name__}: {exc}"
    if include_traceback:
        message += "\n" + "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    return redact_text(message)
