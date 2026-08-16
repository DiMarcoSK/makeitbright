"""`SecretValidator` interface + shared validation-domain types.

Validation is separate from detection: a `SecretValidator`
makes a live, read-only call to the provider a found secret claims to belong
to, to answer "is this still a real, working credential" -- never a
destructive or state-changing call, and never anything beyond confirming the
credential's own identity.

`EphemeralSecret` exists to make the one-call, never-persisted contract
visible at the type level: nothing other than `ValidationManager.validate`
and a `SecretValidator.validate` implementation should ever construct or
unwrap one. It is not a security boundary by itself (Python does not offer
guaranteed memory scrubbing) -- the real guarantee is architectural: nothing
downstream of `validate` ever receives the secret value, only a
`ValidationResult` status string (`security.redaction`'s "redact at
boundaries" principle, applied here to a validator call instead of a log
line).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

ValidationStatus = Literal[
    "not_attempted",
    "active",
    "inactive",
    "unknown",
    "error",
    "skipped_by_policy",
]


@dataclass(frozen=True)
class EphemeralSecret:
    """Wraps a plaintext secret value for the duration of exactly one
    `SecretValidator.validate()` call. Never logged, never persisted, never
    stored on any object that outlives that call.
    """

    value: str


@dataclass(frozen=True)
class ValidationContext:
    """Non-secret context a validator may use for its request or for
    logging -- never anything derived from the secret material itself.
    """

    rule_id: str
    repository_full_name: str | None


@dataclass(frozen=True)
class ValidationResult:
    """Outcome of one validation attempt.

    `detail` is a short, human-readable, secret-free note for logs/debugging
    (e.g. `"http 401"`, `"timed out"`) -- validation logs must contain only
    fingerprint and provider, and a `detail` string is safe to log
    alongside a fingerprint precisely because it is constructed here to
    never contain the secret value.
    """

    status: ValidationStatus
    provider: str
    detail: str | None = None


class SecretValidator(Protocol):
    provider: str

    async def validate(
        self, secret: EphemeralSecret, context: ValidationContext
    ) -> ValidationResult: ...
