"""`ValidationManager`: routes a raw finding's `rule_id` to a registered
`SecretValidator`, applies timeout/retry/fail-closed policy.

Rule-ID-to-provider mapping uses the real rule IDs Gitleaks 8.30.1 ships
(confirmed by inspecting the installed binary, not guessed): `aws-access-
token`, `github-pat`/`github-fine-grained-pat`/`github-oauth`, `stripe-
access-token`. A rule with no entry here is never attempted -- there is no
"generic" validator.

Only ever called from `scanners.manager`, inline within the `scan` stage,
in the narrow window a raw Gitleaks report's plaintext secret is still in
memory (`scanners.gitleaks.GitleaksAdapter.extract_secrets`) -- see that
module and `` M12 for why validation can't be a
separately re-runnable stage.
"""

from __future__ import annotations

import asyncio
from types import TracebackType
from typing import Self

import httpx
import structlog

from makeitbright.config.models import ValidationConfig
from makeitbright.validation.aws import AWSValidator
from makeitbright.validation.base import (
    EphemeralSecret,
    SecretValidator,
    ValidationContext,
    ValidationResult,
)
from makeitbright.validation.github import GitHubPATValidator
from makeitbright.validation.stripe import StripeValidator

logger = structlog.get_logger(__name__)

RULE_ID_TO_PROVIDER: dict[str, str] = {
    "aws-access-token": "aws",
    "github-pat": "github",
    "github-fine-grained-pat": "github",
    "github-oauth": "github",
    "stripe-access-token": "stripe",
}

_NOT_ATTEMPTED = ValidationResult(status="not_attempted", provider="")


class ValidationManager:
    def __init__(self, config: ValidationConfig) -> None:
        self._config = config
        self._client = httpx.AsyncClient(timeout=config.default_timeout_seconds)
        self._validators: dict[str, SecretValidator] = {}
        if config.providers.aws.enabled:
            self._validators["aws"] = AWSValidator(self._client)
        if config.providers.github.enabled:
            self._validators["github"] = GitHubPATValidator(self._client)
        if config.providers.stripe.enabled:
            self._validators["stripe"] = StripeValidator(self._client)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def validate(
        self, *, rule_id: str, secret_value: str, repository_full_name: str | None
    ) -> ValidationResult:
        if not self._config.enabled:
            return _NOT_ATTEMPTED

        provider = RULE_ID_TO_PROVIDER.get(rule_id)
        if provider is None:
            return _NOT_ATTEMPTED

        validator = self._validators.get(provider)
        if validator is None:
            # Mapped to a real provider, but that provider isn't enabled in
            # config -- a deliberate choice not to attempt, distinct from
            # "no mapping exists at all".
            return ValidationResult(status="skipped_by_policy", provider=provider)

        context = ValidationContext(rule_id=rule_id, repository_full_name=repository_full_name)
        secret = EphemeralSecret(secret_value)

        attempts = self._config.max_retries + 1
        last_result = ValidationResult(status="unknown", provider=provider)
        for attempt in range(attempts):
            try:
                async with asyncio.timeout(self._config.default_timeout_seconds):
                    return await validator.validate(secret, context)
            except TimeoutError:
                last_result = ValidationResult(
                    status="unknown", provider=provider, detail="timed out"
                )
            except Exception as exc:  # noqa: BLE001 -- must never raise out of validate()
                # Fails closed to `unknown`, never propagates -- a validator bug or an
                # unexpected exception must never abort the `scan` stage.
                logger.warning(
                    "validation_attempt_failed",
                    provider=provider,
                    rule_id=rule_id,
                    attempt=attempt,
                    error=str(exc)[:200],
                )
                last_result = ValidationResult(
                    status="unknown", provider=provider, detail="validator raised"
                )
        return last_result
