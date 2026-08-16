"""Unit tests for the `validation/` package.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from makeitbright.config.models import ValidationConfig
from makeitbright.validation.aws import AWSValidator
from makeitbright.validation.base import EphemeralSecret, ValidationContext
from makeitbright.validation.github import GitHubPATValidator
from makeitbright.validation.manager import RULE_ID_TO_PROVIDER, ValidationManager
from makeitbright.validation.stripe import StripeValidator

FAKE_SECRET = "MIB_FAKE_SECRET_DO_NOT_USE-ghp_abcdefghijklmnopqrstuvwxyz0123456789"


def test_rule_id_to_provider_mapping_covers_expected_real_gitleaks_rule_ids() -> None:
    # Confirmed against the real installed Gitleaks 8.30.1 binary (grepped
    # its strings), not guessed -- see validation/manager.py module docstring.
    assert RULE_ID_TO_PROVIDER == {
        "aws-access-token": "aws",
        "github-pat": "github",
        "github-fine-grained-pat": "github",
        "github-oauth": "github",
        "stripe-access-token": "stripe",
    }


@pytest.fixture
def context() -> ValidationContext:
    return ValidationContext(rule_id="github-pat", repository_full_name="acme/backend")


async def test_manager_not_attempted_when_disabled_globally(context: ValidationContext) -> None:
    manager = ValidationManager(ValidationConfig(enabled=False))
    result = await manager.validate(
        rule_id="github-pat", secret_value=FAKE_SECRET, repository_full_name="acme/backend"
    )
    assert result.status == "not_attempted"
    await manager.aclose()


async def test_manager_not_attempted_for_unmapped_rule() -> None:
    manager = ValidationManager(
        ValidationConfig(enabled=True, providers={"github": {"enabled": True}})
    )
    with respx.mock:
        # No route registered -- would raise if the manager tried a call.
        result = await manager.validate(
            rule_id="openai-api-key", secret_value=FAKE_SECRET, repository_full_name=None
        )
    assert result.status == "not_attempted"
    await manager.aclose()


async def test_manager_skipped_by_policy_when_mapped_provider_disabled() -> None:
    manager = ValidationManager(
        ValidationConfig(enabled=True, providers={"stripe": {"enabled": True}})
    )
    with respx.mock:
        result = await manager.validate(
            rule_id="github-pat", secret_value=FAKE_SECRET, repository_full_name=None
        )
    assert result.status == "skipped_by_policy"
    assert result.provider == "github"
    await manager.aclose()


async def test_manager_active_on_200(context: ValidationContext) -> None:
    manager = ValidationManager(
        ValidationConfig(enabled=True, providers={"github": {"enabled": True}})
    )
    with respx.mock:
        respx.get("https://api.github.com/user").mock(return_value=httpx.Response(200))
        result = await manager.validate(
            rule_id="github-pat", secret_value=FAKE_SECRET, repository_full_name="acme/backend"
        )
    assert result.status == "active"
    await manager.aclose()


async def test_manager_propagates_validator_error_status_on_connect_error() -> None:
    manager = ValidationManager(
        ValidationConfig(enabled=True, max_retries=0, providers={"github": {"enabled": True}})
    )
    with respx.mock:
        respx.get("https://api.github.com/user").mock(side_effect=httpx.ConnectError("boom"))
        result = await manager.validate(
            rule_id="github-pat", secret_value=FAKE_SECRET, repository_full_name=None
        )
    # httpx.ConnectError is caught inside GitHubPATValidator itself and
    # returned as `status="error"` -- not `unknown` -- confirming the
    # validator's own error handling runs rather than the manager silently
    # swallowing a raised exception.
    assert result.status == "error"
    await manager.aclose()


async def test_manager_retries_then_fails_closed_when_validator_itself_raises() -> None:
    """Distinct from the connect-error test above: this exercises the
    manager's own `except Exception` fail-closed path for a validator
    bug/unexpected exception that isn't already caught inside the
    validator, and confirms `max_retries` is honored
    (attempts == max_retries + 1).
    """

    class ExplodingValidator:
        provider = "github"

        def __init__(self) -> None:
            self.calls = 0

        async def validate(self, secret: EphemeralSecret, context: ValidationContext) -> None:
            self.calls += 1
            raise RuntimeError("validator bug")

    manager = ValidationManager(
        ValidationConfig(enabled=True, max_retries=2, providers={"github": {"enabled": True}})
    )
    exploding = ExplodingValidator()
    manager._validators["github"] = exploding  # type: ignore[assignment]

    result = await manager.validate(
        rule_id="github-pat", secret_value=FAKE_SECRET, repository_full_name=None
    )

    assert result.status == "unknown"
    assert exploding.calls == 3  # max_retries=2 -> 3 total attempts
    await manager.aclose()


async def test_github_validator_401_is_inactive_403_is_unknown() -> None:
    async with httpx.AsyncClient() as client:
        validator = GitHubPATValidator(client)
        with respx.mock:
            respx.get("https://api.github.com/user").mock(return_value=httpx.Response(401))
            result = await validator.validate(
                EphemeralSecret(FAKE_SECRET),
                ValidationContext(rule_id="github-pat", repository_full_name=None),
            )
            assert result.status == "inactive"

            respx.get("https://api.github.com/user").mock(return_value=httpx.Response(403))
            result = await validator.validate(
                EphemeralSecret(FAKE_SECRET),
                ValidationContext(rule_id="github-pat", repository_full_name=None),
            )
            assert result.status == "unknown"


async def test_stripe_validator_status_mapping() -> None:
    async with httpx.AsyncClient() as client:
        validator = StripeValidator(client)
        with respx.mock:
            respx.get("https://api.stripe.com/v1/balance").mock(return_value=httpx.Response(200))
            result = await validator.validate(
                EphemeralSecret(FAKE_SECRET),
                ValidationContext(rule_id="stripe-access-token", repository_full_name=None),
            )
            assert result.status == "active"

            respx.get("https://api.stripe.com/v1/balance").mock(return_value=httpx.Response(401))
            result = await validator.validate(
                EphemeralSecret(FAKE_SECRET),
                ValidationContext(rule_id="stripe-access-token", repository_full_name=None),
            )
            assert result.status == "inactive"


async def test_aws_validator_dummy_signature_status_mapping() -> None:
    async with httpx.AsyncClient() as client:
        validator = AWSValidator(client)
        with respx.mock:
            route = respx.post("https://sts.amazonaws.com/").mock(
                return_value=httpx.Response(
                    403, text="<Error><Code>SignatureDoesNotMatch</Code></Error>"
                )
            )
            result = await validator.validate(
                EphemeralSecret("AKIAFAKEACCESSKEYID00"),
                ValidationContext(rule_id="aws-access-token", repository_full_name=None),
            )
            assert result.status == "active"
            sent = route.calls.last.request
            assert sent.headers["Authorization"].startswith("AWS4-HMAC-SHA256")
            assert "AKIAFAKEACCESSKEYID00" in sent.headers["Authorization"]

            respx.post("https://sts.amazonaws.com/").mock(
                return_value=httpx.Response(
                    403, text="<Error><Code>InvalidClientTokenId</Code></Error>"
                )
            )
            result = await validator.validate(
                EphemeralSecret("AKIAFAKEACCESSKEYID00"),
                ValidationContext(rule_id="aws-access-token", repository_full_name=None),
            )
            assert result.status == "inactive"

            respx.post("https://sts.amazonaws.com/").mock(return_value=httpx.Response(500))
            result = await validator.validate(
                EphemeralSecret("AKIAFAKEACCESSKEYID00"),
                ValidationContext(rule_id="aws-access-token", repository_full_name=None),
            )
            assert result.status == "unknown"
