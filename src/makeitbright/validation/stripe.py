"""Stripe API key validator.

`GET /v1/balance` is Stripe's own documented way to check whether a key
works -- read-only, returns the account's current balance object, makes no
other call and changes no state.
"""

from __future__ import annotations

import httpx

from makeitbright.validation.base import EphemeralSecret, ValidationContext, ValidationResult


class StripeValidator:
    provider = "stripe"

    def __init__(
        self, client: httpx.AsyncClient, *, endpoint: str = "https://api.stripe.com"
    ) -> None:
        self._client = client
        self._endpoint = endpoint

    async def validate(
        self, secret: EphemeralSecret, context: ValidationContext
    ) -> ValidationResult:
        try:
            response = await self._client.get(
                f"{self._endpoint}/v1/balance",
                headers={"Authorization": f"Bearer {secret.value}"},
            )
        except httpx.HTTPError as exc:
            return ValidationResult(status="error", provider=self.provider, detail=str(exc)[:200])

        if response.status_code == 200:
            return ValidationResult(status="active", provider=self.provider, detail="http 200")
        if response.status_code == 401:
            return ValidationResult(status="inactive", provider=self.provider, detail="http 401")
        return ValidationResult(
            status="unknown", provider=self.provider, detail=f"http {response.status_code}"
        )
