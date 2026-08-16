"""GitHub personal-access-token validator.

`GET /user` with the found token as the `Authorization` header is the
standard read-only "who am I" check GitHub itself documents for verifying a
token -- it returns the authenticated user's own profile, makes no other
call, and changes no state.
"""

from __future__ import annotations

import httpx

from makeitbright.validation.base import EphemeralSecret, ValidationContext, ValidationResult


class GitHubPATValidator:
    provider = "github"

    def __init__(
        self, client: httpx.AsyncClient, *, endpoint: str = "https://api.github.com"
    ) -> None:
        self._client = client
        self._endpoint = endpoint

    async def validate(
        self, secret: EphemeralSecret, context: ValidationContext
    ) -> ValidationResult:
        try:
            response = await self._client.get(
                f"{self._endpoint}/user",
                headers={
                    "Authorization": f"token {secret.value}",
                    "Accept": "application/vnd.github+json",
                },
            )
        except httpx.HTTPError as exc:
            return ValidationResult(status="error", provider=self.provider, detail=str(exc)[:200])

        if response.status_code == 200:
            return ValidationResult(status="active", provider=self.provider, detail="http 200")
        if response.status_code == 401:
            # Only a clean 401 ("Bad credentials") means the token itself is
            # invalid/revoked. 403 is ambiguous (rate-limited or a valid
            # fine-grained token just lacking the `user` scope) -- treating
            # it as `inactive` would risk telling an AppSec team a still-live
            # token is dead, which is worse than reporting `unknown` --
            # fail closed to unknown.
            return ValidationResult(status="inactive", provider=self.provider, detail="http 401")
        return ValidationResult(
            status="unknown", provider=self.provider, detail=f"http {response.status_code}"
        )
