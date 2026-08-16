"""AWS access-key validator.

Gitleaks' `aws-access-token` rule detects the access-key-id half of an AWS
credential pair only -- the paired secret access key is (if present at all)
a separate finding, and pairing the two back together is out of scope here.
A real `sts:GetCallerIdentity` call needs a valid SigV4 signature, which
needs the *secret* key, so this validator can't make one.

Instead it uses the well-known "dummy signature" technique (the same trick
tools like TruffleHog/Nosey Parker use for this exact case): sign a
`GetCallerIdentity` request with the real access-key-id but a throwaway
secret key. AWS checks whether the access-key-id exists *before* it checks
whether the signature is correct, so the specific error code alone tells us
what we need without ever needing the real secret:

  - `InvalidClientTokenId` -- the access-key-id itself doesn't exist (or has
    been deactivated) -> `inactive`.
  - `SignatureDoesNotMatch` -- the access-key-id is real and live; only our
    intentionally-wrong dummy signature failed -> `active`.
  - Anything else -> `unknown`/`error`.

This confirms the access-key-id is a live AWS credential, not that it has
any particular permission --
rule is satisfied because no real AWS action is ever authorized: the
request is signed to *fail* authentication by construction.

No `boto3` dependency: a full SDK is unnecessary for one hand-signed request,
and doesn't pin one. SigV4 is implemented directly with
`hashlib`/`hmac`, already available.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime

import httpx

from makeitbright.validation.base import EphemeralSecret, ValidationContext, ValidationResult

_REGION = "us-east-1"
_SERVICE = "sts"
_ENDPOINT = "https://sts.amazonaws.com/"
_BODY = "Action=GetCallerIdentity&Version=2011-06-15"
# Never sent as-is to AWS as a real credential -- deliberately wrong, so the
# signature always fails and the only thing AWS's error tells us is whether
# the *access-key-id* itself exists (see module docstring).
_DUMMY_SECRET_KEY = "0000000000000000000000000000000000000000"


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_headers(*, access_key_id: str, now: datetime) -> dict[str, str]:
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    host = "sts.amazonaws.com"

    payload_hash = hashlib.sha256(_BODY.encode("utf-8")).hexdigest()
    canonical_headers = (
        f"content-type:application/x-www-form-urlencoded\nhost:{host}\nx-amz-date:{amz_date}\n"
    )
    signed_headers = "content-type;host;x-amz-date"
    canonical_request = "\n".join(
        ["POST", "/", "", canonical_headers, signed_headers, payload_hash]
    )

    credential_scope = f"{date_stamp}/{_REGION}/{_SERVICE}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    k_date = _sign(f"AWS4{_DUMMY_SECRET_KEY}".encode(), date_stamp)
    k_region = _sign(k_date, _REGION)
    k_service = _sign(k_region, _SERVICE)
    k_signing = _sign(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Amz-Date": amz_date,
        "Authorization": authorization,
    }


class AWSValidator:
    provider = "aws"

    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client

    async def validate(
        self, secret: EphemeralSecret, context: ValidationContext
    ) -> ValidationResult:
        # `secret.value` here is the access-key-id (see module docstring) --
        # never a real AWS secret access key, and the signature below is
        # deliberately wrong regardless.
        headers = _sigv4_headers(access_key_id=secret.value, now=datetime.now(UTC))
        try:
            response = await self._client.post(_ENDPOINT, content=_BODY, headers=headers)
        except httpx.HTTPError as exc:
            return ValidationResult(status="error", provider=self.provider, detail=str(exc)[:200])

        body = response.text
        if "SignatureDoesNotMatch" in body:
            return ValidationResult(status="active", provider=self.provider, detail="http 403 sig")
        if "InvalidClientTokenId" in body:
            return ValidationResult(
                status="inactive", provider=self.provider, detail="http 403 invalid-key"
            )
        return ValidationResult(
            status="unknown", provider=self.provider, detail=f"http {response.status_code}"
        )
