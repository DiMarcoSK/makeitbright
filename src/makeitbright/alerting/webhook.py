"""Generic outbound webhook delivery.

A single implementation, not an adapter/manager package like `scanners/` or
`validation/` -- there is exactly one delivery mechanism here (a plain
HTTPS POST), not multiple pluggable providers. The operator wires this
generic JSON payload to Slack/Teams/PagerDuty/whatever themselves.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any

import httpx

from makeitbright.core.errors import AlertingError
from makeitbright.security.network import is_blocked_ip


def _assert_target_resolves_safely(url: str) -> None:
    """Resolve `url`'s host and reject if any resolved address is blocked
    (DNS-rebinding-resistant re-check at the point of actual use, not just
    at config-validation time).

    `socket.getaddrinfo` is a blocking call used directly here rather than
    via a thread/executor -- `notify` is a single short-lived CLI
    invocation with nothing else running on the event loop, so a brief
    blocking DNS lookup costs nothing a server handling concurrent
    requests would care about.
    """
    host = httpx.URL(url).host
    try:
        results = socket.getaddrinfo(host, None)
    except OSError as exc:
        raise AlertingError(f"could not resolve alerting.webhook_url host {host!r}: {exc}") from exc
    for result in results:
        addr = result[4][0]
        if is_blocked_ip(ipaddress.ip_address(addr)):
            raise AlertingError(
                f"alerting.webhook_url host {host!r} resolves to a blocked address "
                f"({addr}) -- refusing to send (loopback/private/link-local/reserved)"
            )


async def send_webhook(
    url: str, payload: dict[str, Any], *, timeout_seconds: float, max_retries: int
) -> None:
    """POST `payload` as JSON to `url`, retrying up to `max_retries` times
    on failure. Raises `AlertingError` (exit 45) if the target resolves to
    a blocked address, or if every attempt fails -- callers (`cli.commands.
    notify`) must not advance `assessments.last_notified_at` when this
    raises, so the next scheduled `notify` retries the same findings.
    """
    _assert_target_resolves_safely(url)

    attempts = max_retries + 1
    last_error = "unknown error"
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        for _attempt in range(attempts):
            try:
                response = await client.post(url, json=payload)
            except httpx.HTTPError as exc:
                last_error = str(exc)
                continue
            if 200 <= response.status_code < 300:
                return
            last_error = f"http {response.status_code}"

    raise AlertingError(
        f"webhook delivery to {url} failed after {attempts} attempt(s): {last_error}"
    )
