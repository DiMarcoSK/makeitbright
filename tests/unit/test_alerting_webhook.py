"""Unit tests for makeitbright.alerting.webhook.
"""

from __future__ import annotations

import socket

import httpx
import pytest
import respx

from makeitbright.alerting.webhook import send_webhook
from makeitbright.core.errors import AlertingError

URL = "https://hooks.example.com/incoming/abc"


def _fake_getaddrinfo_public(host: str, port: object) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]


def _fake_getaddrinfo_loopback(host: str, port: object) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]


async def test_send_webhook_success(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_public)
    with respx.mock:
        route = respx.post(URL).mock(return_value=httpx.Response(200))
        await send_webhook(URL, {"hello": "world"}, timeout_seconds=5, max_retries=2)
    assert route.call_count == 1


async def test_send_webhook_accepts_any_2xx(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_public)
    with respx.mock:
        respx.post(URL).mock(return_value=httpx.Response(204))
        await send_webhook(URL, {"hello": "world"}, timeout_seconds=5, max_retries=0)


async def test_send_webhook_retries_then_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_public)
    with respx.mock:
        route = respx.post(URL).mock(side_effect=[httpx.Response(500), httpx.Response(200)])
        await send_webhook(URL, {"hello": "world"}, timeout_seconds=5, max_retries=2)
    assert route.call_count == 2


async def test_send_webhook_raises_after_exhausting_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_public)
    with respx.mock:
        route = respx.post(URL).mock(return_value=httpx.Response(500))
        with pytest.raises(AlertingError):
            await send_webhook(URL, {"hello": "world"}, timeout_seconds=5, max_retries=2)
    assert route.call_count == 3  # max_retries=2 -> 3 total attempts


async def test_send_webhook_network_error_retries_and_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_public)
    with respx.mock:
        respx.post(URL).mock(side_effect=httpx.ConnectError("boom"))
        with pytest.raises(AlertingError):
            await send_webhook(URL, {"hello": "world"}, timeout_seconds=5, max_retries=1)


async def test_send_webhook_blocked_resolved_address_raises_without_any_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_loopback)
    with respx.mock:
        # No route registered -- respx raises if a request is actually
        # attempted, which would fail this test.
        with pytest.raises(AlertingError, match="blocked address"):
            await send_webhook(URL, {"hello": "world"}, timeout_seconds=5, max_retries=2)


async def test_send_webhook_dns_resolution_failure_raises_alerting_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _raise(host: str, port: object) -> list[tuple]:
        raise OSError("name resolution failed")

    monkeypatch.setattr(socket, "getaddrinfo", _raise)
    with pytest.raises(AlertingError, match="could not resolve"):
        await send_webhook(URL, {"hello": "world"}, timeout_seconds=5, max_retries=2)
