"""Unit tests for makeitbright.security.network.
"""

from __future__ import annotations

import ipaddress

from makeitbright.security.network import is_blocked_host, is_blocked_ip


def test_is_blocked_ip_loopback() -> None:
    assert is_blocked_ip(ipaddress.ip_address("127.0.0.1")) is True
    assert is_blocked_ip(ipaddress.ip_address("::1")) is True


def test_is_blocked_ip_private() -> None:
    assert is_blocked_ip(ipaddress.ip_address("10.0.0.5")) is True
    assert is_blocked_ip(ipaddress.ip_address("192.168.1.1")) is True
    assert is_blocked_ip(ipaddress.ip_address("172.16.0.1")) is True


def test_is_blocked_ip_link_local() -> None:
    assert is_blocked_ip(ipaddress.ip_address("169.254.1.1")) is True


def test_is_blocked_ip_unspecified() -> None:
    assert is_blocked_ip(ipaddress.ip_address("0.0.0.0")) is True


def test_is_blocked_ip_public_is_allowed() -> None:
    assert is_blocked_ip(ipaddress.ip_address("8.8.8.8")) is False


def test_is_blocked_host_localhost_literal() -> None:
    assert is_blocked_host("localhost") is True
    assert is_blocked_host("LOCALHOST") is True


def test_is_blocked_host_ip_literal() -> None:
    assert is_blocked_host("127.0.0.1") is True
    assert is_blocked_host("10.0.0.1") is True


def test_is_blocked_host_public_hostname_is_allowed() -> None:
    # Not a literal IP -- DNS resolution happens at request time, not here.
    assert is_blocked_host("example.com") is False


def test_is_blocked_host_public_ip_is_allowed() -> None:
    assert is_blocked_host("8.8.8.8") is False
