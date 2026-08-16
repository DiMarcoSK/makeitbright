"""Outbound-webhook target safety checks.

Best-effort SSRF mitigation, not full SSRF-proofing: a hostname could resolve
differently between config-validation time and actual request time (DNS
rebinding) -- `is_blocked_host` here is the zero-I/O, config-load-time check
(`config.models.AlertingConfig`); `alerting.webhook.send_webhook` separately
re-resolves and re-checks every resolved address immediately before each
request, which is where this actually matters.
"""

from __future__ import annotations

import ipaddress


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True if `ip` is not a sane public webhook target -- loopback,
    private (RFC 1918/4193), link-local, reserved, unspecified (`0.0.0.0`/
    `::`), or multicast.
    """
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_unspecified
        or ip.is_multicast
    )


def is_blocked_host(host: str) -> bool:
    """Zero-I/O check on a hostname string alone. Catches the common/
    obvious cases: a literal IP address in a blocked range, or the
    well-known `localhost` alias (which doesn't parse as an IP address at
    all, so `ipaddress.ip_address` alone wouldn't catch it). Does not
    resolve DNS for a real hostname -- see module docstring.
    """
    if host.strip().lower() == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # not a literal IP -- DNS resolution happens at request time
    return is_blocked_ip(ip)
