from __future__ import annotations

import ipaddress
import re

_PRIVATE_HOSTNAME = re.compile(
    r"(?:^|\.)((?:localhost)|(?:local)|(?:internal)|(?:lan)|(?:corp))$", re.IGNORECASE
)


def is_public_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    )


def is_external_safe_observable(kind: str, value: str) -> bool:
    if kind == "ip":
        return is_public_ip(value)
    if kind == "hash":
        return bool(re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value))
    if kind == "domain":
        hostname = value.rstrip(".").lower()
        return "." in hostname and not _PRIVATE_HOSTNAME.search(hostname)
    if kind == "url":
        return False
    return False
