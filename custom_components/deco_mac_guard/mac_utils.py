"""MAC address validation, normalization, and randomized-MAC detection."""

from __future__ import annotations

import re

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$")


def is_valid_mac(value: str | None) -> bool:
    """Return True if value is a 6-octet colon- or hyphen-separated MAC."""
    return isinstance(value, str) and bool(_MAC_RE.fullmatch(value.strip()))


def normalize_mac(value: str) -> str:
    """Return canonical lowercase colon-separated MAC (aa:bb:cc:dd:ee:ff)."""
    if not is_valid_mac(value):
        raise ValueError(f"Invalid MAC address: {value!r}")
    return value.strip().replace("-", ":").lower()


def to_deco_mac(value: str) -> str:
    """Return Deco router wire-format MAC: uppercase hyphen-separated."""
    return normalize_mac(value).replace(":", "-").upper()


def is_randomized_mac(value: str | None) -> bool:
    """Return True when value is a unicast locally administered address (LAA).

    IEEE 802.3 first-octet flags:
      - bit 0 (0x01): 0 = unicast, 1 = multicast
      - bit 1 (0x02): 0 = universally administered (burned-in), 1 = locally administered

    Randomized / Private Wi-Fi addresses (iOS, Android, Windows, macOS) set
    unicast + locally administered, so the second hex digit is 2, 6, a, or e.
    """
    if not is_valid_mac(value):
        return False
    first_octet = int(value.strip()[:2], 16)
    return (first_octet & 0x03) == 0x02
