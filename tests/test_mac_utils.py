"""Unit tests for MAC validation, normalization, and randomized-MAC detection."""

from __future__ import annotations

import unittest

from tests.helpers import ensure_package_loaded

ensure_package_loaded()
from custom_components.deco_mac_guard.mac_utils import (  # noqa: E402
    is_randomized_mac,
    is_valid_mac,
    normalize_mac,
    to_deco_mac,
)


class TestMacUtils(unittest.TestCase):
    def test_valid_and_normalize(self) -> None:
        self.assertTrue(is_valid_mac("02:00:5E:10:00:01"))
        self.assertTrue(is_valid_mac("02-00-5e-10-00-01"))
        self.assertFalse(is_valid_mac("02:00:5e:10:00"))
        self.assertFalse(is_valid_mac("zz:00:5e:10:00:01"))
        self.assertFalse(is_valid_mac(None))

        self.assertEqual(normalize_mac("02-00-5E-10-00-01"), "02:00:5e:10:00:01")
        self.assertEqual(to_deco_mac("02:00:5e:10:00:01"), "02-00-5E-10-00-01")

        with self.assertRaises(ValueError):
            normalize_mac("not-a-mac")

    def test_randomized_mac_detection(self) -> None:
        # Second hex nibble 2, 6, a, e => unicast locally administered (randomized)
        for mac in (
            "02:00:5e:10:00:01",
            "16:00:5e:10:00:02",
            "2a:00:5e:10:00:03",
            "3e:00:5e:10:00:04",
            "0E-AA-BB-CC-DD-EE",
        ):
            self.assertTrue(is_randomized_mac(mac), f"Expected randomized: {mac}")

        # Fixed (universally administered) unicast MACs: second nibble 0, 4, 8, c
        for mac in (
            "00:00:5e:00:53:01",
            "04:00:5e:00:53:02",
            "08:00:5e:00:53:03",
            "0c:00:5e:00:53:04",
        ):
            self.assertFalse(is_randomized_mac(mac), f"Expected fixed: {mac}")

        # Multicast / broadcast (bit 0 set: 1, 3, 5, 7, 9, b, d, f) must NOT match
        for mac in (
            "ff:ff:ff:ff:ff:ff",
            "03:11:22:33:44:55",
            "33:33:00:00:00:01",
            "01:00:5e:00:00:fb",
        ):
            self.assertFalse(is_randomized_mac(mac), f"Expected non-unicast false: {mac}")


if __name__ == "__main__":
    unittest.main()
