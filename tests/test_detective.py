"""Unit tests for the 4-layer Device Detective (DHCP, mDNS, SSDP, Active Probe, Presence, AdGuard)."""

from __future__ import annotations

import socket
import struct
import unittest
from typing import Any

from tests.helpers import ensure_package_loaded

ensure_package_loaded()
from custom_components.deco_mac_guard.active_prober import parse_nbstat_response  # noqa: E402
from custom_components.deco_mac_guard.adguard_client import (  # noqa: E402
    _extract_domains_from_querylog,
)
from custom_components.deco_mac_guard.detective import DeviceDetective  # noqa: E402
from custom_components.deco_mac_guard.fingerprints import (  # noqa: E402
    classify_device,
    match_dhcp_opt55,
    match_dhcp_opt60,
)
from custom_components.deco_mac_guard.passive_sniffer import (  # noqa: E402
    DHCP_MAGIC_COOKIE,
    parse_dhcp_frame,
    parse_ssdp_packet,
)


def _build_dhcp_frame(
    mac_hex: str,
    *,
    requested_ip: str = "192.0.2.50",
    hostname: str = "Test-iPhone",
    prl: list[int] = (1, 121, 3, 6, 15, 114, 119, 252),
    vendor_class: str = "",
) -> bytes:
    eth = b"\xff" * 6 + bytes.fromhex(mac_hex.replace(":", "")) + struct.pack("!H", 0x0800)
    ip_hdr = bytes([0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0]) + b"\x00" * 4 + b"\xff" * 4
    udp_hdr = struct.pack("!HHHH", 68, 67, 0, 0)

    bootp = bytearray(236)
    bootp[0] = 1  # BOOTREQUEST
    bootp[28:34] = bytes.fromhex(mac_hex.replace(":", ""))

    opts = bytearray(DHCP_MAGIC_COOKIE)
    opts += bytes([53, 1, 3])  # DHCPREQUEST
    if requested_ip:
        opts += bytes([50, 4]) + socket.inet_aton(requested_ip)
    if hostname:
        hb = hostname.encode("utf-8")
        opts += bytes([12, len(hb)]) + hb
    if prl:
        opts += bytes([55, len(prl)]) + bytes(prl)
    if vendor_class:
        vb = vendor_class.encode("utf-8")
        opts += bytes([60, len(vb)]) + vb
    opts += bytes([255])
    return eth + ip_hdr + udp_hdr + bytes(bootp) + bytes(opts)


class FakeState:
    def __init__(self, entity_id: str, state: str, friendly_name: str) -> None:
        self.entity_id = entity_id
        self.state = state
        self.attributes = {"friendly_name": friendly_name}


class FakeStates:
    def __init__(self, people: list[FakeState]) -> None:
        self._people = people

    def async_all(self, domain: str):
        return self._people if domain == "person" else []


class FakeHass:
    def __init__(self, people: list[FakeState]) -> None:
        self.states = FakeStates(people)


class FakeAdGuard:
    def __init__(self, domains_by_ip: dict[str, list[str]]) -> None:
        self.connected = True
        self.endpoint = "http://127.0.0.1:3000"
        self.last_error = None
        self._domains = domains_by_ip

    async def async_check_connection(self) -> bool:
        return True

    async def async_get_client_domains(self, ip: str, limit: int = 20) -> list[str]:
        return list(self._domains.get(ip, []))[:limit]


class TestDetective(unittest.IsolatedAsyncioTestCase):
    def test_parse_dhcp_frame_and_signatures(self) -> None:
        frame = _build_dhcp_frame(
            "02:00:5e:10:00:01",
            requested_ip="192.0.2.55",
            hostname="Guest-Phone",
            prl=[1, 3, 6, 15, 26, 28, 51, 58, 59, 43],
            vendor_class="android-dhcp-14",
        )
        parsed = parse_dhcp_frame(frame)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["mac"], "02:00:5e:10:00:01")
        self.assertEqual(parsed["ip"], "192.0.2.55")
        self.assertEqual(parsed["hostname"], "Guest-Phone")
        self.assertEqual(parsed["vendor_class"], "android-dhcp-14")

        opt55 = match_dhcp_opt55(parsed["prl"])
        self.assertIsNotNone(opt55)
        self.assertEqual(opt55[1], "android")

        opt60 = match_dhcp_opt60(parsed["vendor_class"])
        self.assertIsNotNone(opt60)
        self.assertEqual(opt60[0], "Android 14")

    def test_parse_ssdp_and_nbstat_and_adguard_querylog(self) -> None:
        ssdp = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nSERVER: Linux/4.14 UPnP/1.0 Sonos/70\r\n\r\n"
        self.assertIn("Sonos", parse_ssdp_packet(ssdp))

        # Construct minimal NBSTAT response with workstation name "OFFICE-PC"
        nb = bytearray(57)
        nb[56] = 1
        nb += b"OFFICE-PC      " + bytes([0x00, 0x04, 0x00])
        self.assertEqual(parse_nbstat_response(bytes(nb)), "OFFICE-PC")

        payload = {
            "data": [
                {"client": "192.0.2.55", "question": {"name": "gateway.icloud.com."}},
                {"client": "192.0.2.55", "question": {"name": "55.2.0.192.in-addr.arpa"}},
                {"client": "192.0.2.99", "question": {"name": "unrelated.example.com"}},
                {"client": "192.0.2.55", "question": {"name": "push.apple.com"}},
            ]
        }
        doms = _extract_domains_from_querylog(payload, "192.0.2.55")
        self.assertEqual(doms, ["gateway.icloud.com", "push.apple.com"])

    def test_classify_device_fuses_all_four_layers(self) -> None:
        cls = classify_device(
            {
                "is_random": True,
                "open_ports": [62078],
                "dhcp": {"prl": "1,121,3,6,15,114,119,252"},
                "mdns": {"model": "iPhone16,2", "name": "Alex-Phone"},
                "dns_domains": ["gateway.icloud.com", "gs-loc.apple.com"],
            }
        )
        self.assertEqual(cls.category, "apple_ios")
        self.assertGreaterEqual(cls.confidence, 90)
        self.assertIn("iPhone16,2", cls.guess)

    async def test_detective_passive_join_probe_presence_and_rotation_link(self) -> None:
        hass = FakeHass(
            [
                FakeState("person.alice", "home", "Alice"),
                FakeState("person.bob", "not_home", "Bob"),
            ]
        )
        changes: list[int] = []

        async def fake_probe(ip: str) -> dict[str, Any]:
            return {"open_ports": [62078], "netbios_name": "", "rdns": ""}

        adguard = FakeAdGuard({"192.0.2.40": ["mask.icloud.com", "push.apple.com"]})
        det = DeviceDetective(
            hass=hass,
            on_change=lambda: changes.append(1),
            probe_fn=fake_probe,
            adguard_client=adguard,  # type: ignore[arg-type]
        )

        # Simulate two randomized MACs with identical Apple Opt55 on same network
        parsed1 = parse_dhcp_frame(_build_dhcp_frame("02:00:5e:10:00:01", requested_ip="192.0.2.40", hostname=""))
        assert parsed1 is not None
        det._on_dhcp_packet(parsed1)

        dossier = await det.async_investigate(mac="02:00:5e:10:00:01")
        self.assertEqual(dossier["category"], "apple_ios")
        self.assertGreaterEqual(dossier["confidence"], 90)
        self.assertIn("Alice (1/1)", dossier["people_summary"])
        self.assertIn("mask.icloud.com", dossier["dns_domains"])

        parsed2 = parse_dhcp_frame(_build_dhcp_frame("06:00:5e:10:00:02", requested_ip="192.0.2.41", hostname=""))
        assert parsed2 is not None
        det._on_dhcp_packet(parsed2)
        self.assertIn("02:00:5e:10:00:01", det.dossiers["06:00:5e:10:00:02"]["possible_same_as"])

        # Simulate device leaving -> duration recorded
        det.observe_deco_clients({}, {}, set(), investigate_all_new=True)
        self.assertFalse(det.dossiers["02:00:5e:10:00:01"]["online"])
        self.assertIsNotNone(det.dossiers["02:00:5e:10:00:01"]["last_duration_s"])


if __name__ == "__main__":
    unittest.main()
