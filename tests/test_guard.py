"""Unit tests for DecoMacGuardController (dry-run, enforce, allowlist, pruning)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any
import unittest

from tests.helpers import ensure_package_loaded

ensure_package_loaded()
from custom_components.deco_mac_guard.const import (  # noqa: E402
    COORDINATOR_CLIENTS_KEY,
    COORDINATOR_DECOS_KEY,
    EVENT_GUARD,
    TPLINK_DECO_DOMAIN,
)
from custom_components.deco_mac_guard.deco_api import BlockedClientEntry  # noqa: E402
from custom_components.deco_mac_guard.detective import DeviceDetective  # noqa: E402
from custom_components.deco_mac_guard.guard import DecoMacGuardController  # noqa: E402


async def _noop_probe(_ip: str) -> dict[str, Any]:
    return {}


class _NoopAdGuard:
    connected = False
    endpoint = None
    last_error = None

    async def async_check_connection(self) -> bool:
        return False

    async def async_get_client_domains(self, _ip: str, limit: int = 20) -> list[str]:
        return []


class MemoryStorage:
    def __init__(self, initial: dict[str, Any] | None = None) -> None:
        self.data = initial

    async def async_load(self) -> dict[str, Any] | None:
        return self.data

    async def async_save(self, data: dict[str, Any]) -> None:
        self.data = data


class FakeBus:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    def async_fire(self, event_type: str, event_data: dict[str, Any]) -> None:
        self.events.append((event_type, event_data))


class FakeHass:
    def __init__(self) -> None:
        self.data: dict[str, Any] = {}
        self.bus = FakeBus()

    def async_create_task(self, coro):
        return asyncio.create_task(coro)


@dataclass
class FakeDecoNode:
    mac: str
    name: str


@dataclass
class FakeDecoClient:
    mac: str
    name: str
    ip_address: str
    online: bool
    interface: str = "main"
    connection_type: str = "band5"
    deco_mac: str = "00:00:5e:00:53:01"


class FakeCoordinator:
    def __init__(self, data: Any, api: Any = None) -> None:
        self.data = data
        self.api = api
        self.listeners: list[Any] = []

    def async_add_listener(self, cb):
        self.listeners.append(cb)
        return lambda: self.listeners.remove(cb) if cb in self.listeners else None


class FakeBlacklistClient:
    def __init__(self, cap: int = 64) -> None:
        self.blocked: dict[str, BlockedClientEntry] = {}
        self.cap = cap
        self.fail_list: Exception | None = None
        self.fail_block: Exception | None = None

    async def async_list_blocked(self) -> list[BlockedClientEntry]:
        if self.fail_list is not None:
            raise self.fail_list
        return list(self.blocked.values())

    async def async_block_client(self, mac: str, name: str = "", client_type: str = "other") -> None:
        if self.fail_block is not None:
            raise self.fail_block
        if len(self.blocked) >= self.cap:
            raise RuntimeError("Unable to add. Maximum number exceeded")
        self.blocked[mac] = BlockedClientEntry(mac=mac, name=name, client_type=client_type)

    async def async_unblock_client(self, mac: str) -> None:
        self.blocked.pop(mac, None)


class TestGuardController(unittest.IsolatedAsyncioTestCase):
    def _make_setup(self, clients: dict[str, FakeDecoClient], cap: int = 64):
        hass = FakeHass()
        deco_data = type("DecoData", (), {"decos": {"00:00:5e:00:53:01": FakeDecoNode("00:00:5e:00:53:01", "Living Room")}})()
        coord_decos = FakeCoordinator(deco_data, api=object())
        coord_clients = FakeCoordinator(clients)
        hass.data[TPLINK_DECO_DOMAIN] = {
            "deco_1": {
                COORDINATOR_DECOS_KEY: coord_decos,
                COORDINATOR_CLIENTS_KEY: coord_clients,
            }
        }
        bl = FakeBlacklistClient(cap=cap)
        storage = MemoryStorage()
        det = DeviceDetective(
            hass=hass,
            on_change=lambda: None,
            probe_fn=_noop_probe,
            adguard_client=_NoopAdGuard(),  # type: ignore[arg-type]
        )
        ctrl = DecoMacGuardController(
            hass=hass,
            entry_id="guard_1",
            deco_entry_id="deco_1",
            storage=storage,
            blacklist_client_factory=lambda _api: bl,
            detective=det,
        )
        return hass, ctrl, bl, coord_clients

    async def test_dry_run_detects_without_blocking_and_deduplicates_events(self) -> None:
        clients = {
            "00:00:5e:00:53:10": FakeDecoClient("00:00:5e:00:53:10", "Fixed TV", "192.0.2.10", True),
            "02:00:5e:10:00:01": FakeDecoClient("02:00:5e:10:00:01", "Random Phone", "192.0.2.20", True),
        }
        hass, ctrl, bl, _ = self._make_setup(clients)

        res1 = await ctrl.async_evaluate(force_refresh_blocklist=True)
        self.assertTrue(res1["ok"])
        self.assertFalse(ctrl.enforce)
        self.assertEqual(len(ctrl.online_random_clients), 1)
        self.assertEqual(ctrl.online_random_clients[0]["status"], "dry_run")
        self.assertEqual(ctrl.online_random_clients[0]["deco_node"], "Living Room")
        self.assertEqual(len(bl.blocked), 0)
        self.assertEqual(len(hass.bus.events), 1)
        self.assertEqual(hass.bus.events[0][0], EVENT_GUARD)
        self.assertEqual(hass.bus.events[0][1]["action"], "dry_run_detected")

        # Second scan while still online should NOT fire duplicate dry_run event
        await ctrl.async_evaluate()
        self.assertEqual(len(hass.bus.events), 1)

    async def test_enforce_blocks_random_mac_and_respects_allowlist_and_wired(self) -> None:
        clients = {
            "02:00:5e:10:00:01": FakeDecoClient("02:00:5e:10:00:01", "Random Phone", "192.0.2.21", True, interface="guest"),
            "06:00:5e:10:00:02": FakeDecoClient("06:00:5e:10:00:02", "Allowed Tablet", "192.0.2.22", True, interface="main"),
            "0a:00:5e:10:00:03": FakeDecoClient("0a:00:5e:10:00:03", "Docker VM", "192.0.2.23", True, interface="main", connection_type="wired"),
        }
        _, ctrl, bl, _ = self._make_setup(clients)
        await ctrl.async_allow_mac("06:00:5e:10:00:02", note="My tablet")
        await ctrl.async_set_option("enforce", True)

        self.assertIn("02:00:5e:10:00:01", bl.blocked)
        self.assertNotIn("06:00:5e:10:00:02", bl.blocked)
        self.assertNotIn("0a:00:5e:10:00:03", bl.blocked)

        by_mac = {c["mac"]: c for c in ctrl.online_random_clients}
        self.assertEqual(by_mac["02:00:5e:10:00:01"]["status"], "blocked")
        self.assertEqual(by_mac["06:00:5e:10:00:02"]["status"], "allowed")
        self.assertEqual(by_mac["0a:00:5e:10:00:03"]["status"], "ignored_wired")

        # Allowing a blocked MAC should automatically unblock it
        res = await ctrl.async_allow_mac("02:00:5e:10:00:01", note="Actually mine", unblock=True)
        self.assertTrue(res["unblocked"])
        self.assertNotIn("02:00:5e:10:00:01", bl.blocked)

    async def test_auto_prune_respects_cap_and_preserves_manual_blocks(self) -> None:
        clients = {
            "02:00:5e:10:00:01": FakeDecoClient("02:00:5e:10:00:01", "Rand 1", "192.0.2.31", True),
            "02:00:5e:10:00:02": FakeDecoClient("02:00:5e:10:00:02", "Rand 2", "192.0.2.32", True),
        }
        _, ctrl, bl, _ = self._make_setup(clients, cap=2)
        # Pre-existing manual block on Deco should never be pruned
        bl.blocked["00:00:5e:00:53:99"] = BlockedClientEntry("00:00:5e:00:53:99", "Manual Block", "other")
        await ctrl.async_set_option("max_auto_blocked", 1)
        await ctrl.async_set_option("enforce", True)

        # Manual block must still be present; only 1 auto-blocked entry remains
        self.assertIn("00:00:5e:00:53:99", bl.blocked)
        self.assertEqual(len(ctrl.auto_blocked), 1)
        self.assertEqual(len(bl.blocked), 2)

    async def test_never_blocks_deco_node_mac_even_if_locally_administered(self) -> None:
        hass = FakeHass()
        deco_data = type("DecoData", (), {"decos": {"02:de:c0:00:00:01": FakeDecoNode("02:de:c0:00:00:01", "Node")}})()
        clients = {
            "02:de:c0:00:00:01": FakeDecoClient("02:de:c0:00:00:01", "Node", "192.0.2.1", True),
        }
        hass.data[TPLINK_DECO_DOMAIN] = {
            "deco_1": {
                COORDINATOR_DECOS_KEY: FakeCoordinator(deco_data, api=object()),
                COORDINATOR_CLIENTS_KEY: FakeCoordinator(clients),
            }
        }
        bl = FakeBlacklistClient()
        det = DeviceDetective(
            hass=hass,
            on_change=lambda: None,
            probe_fn=_noop_probe,
            adguard_client=_NoopAdGuard(),  # type: ignore[arg-type]
        )
        ctrl = DecoMacGuardController(hass, "guard_1", "deco_1", MemoryStorage(), lambda _api: bl, detective=det)
        await ctrl.async_set_option("enforce", True)
        self.assertEqual(len(bl.blocked), 0)
        self.assertEqual(len(ctrl.online_random_clients), 0)


if __name__ == "__main__":
    unittest.main()
