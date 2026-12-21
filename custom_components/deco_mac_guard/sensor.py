"""Sensor entities for Deco MAC Guard."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN
from .entity import DecoMacGuardEntity
from .guard import DecoMacGuardController


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Deco MAC Guard sensors."""
    controller: DecoMacGuardController = hass.data[DOMAIN][entry.entry_id]
    async_add_entities(
        [
            RandomMacClientsSensor(controller),
            BlockedClientsSensor(controller),
            AllowlistSensor(controller),
            LastActionSensor(controller),
            DeviceDossiersSensor(controller),
        ]
    )


class RandomMacClientsSensor(DecoMacGuardEntity, SensorEntity):
    """Count and details of online and recently seen randomized-MAC clients."""

    _attr_name = "Random MAC clients"
    _attr_icon = "mdi:wifi-alert"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "devices"

    def __init__(self, controller: DecoMacGuardController) -> None:
        super().__init__(controller, "random_mac_clients")

    @property
    def native_value(self) -> int:
        return len(self._controller.online_random_clients)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {
            "mode": "enforce" if self._controller.enforce else "dry_run",
            "last_scan": self._controller.last_scan,
            "online_clients": list(self._controller.online_random_clients),
            "recent_history": self._controller.recent_history(),
        }


class BlockedClientsSensor(DecoMacGuardEntity, SensorEntity):
    """Count and details of devices currently on Deco's block list."""

    _attr_name = "Blocked clients"
    _attr_icon = "mdi:shield-lock"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "devices"

    def __init__(self, controller: DecoMacGuardController) -> None:
        super().__init__(controller, "blocked_clients")

    @property
    def native_value(self) -> int:
        return len(self._controller.blocked_clients)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {
            "api_supported": self._controller.api_supported,
            "api_error": self._controller.api_error,
            "last_sync": self._controller.last_blocklist_sync,
            "auto_blocked_count": len(self._controller.auto_blocked),
            "max_auto_blocked": self._controller.max_auto_blocked,
            "blocked_clients": list(self._controller.blocked_clients),
        }


class AllowlistSensor(DecoMacGuardEntity, SensorEntity):
    """Count and entries of exempted MAC addresses."""

    _attr_name = "Allowlist"
    _attr_icon = "mdi:shield-check"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "devices"

    def __init__(self, controller: DecoMacGuardController) -> None:
        super().__init__(controller, "allowlist")

    @property
    def native_value(self) -> int:
        return len(self._controller.allowlist)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {
            "entries": self._controller.allowlist_entries(),
        }


class LastActionSensor(DecoMacGuardEntity, SensorEntity):
    """Most recent action taken by Deco MAC Guard."""

    _attr_name = "Last action"
    _attr_icon = "mdi:history"

    def __init__(self, controller: DecoMacGuardController) -> None:
        super().__init__(controller, "last_action")

    @property
    def native_value(self) -> str:
        return str(self._controller.last_action.get("action") or "idle")

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return dict(self._controller.last_action)


class DeviceDossiersSensor(DecoMacGuardEntity, SensorEntity):
    """4-layer Device Detective dossiers for investigated devices."""

    _attr_name = "Device dossiers"
    _attr_icon = "mdi:incognito"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "devices"

    def __init__(self, controller: DecoMacGuardController) -> None:
        super().__init__(controller, "device_dossiers")

    @property
    def native_value(self) -> int:
        return len(self._controller.detective.dossiers)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        passive = self._controller.detective.passive_status
        ag = self._controller.detective.adguard
        return {
            "passive_dhcp": passive["dhcp"],
            "passive_mdns": passive["mdns"],
            "passive_ssdp": passive["ssdp"],
            "adguard_connected": ag.connected,
            "adguard_endpoint": ag.endpoint,
            "adguard_error": ag.last_error,
            "dossiers": self._controller.detective.compact_dossiers(),
        }
