"""Shared base entity for Deco MAC Guard."""

from __future__ import annotations

from collections.abc import Callable

from homeassistant.core import callback
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity import Entity

from .const import DOMAIN
from .guard import DecoMacGuardController


class DecoMacGuardEntity(Entity):
    """Base entity subscribed to DecoMacGuardController updates."""

    _attr_has_entity_name = True
    _attr_should_poll = False

    def __init__(self, controller: DecoMacGuardController, key: str) -> None:
        self._controller = controller
        self._attr_unique_id = f"{controller.entry_id}_{key}"
        self._unsub: Callable[[], None] | None = None

    @property
    def device_info(self) -> DeviceInfo:
        """Group all Deco MAC Guard entities under one service device."""
        return DeviceInfo(
            identifiers={(DOMAIN, self._controller.entry_id)},
            name="Deco MAC Guard",
            manufacturer="TP-Link Deco",
            model="Random MAC Guard",
            entry_type=DeviceEntryType.SERVICE,
        )

    async def async_added_to_hass(self) -> None:
        self._unsub = self._controller.add_listener(self._handle_update)

    async def async_will_remove_from_hass(self) -> None:
        if self._unsub is not None:
            self._unsub()
            self._unsub = None

    @callback
    def _handle_update(self) -> None:
        self.async_write_ha_state()
