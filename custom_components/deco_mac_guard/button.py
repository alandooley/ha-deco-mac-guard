"""Button entities for Deco MAC Guard."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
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
    """Set up Deco MAC Guard buttons."""
    controller: DecoMacGuardController = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([ScanNowButton(controller), ProbeApiButton(controller)])


class ScanNowButton(DecoMacGuardEntity, ButtonEntity):
    """Trigger an immediate randomized-MAC scan and blocklist sync."""

    _attr_name = "Scan now"
    _attr_icon = "mdi:radar"

    def __init__(self, controller: DecoMacGuardController) -> None:
        super().__init__(controller, "scan_now")

    async def async_press(self) -> None:
        await self._controller.async_evaluate(force_refresh_blocklist=True)


class ProbeApiButton(DecoMacGuardEntity, ButtonEntity):
    """Test whether Deco's local black_list endpoint responds on this firmware."""

    _attr_name = "Probe API"
    _attr_icon = "mdi:connection"

    def __init__(self, controller: DecoMacGuardController) -> None:
        super().__init__(controller, "probe_api")

    async def async_press(self) -> None:
        await self._controller.async_probe_api()
