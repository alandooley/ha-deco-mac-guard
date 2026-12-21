"""Number entity for Deco MAC Guard auto-block cap."""

from __future__ import annotations

from homeassistant.components.number import NumberEntity, NumberMode
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN, MAX_MAX_AUTO_BLOCKED, MIN_MAX_AUTO_BLOCKED
from .entity import DecoMacGuardEntity
from .guard import DecoMacGuardController


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Deco MAC Guard number entities."""
    controller: DecoMacGuardController = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([MaxAutoBlockedNumber(controller)])


class MaxAutoBlockedNumber(DecoMacGuardEntity, NumberEntity):
    """Maximum auto-blocked randomized MACs before oldest are pruned."""

    _attr_name = "Max auto blocked"
    _attr_icon = "mdi:counter"
    _attr_mode = NumberMode.BOX
    _attr_native_min_value = float(MIN_MAX_AUTO_BLOCKED)
    _attr_native_max_value = float(MAX_MAX_AUTO_BLOCKED)
    _attr_native_step = 1.0
    _attr_native_unit_of_measurement = "devices"

    def __init__(self, controller: DecoMacGuardController) -> None:
        super().__init__(controller, "max_auto_blocked")

    @property
    def native_value(self) -> float:
        return float(self._controller.max_auto_blocked)

    async def async_set_native_value(self, value: float) -> None:
        clamped = max(
            MIN_MAX_AUTO_BLOCKED, min(MAX_MAX_AUTO_BLOCKED, int(round(value)))
        )
        await self._controller.async_set_option("max_auto_blocked", clamped)
