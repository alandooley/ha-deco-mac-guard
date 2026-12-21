"""Switch entities for Deco MAC Guard."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN
from .entity import DecoMacGuardEntity
from .guard import DecoMacGuardController


@dataclass(frozen=True)
class GuardSwitchSpec:
    key: str
    name: str
    attr: str
    icon: str


SWITCH_SPECS: tuple[GuardSwitchSpec, ...] = (
    GuardSwitchSpec("enforce", "Enforce", "enforce", "mdi:shield-alert"),
    GuardSwitchSpec("enforce_main", "Enforce Main", "enforce_main", "mdi:wifi"),
    GuardSwitchSpec("enforce_iot", "Enforce IoT", "enforce_iot", "mdi:chip"),
    GuardSwitchSpec(
        "enforce_guest", "Enforce Guest", "enforce_guest", "mdi:account-multiple"
    ),
    GuardSwitchSpec(
        "ignore_wired", "Ignore wired", "ignore_wired", "mdi:ethernet"
    ),
    GuardSwitchSpec(
        "investigate_all_new",
        "Investigate all new",
        "investigate_all_new",
        "mdi:magnify-scan",
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Deco MAC Guard switches."""
    controller: DecoMacGuardController = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([GuardOptionSwitch(controller, spec) for spec in SWITCH_SPECS])


class GuardOptionSwitch(DecoMacGuardEntity, SwitchEntity):
    """Switch backed by a persisted boolean attribute on DecoMacGuardController."""

    def __init__(
        self, controller: DecoMacGuardController, spec: GuardSwitchSpec
    ) -> None:
        super().__init__(controller, spec.key)
        self._spec = spec
        self._attr_name = spec.name
        self._attr_icon = spec.icon

    @property
    def is_on(self) -> bool:
        return bool(getattr(self._controller, self._spec.attr))

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self._controller.async_set_option(self._spec.attr, True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._controller.async_set_option(self._spec.attr, False)
