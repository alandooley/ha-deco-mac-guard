"""Deco MAC Guard custom integration for Home Assistant."""

from __future__ import annotations

import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.storage import Store

from .const import (
    CONF_DECO_ENTRY_ID,
    DOMAIN,
    PLATFORMS,
    STORAGE_KEY_PREFIX,
    STORAGE_VERSION,
    TPLINK_DECO_DOMAIN,
)
from .guard import DecoMacGuardController
from .services import async_setup_services

_LOGGER = logging.getLogger(__name__)

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    """Register domain-wide services once."""
    hass.data.setdefault(DOMAIN, {})
    async_setup_services(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Deco MAC Guard from a config entry."""
    deco_domain_data = hass.data.get(TPLINK_DECO_DOMAIN)
    if not deco_domain_data:
        raise ConfigEntryNotReady(
            "Waiting for TP-Link Deco integration to finish loading"
        )

    deco_entry_id = entry.data.get(CONF_DECO_ENTRY_ID, "")
    storage = Store(hass, STORAGE_VERSION, f"{STORAGE_KEY_PREFIX}_{entry.entry_id}")
    controller = DecoMacGuardController(
        hass=hass,
        entry_id=entry.entry_id,
        deco_entry_id=deco_entry_id,
        storage=storage,
    )
    await controller.async_load()
    await controller.detective.async_start()

    if not controller.attach_to_deco():
        controller.detective.stop()
        raise ConfigEntryNotReady(
            "TP-Link Deco coordinators are not ready yet"
        )

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = controller
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    entry.async_create_background_task(
        hass,
        controller.async_evaluate(force_refresh_blocklist=True),
        name="deco_mac_guard initial scan",
    )
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a Deco MAC Guard config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    controller: DecoMacGuardController | None = hass.data.get(DOMAIN, {}).pop(
        entry.entry_id, None
    )
    if controller is not None:
        controller.detach_from_deco()
        controller.detective.stop()
    return unload_ok
