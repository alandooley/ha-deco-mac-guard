"""Services for Deco MAC Guard."""

from __future__ import annotations

import logging

from homeassistant.core import (
    HomeAssistant,
    ServiceCall,
    ServiceResponse,
    SupportsResponse,
)
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv
import voluptuous as vol

from .const import (
    ATTR_CLIENT_TYPE,
    ATTR_CONFIG_ENTRY_ID,
    ATTR_IP,
    ATTR_MAC,
    ATTR_MAX_AGE_HOURS,
    ATTR_NAME,
    ATTR_NOTE,
    ATTR_UNBLOCK,
    DOMAIN,
    SERVICE_ALLOW_MAC,
    SERVICE_BLOCK_MAC,
    SERVICE_INVESTIGATE_DEVICE,
    SERVICE_PROBE_API,
    SERVICE_PRUNE_AUTO_BLOCKED,
    SERVICE_SCAN_NOW,
    SERVICE_UNALLOW_MAC,
    SERVICE_UNBLOCK_MAC,
)
from .guard import DecoMacGuardController
from .mac_utils import is_valid_mac

_LOGGER = logging.getLogger(__name__)


def _validate_mac(value: str) -> str:
    if not is_valid_mac(value):
        raise vol.Invalid(f"Invalid MAC address: {value!r}")
    return value.strip()


def _resolve_controller(
    hass: HomeAssistant, entry_id: str | None
) -> DecoMacGuardController:
    controllers: dict[str, DecoMacGuardController] = hass.data.get(DOMAIN, {})
    if not controllers:
        raise ServiceValidationError("No Deco MAC Guard entry is loaded")
    if entry_id:
        ctrl = controllers.get(entry_id)
        if ctrl is None:
            raise ServiceValidationError(
                f"Deco MAC Guard entry {entry_id!r} is not loaded"
            )
        return ctrl
    if len(controllers) > 1:
        raise ServiceValidationError(
            "Multiple Deco MAC Guard entries are loaded; specify config_entry_id"
        )
    return next(iter(controllers.values()))


ENTRY_ONLY_SCHEMA = vol.Schema(
    {vol.Optional(ATTR_CONFIG_ENTRY_ID): cv.string}
)

BLOCK_MAC_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_CONFIG_ENTRY_ID): cv.string,
        vol.Required(ATTR_MAC): vol.All(cv.string, _validate_mac),
        vol.Optional(ATTR_NAME, default=""): cv.string,
        vol.Optional(ATTR_CLIENT_TYPE, default="other"): cv.string,
    }
)

UNBLOCK_MAC_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_CONFIG_ENTRY_ID): cv.string,
        vol.Required(ATTR_MAC): vol.All(cv.string, _validate_mac),
    }
)

ALLOW_MAC_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_CONFIG_ENTRY_ID): cv.string,
        vol.Required(ATTR_MAC): vol.All(cv.string, _validate_mac),
        vol.Optional(ATTR_NOTE, default=""): cv.string,
        vol.Optional(ATTR_UNBLOCK, default=True): cv.boolean,
    }
)

UNALLOW_MAC_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_CONFIG_ENTRY_ID): cv.string,
        vol.Required(ATTR_MAC): vol.All(cv.string, _validate_mac),
    }
)

PRUNE_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_CONFIG_ENTRY_ID): cv.string,
        vol.Optional(ATTR_MAX_AGE_HOURS, default=0.0): vol.All(
            vol.Coerce(float), vol.Range(min=0.0)
        ),
    }
)

INVESTIGATE_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_CONFIG_ENTRY_ID): cv.string,
        vol.Optional(ATTR_MAC): vol.All(cv.string, _validate_mac),
        vol.Optional(ATTR_IP): cv.string,
    }
)


def async_setup_services(hass: HomeAssistant) -> None:
    """Register all Deco MAC Guard services."""
    if hass.services.has_service(DOMAIN, SERVICE_PROBE_API):
        return

    async def handle_probe_api(call: ServiceCall) -> ServiceResponse:
        ctrl = _resolve_controller(hass, call.data.get(ATTR_CONFIG_ENTRY_ID))
        return await ctrl.async_probe_api()

    async def handle_scan_now(call: ServiceCall) -> ServiceResponse:
        ctrl = _resolve_controller(hass, call.data.get(ATTR_CONFIG_ENTRY_ID))
        return await ctrl.async_evaluate(force_refresh_blocklist=True)

    async def handle_block_mac(call: ServiceCall) -> ServiceResponse:
        ctrl = _resolve_controller(hass, call.data.get(ATTR_CONFIG_ENTRY_ID))
        try:
            return await ctrl.async_manual_block_mac(
                call.data[ATTR_MAC],
                name=call.data[ATTR_NAME],
                client_type=call.data[ATTR_CLIENT_TYPE],
            )
        except Exception as err:
            raise HomeAssistantError(str(err)) from err

    async def handle_unblock_mac(call: ServiceCall) -> ServiceResponse:
        ctrl = _resolve_controller(hass, call.data.get(ATTR_CONFIG_ENTRY_ID))
        try:
            return await ctrl.async_manual_unblock_mac(call.data[ATTR_MAC])
        except Exception as err:
            raise HomeAssistantError(str(err)) from err

    async def handle_allow_mac(call: ServiceCall) -> ServiceResponse:
        ctrl = _resolve_controller(hass, call.data.get(ATTR_CONFIG_ENTRY_ID))
        return await ctrl.async_allow_mac(
            call.data[ATTR_MAC],
            note=call.data[ATTR_NOTE],
            unblock=call.data[ATTR_UNBLOCK],
        )

    async def handle_unallow_mac(call: ServiceCall) -> ServiceResponse:
        ctrl = _resolve_controller(hass, call.data.get(ATTR_CONFIG_ENTRY_ID))
        return await ctrl.async_unallow_mac(call.data[ATTR_MAC])

    async def handle_prune(call: ServiceCall) -> ServiceResponse:
        ctrl = _resolve_controller(hass, call.data.get(ATTR_CONFIG_ENTRY_ID))
        try:
            return await ctrl.async_prune_auto_blocked(call.data[ATTR_MAX_AGE_HOURS])
        except Exception as err:
            raise HomeAssistantError(str(err)) from err

    async def handle_investigate(call: ServiceCall) -> ServiceResponse:
        ctrl = _resolve_controller(hass, call.data.get(ATTR_CONFIG_ENTRY_ID))
        mac = call.data.get(ATTR_MAC)
        ip = call.data.get(ATTR_IP)
        if not mac and not ip:
            raise ServiceValidationError("Provide either 'mac' or 'ip' to investigate")
        try:
            return await ctrl.async_investigate_device(mac=mac, ip=ip)
        except Exception as err:
            raise HomeAssistantError(str(err)) from err

    hass.services.async_register(
        DOMAIN,
        SERVICE_PROBE_API,
        handle_probe_api,
        schema=ENTRY_ONLY_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_SCAN_NOW,
        handle_scan_now,
        schema=ENTRY_ONLY_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_BLOCK_MAC,
        handle_block_mac,
        schema=BLOCK_MAC_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_UNBLOCK_MAC,
        handle_unblock_mac,
        schema=UNBLOCK_MAC_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_ALLOW_MAC,
        handle_allow_mac,
        schema=ALLOW_MAC_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_UNALLOW_MAC,
        handle_unallow_mac,
        schema=UNALLOW_MAC_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_PRUNE_AUTO_BLOCKED,
        handle_prune,
        schema=PRUNE_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_INVESTIGATE_DEVICE,
        handle_investigate,
        schema=INVESTIGATE_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
