"""Config flow for Deco MAC Guard."""

from __future__ import annotations

from typing import Any

from homeassistant import config_entries
from homeassistant.config_entries import ConfigEntryState
from homeassistant.helpers import selector
import voluptuous as vol

from .const import CONF_DECO_ENTRY_ID, DOMAIN, TPLINK_DECO_DOMAIN


class DecoMacGuardConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Deco MAC Guard."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> config_entries.ConfigFlowResult:
        """Select the TP-Link Deco config entry to guard."""
        deco_entries = [
            entry
            for entry in self.hass.config_entries.async_entries(TPLINK_DECO_DOMAIN)
            if entry.state is ConfigEntryState.LOADED
        ]
        if not deco_entries:
            return self.async_abort(reason="no_deco_entry")

        if user_input is not None:
            deco_entry_id = user_input[CONF_DECO_ENTRY_ID]
            await self.async_set_unique_id(f"{DOMAIN}_{deco_entry_id}")
            self._abort_if_unique_id_configured()

            chosen = next(
                (e for e in deco_entries if e.entry_id == deco_entry_id), deco_entries[0]
            )
            return self.async_create_entry(
                title=f"Deco MAC Guard ({chosen.title})",
                data={CONF_DECO_ENTRY_ID: deco_entry_id},
            )

        options = [
            selector.SelectOptionDict(value=entry.entry_id, label=entry.title)
            for entry in deco_entries
        ]
        schema = vol.Schema(
            {
                vol.Required(
                    CONF_DECO_ENTRY_ID, default=deco_entries[0].entry_id
                ): selector.SelectSelector(
                    selector.SelectSelectorConfig(
                        options=options,
                        mode=selector.SelectSelectorMode.DROPDOWN,
                    )
                )
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema)
