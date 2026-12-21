"""Thin async wrapper over tplink_deco's authenticated local API for black_list."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import logging
from typing import Any

from .mac_utils import normalize_mac, to_deco_mac

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class BlockedClientEntry:
    """Normalized entry from Deco's /admin/client?form=black_list."""

    mac: str
    name: str
    client_type: str


def encode_deco_name(name: str) -> str:
    """Base64-encode a client display name for the Deco API."""
    text = (name or "").strip() or "Random MAC"
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def decode_deco_name(raw: Any) -> str:
    """Decode a base64-encoded Deco client name with plain-text fallback."""
    if not isinstance(raw, str) or not raw:
        return ""
    try:
        decoded = base64.b64decode(raw, validate=True).decode("utf-8")
        if decoded and all(ch.isprintable() for ch in decoded):
            return decoded
    except Exception:
        pass
    return raw


class DecoBlacklistClient:
    """Issues /admin/client?form=black_list calls through tplink_deco's session."""

    def __init__(self, tplink_api: Any) -> None:
        self._api = tplink_api

    async def async_list_blocked(self) -> list[BlockedClientEntry]:
        """Fetch all clients currently on Deco's block list."""
        async with self._api._operation_lock:
            return await self._api._async_call_with_retry(self._async_list_blocked)

    async def _async_list_blocked(self) -> list[BlockedClientEntry]:
        data = await self._async_send_black_list(
            "List Blacklist", {"operation": "list"}
        )
        result = data.get("result") if isinstance(data, dict) else None
        raw_list = result.get("client_list") if isinstance(result, dict) else None
        # Deco returns {} instead of [] when the blocklist is empty.
        if not isinstance(raw_list, list):
            return []

        entries: list[BlockedClientEntry] = []
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            raw_mac = item.get("mac")
            if not isinstance(raw_mac, str):
                continue
            try:
                mac = normalize_mac(raw_mac)
            except ValueError:
                continue
            entries.append(
                BlockedClientEntry(
                    mac=mac,
                    name=decode_deco_name(item.get("name", "")),
                    client_type=str(item.get("client_type") or "other"),
                )
            )
        return entries

    async def async_block_client(
        self, mac: str, name: str = "", client_type: str = "other"
    ) -> None:
        """Add a client MAC to Deco's block list."""
        wire_mac = to_deco_mac(mac)
        payload = {
            "operation": "block",
            "params": {
                "client_list": [
                    {
                        "mac": wire_mac,
                        "name": encode_deco_name(name),
                        "client_type": (client_type or "other").strip() or "other",
                    }
                ]
            },
        }
        async with self._api._operation_lock:
            await self._api._async_call_with_retry(
                self._async_send_black_list, f"Block Client {wire_mac}", payload
            )

    async def async_unblock_client(self, mac: str) -> None:
        """Remove a client MAC from Deco's block list."""
        wire_mac = to_deco_mac(mac)
        payload = {
            "operation": "unblock",
            "params": {"client_list": [wire_mac]},
        }
        async with self._api._operation_lock:
            await self._api._async_call_with_retry(
                self._async_send_black_list, f"Unblock Client {wire_mac}", payload
            )

    async def _async_send_black_list(
        self, context: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Send an authenticated black_list call using tplink_deco's session."""
        await self._api.async_login_if_needed()
        url = f"{self._api._host}/cgi-bin/luci/;stok={self._api._stok}/admin/client"
        response_json = await self._api._async_post(
            context,
            url,
            params={"form": "black_list"},
            data=self._api._encode_payload(payload),
        )
        if not isinstance(response_json, dict):
            raise RuntimeError(
                f"{context}: unexpected response type {type(response_json).__name__}"
            )

        # list returns encrypted {"data": "..."} (or outer-decrypted dict);
        # block/unblock may acknowledge with unencrypted {"error_code": 0}.
        if "data" in response_json:
            data = self._api._decrypt_data(context, response_json["data"])
            self._api._check_authenticated_data_error_code(context, data)
            return data

        self._api._check_authenticated_data_error_code(context, response_json)
        return response_json
