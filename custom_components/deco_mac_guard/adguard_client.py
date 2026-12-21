"""Layer 4: AdGuard Home DNS query-log client (auto-discovered from HA's adguard entry)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import aiohttp

_LOGGER = logging.getLogger(__name__)

_NOISE_SUFFIXES = (".arpa", ".local", ".lan", ".home", ".internal")


def _extract_domains_from_querylog(payload: dict[str, Any], target_ip: str, limit: int = 20) -> list[str]:
    """Extract unique queried domain names for target_ip from AdGuard /control/querylog JSON."""
    rows = payload.get("data")
    if not isinstance(rows, list):
        return []
    seen: list[str] = []
    seen_set: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        client = str(row.get("client") or "").strip()
        if target_ip and client and client != target_ip:
            continue
        question = row.get("question")
        if not isinstance(question, dict):
            continue
        name = str(question.get("name") or "").strip().lower().rstrip(".")
        if not name or any(name.endswith(sfx) for sfx in _NOISE_SUFFIXES):
            continue
        if name not in seen_set:
            seen_set.add(name)
            seen.append(name)
            if len(seen) >= limit:
                break
    return seen


class AdGuardQueryLogClient:
    """Fetches recent DNS domains queried by an IP from Home Assistant's AdGuard Home."""

    def __init__(self, hass: Any) -> None:
        self._hass = hass
        self.connected: bool = False
        self.endpoint: str | None = None
        self.last_error: str | None = None

    def _discover_connection(self) -> tuple[str, aiohttp.BasicAuth | None, bool] | None:
        """Read host/port/auth from Home Assistant's configured `adguard` integration."""
        if self._hass is None or not hasattr(self._hass, "config_entries"):
            return None
        entries = self._hass.config_entries.async_entries("adguard")
        for entry in entries:
            data = getattr(entry, "data", None) or {}
            host = data.get("host")
            port = data.get("port")
            if not host or not port:
                continue
            scheme = "https" if data.get("ssl") else "http"
            verify_ssl = bool(data.get("verify_ssl", True))
            user = data.get("username")
            pw = data.get("password")
            auth = aiohttp.BasicAuth(user, pw or "") if user else None
            return f"{scheme}://{host}:{port}", auth, verify_ssl
        return None

    async def async_get_client_domains(self, ip: str, limit: int = 20) -> list[str]:
        """Return up to `limit` unique domains recently queried by `ip`."""
        if not ip:
            return []
        conn = self._discover_connection()
        if conn is None:
            self.connected = False
            self.endpoint = None
            return []

        base_url, auth, verify_ssl = conn
        self.endpoint = base_url

        try:
            from homeassistant.helpers.aiohttp_client import async_get_clientsession

            session = async_get_clientsession(self._hass)
        except Exception:
            return []

        url = f"{base_url}/control/querylog"
        try:
            async with asyncio.timeout(4):
                async with session.get(
                    url,
                    params={"search": ip, "limit": str(max(40, limit * 2))},
                    auth=auth,
                    ssl=verify_ssl if base_url.startswith("https://") else None,
                ) as resp:
                    if resp.status != 200:
                        self.connected = False
                        self.last_error = f"HTTP {resp.status}"
                        return []
                    payload = await resp.json(content_type=None)
        except Exception as err:
            self.connected = False
            self.last_error = str(err)[:160]
            _LOGGER.debug("AdGuard querylog lookup failed for %s: %s", ip, err)
            return []

        self.connected = True
        self.last_error = None
        if not isinstance(payload, dict):
            return []
        return _extract_domains_from_querylog(payload, ip, limit=limit)

    async def async_check_connection(self) -> bool:
        """Verify AdGuard Home API reachability."""
        conn = self._discover_connection()
        if conn is None:
            self.connected = False
            self.endpoint = None
            self.last_error = "AdGuard integration not configured in HA"
            return False

        base_url, auth, verify_ssl = conn
        self.endpoint = base_url
        try:
            from homeassistant.helpers.aiohttp_client import async_get_clientsession

            session = async_get_clientsession(self._hass)
            async with asyncio.timeout(4):
                async with session.get(
                    f"{base_url}/control/status",
                    auth=auth,
                    ssl=verify_ssl if base_url.startswith("https://") else None,
                ) as resp:
                    if resp.status == 200:
                        self.connected = True
                        self.last_error = None
                        return True
                    self.connected = False
                    self.last_error = f"HTTP {resp.status}"
                    return False
        except Exception as err:
            self.connected = False
            self.last_error = str(err)[:160]
            return False
