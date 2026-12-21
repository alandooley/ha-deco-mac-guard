"""Core Deco MAC Guard state machine, storage, and enforcement controller."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
import logging
from time import monotonic
from typing import Any

from .const import (
    BLOCKLIST_REFRESH_SECONDS,
    COORDINATOR_CLIENTS_KEY,
    COORDINATOR_DECOS_KEY,
    DEFAULT_ENFORCE,
    DEFAULT_ENFORCE_GUEST,
    DEFAULT_ENFORCE_IOT,
    DEFAULT_ENFORCE_MAIN,
    DEFAULT_IGNORE_WIRED,
    DEFAULT_INVESTIGATE_ALL_NEW,
    DEFAULT_MAX_AUTO_BLOCKED,
    EVENT_GUARD,
    FAILED_BLOCK_COOLDOWN_SECONDS,
    MAX_MAX_AUTO_BLOCKED,
    MAX_SEEN_HISTORY,
    MIN_MAX_AUTO_BLOCKED,
    TPLINK_DECO_DOMAIN,
)
from .deco_api import BlockedClientEntry, DecoBlacklistClient
from .detective import DeviceDetective
from .mac_utils import is_randomized_mac, normalize_mac

_LOGGER = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).replace(microsecond=0).isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _is_cap_error(err: Exception) -> bool:
    text = str(err).lower()
    return any(tok in text for tok in ("maximum", "exceeded", "limit", "full"))


class DecoMacGuardController:
    """Monitors Deco clients for randomized MACs and optionally blocks them."""

    def __init__(
        self,
        hass: Any,
        entry_id: str,
        deco_entry_id: str,
        storage: Any,
        blacklist_client_factory: Callable[[Any], DecoBlacklistClient] = DecoBlacklistClient,
        detective: DeviceDetective | None = None,
    ) -> None:
        self.hass = hass
        self.entry_id = entry_id
        self.deco_entry_id = deco_entry_id
        self._storage = storage
        self._blacklist_client_factory = blacklist_client_factory

        # Persisted settings (safe Dry-Run defaults)
        self.enforce: bool = DEFAULT_ENFORCE
        self.enforce_main: bool = DEFAULT_ENFORCE_MAIN
        self.enforce_iot: bool = DEFAULT_ENFORCE_IOT
        self.enforce_guest: bool = DEFAULT_ENFORCE_GUEST
        self.ignore_wired: bool = DEFAULT_IGNORE_WIRED
        self.investigate_all_new: bool = DEFAULT_INVESTIGATE_ALL_NEW
        self.max_auto_blocked: int = DEFAULT_MAX_AUTO_BLOCKED

        # 4-layer Device Detective
        self.detective: DeviceDetective = detective or DeviceDetective(
            hass=hass,
            on_change=self._handle_detective_update,
        )

        # Persisted tables
        self.allowlist: dict[str, dict[str, str]] = {}
        self.auto_blocked: dict[str, dict[str, str]] = {}
        self.seen_random: dict[str, dict[str, Any]] = {}

        # Live runtime state
        self.online_random_clients: list[dict[str, Any]] = []
        self.blocked_clients: list[dict[str, Any]] = []
        self.api_supported: bool | None = None
        self.api_error: str | None = None
        self.last_action: dict[str, Any] = {
            "action": "idle",
            "timestamp": None,
            "mac": None,
            "name": None,
            "ip": None,
            "interface": None,
            "error": None,
        }
        self.last_scan: str | None = None
        self.last_blocklist_sync: str | None = None

        self._eval_lock = asyncio.Lock()
        self._last_blocklist_mono: float = 0.0
        self._notified_dry_run: set[str] = set()
        self._failed_block_cooldown: dict[str, float] = {}
        self._listeners: list[Callable[[], None]] = []
        self._unsub_deco_listener: Callable[[], None] | None = None
        self._attached_clients_coordinator: Any = None

    def add_listener(self, callback: Callable[[], None]) -> Callable[[], None]:
        """Subscribe an entity callback to state updates."""
        self._listeners.append(callback)

        def _remove() -> None:
            if callback in self._listeners:
                self._listeners.remove(callback)

        return _remove

    def _notify_listeners(self) -> None:
        for cb in list(self._listeners):
            try:
                cb()
            except Exception:
                _LOGGER.exception("Error notifying Deco MAC Guard entity listener")

    def _handle_detective_update(self) -> None:
        self._notify_listeners()
        if self.detective.dirty and self.hass is not None and hasattr(self.hass, "async_create_task"):
            self.detective.dirty = False
            self.hass.async_create_task(self.async_save())

    def _fire_event(self, payload: dict[str, Any]) -> None:
        if self.hass is not None and hasattr(self.hass, "bus"):
            self.hass.bus.async_fire(EVENT_GUARD, payload)

    async def async_load(self) -> None:
        """Load persisted settings and tables from HA storage."""
        data = await self._storage.async_load()
        if not isinstance(data, dict):
            return
        self.enforce = bool(data.get("enforce", DEFAULT_ENFORCE))
        self.enforce_main = bool(data.get("enforce_main", DEFAULT_ENFORCE_MAIN))
        self.enforce_iot = bool(data.get("enforce_iot", DEFAULT_ENFORCE_IOT))
        self.enforce_guest = bool(data.get("enforce_guest", DEFAULT_ENFORCE_GUEST))
        self.ignore_wired = bool(data.get("ignore_wired", DEFAULT_IGNORE_WIRED))
        self.investigate_all_new = bool(
            data.get("investigate_all_new", DEFAULT_INVESTIGATE_ALL_NEW)
        )
        self.detective.load_state(data.get("dossiers"))
        raw_max = data.get("max_auto_blocked", DEFAULT_MAX_AUTO_BLOCKED)
        try:
            self.max_auto_blocked = max(
                MIN_MAX_AUTO_BLOCKED, min(MAX_MAX_AUTO_BLOCKED, int(raw_max))
            )
        except (TypeError, ValueError):
            self.max_auto_blocked = DEFAULT_MAX_AUTO_BLOCKED

        if isinstance(data.get("allowlist"), dict):
            self.allowlist = {}
            for raw_mac, meta in data["allowlist"].items():
                try:
                    mac = normalize_mac(raw_mac)
                except ValueError:
                    continue
                self.allowlist[mac] = meta if isinstance(meta, dict) else {}

        if isinstance(data.get("auto_blocked"), dict):
            self.auto_blocked = {}
            for raw_mac, meta in data["auto_blocked"].items():
                try:
                    mac = normalize_mac(raw_mac)
                except ValueError:
                    continue
                self.auto_blocked[mac] = meta if isinstance(meta, dict) else {}

        if isinstance(data.get("seen_random"), dict):
            self.seen_random = {}
            for raw_mac, meta in data["seen_random"].items():
                try:
                    mac = normalize_mac(raw_mac)
                except ValueError:
                    continue
                if isinstance(meta, dict):
                    entry = dict(meta)
                    entry["online"] = False
                    self.seen_random[mac] = entry
            self._trim_seen_history()

    async def async_save(self) -> None:
        """Persist settings and tables to HA storage."""
        self._trim_seen_history()
        await self._storage.async_save(
            {
                "enforce": self.enforce,
                "enforce_main": self.enforce_main,
                "enforce_iot": self.enforce_iot,
                "enforce_guest": self.enforce_guest,
                "ignore_wired": self.ignore_wired,
                "investigate_all_new": self.investigate_all_new,
                "max_auto_blocked": self.max_auto_blocked,
                "allowlist": self.allowlist,
                "auto_blocked": self.auto_blocked,
                "seen_random": self.seen_random,
                "dossiers": self.detective.dump_state(),
            }
        )

    def _trim_seen_history(self) -> None:
        if len(self.seen_random) <= MAX_SEEN_HISTORY:
            return
        ordered = sorted(
            self.seen_random.items(),
            key=lambda kv: (bool(kv[1].get("online")), str(kv[1].get("last_seen") or "")),
            reverse=True,
        )
        self.seen_random = dict(ordered[:MAX_SEEN_HISTORY])

    def _resolve_deco_runtime(self) -> tuple[Any, Any, DecoBlacklistClient] | None:
        """Locate the loaded tplink_deco coordinators and shared API client."""
        deco_domain_data = self.hass.data.get(TPLINK_DECO_DOMAIN)
        if not isinstance(deco_domain_data, dict) or not deco_domain_data:
            return None

        entry_data = deco_domain_data.get(self.deco_entry_id)
        if not isinstance(entry_data, dict):
            # Fallback if the Deco entry was recreated with a new entry_id
            for candidate in deco_domain_data.values():
                if (
                    isinstance(candidate, dict)
                    and COORDINATOR_DECOS_KEY in candidate
                    and COORDINATOR_CLIENTS_KEY in candidate
                ):
                    entry_data = candidate
                    break
        if not isinstance(entry_data, dict):
            return None

        coord_decos = entry_data.get(COORDINATOR_DECOS_KEY)
        coord_clients = entry_data.get(COORDINATOR_CLIENTS_KEY)
        if coord_decos is None or coord_clients is None:
            return None
        api = getattr(coord_decos, "api", None)
        if api is None:
            return None
        return coord_decos, coord_clients, self._blacklist_client_factory(api)

    def attach_to_deco(self) -> bool:
        """Attach listener to tplink_deco's client coordinator."""
        runtime = self._resolve_deco_runtime()
        if runtime is None:
            return False
        _, coord_clients, _ = runtime
        if self._attached_clients_coordinator is coord_clients:
            return True
        self.detach_from_deco()
        self._attached_clients_coordinator = coord_clients
        self._unsub_deco_listener = coord_clients.async_add_listener(
            self._handle_deco_update
        )
        return True

    def detach_from_deco(self) -> None:
        """Unsubscribe from tplink_deco's client coordinator."""
        if self._unsub_deco_listener is not None:
            try:
                self._unsub_deco_listener()
            except Exception:
                pass
            self._unsub_deco_listener = None
        self._attached_clients_coordinator = None

    def _handle_deco_update(self) -> None:
        """Schedule evaluation whenever tplink_deco finishes a client poll."""
        self.hass.async_create_task(
            self.async_evaluate(force_refresh_blocklist=False)
        )

    def _interface_enforced(self, interface: str | None) -> bool:
        iface = (interface or "").strip().lower()
        if iface == "guest":
            return self.enforce_guest
        if iface == "iot":
            return self.enforce_iot
        # "main", "mlo", or empty/unknown follow enforce_main
        return self.enforce_main

    def _record_action(
        self,
        action: str,
        *,
        mac: str | None = None,
        name: str | None = None,
        ip: str | None = None,
        interface: str | None = None,
        error: str | None = None,
        fire_event: bool = False,
    ) -> dict[str, Any]:
        record = {
            "action": action,
            "timestamp": _utc_iso(),
            "mac": mac,
            "name": name,
            "ip": ip,
            "interface": interface,
            "error": error,
        }
        self.last_action = record
        if fire_event:
            self._fire_event(record)
        return record

    async def _async_refresh_blocklist_locked(
        self, bl_client: DecoBlacklistClient, force: bool = False
    ) -> bool:
        now_mono = monotonic()
        if (
            not force
            and self.api_supported is not None
            and (now_mono - self._last_blocklist_mono) < BLOCKLIST_REFRESH_SECONDS
        ):
            return bool(self.api_supported)

        self._last_blocklist_mono = now_mono
        try:
            entries: list[BlockedClientEntry] = await bl_client.async_list_blocked()
        except Exception as err:
            self.api_supported = False
            self.api_error = str(err)[:250]
            _LOGGER.warning("Deco black_list query failed: %s", err)
            return False

        self.api_supported = True
        self.api_error = None
        self.last_blocklist_sync = _utc_iso()

        # Reconcile auto_blocked with actual router blocklist
        router_macs = {e.mac for e in entries}
        stale_auto = [m for m in self.auto_blocked if m not in router_macs]
        for m in stale_auto:
            self.auto_blocked.pop(m, None)

        self.blocked_clients = [
            {
                "mac": e.mac,
                "name": e.name,
                "client_type": e.client_type,
                "auto_blocked": e.mac in self.auto_blocked,
                "blocked_at": self.auto_blocked.get(e.mac, {}).get("blocked_at"),
            }
            for e in entries
        ]
        return True

    async def _async_prune_oldest_auto_locked(
        self, bl_client: DecoBlacklistClient, count: int = 1
    ) -> list[str]:
        """Unblock the oldest auto-blocked MAC(s) to free blocklist slots."""
        if not self.auto_blocked or count <= 0:
            return []
        ordered = sorted(
            self.auto_blocked.items(),
            key=lambda kv: str(kv[1].get("blocked_at") or ""),
        )
        pruned: list[str] = []
        for mac, meta in ordered[:count]:
            try:
                await bl_client.async_unblock_client(mac)
                self.auto_blocked.pop(mac, None)
                pruned.append(mac)
                self._record_action(
                    "pruned",
                    mac=mac,
                    name=meta.get("name"),
                    ip=meta.get("ip"),
                    interface=meta.get("interface"),
                    fire_event=True,
                )
            except Exception as err:
                _LOGGER.warning("Failed to prune auto-blocked MAC %s: %s", mac, err)
        return pruned

    async def async_probe_api(self) -> dict[str, Any]:
        """Explicitly probe Deco's /admin/client?form=black_list endpoint."""
        async with self._eval_lock:
            runtime = self._resolve_deco_runtime()
            if runtime is None:
                self.api_supported = False
                self.api_error = "TP-Link Deco integration is not loaded"
                self._record_action("probe_failed", error=self.api_error)
                self._notify_listeners()
                return {
                    "supported": False,
                    "error": self.api_error,
                    "blocked_count": len(self.blocked_clients),
                    "blocked_clients": list(self.blocked_clients),
                }
            _, _, bl_client = runtime
            ok = await self._async_refresh_blocklist_locked(bl_client, force=True)
            if ok:
                self._record_action("probe_ok")
                await self.async_save()
            else:
                self._record_action("probe_failed", error=self.api_error)
            self._notify_listeners()
            return {
                "supported": bool(self.api_supported),
                "error": self.api_error,
                "blocked_count": len(self.blocked_clients),
                "blocked_clients": list(self.blocked_clients),
            }

    async def async_evaluate(self, force_refresh_blocklist: bool = False) -> dict[str, Any]:
        """Inspect all live Deco clients, update sensors, and enforce if enabled."""
        async with self._eval_lock:
            runtime = self._resolve_deco_runtime()
            if runtime is None:
                _LOGGER.debug("TP-Link Deco runtime not available yet")
                return {
                    "ok": False,
                    "error": "TP-Link Deco integration not loaded",
                    "online_random_count": len(self.online_random_clients),
                }

            coord_decos, coord_clients, bl_client = runtime
            self.attach_to_deco()

            if force_refresh_blocklist or self.api_supported is None:
                await self._async_refresh_blocklist_locked(
                    bl_client, force=force_refresh_blocklist
                )
            else:
                await self._async_refresh_blocklist_locked(bl_client, force=False)

            # Build Deco node MAC exclusion set + node name map
            deco_macs: set[str] = set()
            deco_names: dict[str, str] = {}
            deco_data = getattr(coord_decos, "data", None)
            decos_map = getattr(deco_data, "decos", None) or {}
            for raw_dmac, deco_obj in decos_map.items():
                try:
                    dmac = normalize_mac(raw_dmac)
                except ValueError:
                    continue
                deco_macs.add(dmac)
                deco_names[dmac] = getattr(deco_obj, "name", None) or dmac

            blocked_macs = {item["mac"] for item in self.blocked_clients}
            clients_map = getattr(coord_clients, "data", None) or {}

            # Feed all clients into the 4-layer Device Detective
            self.detective.observe_deco_clients(
                clients_map,
                deco_names,
                deco_macs,
                investigate_all_new=self.investigate_all_new,
            )

            now_iso = _utc_iso()
            now_mono = monotonic()
            dirty = False

            seen_online_macs: set[str] = set()
            online_random: list[dict[str, Any]] = []
            actions_taken: list[dict[str, Any]] = []

            for raw_mac, client in clients_map.items():
                client_mac_raw = getattr(client, "mac", None) or raw_mac
                if not is_randomized_mac(client_mac_raw):
                    continue
                mac = normalize_mac(client_mac_raw)
                if mac in deco_macs:
                    continue
                if not getattr(client, "online", False):
                    continue

                seen_online_macs.add(mac)
                name = str(getattr(client, "name", None) or "").strip() or f"Random {mac[-8:]}"
                ip = str(getattr(client, "ip_address", None) or "")
                interface = str(getattr(client, "interface", None) or "main").lower()
                connection_type = str(getattr(client, "connection_type", None) or "")
                raw_node_mac = getattr(client, "deco_mac", None)
                deco_node_name = ""
                if isinstance(raw_node_mac, str):
                    try:
                        deco_node_name = deco_names.get(
                            normalize_mac(raw_node_mac), raw_node_mac
                        )
                    except ValueError:
                        deco_node_name = raw_node_mac

                prev = self.seen_random.get(mac)
                if prev is None:
                    first_seen = now_iso
                    times_seen = 1
                    dirty = True
                else:
                    first_seen = prev.get("first_seen") or now_iso
                    times_seen = int(prev.get("times_seen", 1))
                    if not prev.get("online"):
                        times_seen += 1
                        dirty = True

                allowed = mac in self.allowlist
                is_blocked = mac in blocked_macs
                is_wired = connection_type.lower() == "wired"
                in_network_scope = self._interface_enforced(interface)

                if allowed:
                    status = "allowed"
                elif is_blocked:
                    status = "blocked"
                elif self.ignore_wired and is_wired:
                    status = "ignored_wired"
                elif not in_network_scope:
                    status = "ignored_network"
                elif not self.enforce:
                    status = "dry_run"
                else:
                    status = "pending_block"

                if status == "dry_run" and mac not in self._notified_dry_run:
                    self._notified_dry_run.add(mac)
                    actions_taken.append(
                        self._record_action(
                            "dry_run_detected",
                            mac=mac,
                            name=name,
                            ip=ip,
                            interface=interface,
                            fire_event=True,
                        )
                    )

                if status == "pending_block":
                    cooldown_until = self._failed_block_cooldown.get(mac, 0.0)
                    if now_mono < cooldown_until:
                        status = "block_failed"
                    else:
                        blocked_ok = await self._async_enforce_block_locked(
                            bl_client,
                            mac=mac,
                            name=name,
                            ip=ip,
                            interface=interface,
                        )
                        if blocked_ok:
                            status = "blocked"
                            is_blocked = True
                            blocked_macs.add(mac)
                            dirty = True
                            actions_taken.append(dict(self.last_action))
                        else:
                            status = "block_failed"
                            self._failed_block_cooldown[mac] = (
                                now_mono + FAILED_BLOCK_COOLDOWN_SECONDS
                            )
                            actions_taken.append(dict(self.last_action))

                dossier = self.detective.dossiers.get(mac) or {}
                record = {
                    "mac": mac,
                    "name": name,
                    "ip": ip,
                    "interface": interface,
                    "connection_type": connection_type,
                    "deco_node": deco_node_name,
                    "allowed": allowed,
                    "blocked": is_blocked,
                    "status": status,
                    "guess": dossier.get("guess", ""),
                    "confidence": int(dossier.get("confidence", 0)),
                    "first_seen": first_seen,
                    "last_seen": now_iso,
                    "times_seen": times_seen,
                    "online": True,
                }
                online_random.append(record)
                if prev != record:
                    self.seen_random[mac] = dict(record)
                    dirty = True

            # Mark previously seen random MACs that are no longer online
            for mac, entry in self.seen_random.items():
                if mac not in seen_online_macs and entry.get("online"):
                    entry["online"] = False
                    entry["allowed"] = mac in self.allowlist
                    entry["blocked"] = mac in blocked_macs
                    entry["status"] = (
                        "blocked"
                        if mac in blocked_macs
                        else ("allowed" if mac in self.allowlist else "offline")
                    )
                    self._notified_dry_run.discard(mac)
                    dirty = True

            online_random.sort(key=lambda item: (item["status"], item["name"].lower()))
            self.online_random_clients = online_random
            self.last_scan = now_iso

            if dirty or self.detective.dirty:
                self.detective.dirty = False
                await self.async_save()

            self._notify_listeners()
            return {
                "ok": True,
                "enforce": self.enforce,
                "api_supported": self.api_supported,
                "online_random_count": len(self.online_random_clients),
                "online_random_clients": list(self.online_random_clients),
                "blocked_count": len(self.blocked_clients),
                "actions_taken": actions_taken,
            }

    async def _async_enforce_block_locked(
        self,
        bl_client: DecoBlacklistClient,
        *,
        mac: str,
        name: str,
        ip: str,
        interface: str,
    ) -> bool:
        """Block a randomized-MAC client, pruning old auto-blocks if at capacity."""
        if len(self.auto_blocked) >= self.max_auto_blocked:
            overflow = (len(self.auto_blocked) - self.max_auto_blocked) + 1
            await self._async_prune_oldest_auto_locked(bl_client, count=overflow)

        try:
            await bl_client.async_block_client(mac, name=name, client_type="other")
        except Exception as err:
            if _is_cap_error(err) and self.auto_blocked:
                _LOGGER.info(
                    "Deco blocklist capacity reached while blocking %s; pruning oldest auto-blocked entry",
                    mac,
                )
                pruned = await self._async_prune_oldest_auto_locked(bl_client, count=1)
                if pruned:
                    try:
                        await bl_client.async_block_client(
                            mac, name=name, client_type="other"
                        )
                    except Exception as retry_err:
                        self._record_action(
                            "block_failed",
                            mac=mac,
                            name=name,
                            ip=ip,
                            interface=interface,
                            error=str(retry_err)[:250],
                            fire_event=True,
                        )
                        return False
                else:
                    self._record_action(
                        "block_failed",
                        mac=mac,
                        name=name,
                        ip=ip,
                        interface=interface,
                        error=str(err)[:250],
                        fire_event=True,
                    )
                    return False
            else:
                _LOGGER.warning("Failed to block randomized MAC %s (%s): %s", mac, name, err)
                self._record_action(
                    "block_failed",
                    mac=mac,
                    name=name,
                    ip=ip,
                    interface=interface,
                    error=str(err)[:250],
                    fire_event=True,
                )
                return False

        self.auto_blocked[mac] = {
            "name": name,
            "ip": ip,
            "interface": interface,
            "blocked_at": _utc_iso(),
        }
        self._failed_block_cooldown.pop(mac, None)
        await self._async_refresh_blocklist_locked(bl_client, force=True)
        self._record_action(
            "blocked",
            mac=mac,
            name=name,
            ip=ip,
            interface=interface,
            fire_event=True,
        )
        return True

    async def async_set_option(self, attr: str, value: Any) -> None:
        """Update a guard toggle/number, persist, and immediately re-evaluate."""
        async with self._eval_lock:
            setattr(self, attr, value)
            if attr == "enforce" and not value:
                self._failed_block_cooldown.clear()
            await self.async_save()
            self._notify_listeners()
        await self.async_evaluate(force_refresh_blocklist=False)

    async def async_manual_block_mac(
        self, mac: str, name: str = "", client_type: str = "other"
    ) -> dict[str, Any]:
        """Manually add a MAC to Deco's block list."""
        norm = normalize_mac(mac)
        async with self._eval_lock:
            runtime = self._resolve_deco_runtime()
            if runtime is None:
                raise RuntimeError("TP-Link Deco integration is not loaded")
            _, _, bl_client = runtime
            display_name = (
                name.strip()
                or self.seen_random.get(norm, {}).get("name")
                or f"Blocked {norm[-8:]}"
            )
            await bl_client.async_block_client(
                norm, name=display_name, client_type=client_type or "other"
            )
            await self._async_refresh_blocklist_locked(bl_client, force=True)
            rec = self._record_action(
                "blocked", mac=norm, name=display_name, fire_event=True
            )
            await self.async_save()
            self._notify_listeners()
        await self.async_evaluate(force_refresh_blocklist=False)
        return rec

    async def async_manual_unblock_mac(self, mac: str) -> dict[str, Any]:
        """Manually remove a MAC from Deco's block list."""
        norm = normalize_mac(mac)
        async with self._eval_lock:
            runtime = self._resolve_deco_runtime()
            if runtime is None:
                raise RuntimeError("TP-Link Deco integration is not loaded")
            _, _, bl_client = runtime
            await bl_client.async_unblock_client(norm)
            self.auto_blocked.pop(norm, None)
            self._failed_block_cooldown.pop(norm, None)
            await self._async_refresh_blocklist_locked(bl_client, force=True)
            rec = self._record_action("unblocked", mac=norm, fire_event=True)
            await self.async_save()
            self._notify_listeners()
        await self.async_evaluate(force_refresh_blocklist=False)
        return rec

    async def async_allow_mac(
        self, mac: str, note: str = "", unblock: bool = True
    ) -> dict[str, Any]:
        """Exempt a MAC from auto-blocking and optionally unblock it on Deco."""
        norm = normalize_mac(mac)
        unblocked = False
        async with self._eval_lock:
            self.allowlist[norm] = {
                "note": note.strip(),
                "added_at": _utc_iso(),
            }
            if unblock:
                runtime = self._resolve_deco_runtime()
                if runtime is not None:
                    _, _, bl_client = runtime
                    blocked_macs = {b["mac"] for b in self.blocked_clients}
                    if norm in blocked_macs or norm in self.auto_blocked:
                        try:
                            await bl_client.async_unblock_client(norm)
                            self.auto_blocked.pop(norm, None)
                            unblocked = True
                            await self._async_refresh_blocklist_locked(
                                bl_client, force=True
                            )
                        except Exception as err:
                            _LOGGER.warning(
                                "Added %s to allowlist but unblock failed: %s",
                                norm,
                                err,
                            )
            rec = self._record_action(
                "allowed", mac=norm, name=note.strip() or None, fire_event=True
            )
            await self.async_save()
            self._notify_listeners()
        await self.async_evaluate(force_refresh_blocklist=False)
        return {**rec, "unblocked": unblocked}

    async def async_unallow_mac(self, mac: str) -> dict[str, Any]:
        """Remove a MAC from the exemption allowlist."""
        norm = normalize_mac(mac)
        async with self._eval_lock:
            existed = self.allowlist.pop(norm, None) is not None
            rec = self._record_action("unallowed", mac=norm, fire_event=existed)
            await self.async_save()
            self._notify_listeners()
        await self.async_evaluate(force_refresh_blocklist=False)
        return {**rec, "removed": existed}

    async def async_prune_auto_blocked(self, max_age_hours: float = 0.0) -> dict[str, Any]:
        """Unblock auto-blocked MACs older than max_age_hours (0 = prune all)."""
        async with self._eval_lock:
            runtime = self._resolve_deco_runtime()
            if runtime is None:
                raise RuntimeError("TP-Link Deco integration is not loaded")
            _, _, bl_client = runtime
            cutoff = (
                _utc_now() - timedelta(hours=max(0.0, float(max_age_hours)))
                if max_age_hours > 0
                else None
            )
            candidates: list[str] = []
            for mac, meta in list(self.auto_blocked.items()):
                if cutoff is None:
                    candidates.append(mac)
                else:
                    blocked_at = _parse_iso(meta.get("blocked_at"))
                    if blocked_at is None or blocked_at <= cutoff:
                        candidates.append(mac)

            pruned: list[str] = []
            errors: dict[str, str] = {}
            for mac in candidates:
                try:
                    await bl_client.async_unblock_client(mac)
                    self.auto_blocked.pop(mac, None)
                    pruned.append(mac)
                except Exception as err:
                    errors[mac] = str(err)[:200]

            if pruned:
                await self._async_refresh_blocklist_locked(bl_client, force=True)
                self._record_action("pruned", fire_event=True)
                await self.async_save()
                self._notify_listeners()
            return {
                "pruned_count": len(pruned),
                "pruned_macs": pruned,
                "errors": errors,
            }

    async def async_investigate_device(
        self, *, mac: str | None = None, ip: str | None = None
    ) -> dict[str, Any]:
        """Run a deep 4-layer forensic investigation on a MAC or IP."""
        result = await self.detective.async_investigate(mac=mac, ip=ip)
        self.detective.dirty = False
        await self.async_save()
        self._notify_listeners()
        return result

    def recent_history(self) -> list[dict[str, Any]]:
        """Return recently seen randomized MACs sorted newest-first."""
        return sorted(
            self.seen_random.values(),
            key=lambda item: (bool(item.get("online")), str(item.get("last_seen") or "")),
            reverse=True,
        )[:MAX_SEEN_HISTORY]

    def allowlist_entries(self) -> list[dict[str, str]]:
        """Return allowlisted MACs sorted alphabetically."""
        return [
            {
                "mac": mac,
                "note": meta.get("note", ""),
                "added_at": meta.get("added_at", ""),
            }
            for mac, meta in sorted(self.allowlist.items())
        ]
