"""4-layer Device Detective: Passive DHCP/mDNS/SSDP, Active Probe, Presence, and AdGuard DNS."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
import logging
from time import monotonic
from typing import Any

from .active_prober import async_probe_ip
from .adguard_client import AdGuardQueryLogClient
from .const import MAX_DOSSIERS, PROBE_COOLDOWN_SECONDS
from .fingerprints import classify_device
from .mac_utils import is_randomized_mac, is_valid_mac, normalize_mac
from .passive_sniffer import PassiveNetworkSniffer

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


def _lookup_oui_vendor(mac: str) -> str:
    """Resolve OUI manufacturer via Home Assistant's bundled aiooui if available."""
    if is_randomized_mac(mac):
        return ""
    try:
        import aiooui

        return str(aiooui.get_vendor(mac) or "")
    except Exception:
        return ""


def _summarize_people(people_counts: dict[str, int], visits: int) -> str:
    if not people_counts or visits <= 0:
        return ""
    ranked = sorted(people_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    parts = [f"{name} ({cnt}/{visits})" for name, cnt in ranked[:4] if cnt > 0]
    return ", ".join(parts)


class DeviceDetective:
    """Collects multi-layer identification dossiers for joining/dropping devices."""

    def __init__(
        self,
        hass: Any,
        on_change: Callable[[], None],
        probe_fn: Callable[[str], Awaitable[dict[str, Any]]] = async_probe_ip,
        adguard_client: AdGuardQueryLogClient | None = None,
    ) -> None:
        self._hass = hass
        self._on_change = on_change
        self._probe_fn = probe_fn
        self.adguard = adguard_client or AdGuardQueryLogClient(hass)

        self.dossiers: dict[str, dict[str, Any]] = {}
        self._ip_to_mac: dict[str, str] = {}
        self._baseline_fixed_macs: set[str] | None = None
        self._probe_cooldown: dict[str, float] = {}
        self._pending_tasks: set[asyncio.Task[Any]] = set()
        self._sniffer: PassiveNetworkSniffer | None = None
        self.dirty: bool = False

    @property
    def passive_status(self) -> dict[str, bool]:
        if self._sniffer is None:
            return {"dhcp": False, "mdns": False, "ssdp": False}
        return {
            "dhcp": self._sniffer.dhcp_active,
            "mdns": self._sniffer.mdns_active,
            "ssdp": self._sniffer.ssdp_active,
        }

    def load_state(self, saved: Any) -> None:
        if not isinstance(saved, dict):
            return
        self.dossiers = {}
        for raw_mac, entry in saved.items():
            if not isinstance(entry, dict):
                continue
            try:
                mac = normalize_mac(raw_mac)
            except ValueError:
                continue
            copy = dict(entry)
            copy["online"] = False
            self.dossiers[mac] = copy
            if copy.get("ip"):
                self._ip_to_mac[str(copy["ip"])] = mac
        self._trim()

    def dump_state(self) -> dict[str, dict[str, Any]]:
        self._trim()
        return dict(self.dossiers)

    def _trim(self) -> None:
        if len(self.dossiers) <= MAX_DOSSIERS:
            return
        ordered = sorted(
            self.dossiers.items(),
            key=lambda kv: (
                bool(kv[1].get("online")),
                bool(kv[1].get("is_random")),
                str(kv[1].get("last_seen") or ""),
            ),
            reverse=True,
        )
        self.dossiers = dict(ordered[:MAX_DOSSIERS])

    async def async_start(self) -> None:
        """Start passive DHCP/mDNS/SSDP listeners and verify AdGuard connectivity."""
        loop = asyncio.get_running_loop()
        self._sniffer = PassiveNetworkSniffer(
            loop=loop,
            on_dhcp=self._on_dhcp_packet,
            on_mdns=self._on_mdns_packet,
            on_ssdp=self._on_ssdp_packet,
        )
        await self._sniffer.async_start()
        await self.adguard.async_check_connection()

    def stop(self) -> None:
        if self._sniffer is not None:
            self._sniffer.stop()
            self._sniffer = None
        for task in list(self._pending_tasks):
            task.cancel()
        self._pending_tasks.clear()

    def _people_home_now(self) -> list[str]:
        if self._hass is None or not hasattr(self._hass, "states"):
            return []
        home: list[str] = []
        try:
            for st in self._hass.states.async_all("person"):
                if str(getattr(st, "state", "")).lower() == "home":
                    name = (
                        (getattr(st, "attributes", None) or {}).get("friendly_name")
                        or getattr(st, "entity_id", "")
                    )
                    home.append(str(name))
        except Exception:
            pass
        return sorted(home)

    def _ensure_dossier(self, mac: str, now_iso: str) -> dict[str, Any]:
        entry = self.dossiers.get(mac)
        if entry is None:
            entry = {
                "mac": mac,
                "is_random": is_randomized_mac(mac),
                "ip": "",
                "deco_name": "",
                "deco_node": "",
                "interface": "",
                "connection_type": "",
                "oui_vendor": _lookup_oui_vendor(mac),
                "online": False,
                "first_seen": now_iso,
                "last_seen": now_iso,
                "last_joined": now_iso,
                "last_left": "",
                "last_duration_s": None,
                "visits": 0,
                "dhcp": {},
                "mdns": {},
                "ssdp_server": "",
                "open_ports": [],
                "netbios_name": "",
                "rdns": "",
                "http_title": "",
                "http_server": "",
                "tls_cn": "",
                "ssh_banner": "",
                "dns_domains": [],
                "people_counts": {},
                "people_summary": "",
                "possible_same_as": [],
                "guess": "Investigating...",
                "confidence": 0,
                "category": "unknown",
                "reasons": [],
            }
            self.dossiers[mac] = entry
            self.dirty = True
        return entry

    def _record_visit_join(self, entry: dict[str, Any], now_iso: str) -> None:
        entry["online"] = True
        entry["last_joined"] = now_iso
        entry["last_seen"] = now_iso
        entry["visits"] = int(entry.get("visits", 0)) + 1
        people_counts: dict[str, int] = dict(entry.get("people_counts") or {})
        for person in self._people_home_now():
            people_counts[person] = people_counts.get(person, 0) + 1
        entry["people_counts"] = people_counts
        entry["people_summary"] = _summarize_people(people_counts, entry["visits"])
        self.dirty = True

    def _record_visit_leave(self, entry: dict[str, Any], now_iso: str) -> None:
        entry["online"] = False
        entry["last_left"] = now_iso
        joined_dt = _parse_iso(entry.get("last_joined"))
        left_dt = _parse_iso(now_iso)
        if joined_dt is not None and left_dt is not None:
            entry["last_duration_s"] = max(0, int((left_dt - joined_dt).total_seconds()))
        self.dirty = True

    def _reclassify(self, entry: dict[str, Any]) -> None:
        result = classify_device(entry)
        entry["guess"] = result.guess
        entry["confidence"] = result.confidence
        entry["category"] = result.category
        entry["reasons"] = result.reasons
        entry["possible_same_as"] = self._find_rotated_siblings(entry)

    def _find_rotated_siblings(self, target: dict[str, Any]) -> list[str]:
        """Link different randomized MACs sharing the same DHCP Opt55 + Deco node."""
        if not target.get("is_random"):
            return []
        prl = (target.get("dhcp") or {}).get("prl")
        if not prl:
            return []
        target_mac = target["mac"]
        target_node = target.get("deco_node") or ""
        matches: list[str] = []
        for mac, other in self.dossiers.items():
            if mac == target_mac or not other.get("is_random"):
                continue
            other_prl = (other.get("dhcp") or {}).get("prl")
            if other_prl and other_prl == prl:
                if not target_node or not other.get("deco_node") or target_node == other.get("deco_node"):
                    matches.append(mac)
        return matches[:3]

    def _schedule_probe(self, mac: str, ip: str, force: bool = False) -> None:
        if not ip:
            return
        now_m = monotonic()
        if not force and now_m < self._probe_cooldown.get(mac, 0.0):
            return
        self._probe_cooldown[mac] = now_m + PROBE_COOLDOWN_SECONDS
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(self._async_run_probe(mac, ip))
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)

    async def _async_run_probe(self, mac: str, ip: str) -> None:
        probe_res, dns_domains = await asyncio.gather(
            self._probe_fn(ip),
            self.adguard.async_get_client_domains(ip, limit=15),
            return_exceptions=True,
        )
        entry = self.dossiers.get(mac)
        if entry is None:
            return
        if isinstance(probe_res, dict) and probe_res:
            if probe_res.get("open_ports"):
                merged_ports = sorted(
                    set(entry.get("open_ports") or []) | set(probe_res["open_ports"])
                )
                entry["open_ports"] = merged_ports
            for field_name in (
                "netbios_name",
                "rdns",
                "http_title",
                "http_server",
                "tls_cn",
                "ssh_banner",
            ):
                if probe_res.get(field_name):
                    entry[field_name] = probe_res[field_name]
        if isinstance(dns_domains, list) and dns_domains:
            existing = list(entry.get("dns_domains") or [])
            merged = list(dict.fromkeys(dns_domains + existing))[:15]
            entry["dns_domains"] = merged

        self._reclassify(entry)
        self.dirty = True
        self._on_change()

    def _on_dhcp_packet(self, parsed: dict[str, Any]) -> None:
        """Called immediately when any device broadcasts DHCP Discover/Request."""
        mac = parsed["mac"]
        ip = parsed.get("ip") or ""
        is_rand = is_randomized_mac(mac)

        # Always track randomized MACs and already-investigated devices; also catch new unknown MACs
        if (
            not is_rand
            and mac not in self.dossiers
            and self._baseline_fixed_macs is not None
            and mac in self._baseline_fixed_macs
        ):
            if ip:
                self._ip_to_mac[ip] = mac
            return

        now_iso = _utc_iso()
        entry = self._ensure_dossier(mac, now_iso)
        if ip:
            entry["ip"] = ip
            self._ip_to_mac[ip] = mac
        dhcp = dict(entry.get("dhcp") or {})
        for key in ("hostname", "prl", "vendor_class"):
            if parsed.get(key):
                dhcp[key] = parsed[key]
        entry["dhcp"] = dhcp

        if not entry.get("online"):
            self._record_visit_join(entry, now_iso)
        else:
            entry["last_seen"] = now_iso

        self._reclassify(entry)
        self.dirty = True
        self._on_change()
        if entry.get("ip"):
            self._schedule_probe(mac, entry["ip"])

    def _on_mdns_packet(self, ip: str, parsed: dict[str, Any]) -> None:
        mac = self._ip_to_mac.get(ip)
        if not mac or mac not in self.dossiers:
            return
        entry = self.dossiers[mac]
        mdns = dict(entry.get("mdns") or {})
        if parsed.get("model"):
            mdns["model"] = parsed["model"]
        if parsed.get("name"):
            mdns["name"] = parsed["name"]
        if parsed.get("services"):
            mdns["services"] = sorted(
                set(mdns.get("services") or []) | set(parsed["services"])
            )
        entry["mdns"] = mdns
        self._reclassify(entry)
        self.dirty = True
        self._on_change()

    def _on_ssdp_packet(self, ip: str, server: str) -> None:
        mac = self._ip_to_mac.get(ip)
        if not mac or mac not in self.dossiers:
            return
        entry = self.dossiers[mac]
        if server and entry.get("ssdp_server") != server:
            entry["ssdp_server"] = server
            self._reclassify(entry)
            self.dirty = True
            self._on_change()

    def observe_deco_clients(
        self,
        clients_map: dict[str, Any],
        deco_names: dict[str, str],
        deco_macs: set[str],
        investigate_all_new: bool = True,
    ) -> None:
        """Fold live Deco client poll into dossiers, detect join/drop, and trigger probes."""
        now_iso = _utc_iso()
        online_macs: set[str] = set()

        # Record initial baseline of fixed-MAC devices so we spot newly joining fixed devices too
        if self._baseline_fixed_macs is None and clients_map:
            self._baseline_fixed_macs = set()
            for raw_mac, client in clients_map.items():
                cmac = getattr(client, "mac", None) or raw_mac
                if is_valid_mac(cmac) and not is_randomized_mac(cmac):
                    self._baseline_fixed_macs.add(normalize_mac(cmac))

        for raw_mac, client in clients_map.items():
            cmac = getattr(client, "mac", None) or raw_mac
            if not is_valid_mac(cmac):
                continue
            mac = normalize_mac(cmac)
            if mac in deco_macs:
                continue
            ip = str(getattr(client, "ip_address", None) or "")
            if ip:
                self._ip_to_mac[ip] = mac

            if not getattr(client, "online", False):
                continue
            online_macs.add(mac)

            is_rand = is_randomized_mac(mac)
            is_new_fixed = (
                investigate_all_new
                and not is_rand
                and self._baseline_fixed_macs is not None
                and mac not in self._baseline_fixed_macs
            )
            if not is_rand and not is_new_fixed and mac not in self.dossiers:
                continue

            entry = self._ensure_dossier(mac, now_iso)
            raw_name = str(getattr(client, "name", None) or "").strip()
            if raw_name:
                entry["deco_name"] = raw_name
            if ip:
                entry["ip"] = ip
            entry["interface"] = str(getattr(client, "interface", None) or "main").lower()
            entry["connection_type"] = str(getattr(client, "connection_type", None) or "")
            raw_dmac = getattr(client, "deco_mac", None)
            if isinstance(raw_dmac, str) and is_valid_mac(raw_dmac):
                entry["deco_node"] = deco_names.get(normalize_mac(raw_dmac), raw_dmac)

            if not entry.get("online"):
                self._record_visit_join(entry, now_iso)
                self._schedule_probe(mac, entry.get("ip", ""), force=True)
            else:
                entry["last_seen"] = now_iso
                if entry.get("ip"):
                    self._schedule_probe(mac, entry["ip"], force=False)

            self._reclassify(entry)

        # Detect drops and compute visit duration
        for mac, entry in self.dossiers.items():
            if entry.get("online") and mac not in online_macs:
                self._record_visit_leave(entry, now_iso)
                self._reclassify(entry)

    async def async_investigate(
        self, *, mac: str | None = None, ip: str | None = None
    ) -> dict[str, Any]:
        """Run an immediate 4-layer investigation on any MAC or IP."""
        norm_mac: str | None = None
        target_ip = (ip or "").strip()
        if mac:
            norm_mac = normalize_mac(mac)
        elif target_ip:
            norm_mac = self._ip_to_mac.get(target_ip)

        now_iso = _utc_iso()
        if norm_mac is None:
            if not target_ip:
                raise ValueError("Specify either mac or ip to investigate")
            # Ad-hoc IP-only investigation (e.g. device never seen in Deco yet)
            probe_res, dns_domains = await asyncio.gather(
                self._probe_fn(target_ip),
                self.adguard.async_get_client_domains(target_ip, limit=15),
            )
            evidence = {
                "mac": "",
                "ip": target_ip,
                "is_random": False,
                **probe_res,
                "dns_domains": dns_domains,
            }
            cls = classify_device(evidence)
            return {
                **evidence,
                "guess": cls.guess,
                "confidence": cls.confidence,
                "category": cls.category,
                "reasons": cls.reasons,
            }

        entry = self._ensure_dossier(norm_mac, now_iso)
        if target_ip:
            entry["ip"] = target_ip
            self._ip_to_mac[target_ip] = norm_mac
        else:
            target_ip = str(entry.get("ip") or "")

        if target_ip:
            await self._async_run_probe(norm_mac, target_ip)
        else:
            self._reclassify(entry)
            self._on_change()
        return dict(self.dossiers[norm_mac])

    def compact_dossiers(self) -> list[dict[str, Any]]:
        """Return compact dossiers sorted online-first then newest-first for HA sensor attributes."""
        ordered = sorted(
            self.dossiers.values(),
            key=lambda d: (bool(d.get("online")), str(d.get("last_seen") or "")),
            reverse=True,
        )[:MAX_DOSSIERS]
        return [
            {
                "mac": d["mac"],
                "is_random": bool(d.get("is_random")),
                "guess": d.get("guess", "Unknown"),
                "confidence": int(d.get("confidence", 0)),
                "category": d.get("category", "unknown"),
                "name": d.get("deco_name") or (d.get("dhcp") or {}).get("hostname") or "",
                "ip": d.get("ip", ""),
                "deco_node": d.get("deco_node", ""),
                "interface": d.get("interface", ""),
                "online": bool(d.get("online")),
                "visits": int(d.get("visits", 0)),
                "last_duration_s": d.get("last_duration_s"),
                "people": d.get("people_summary", ""),
                "dns": list(d.get("dns_domains") or [])[:5],
                "reasons": list(d.get("reasons") or [])[:4],
                "same_as": list(d.get("possible_same_as") or []),
                "last_seen": d.get("last_seen", ""),
            }
            for d in ordered
        ]
