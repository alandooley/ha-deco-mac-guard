"""Layer 2: Fast (~2-3s) targeted single-IP active prober."""

from __future__ import annotations

import asyncio
import logging
import re
import socket
import ssl
from typing import Any

_LOGGER = logging.getLogger(__name__)

# High-signal TCP ports for OS/device identification
SIGNATURE_PORTS: tuple[int, ...] = (
    62078,  # Apple lockdownd (iPhone/iPad)
    7000,   # AirPlay
    5000,   # AirPlay / UPnP / Synology
    445,    # SMB (Windows / NAS / Samba)
    135,    # Windows RPC
    3389,   # Windows RDP
    80,     # HTTP
    443,    # HTTPS
    8080,   # Alt HTTP
    8443,   # Alt HTTPS
    8008,   # Google Cast HTTP
    8009,   # Google Cast TLS
    554,    # RTSP camera
    6668,   # Tuya local
    9100,   # Printer JetDirect
    631,    # IPP Printer
    5555,   # Android ADB
    22,     # SSH
)

# Standard 50-byte NetBIOS Node Status Request (NBSTAT *)
_NBSTAT_QUERY = (
    b"\xa2\x48\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
    b"\x00\x21\x00\x01"
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_SERVER_RE = re.compile(r"^server:\s*(.+)$", re.IGNORECASE | re.MULTILINE)


async def _check_tcp_port(ip: str, port: int, timeout: float = 1.1) -> bool:
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def _grab_http_info(ip: str, port: int, timeout: float = 1.5) -> tuple[str, str]:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
        req = f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: DecoMacGuard/0.2\r\n\r\n"
        writer.write(req.encode("ascii"))
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        text = raw.decode("utf-8", errors="ignore")
        title_m = _TITLE_RE.search(text)
        server_m = _SERVER_RE.search(text)
        title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:60] if title_m else ""
        server = server_m.group(1).strip()[:60] if server_m else ""
        return title, server
    except Exception:
        return "", ""


async def _grab_tls_cn(ip: str, port: int, timeout: float = 1.5) -> str:
    """Grab peer TLS certificate Subject CN/O (read-only identification)."""
    def _sync_tls() -> str:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=ip) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                if isinstance(cert, dict):
                    for rdn in cert.get("subject", ()):
                        for key, val in rdn:
                            if key in ("commonName", "organizationName") and val:
                                return str(val)[:60]
                der = ssock.getpeercert(binary_form=True)
                if der:
                    # Lightweight ASCII hint scan when CERT_NONE omits decoded dict
                    matches = re.findall(rb"[A-Za-z0-9._-]{4,40}", der)
                    for m in matches:
                        s = m.decode("ascii", errors="ignore")
                        if any(
                            k in s.lower()
                            for k in (
                                "apple",
                                "google",
                                "chromecast",
                                "amazon",
                                "samsung",
                                "tplink",
                                "shelly",
                                "synology",
                                "reolink",
                                "hp",
                                "epson",
                                "canon",
                                "sonos",
                                "roku",
                            )
                        ):
                            return s[:60]
        return ""

    try:
        return await asyncio.wait_for(asyncio.to_thread(_sync_tls), timeout=timeout + 0.5)
    except Exception:
        return ""


async def _grab_ssh_banner(ip: str, timeout: float = 1.2) -> str:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, 22), timeout=timeout
        )
        line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return line.decode("utf-8", errors="ignore").strip()[:60]
    except Exception:
        return ""


def parse_nbstat_response(data: bytes) -> str:
    """Extract the primary NetBIOS workstation/computer name from a UDP 137 response."""
    if len(data) < 57:
        return ""
    num_names = data[56]
    pos = 57
    for _ in range(min(num_names, 16)):
        if pos + 18 > len(data):
            break
        raw_name = data[pos : pos + 15].decode("ascii", errors="ignore").strip()
        suffix = data[pos + 15]
        flags = (data[pos + 16] << 8) | data[pos + 17]
        pos += 18
        is_group = bool(flags & 0x8000)
        if not is_group and suffix in (0x00, 0x20) and raw_name:
            return raw_name
    return ""


async def _query_netbios(ip: str, timeout: float = 1.0) -> str:
    def _sync_nb() -> str:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(_NBSTAT_QUERY, (ip, 137))
            data, _ = sock.recvfrom(1024)
            return parse_nbstat_response(data)
        except OSError:
            return ""
        finally:
            sock.close()

    try:
        return await asyncio.wait_for(asyncio.to_thread(_sync_nb), timeout=timeout + 0.3)
    except Exception:
        return ""


async def _reverse_dns(ip: str, timeout: float = 1.0) -> str:
    try:
        res = await asyncio.wait_for(
            asyncio.to_thread(socket.gethostbyaddr, ip), timeout=timeout
        )
        return str(res[0]).strip() if res and res[0] else ""
    except Exception:
        return ""


async def async_probe_ip(ip: str) -> dict[str, Any]:
    """Run a fast (~2-3s) concurrent active probe against a single IPv4 address."""
    if not ip:
        return {}

    port_tasks = [_check_tcp_port(ip, p) for p in SIGNATURE_PORTS]
    nb_task = _query_netbios(ip)
    rdns_task = _reverse_dns(ip)

    results = await asyncio.gather(*port_tasks, nb_task, rdns_task, return_exceptions=True)
    open_ports = [
        port
        for port, res in zip(SIGNATURE_PORTS, results[: len(SIGNATURE_PORTS)])
        if res is True
    ]
    netbios_name = results[-2] if isinstance(results[-2], str) else ""
    rdns = results[-1] if isinstance(results[-1], str) else ""

    http_title = ""
    http_server = ""
    tls_cn = ""
    ssh_banner = ""

    followups: list[tuple[str, Any]] = []
    for p in (80, 8080, 8008):
        if p in open_ports:
            followups.append(("http", _grab_http_info(ip, p)))
            break
    for p in (443, 8443, 8009):
        if p in open_ports:
            followups.append(("tls", _grab_tls_cn(ip, p)))
            break
    if 22 in open_ports:
        followups.append(("ssh", _grab_ssh_banner(ip)))

    if followups:
        fres = await asyncio.gather(
            *(coro for _, coro in followups), return_exceptions=True
        )
        for (kind, _), val in zip(followups, fres):
            if isinstance(val, Exception):
                continue
            if kind == "http" and isinstance(val, tuple):
                http_title, http_server = val
            elif kind == "tls" and isinstance(val, str):
                tls_cn = val
            elif kind == "ssh" and isinstance(val, str):
                ssh_banner = val

    return {
        "open_ports": open_ports,
        "netbios_name": netbios_name,
        "rdns": rdns,
        "http_title": http_title,
        "http_server": http_server,
        "tls_cn": tls_cn,
        "ssh_banner": ssh_banner,
    }
