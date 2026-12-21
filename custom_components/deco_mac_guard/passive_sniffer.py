"""Layer 1: Sub-second passive DHCP (Opt 12/55/60), mDNS, and SSDP listeners."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
import logging
import socket
import struct
from typing import Any

from .mac_utils import normalize_mac

_LOGGER = logging.getLogger(__name__)

DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"
ETH_P_IP = 0x0800


def parse_dhcp_frame(raw_frame: bytes) -> dict[str, Any] | None:
    """Parse an Ethernet + IPv4 + UDP (67/68) DHCP frame into metadata.

    Returns None for non-DHCP frames. Extracts MAC, requested/client IP,
    Option 12 (hostname), Option 55 (PRL), Option 60 (vendor class), and
    Option 53 (DHCP message type).
    """
    if len(raw_frame) < 14 + 20 + 8 + 240:
        return None
    eth_type = struct.unpack("!H", raw_frame[12:14])[0]
    if eth_type != ETH_P_IP:
        return None

    ip_off = 14
    ver_ihl = raw_frame[ip_off]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(raw_frame) < ip_off + ihl + 8:
        return None
    if raw_frame[ip_off + 9] != 17:  # UDP
        return None

    udp_off = ip_off + ihl
    src_port, dst_port = struct.unpack("!HH", raw_frame[udp_off : udp_off + 4])
    if (src_port, dst_port) not in ((68, 67), (67, 68)):
        return None

    bootp = raw_frame[udp_off + 8 :]
    if len(bootp) < 240:
        return None
    op = bootp[0]
    if op != 1:  # Only client -> server requests (BOOTREQUEST)
        return None
    if bootp[236:240] != DHCP_MAGIC_COOKIE:
        return None

    chaddr_bytes = bootp[28:34]
    mac = ":".join(f"{b:02x}" for b in chaddr_bytes)
    ciaddr = socket.inet_ntoa(bootp[12:16])
    requested_ip = "" if ciaddr == "0.0.0.0" else ciaddr

    hostname = ""
    vendor_class = ""
    prl = ""
    msg_type = 0

    idx = 240
    end = len(bootp)
    while idx < end:
        opt = bootp[idx]
        idx += 1
        if opt == 0:  # Pad
            continue
        if opt == 255:  # End
            break
        if idx >= end:
            break
        length = bootp[idx]
        idx += 1
        if idx + length > end:
            break
        val = bootp[idx : idx + length]
        idx += length

        if opt == 53 and length >= 1:
            msg_type = val[0]
        elif opt == 12:
            hostname = val.decode("utf-8", errors="ignore").strip("\x00 ").strip()
        elif opt == 50 and length == 4:
            requested_ip = socket.inet_ntoa(val)
        elif opt == 55:
            prl = ",".join(str(b) for b in val)
        elif opt == 60:
            vendor_class = val.decode("utf-8", errors="ignore").strip("\x00 ").strip()

    try:
        norm_mac = normalize_mac(mac)
    except ValueError:
        return None

    return {
        "mac": norm_mac,
        "ip": requested_ip,
        "msg_type": msg_type,
        "hostname": hostname,
        "prl": prl,
        "vendor_class": vendor_class,
    }


def _read_dns_name(packet: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """Decode a DNS/mDNS compressed name."""
    if depth > 8 or offset >= len(packet):
        return "", offset
    labels: list[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    while pos < len(packet):
        length = packet[pos]
        if length == 0:
            pos += 1
            if not jumped:
                end_pos = pos
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                break
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            sub, _ = _read_dns_name(packet, ptr, depth + 1)
            if sub:
                labels.append(sub)
            break
        pos += 1
        if pos + length > len(packet):
            break
        labels.append(packet[pos : pos + length].decode("utf-8", errors="ignore"))
        pos += length
        if not jumped:
            end_pos = pos
    return ".".join(labels), end_pos


def parse_mdns_packet(packet: bytes) -> dict[str, Any]:
    """Extract service names, hostnames, and model/fn TXT hints from an mDNS packet."""
    if len(packet) < 12:
        return {}
    qdcount, ancount, nscount, arcount = struct.unpack("!HHHH", packet[4:12])
    pos = 12
    for _ in range(qdcount):
        _, pos = _read_dns_name(packet, pos)
        pos += 4
        if pos > len(packet):
            return {}

    services: set[str] = set()
    model = ""
    name = ""
    total_rr = min(64, ancount + nscount + arcount)
    for _ in range(total_rr):
        if pos >= len(packet):
            break
        rr_name, pos = _read_dns_name(packet, pos)
        if pos + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", packet[pos : pos + 10])
        pos += 10
        if pos + rdlen > len(packet):
            break
        rdata = packet[pos : pos + rdlen]
        rstart = pos
        pos += rdlen

        low_rr = rr_name.lower()
        for svc in (
            "_airplay._tcp",
            "_companion-link._tcp",
            "_apple-mobdev2._tcp",
            "_device-info._tcp",
            "_googlecast._tcp",
            "_hap._tcp",
            "_raop._tcp",
            "_ipp._tcp",
            "_printer._tcp",
            "_smb._tcp",
        ):
            if svc in low_rr:
                services.add(svc)

        if rtype == 12:  # PTR
            target, _ = _read_dns_name(packet, rstart)
            if "._tcp" in target or "._udp" in target:
                inst = target.split("._", 1)[0]
                if inst and not inst.startswith("_") and not name:
                    name = inst
        elif rtype == 16:  # TXT
            tpos = 0
            while tpos < len(rdata):
                tlen = rdata[tpos]
                tpos += 1
                if tlen == 0 or tpos + tlen > len(rdata):
                    break
                entry = rdata[tpos : tpos + tlen].decode("utf-8", errors="ignore")
                tpos += tlen
                if "=" in entry:
                    k, v = entry.split("=", 1)
                    kl = k.strip().lower()
                    v = v.strip()
                    if kl in ("model", "md") and v and not model:
                        model = v
                    elif kl in ("fn", "n") and v and not name:
                        name = v

    if not services and not model and not name:
        return {}
    return {
        "services": sorted(services),
        "model": model,
        "name": name,
    }


def parse_ssdp_packet(packet: bytes) -> str:
    """Extract SERVER header from an SSDP NOTIFY/response datagram."""
    text = packet.decode("utf-8", errors="ignore")
    for line in text.splitlines():
        if line.lower().startswith("server:"):
            return line.split(":", 1)[1].strip()[:80]
    return ""


class _MulticastProtocol(asyncio.DatagramProtocol):
    def __init__(self, handler: Callable[[bytes, str], None]) -> None:
        self._handler = handler

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            self._handler(data, addr[0])
        except Exception:
            pass


class PassiveNetworkSniffer:
    """Non-blocking passive DHCP, mDNS, and SSDP sniffer for instant discovery."""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        on_dhcp: Callable[[dict[str, Any]], None],
        on_mdns: Callable[[str, dict[str, Any]], None],
        on_ssdp: Callable[[str, str], None],
    ) -> None:
        self._loop = loop
        self._on_dhcp = on_dhcp
        self._on_mdns = on_mdns
        self._on_ssdp = on_ssdp

        self._dhcp_sock: socket.socket | None = None
        self._mdns_transport: asyncio.DatagramTransport | None = None
        self._ssdp_transport: asyncio.DatagramTransport | None = None

        self.dhcp_active: bool = False
        self.mdns_active: bool = False
        self.ssdp_active: bool = False

    async def async_start(self) -> None:
        """Start passive listeners, degrading gracefully if privileges are unavailable."""
        self._start_dhcp_raw()
        await self._start_multicast("224.0.0.251", 5353, self._handle_mdns, "mdns")
        await self._start_multicast("239.255.255.250", 1900, self._handle_ssdp, "ssdp")

    def _start_dhcp_raw(self) -> None:
        if not hasattr(socket, "AF_PACKET"):
            _LOGGER.debug("AF_PACKET unavailable on this platform; passive DHCP disabled")
            return
        try:
            sock = socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP)
            )
            sock.setblocking(False)
            self._loop.add_reader(sock.fileno(), self._read_dhcp_frame)
            self._dhcp_sock = sock
            self.dhcp_active = True
            _LOGGER.info("Deco MAC Guard passive DHCP sniffer started")
        except OSError as err:
            _LOGGER.info("Passive DHCP sniffer unavailable (%s); continuing without it", err)

    def _read_dhcp_frame(self) -> None:
        if self._dhcp_sock is None:
            return
        for _ in range(16):
            try:
                frame = self._dhcp_sock.recv(2048)
            except BlockingIOError:
                return
            except OSError:
                return
            parsed = parse_dhcp_frame(frame)
            if parsed is not None:
                try:
                    self._on_dhcp(parsed)
                except Exception:
                    _LOGGER.debug("Error handling passive DHCP packet", exc_info=True)

    async def _start_multicast(
        self,
        group: str,
        port: int,
        handler: Callable[[bytes, str], None],
        kind: str,
    ) -> None:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            sock.bind(("", port))
            mreq = struct.pack("4s4s", socket.inet_aton(group), socket.inet_aton("0.0.0.0"))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            sock.setblocking(False)
            transport, _ = await self._loop.create_datagram_endpoint(
                lambda: _MulticastProtocol(handler), sock=sock
            )
            if kind == "mdns":
                self._mdns_transport = transport
                self.mdns_active = True
            else:
                self._ssdp_transport = transport
                self.ssdp_active = True
        except OSError as err:
            _LOGGER.info("Passive %s listener unavailable (%s)", kind, err)

    def _handle_mdns(self, data: bytes, ip: str) -> None:
        parsed = parse_mdns_packet(data)
        if parsed:
            self._on_mdns(ip, parsed)

    def _handle_ssdp(self, data: bytes, ip: str) -> None:
        server = parse_ssdp_packet(data)
        if server:
            self._on_ssdp(ip, server)

    def stop(self) -> None:
        """Close all sockets and transports cleanly."""
        if self._dhcp_sock is not None:
            try:
                self._loop.remove_reader(self._dhcp_sock.fileno())
            except Exception:
                pass
            try:
                self._dhcp_sock.close()
            except Exception:
                pass
            self._dhcp_sock = None
        self.dhcp_active = False

        if self._mdns_transport is not None:
            self._mdns_transport.close()
            self._mdns_transport = None
        self.mdns_active = False

        if self._ssdp_transport is not None:
            self._ssdp_transport.close()
            self._ssdp_transport = None
        self.ssdp_active = False
