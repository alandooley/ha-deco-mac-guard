"""Device fingerprinting signatures (DHCP Opt 55/60, ports, mDNS, SSDP, DNS) and scoring."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Curated DHCP Option 55 (Parameter Request List) signatures -> (label, category, confidence)
DHCP_OPT55_EXACT: dict[str, tuple[str, str, int]] = {
    # Apple iOS / iPadOS / macOS
    "1,121,3,6,15,108,114,119,252": ("Apple iOS / macOS (modern)", "apple_ios", 85),
    "1,121,3,6,15,114,119,252": ("Apple iOS / macOS", "apple_ios", 85),
    "1,121,3,6,15,119,252": ("Apple iOS / macOS", "apple_ios", 82),
    "1,121,3,6,15,119,252,95,44,46": ("Apple macOS", "apple_mac", 85),
    "1,3,6,15,119,252": ("Apple iOS / macOS", "apple_ios", 78),
    "1,3,6,15,119,95,252,44,46": ("Apple macOS", "apple_mac", 82),
    # Android
    "1,3,6,15,26,28,51,58,59,43": ("Android", "android", 85),
    "1,3,6,15,26,28,51,58,59,43,114,108": ("Android (modern)", "android", 88),
    "1,3,6,15,26,28,51,58,59": ("Android", "android", 80),
    "1,33,3,6,15,26,28,51,58,59,119": ("Android", "android", 82),
    "1,121,33,3,6,15,26,28,51,58,59,119": ("Android / ChromeOS", "android", 80),
    # Windows
    "1,3,6,15,31,33,43,44,46,47,119,121,249,252": ("Windows 10/11", "windows", 90),
    "1,15,3,6,44,46,47,31,33,121,249,43": ("Windows", "windows", 88),
    "1,3,6,15,31,33,43,44,46,47,121,249,252": ("Windows 10/11", "windows", 90),
    # Linux / Embedded / IoT
    "1,28,2,3,15,6,119,12,44,47,26,121,42": ("Linux (dhclient)", "linux", 80),
    "1,28,2,121,15,6,12,40,41,42,26,119,3,121,249,33,252,42": ("Linux", "linux", 78),
    "1,3,6,12,15,28,42": ("Embedded Linux / IoT (udhcpc)", "iot", 75),
    "1,3,6,15,28,33,51,58,59": ("Linux / Embedded", "linux", 70),
    "1,3,28,6": ("ESP32 / ESP8266 / LWIP IoT", "iot", 82),
    "1,3,6,15": ("Lightweight IoT / MCU", "iot", 65),
}

# Domain suffix -> (vendor_label, category, weight)
DNS_SIGNATURES: tuple[tuple[str, str, str, int], ...] = (
    ("mask.icloud.com", "Apple (iCloud Private Relay)", "apple_ios", 40),
    ("gs-loc.apple.com", "Apple iOS / macOS", "apple_ios", 38),
    ("push.apple.com", "Apple", "apple_ios", 35),
    ("ess.apple.com", "Apple", "apple_ios", 35),
    ("icloud.com", "Apple", "apple_ios", 35),
    ("icloud-content.com", "Apple", "apple_ios", 32),
    ("apple.com", "Apple", "apple_ios", 30),
    ("mzstatic.com", "Apple", "apple_ios", 25),
    ("aaplimg.com", "Apple", "apple_ios", 25),
    ("samsungcloud.com", "Samsung", "android", 38),
    ("samsungapps.com", "Samsung", "android", 35),
    ("samsungosp.com", "Samsung", "android", 35),
    ("samsungqbe.com", "Samsung Smart TV", "tv_media", 40),
    ("samsungiotcloud.com", "Samsung SmartThings", "iot", 35),
    ("android.clients.google.com", "Android", "android", 38),
    ("connectivitycheck.gstatic.com", "Android / ChromeOS", "android", 30),
    ("msftconnecttest.com", "Windows", "windows", 38),
    ("windowsupdate.com", "Windows", "windows", 38),
    ("update.microsoft.com", "Windows", "windows", 35),
    ("xboxlive.com", "Xbox / Windows Gaming", "gaming", 38),
    ("playstation.net", "Sony PlayStation", "gaming", 42),
    ("playstation.com", "Sony PlayStation", "gaming", 40),
    ("nintendo.net", "Nintendo Switch", "gaming", 42),
    ("nintendo.com", "Nintendo", "gaming", 38),
    ("firetvcaptiveportal.com", "Amazon Fire TV", "tv_media", 42),
    ("ring.com", "Ring Camera/Doorbell", "camera", 42),
    ("immedia-semi.com", "Blink Camera", "camera", 42),
    ("tuyaeu.com", "Tuya Smart IoT", "iot", 42),
    ("tuyaus.com", "Tuya Smart IoT", "iot", 42),
    ("tuyacn.com", "Tuya Smart IoT", "iot", 42),
    ("tuyacloud.com", "Tuya Smart IoT", "iot", 42),
    ("shelly.cloud", "Shelly Smart Device", "iot", 42),
    ("espressif.com", "Espressif IoT", "iot", 35),
    ("sonos.com", "Sonos Speaker", "tv_media", 42),
    ("roku.com", "Roku Media Player", "tv_media", 42),
    ("lgtvsdp.com", "LG Smart TV", "tv_media", 42),
    ("lgsmartad.com", "LG Smart TV", "tv_media", 40),
    ("oculus.com", "Meta Quest VR", "gaming", 42),
    ("aqara.com", "Aqara Smart Home", "iot", 42),
    ("roborock.com", "Roborock Vacuum", "iot", 42),
    ("hicloud.com", "Huawei Device", "android", 38),
    ("hpeprint.com", "HP Printer", "printer", 42),
    ("epson.net", "Epson Printer", "printer", 42),
    ("tesla.com", "Tesla Vehicle/Charger", "iot", 40),
    ("myenergi.net", "MyEnergi Charger/Hub", "iot", 42),
    ("reolink.com", "Reolink Camera", "camera", 42),
    ("meater.com", "MEATER Probe", "iot", 42),
    ("vesync.com", "VeSync Smart Device", "iot", 42),
    ("switch-bot.com", "SwitchBot Device", "iot", 42),
    ("tplinkcloud.com", "TP-Link Device", "iot", 35),
    ("amazon.com", "Amazon Device", "iot", 18),
    ("googleapis.com", "Google / Android", "android", 12),
)


@dataclass
class DeviceClassification:
    """Result of combining passive, active, presence, and DNS evidence."""

    guess: str
    confidence: int
    category: str
    reasons: list[str] = field(default_factory=list)


def match_dhcp_opt55(prl: str | None) -> tuple[str, str, int] | None:
    """Match a comma-separated DHCP Option 55 Parameter Request List."""
    if not prl:
        return None
    cleaned = ",".join(part.strip() for part in prl.split(",") if part.strip())
    if cleaned in DHCP_OPT55_EXACT:
        return DHCP_OPT55_EXACT[cleaned]
    nums = {p for p in cleaned.split(",") if p.isdigit()}
    if "249" in nums and ("44" in nums or "46" in nums):
        return ("Windows (DHCP Opt55)", "windows", 78)
    if "119" in nums and "252" in nums and "121" in nums and "249" not in nums:
        return ("Apple iOS / macOS (DHCP Opt55)", "apple_ios", 74)
    if {"26", "28", "51", "58", "59"}.issubset(nums):
        return ("Android (DHCP Opt55)", "android", 74)
    return None


def match_dhcp_opt60(vendor_class: str | None) -> tuple[str, str, int] | None:
    """Match DHCP Option 60 Vendor Class Identifier."""
    if not vendor_class:
        return None
    vc = vendor_class.strip()
    low = vc.lower()
    if low.startswith("android-dhcp-"):
        ver = vc.split("-", 2)[-1]
        return (f"Android {ver}", "android", 92)
    if "msft 5.0" in low or low.startswith("msft"):
        return ("Windows", "windows", 88)
    if "xbox" in low:
        return ("Microsoft Xbox", "gaming", 92)
    if low.startswith("udhcp"):
        return ("Embedded Linux / IoT (udhcp)", "iot", 72)
    if low.startswith("dhcpcd"):
        return ("Linux / Android / ChromeOS (dhcpcd)", "linux", 68)
    if "espressif" in low or "lwip" in low:
        return ("ESP / LWIP IoT", "iot", 82)
    return None


def match_dns_domains(domains: list[str]) -> list[tuple[str, str, int, str]]:
    """Return matched (label, category, weight, domain) sorted by weight desc."""
    matches: list[tuple[str, str, int, str]] = []
    seen_labels: set[str] = set()
    for raw in domains:
        dom = raw.strip().lower().rstrip(".")
        if not dom:
            continue
        for suffix, label, cat, weight in DNS_SIGNATURES:
            if dom == suffix or dom.endswith("." + suffix):
                if label not in seen_labels:
                    seen_labels.add(label)
                    matches.append((label, cat, weight, dom))
                break
    matches.sort(key=lambda item: item[2], reverse=True)
    return matches


def classify_device(evidence: dict[str, Any]) -> DeviceClassification:
    """Fuse all 4 detective layers into a confidence-scored best guess."""
    scores: dict[str, int] = {}
    label_candidates: list[tuple[int, str, str]] = []
    reasons: list[str] = []

    def add_signal(
        category: str, weight: int, label: str | None, reason: str
    ) -> None:
        scores[category] = scores.get(category, 0) + weight
        if label:
            label_candidates.append((weight, label, category))
        if reason and reason not in reasons:
            reasons.append(reason)

    # 1. Active port & banner signals
    open_ports: set[int] = set(evidence.get("open_ports") or [])
    if 62078 in open_ports:
        add_signal(
            "apple_ios",
            55,
            "Apple iPhone / iPad",
            "TCP 62078 open (Apple lockdownd)",
        )
    if 7000 in open_ports or 5000 in open_ports:
        add_signal("apple_mac", 20, "Apple / AirPlay device", "AirPlay port open")
    if 445 in open_ports or 135 in open_ports or 3389 in open_ports:
        add_signal(
            "windows",
            35,
            "Windows PC",
            f"Windows ports open ({','.join(str(p) for p in sorted(open_ports & {135, 445, 3389}))})",
        )
    if 8008 in open_ports or 8009 in open_ports:
        add_signal("tv_media", 38, "Google Cast / Android TV", "Google Cast port 8008/8009 open")
    if 6668 in open_ports:
        add_signal("iot", 45, "Tuya Smart Device", "TCP 6668 open (Tuya local)")
    if 554 in open_ports:
        add_signal("camera", 40, "IP Camera (RTSP)", "TCP 554 open (RTSP)")
    if 9100 in open_ports or 631 in open_ports:
        add_signal("printer", 42, "Network Printer", "Printer port 631/9100 open")
    if 5555 in open_ports:
        add_signal("android", 38, "Android Device (ADB)", "TCP 5555 open (ADB)")

    nb_name = (evidence.get("netbios_name") or "").strip()
    if nb_name:
        add_signal("windows", 35, f"Windows PC ({nb_name})", f"NetBIOS name: {nb_name}")

    tls_cn = (evidence.get("tls_cn") or "").strip()
    if tls_cn:
        reasons.append(f"TLS cert: {tls_cn}")
        low_cn = tls_cn.lower()
        if "apple" in low_cn:
            add_signal("apple_ios", 25, "Apple Device", f"TLS cert: {tls_cn}")
        elif "chromecast" in low_cn or "google" in low_cn:
            add_signal("tv_media", 30, f"Google/Cast ({tls_cn})", f"TLS cert: {tls_cn}")

    http_title = (evidence.get("http_title") or "").strip()
    http_server = (evidence.get("http_server") or "").strip()
    if http_title:
        reasons.append(f"HTTP title: {http_title[:40]}")
    elif http_server:
        reasons.append(f"HTTP server: {http_server[:40]}")

    # 2. Passive DHCP signals
    dhcp = evidence.get("dhcp") or {}
    opt60 = match_dhcp_opt60(dhcp.get("vendor_class"))
    if opt60:
        lbl, cat, wt = opt60
        add_signal(cat, wt // 2, lbl, f"DHCP Opt60: {dhcp.get('vendor_class')}")

    opt55 = match_dhcp_opt55(dhcp.get("prl"))
    if opt55:
        lbl, cat, wt = opt55
        add_signal(cat, wt // 2, lbl, f"DHCP Opt55: {lbl}")

    dhcp_host = (dhcp.get("hostname") or "").strip()
    if dhcp_host:
        reasons.append(f"DHCP hostname: {dhcp_host}")
        lh = dhcp_host.lower()
        if "iphone" in lh or "ipad" in lh:
            add_signal("apple_ios", 45, f"Apple {dhcp_host}", f"DHCP hostname: {dhcp_host}")
        elif "macbook" in lh or "imac" in lh or "mac-" in lh:
            add_signal("apple_mac", 45, f"Apple {dhcp_host}", f"DHCP hostname: {dhcp_host}")
        elif "galaxy" in lh or "pixel" in lh or "android" in lh or "oneplus" in lh:
            add_signal("android", 42, f"Android ({dhcp_host})", f"DHCP hostname: {dhcp_host}")
        elif lh.startswith(("desktop-", "laptop-", "win-")):
            add_signal("windows", 40, f"Windows ({dhcp_host})", f"DHCP hostname: {dhcp_host}")
        elif lh.startswith(("esp_", "espressif", "shelly", "tasmota")):
            add_signal("iot", 45, f"IoT ({dhcp_host})", f"DHCP hostname: {dhcp_host}")

    # 3. Passive mDNS / SSDP signals
    mdns = evidence.get("mdns") or {}
    mdns_model = (mdns.get("model") or "").strip()
    mdns_name = (mdns.get("name") or "").strip()
    mdns_services = list(mdns.get("services") or [])
    if mdns_model:
        lm = mdns_model.lower()
        if lm.startswith(("iphone", "ipad", "watch")):
            add_signal(
                "apple_ios",
                65,
                f"Apple {mdns_model}" + (f" ({mdns_name})" if mdns_name else ""),
                f"mDNS model: {mdns_model}",
            )
        elif lm.startswith(("mac", "imac")):
            add_signal(
                "apple_mac",
                65,
                f"Apple {mdns_model}" + (f" ({mdns_name})" if mdns_name else ""),
                f"mDNS model: {mdns_model}",
            )
        else:
            add_signal("iot", 35, f"{mdns_model}", f"mDNS model: {mdns_model}")
    elif mdns_services:
        joined = " ".join(mdns_services).lower()
        if "_companion-link" in joined or "_apple-mobdev" in joined:
            add_signal("apple_ios", 40, f"Apple Device ({mdns_name or 'mDNS'})", "mDNS: _companion-link._tcp")
        elif "_googlecast" in joined:
            add_signal("tv_media", 45, f"Google Cast ({mdns_name or 'mDNS'})", "mDNS: _googlecast._tcp")
        elif "_hap._tcp" in joined:
            add_signal("iot", 38, f"HomeKit Accessory ({mdns_name or 'mDNS'})", "mDNS: _hap._tcp")
        elif "_ipp._tcp" in joined or "_printer._tcp" in joined:
            add_signal("printer", 45, f"Printer ({mdns_name or 'mDNS'})", "mDNS: _ipp._tcp")

    ssdp_server = (evidence.get("ssdp_server") or "").strip()
    if ssdp_server:
        reasons.append(f"SSDP: {ssdp_server[:45]}")

    # 4. Layer 4 — AdGuard Home DNS domains
    dns_domains = list(evidence.get("dns_domains") or [])
    dns_matches = match_dns_domains(dns_domains)
    if dns_matches:
        top_lbl, top_cat, top_wt, _ = dns_matches[0]
        sample_doms = ", ".join(m[3] for m in dns_matches[:3])
        add_signal(top_cat, top_wt, top_lbl, f"DNS: {sample_doms}")
        for lbl, cat, wt, dom in dns_matches[1:3]:
            scores[cat] = scores.get(cat, 0) + (wt // 2)

    # 5. Deco radio / band & name hints
    deco_name = (evidence.get("deco_name") or "").strip()
    if deco_name and not deco_name.lower().startswith("random "):
        low_dn = deco_name.lower()
        if "iphone" in low_dn or "ipad" in low_dn:
            add_signal("apple_ios", 25, deco_name, f"Deco name: {deco_name}")
        elif "macbook" in low_dn or "imac" in low_dn:
            add_signal("apple_mac", 25, deco_name, f"Deco name: {deco_name}")
        elif "galaxy" in low_dn or "pixel" in low_dn or "android" in low_dn:
            add_signal("android", 25, deco_name, f"Deco name: {deco_name}")

    oui = (evidence.get("oui_vendor") or "").strip()
    if oui:
        reasons.append(f"OUI vendor: {oui}")
        low_oui = oui.lower()
        if "apple" in low_oui:
            add_signal("apple_ios", 25, f"Apple ({deco_name or 'fixed MAC'})", f"OUI: {oui}")
        elif "samsung" in low_oui:
            add_signal("android", 22, f"Samsung ({deco_name or 'fixed MAC'})", f"OUI: {oui}")
        elif "espressif" in low_oui or "tuya" in low_oui or "beken" in low_oui:
            add_signal("iot", 30, f"{oui} IoT", f"OUI: {oui}")
        elif "microsoft" in low_oui or "dell" in low_oui or "intel" in low_oui:
            add_signal("windows", 18, f"{oui} PC", f"OUI: {oui}")

    # Pick winning category and best specific label within it
    if not scores:
        band = (evidence.get("connection_type") or "").lower()
        iface = (evidence.get("interface") or "").lower()
        if evidence.get("is_random"):
            hint = "Unknown Mobile/Laptop (randomised MAC)"
            if band in ("band5", "band6"):
                reasons.append(f"5/6 GHz Wi-Fi ({iface or 'main'})")
            elif band == "band2_4":
                reasons.append(f"2.4 GHz Wi-Fi ({iface or 'main'})")
            return DeviceClassification(
                guess=hint, confidence=15, category="unknown", reasons=reasons[:6]
            )
        fallback = oui or deco_name or "Unknown Device"
        return DeviceClassification(
            guess=fallback, confidence=20 if oui else 10, category="unknown", reasons=reasons[:6]
        )

    best_cat = max(scores.items(), key=lambda kv: kv[1])[0]
    best_score = scores[best_cat]
    confidence = min(98, max(25, best_score))

    cat_labels = [
        (wt, lbl) for wt, lbl, cat in label_candidates if cat == best_cat
    ]
    if cat_labels:
        cat_labels.sort(key=lambda item: item[0], reverse=True)
        guess = cat_labels[0][1]
    else:
        guess = best_cat.replace("_", " ").title()

    # Append helpful identifying detail (hostname / Deco name) if not already in guess
    extra_id = dhcp_host or mdns_name or nb_name or (
        deco_name if deco_name and not deco_name.lower().startswith("random ") else ""
    )
    if extra_id and extra_id.lower() not in guess.lower():
        guess = f"{guess} [{extra_id}]"

    return DeviceClassification(
        guess=guess,
        confidence=confidence,
        category=best_cat,
        reasons=reasons[:6],
    )
