# Deco MAC Guard for Home Assistant

Companion Home Assistant custom integration for [`ha-tplink-deco`](https://github.com/amosyuen/ha-tplink-deco) that detects devices joining your TP-Link Deco mesh network with a **non-fixed (randomized / locally administered) MAC address** and optionally blocks them via Deco's local `/admin/client?form=black_list` API.

## Why a companion integration?

TP-Link Deco only permits a single concurrent local admin session. By sharing `tplink_deco`'s existing authenticated session, operation lock, and client coordinator directly inside Home Assistant, Deco MAC Guard:

- Requires **zero duplicate credentials**
- Causes **zero session kickouts** or auth flaps
- Reacts automatically on every `tplink_deco` client poll

## Features

- **Starts in Dry-Run mode (`switch.deco_mac_guard_enforce` = OFF)** so you can inspect every randomized-MAC client on a dashboard before enabling automatic blocking.
- **Per-network switches:** `Enforce Main`, `Enforce IoT`, `Enforce Guest`, plus `Ignore wired` (default ON so VMs/containers on Ethernet are not affected).
- **Deco node self-protection:** Never blocks any Deco mesh node MAC.
- **Persistent allowlist:** Exempt specific randomized MACs with `deco_mac_guard.allow_mac` / `unallow_mac`.
- **Automatic blocklist cap pruning:** Tracks auto-blocked entries separately from manual Deco blocks and prunes the oldest auto-blocked entry when reaching `number.deco_mac_guard_max_auto_blocked` (or if Deco returns a capacity error).
- **HA events (`deco_mac_guard_event`):** Fires on `dry_run_detected`, `blocked`, `block_failed`, `unblocked`, `allowed`, and `pruned` for instant mobile notifications.

## Requirements

1. [`amosyuen/ha-tplink-deco`](https://github.com/amosyuen/ha-tplink-deco) installed and configured in Home Assistant.
2. TP-Link Deco firmware that exposes `/admin/client?form=black_list` locally (typically Router mode; verify with `button.deco_mac_guard_probe_api` or `deco_mac_guard.probe_api`).

## Installation

1. Add this repository as a custom **Integration** repository in Home Assistant Marketplace / HACS and download it.
2. Restart Home Assistant.
3. Go to **Settings -> Devices & Services -> Add Integration -> Deco MAC Guard** and select your TP-Link Deco entry.
