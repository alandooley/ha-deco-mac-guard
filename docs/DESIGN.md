# Design

The integration lives in `custom_components/deco_mac_guard/`. Home Assistant
sets up one controller per guard config entry.

## Integration and data flow

- `config_flow.py` selects a configured `tplink_deco` entry. `__init__.py`
  restores a versioned Home Assistant store, starts Device Detective, and
  attaches the guard to the client coordinator. If the selected entry is
  missing, the guard falls back to the first loaded `tplink_deco` entry
  with both coordinator keys. Setup needs both coordinators and the shared
  API client. It defers when the resolved runtime is unavailable.
- The initial scan, coordinator updates, Scan Now, option changes, and
  successful `block_mac`, `unblock_mac`, `allow_mac`, and `unallow_mac`
  operations run the controller evaluation in `guard.py`. The guard uses
  the existing Deco polling data. Scan Now forces a blocklist refresh and
  evaluates the coordinator snapshot. With enforcement enabled, changing
  a toggle or removing an exemption with `unallow_mac` can immediately
  block a newly eligible client.
- `mac_utils.py` validates and normalizes addresses and tests the local and
  unicast bits. The controller excludes known Deco nodes and offline clients,
  then evaluates the allowlist, current blocks, wired policy, network scope,
  and global enforcement. Main also handles MLO and unrecognized interfaces.
- `services.py` validates and routes Home Assistant service calls.
  `sensor.py`, `switch.py`, `number.py`, and `button.py` expose controller
  state and actions. `entity.py` subscribes entities to controller updates.
  The controller emits events on detection and blocklist actions.

## Blocklist, state, and failures

- `deco_api.py` wraps Deco's local blocklist endpoint using the upstream API
  client's operation lock, login, and retry wrapper. The controller separately
  serializes evaluation and blocklist operations with its evaluation lock.
- Scheduled evaluations reuse the last blocklist refresh result for up to
  300 seconds. A successful read reconciles tracked automatic blocks against
  the router's list. A failed read caches the error and retains the last known
  list. Automatic enforcement can still attempt a write.
- Max auto blocked defaults to 24 and accepts 1–64. At or above that cap,
  the controller attempts to prune the oldest tracked automatic entries
  before the new block attempt. A failed block leaves successfully pruned
  entries unblocked.
  If a capacity error occurs and an automatic entry can be pruned, the
  controller retries that block once. Failed blocks cool down per MAC for
  300 seconds before a later evaluation can try again.
- The per-entry store saves settings, exemptions, automatic-block metadata,
  a bounded recent detection history, and bounded investigative dossiers.
  Client snapshots and cooldowns are runtime state.

## Investigation and tradeoffs

- `detective.py` combines passive DHCP, mDNS, and SSDP observations, active
  probes, Home Assistant presence, and optional AdGuard Home DNS history.
  `passive_sniffer.py`, `active_prober.py`, `adguard_client.py`, and
  `fingerprints.py` collect or classify those signals independently of blocking.
- Sharing Deco's session avoids competing logins. The tradeoff is coupling to
  private upstream API helpers and firmware response shapes. Passive evidence
  depends on local traffic visibility and host socket permissions.
