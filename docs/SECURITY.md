# Security

## Trust boundary

- Run Home Assistant, Deco management, and optional AdGuard Home on a trusted
  local network. Restrict management access to authorized operators. Keep
  Deco and AdGuard management endpoints private to that environment.
- Client-supplied names, addresses, packet fields, banners, and DNS activity
  are untrusted observations. A locally administered address can be legitimate
  or spoofed. Detective classifications provide context for operators.
- Keep real MAC addresses, LAN IP addresses, router passwords, session values,
  Home Assistant tokens, and household device names out of Git. Use synthetic
  fixtures and redact logs, screenshots, service responses, and issue attachments.
- Protect Home Assistant storage and backups, entity attributes, event
  consumers, and dossier responses. They can contain identifying device
  information, DNS history, and household presence data.
- Device Detective reuses the Home Assistant AdGuard integration's username
  and password for HTTP Basic authentication when credentials are configured.
  It sends them over unencrypted HTTP if that integration is configured
  without TLS.

## Read and write guardrails

- Fresh entries start with automatic enforcement off. Review detections,
  exempt essential devices, and confirm the intended network switches before
  enabling it. Known Deco node addresses are excluded from automatic blocks
  and wired clients are ignored by default.
- Probe API reads the router blocklist. Scan Now can write when enforcement is
  enabled. Dry-run governs automatic blocking. Explicit block, unblock, prune,
  and allow-with-unblock actions can still write.
- Keep automatic pruning limited to the controller's tracked automatic blocks.
  Preserve exemptions, scope, and node exclusions in every automatic path.
  An explicit manual block validates the MAC and bypasses automatic exclusions.
  It can also block a Deco node.
- A failed blocklist read can leave enforcement operating against cached data.
  A read error therefore cannot serve as a write interlock. Disable enforcement
  during router or firmware troubleshooting if automatic writes must stop.
- Turning off enforcement stops future automatic blocks. Existing Deco blocks
  require an explicit unblock or prune. For a known client that should remain
  connected, add the exemption before removing its block.

## Automatic investigation

- Device Detective probes each online randomized-MAC client with a known IP
  on join. If the client stays online, the next evaluation after the
  180-second per-MAC cooldown schedules another probe. This happens even
  with automatic enforcement and **Investigate all new** both off
  (`enforce=False` and `investigate_all_new=False`).
- **Investigate all new** is on by default and also probes fixed-MAC devices
  with a known IP that join after the first-poll baseline and are absent from
  it. Passively observed DHCP traffic can trigger a probe of a new fixed-MAC
  device with a known IP even when the toggle is off. Fixed-MAC devices with
  an existing dossier and a known IP are probed again on evaluations while
  they remain online, subject to the same per-MAC cooldown.
- Each probe checks 18 TCP ports and attempts NetBIOS and reverse DNS lookups.
  On applicable open ports it also collects HTTP title and server information,
  the TLS certificate common name, and the SSH banner. With AdGuard configured,
  it looks up DNS history for the target IP. Collected results are saved in
  Device Detective dossiers in Home Assistant storage.

## Known gaps

- The integration registers all eight services through
  `hass.services.async_register` without an administrator check. Any
  authenticated Home Assistant user can invoke them, including
  `prune_auto_blocked` and `allow_mac`, both of which can remove blocks.
- For devices it tracks from DHCP, Device Detective accepts the requested
  address from DHCP option 50 as the device IP and can probe it without
  checking that it belongs to a private LAN range.
- Investigate Device accepts a caller-supplied `ip` field as a plain string
  (`cv.string`). It accepts hostnames as well as IP addresses and applies
  no private LAN range check. Investigation is intended for authorized
  devices on the operator's LAN. These paths can reach outside that scope.

## Out of scope

- Protecting a compromised Home Assistant host, router, or management account.
- Defeating MAC spoofing, authenticating device identity, or filtering traffic
  beyond the Deco blocklist.
- Adding separate credential storage or changing router authentication.
