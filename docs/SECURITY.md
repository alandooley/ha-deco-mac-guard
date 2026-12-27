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
- A failed blocklist read can leave enforcement operating against cached data.
  A read error therefore cannot serve as a write interlock. Disable enforcement
  during router or firmware troubleshooting if automatic writes must stop.
- Use supported Home Assistant controls to limit who can call these services.
  Investigate Device can probe a caller-supplied IP. The service schema accepts
  an IP string without enforcing a LAN range, so operators must limit targets
  to devices they are authorized to investigate on their own LAN.
- Turning off enforcement stops future automatic blocks. Existing Deco blocks
  require an explicit unblock or prune. For a known client that should remain
  connected, add the exemption before removing its block.

## Out of scope

- Protecting a compromised Home Assistant host, router, or management account.
- Defeating MAC spoofing, authenticating device identity, or filtering traffic
  beyond the Deco blocklist.
- Adding separate credential storage, changing router authentication, or
  expanding investigation to internet targets.
