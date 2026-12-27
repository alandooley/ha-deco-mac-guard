# Product

Deco MAC Guard is a Home Assistant custom integration for households using
TP-Link Deco and the companion `tplink_deco` integration. It shows which
online clients use locally administered unicast MAC addresses and can block
those addresses through Deco's local blocklist.

## Users and requirements

- The Home Assistant operator reviews detections, sets network policy, and
  handles exceptions for residents and guests.
- The operator selects an existing TP-Link Deco entry during setup. The guard
  shares the Deco session and needs no second set of router credentials. If
  the selected entry is missing, the guard can use another loaded
  `tplink_deco` entry. Setup waits for a usable Deco runtime when none is
  available.
- Router-side blocking requires firmware with the local blocklist endpoint.
  Use Probe API to check whether the endpoint can be read.

## Core workflows

1. Start with enforcement off. Review the randomized-client sensor and
   `deco_mac_guard_event` detections as clients join. Scan Now evaluates
   the existing Deco client data immediately and refreshes the blocklist.
2. Allow known devices with `deco_mac_guard.allow_mac`. This persists the
   exemption and can remove a known block for the address. Use
   `deco_mac_guard.unallow_mac` to remove the exemption.
3. When ready, enable enforcement and choose Main, IoT, and Guest scope
   through the network switches. Keep Ignore wired enabled when wired
   locally administered addresses are expected.
   Max auto blocked defaults to 24 and accepts 1–64. At the cap, the guard
   tries to unblock its oldest tracked automatic entries before trying the
   new block. Any entries it successfully removes stay unblocked if the
   new block fails.
4. Review the blocklist and last action in Home Assistant. Use the explicit
   block and unblock services for individual addresses. The prune service
   removes only entries tracked as automatic blocks.
5. Use Device Detective dossiers or Investigate Device to inspect evidence
   about an unfamiliar client. Treat classifications and likely rotations
   as clues for operator review.

## Reliability principles

- Keep observation useful before enforcement. Keep Mesh-node exclusions,
  network scope, wired exclusions, and exemptions in the automatic decision.
- Distinguish automatic blocks from manual blocks so capacity cleanup targets
  only addresses tracked as automatic. Unblock failures during
  `allow_mac` and automatic pruning are logged as warnings. These failures
  do not generate UI errors.
- Preserve operator settings, exemptions, and block ownership across restarts.

## Non-goals

- Replacing the Deco integration, router administration, or Wi-Fi access control.
- Proving a device's identity, owner, or intent from a MAC address or dossier.
- Detecting every address change or providing a general intrusion detector.
