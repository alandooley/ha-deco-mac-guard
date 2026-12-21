"""Constants for Deco MAC Guard."""

from __future__ import annotations

DOMAIN = "deco_mac_guard"
TPLINK_DECO_DOMAIN = "tplink_deco"

COORDINATOR_DECOS_KEY = "coordinator_decos"
COORDINATOR_CLIENTS_KEY = "coordinator_clients"

CONF_DECO_ENTRY_ID = "deco_entry_id"

STORAGE_VERSION = 1
STORAGE_KEY_PREFIX = f"{DOMAIN}_state"

EVENT_GUARD = f"{DOMAIN}_event"

DEFAULT_ENFORCE = False
DEFAULT_ENFORCE_MAIN = True
DEFAULT_ENFORCE_IOT = True
DEFAULT_ENFORCE_GUEST = True
DEFAULT_IGNORE_WIRED = True
DEFAULT_MAX_AUTO_BLOCKED = 24

MIN_MAX_AUTO_BLOCKED = 1
MAX_MAX_AUTO_BLOCKED = 64

BLOCKLIST_REFRESH_SECONDS = 300
FAILED_BLOCK_COOLDOWN_SECONDS = 300
MAX_SEEN_HISTORY = 50

ATTR_MAC = "mac"
ATTR_NAME = "name"
ATTR_NOTE = "note"
ATTR_CLIENT_TYPE = "client_type"
ATTR_UNBLOCK = "unblock"
ATTR_MAX_AGE_HOURS = "max_age_hours"
ATTR_CONFIG_ENTRY_ID = "config_entry_id"

SERVICE_PROBE_API = "probe_api"
SERVICE_SCAN_NOW = "scan_now"
SERVICE_BLOCK_MAC = "block_mac"
SERVICE_UNBLOCK_MAC = "unblock_mac"
SERVICE_ALLOW_MAC = "allow_mac"
SERVICE_UNALLOW_MAC = "unallow_mac"
SERVICE_PRUNE_AUTO_BLOCKED = "prune_auto_blocked"

PLATFORMS = ["sensor", "switch", "number", "button"]
