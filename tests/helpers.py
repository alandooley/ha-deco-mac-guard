"""Test helpers to import pure deco_mac_guard submodules without homeassistant installed."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
PKG_DIR = ROOT / "custom_components" / "deco_mac_guard"


def ensure_package_loaded() -> None:
    """Register synthetic namespace packages so submodules import cleanly."""
    if "aiohttp" not in sys.modules:
        aio = types.ModuleType("aiohttp")
        aio.BasicAuth = lambda u, p="": (u, p)  # type: ignore[attr-defined]
        sys.modules["aiohttp"] = aio
    if "custom_components" not in sys.modules:
        cc = types.ModuleType("custom_components")
        cc.__path__ = [str(ROOT / "custom_components")]
        sys.modules["custom_components"] = cc
    if "custom_components.deco_mac_guard" not in sys.modules:
        pkg = types.ModuleType("custom_components.deco_mac_guard")
        pkg.__path__ = [str(PKG_DIR)]
        sys.modules["custom_components.deco_mac_guard"] = pkg
    for mod_name in (
        "const",
        "mac_utils",
        "deco_api",
        "fingerprints",
        "passive_sniffer",
        "active_prober",
        "adguard_client",
        "detective",
        "guard",
    ):
        full = f"custom_components.deco_mac_guard.{mod_name}"
        if full not in sys.modules:
            spec = importlib.util.spec_from_file_location(
                full, PKG_DIR / f"{mod_name}.py"
            )
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            sys.modules[full] = mod
            spec.loader.exec_module(mod)
