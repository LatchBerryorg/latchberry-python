"""Stable, privacy-preserving machine fingerprints.

The fingerprint is ``sha256_hex(product_id + ":" + machine_id.lower())``:
the raw machine id never leaves the device, and the same machine gets a
different fingerprint for every product. The JavaScript SDK (Node/Electron)
uses the same formula, so a Python and an Electron app on the same machine
agree.

Machine id sources:
  * Windows: ``HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid``
  * macOS:   ``IOPlatformUUID`` from ``ioreg``
  * Linux/BSD: ``/etc/machine-id`` or ``/var/lib/dbus/machine-id`` (``/etc/hostid`` on BSD)
  * fallback: hostname + primary MAC address
"""
from __future__ import annotations

import hashlib
import re
import socket
import subprocess
import sys
import uuid
from typing import Optional

__all__ = ["machine_id", "fingerprint"]

_cached: Optional[str] = None


def _windows() -> Optional[str]:
    try:
        import winreg  # type: ignore[import]
        flags = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, flags) as k:
            value, _ = winreg.QueryValueEx(k, "MachineGuid")
            return str(value)
    except Exception:
        return None


def _macos() -> Optional[str]:
    try:
        out = subprocess.run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], capture_output=True,
                             text=True, timeout=5).stdout
        m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
        return m.group(1) if m else None
    except Exception:
        return None


def _unix() -> Optional[str]:
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id", "/etc/hostid"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                value = f.read().strip()
            if value:
                return value
        except OSError:
            continue
    return None


def machine_id() -> str:
    """Return the raw OS machine id (never sent anywhere; only hashed)."""
    global _cached
    if _cached:
        return _cached
    value: Optional[str]
    if sys.platform.startswith("win"):
        value = _windows()
    elif sys.platform == "darwin":
        value = _macos()
    else:
        value = _unix()
    if not value:
        value = f"{socket.gethostname()}|{uuid.getnode():012x}"
    _cached = value.strip().lower()
    return _cached


def fingerprint(product: str) -> str:
    """sha256 hex of the machine id salted with the product id."""
    return hashlib.sha256(f"{product}:{machine_id()}".encode("utf-8")).hexdigest()
