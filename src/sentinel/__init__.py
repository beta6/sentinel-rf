# SPDX-License-Identifier: GPL-3.0-or-later
"""Sentinel RF: 2.4 GHz Wi-Fi Deauth & USB RF Jamming IDS for Debian / Raspberry Pi.

This package implements a lightweight, defensive Wireless Intrusion Detection System
(WIDS) operating strictly within the 2.4 GHz ISM band (2400.0 - 2484.0 MHz).
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

__version__ = "1.0.0"
__all__ = ["__version__", "ensure_accessible_runtime_env"]


def _dir_is_usable(candidate: str | None) -> bool:
    """Return True only if `candidate` exists (or its parent is writable) without PermissionError.

    On Python 3.12+ / 3.13, `Path.exists()` re-raises `PermissionError` when a parent
    directory is mounted mode `0000` (such as `/home` under systemd `ProtectHome=yes`).
    Scapy 2.6 probes `HOME/.config` and `HOME/.cache` at import time without catching
    `PermissionError`, so we must validate and sanitize XDG/HOME paths before Scapy loads.
    """
    if not candidate:
        return False
    try:
        p = Path(candidate)
        if p.exists():
            return os.access(p, os.R_OK | os.W_OK | os.X_OK)
        parent = p.parent
        return parent.exists() and os.access(parent, os.R_OK | os.W_OK | os.X_OK)
    except OSError:
        return False


def ensure_accessible_runtime_env() -> None:
    """Ensure `HOME`, `XDG_CONFIG_HOME`, and `XDG_CACHE_HOME` point to accessible directories."""
    needs_fallback = (
        not _dir_is_usable(os.environ.get("HOME"))
        or not _dir_is_usable(os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.environ.get("HOME", ""), ".config"))
        or not _dir_is_usable(os.environ.get("XDG_CACHE_HOME") or os.path.join(os.environ.get("HOME", ""), ".cache"))
    )
    if not needs_fallback:
        return

    fallback_root = Path(tempfile.gettempdir()) / f"sentinel-rf-{os.getuid()}"
    try:
        fallback_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        cfg_dir = fallback_root / "config"
        cache_dir = fallback_root / "cache"
        cfg_dir.mkdir(mode=0o700, exist_ok=True)
        cache_dir.mkdir(mode=0o700, exist_ok=True)
        if not _dir_is_usable(os.environ.get("HOME")):
            os.environ["HOME"] = str(fallback_root)
        if not _dir_is_usable(os.environ.get("XDG_CONFIG_HOME")):
            os.environ["XDG_CONFIG_HOME"] = str(cfg_dir)
        if not _dir_is_usable(os.environ.get("XDG_CACHE_HOME")):
            os.environ["XDG_CACHE_HOME"] = str(cache_dir)
    except OSError:
        pass


# Execute immediately on package import, before any submodule imports Scapy.
ensure_accessible_runtime_env()
