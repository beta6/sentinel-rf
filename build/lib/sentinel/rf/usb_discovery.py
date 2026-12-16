# SPDX-License-Identifier: GPL-3.0-or-later
"""Zero-privilege Linux sysfs auto-discovery for 2.4 GHz-capable USB RF dongles.

Inspects `/sys/bus/usb/devices`, `/dev/ttyUSB*` / `/dev/ttyACM*`, and `/sys/class/net`
to automatically identify an attached 2.4 GHz SDR, spectrum analyzer, serial scanner,
or secondary USB Wi-Fi dongle (excluding the primary Scapy monitor interface).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Final

from sentinel.exceptions import HardwareError
from sentinel.security import validate_interface_name


@dataclass(frozen=True, slots=True)
class DetectedUsbDongle:
    """Resolved 2.4 GHz USB dongle backend identifier and optional Linux device/interface."""

    backend: str
    device: str | None
    description: str


# Known 2.4 GHz-capable SDR and spectrum analyzer USB Vendor:Product ID pairs.
_USB_SDR_MAP: Final[dict[tuple[str, str], tuple[str, str]]] = {
    ("1d50", "6089"): ("hackrf", "Great Scott Gadgets HackRF One (2.4 GHz lock)"),
    ("1d50", "cc15"): ("hackrf", "rad1o / HackRF compatible SDR (2.4 GHz lock)"),
    ("1d50", "6002"): ("ubertooth", "Great Scott Gadgets Ubertooth One 2.4 GHz"),
    ("0bda", "2838"): ("rtlsdr_downconverter", "RTL2832U USB SDR (requires 2.4 GHz downconverter)"),
    ("0bda", "2832"): ("rtlsdr_downconverter", "RTL2832U USB SDR (requires 2.4 GHz downconverter)"),
}


def _read_sysfs_attr(path: Path) -> str:
    """Safely read and lowercase a single-line sysfs attribute file."""
    try:
        return path.read_text(encoding="utf-8", errors="ignore").strip().lower()
    except OSError:
        return ""


def discover_24ghz_usb_dongle(
    *,
    exclude_wifi_iface: str,
    sysfs_usb_dir: Path = Path("/sys/bus/usb/devices"),
    sysfs_net_dir: Path = Path("/sys/class/net"),
    dev_dir: Path = Path("/dev"),
) -> DetectedUsbDongle:
    """Discover an attached 2.4 GHz USB dongle via sysfs VID:PID, serial tty, or USB Wi-Fi."""
    excluded_base = exclude_wifi_iface.removesuffix("mon")

    # 1. Check dedicated 2.4 GHz USB SDR / spectrum analyzer dongles via /sys/bus/usb/devices.
    if sysfs_usb_dir.is_dir():
        for entry in sorted(sysfs_usb_dir.iterdir()):
            vid = _read_sysfs_attr(entry / "idVendor")
            pid = _read_sysfs_attr(entry / "idProduct")
            if (vid, pid) in _USB_SDR_MAP:
                backend, desc = _USB_SDR_MAP[(vid, pid)]
                return DetectedUsbDongle(backend=backend, device=None, description=desc)

    # 2. Check USB Serial 2.4 GHz spectrum scanners (/dev/ttyUSB*, /dev/ttyACM*).
    if dev_dir.is_dir():
        for prefix in ("ttyUSB", "ttyACM"):
            candidates = sorted(dev_dir.glob(f"{prefix}[0-9]*"))
            if candidates:
                dev_path = f"/dev/{candidates[0].name}"
                return DetectedUsbDongle(
                    backend="serial_rssi",
                    device=dev_path,
                    description=f"USB Serial 2.4 GHz RSSI Scanner ({dev_path})",
                )

    # 3. Check secondary USB-attached Wi-Fi dongle (distinct from the Scapy monitor card).
    if sysfs_net_dir.is_dir():
        for iface_dir in sorted(sysfs_net_dir.iterdir()):
            ifname = iface_dir.name
            if ifname in {exclude_wifi_iface, excluded_base, "lo"}:
                continue
            if not (iface_dir / "wireless").exists() and not (iface_dir / "phy80211").exists():
                continue
            try:
                validate_interface_name(ifname)
                dev_real = str((iface_dir / "device").resolve())
            except Exception:
                continue
            if "/usb" in dev_real:
                return DetectedUsbDongle(
                    backend="nl80211_survey",
                    device=ifname,
                    description=f"Secondary USB Wi-Fi 2.4 GHz Survey Dongle ({ifname})",
                )

    raise HardwareError(
        "No supported 2.4 GHz USB RF dongle detected (checked HackRF, Ubertooth, "
        "/dev/ttyUSB*, /dev/ttyACM*, and secondary USB Wi-Fi interfaces)."
    )
