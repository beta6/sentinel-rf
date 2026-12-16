# SPDX-License-Identifier: GPL-3.0-or-later
"""Universal Linux nl80211 Wi-Fi monitor mode manager via `iw` and `ip`.

Works with any Linux wireless adapter whose driver supports monitor mode (ath9k_htc,
mt76, rt2800usb, rtw88, rtl8812au, iwlwifi, etc.), handling both in-place mode switching
and automatic virtual monitor interface (`<iface>mon`) creation when NetworkManager or
wpa_supplicant holds the primary interface busy.
"""

from __future__ import annotations

import logging
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Protocol

from sentinel.exceptions import HardwareError
from sentinel.models import Channel24GHz
from sentinel.security import (
    resolve_trusted_binary,
    sanitize_log_text,
    validate_interface_name,
)

logger = logging.getLogger(__name__)

# Patterns extracting current interface type (e.g., managed/monitor) and phy index from `iw dev <iface> info`.
_TYPE_RE = re.compile(r"^\s*type\s+([a-zA-Z0-9_-]+)", re.MULTILINE)
_WIPHY_RE = re.compile(r"^\s*wiphy\s+(\d+)", re.MULTILINE)


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Captured exit status, stdout, and stderr of a non-shell system command execution."""

    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    """Port abstracting system command execution so unit tests run without root privileges."""

    def run(self, args: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
        """Execute argument vector `args` with `shell=False` and return `CommandResult`."""


class SubprocessCommandRunner:
    """Secure subprocess adapter resolving system binaries strictly from root-owned paths."""

    def run(self, args: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
        if not args:
            raise HardwareError("Empty command argument list.")
        # Resolve binary (e.g., 'iw' -> '/usr/sbin/iw') without trusting user-writable $PATH entries.
        binary_path = resolve_trusted_binary(args[0])
        full_cmd = [binary_path, *args[1:]]
        try:
            proc = subprocess.run(
                full_cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise HardwareError(
                f"Failed executing {args[0]} command: {sanitize_log_text(str(exc))}"
            ) from exc

        return CommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )


class WifiMonitorManager:
    """Hardware-agnostic Linux monitor mode manager supporting any nl80211 Wi-Fi card."""

    def __init__(
        self,
        *,
        interface: str,
        channel: Channel24GHz,
        auto_enable_monitor: bool = True,
        restore_on_exit: bool = True,
        runner: CommandRunner | None = None,
    ) -> None:
        self.interface = validate_interface_name(interface)
        self.channel = channel
        self.auto_enable_monitor = auto_enable_monitor
        self.restore_on_exit = restore_on_exit
        self._runner: CommandRunner = runner if runner is not None else SubprocessCommandRunner()

        self._active_interface: str = self.interface
        self._original_type: str | None = None
        self._created_vif: str | None = None
        self._activated: bool = False

    @property
    def active_interface(self) -> str:
        """Return the name of the active monitor interface (primary or `<iface>mon` VIF)."""
        return self._active_interface

    def _check_monitor_capability(self, phy_name: str) -> None:
        """Inspect `iw phy <phy> info` to confirm that the wireless driver supports monitor mode."""
        res = self._runner.run(["iw", "phy", phy_name, "info"])
        if res.returncode != 0 or not res.stdout.strip():
            return
        if "Supported interface modes:" in res.stdout and "* monitor" not in res.stdout:
            raise HardwareError(
                f"Wi-Fi card {self.interface} ({phy_name}) driver does not support monitor mode."
            )

    def activate(self) -> str:
        """Enable monitor mode if needed and lock the card to the configured 2.4 GHz channel."""
        info_res = self._runner.run(["iw", "dev", self.interface, "info"])
        if info_res.returncode != 0:
            raise HardwareError(
                f"Cannot query Wi-Fi interface {self.interface}: "
                f"{sanitize_log_text(info_res.stderr or 'interface not found')}"
            )

        type_match = _TYPE_RE.search(info_res.stdout)
        current_type = type_match.group(1).lower() if type_match else "unknown"
        wiphy_match = _WIPHY_RE.search(info_res.stdout)
        phy_name = f"phy{wiphy_match.group(1)}" if wiphy_match else None

        if phy_name is not None:
            self._check_monitor_capability(phy_name)

        self._original_type = current_type

        if current_type != "monitor":
            if not self.auto_enable_monitor:
                raise HardwareError(
                    f"Interface {self.interface} is in {current_type!r} mode and "
                    "auto_enable_monitor is disabled."
                )
            self._switch_to_monitor_mode(phy_name)
        else:
            # Interface is already in monitor mode; ensure link state is UP before tuning.
            self._active_interface = self.interface
            self._runner.run(["ip", "link", "set", self._active_interface, "up"])

        # Tune by exact center frequency in MHz (2412..2484 MHz) so nl80211 never selects 5/6 GHz.
        freq_str = str(int(self.channel.center_freq_mhz))
        freq_res = self._runner.run(["iw", "dev", self._active_interface, "set", "freq", freq_str])
        if freq_res.returncode != 0:
            raise HardwareError(
                f"Failed to tune {self._active_interface} to 2.4 GHz channel {self.channel.number} "
                f"({freq_str} MHz): {sanitize_log_text(freq_res.stderr)}"
            )

        self._activated = True
        logger.info(
            "Wi-Fi monitor ready on %s locked to 2.4 GHz channel %d (%s MHz)",
            self._active_interface,
            self.channel.number,
            freq_str,
        )
        return self._active_interface

    def _switch_to_monitor_mode(self, phy_name: str | None) -> None:
        """Attempt an in-place switch to monitor mode, falling back to a virtual `<iface>mon` VIF."""
        self._runner.run(["ip", "link", "set", self.interface, "down"])
        mon_res = self._runner.run(["iw", "dev", self.interface, "set", "type", "monitor"])
        if mon_res.returncode == 0:
            up_res = self._runner.run(["ip", "link", "set", self.interface, "up"])
            if up_res.returncode != 0:
                raise HardwareError(
                    f"Failed bringing {self.interface} up in monitor mode: "
                    f"{sanitize_log_text(up_res.stderr)}"
                )
            self._active_interface = self.interface
            return

        # Fallback path: create a dedicated virtual monitor interface on the same physical radio.
        if phy_name is None:
            raise HardwareError(
                f"Failed switching {self.interface} to monitor mode: "
                f"{sanitize_log_text(mon_res.stderr)}"
            )

        # Truncate base name to 12 chars so appending "mon" stays within Linux's 15-char IFNAMSIZ limit.
        vif_candidate = f"{self.interface[:12]}mon"
        validate_interface_name(vif_candidate)
        add_res = self._runner.run(
            ["iw", "phy", phy_name, "interface", "add", vif_candidate, "type", "monitor"]
        )
        if add_res.returncode != 0:
            raise HardwareError(
                f"Could not enable monitor mode or add VIF {vif_candidate}: "
                f"{sanitize_log_text(add_res.stderr)}"
            )
        up_vif = self._runner.run(["ip", "link", "set", vif_candidate, "up"])
        if up_vif.returncode != 0:
            self._runner.run(["iw", "dev", vif_candidate, "del"])
            raise HardwareError(
                f"Created monitor VIF {vif_candidate} but failed to bring it up: "
                f"{sanitize_log_text(up_vif.stderr)}"
            )
        self._created_vif = vif_candidate
        self._active_interface = vif_candidate

    def restore(self) -> None:
        """Restore the Wi-Fi interface to its original operating mode or remove temporary VIF."""
        if not self._activated or not self.restore_on_exit:
            return
        try:
            if self._created_vif is not None:
                self._runner.run(["ip", "link", "set", self._created_vif, "down"])
                self._runner.run(["iw", "dev", self._created_vif, "del"])
                self._runner.run(["ip", "link", "set", self.interface, "up"])
                logger.info("Removed temporary monitor VIF %s", self._created_vif)
            elif self._original_type and self._original_type != "monitor":
                self._runner.run(["ip", "link", "set", self.interface, "down"])
                self._runner.run(["iw", "dev", self.interface, "set", "type", self._original_type])
                self._runner.run(["ip", "link", "set", self.interface, "up"])
                logger.info("Restored %s to %s mode", self.interface, self._original_type)
        finally:
            self._created_vif = None
            self._activated = False

    def __enter__(self) -> str:
        return self.activate()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.restore()
