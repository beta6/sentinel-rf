# SPDX-License-Identifier: GPL-3.0-or-later
"""XP unit tests for universal Linux Wi-Fi monitor mode manager (nl80211 / iw / ip)."""

from __future__ import annotations

import unittest
from collections.abc import Sequence

from sentinel.exceptions import HardwareError
from sentinel.models import Channel24GHz
from sentinel.wifi.monitor import CommandResult, WifiMonitorManager


class FakeCommandRunner:
    """Deterministic fake runner recording system commands without root privileges."""

    def __init__(self, responses: dict[tuple[str, ...], CommandResult]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
        key = tuple(args)
        self.calls.append(key)
        if key in self.responses:
            return self.responses[key]
        return CommandResult(returncode=0, stdout="", stderr="")


class TestWifiMonitorManager(unittest.TestCase):
    """Test monitor activation, VIF fallback, 2.4 GHz frequency locking, and teardown."""

    def test_enables_monitor_mode_sets_24ghz_freq_and_restores_managed(self) -> None:
        iw_info = """
        Interface wlan1
            ifindex 4
            wdev 0x100000001
            addr 00:c0:ca:11:22:33
            type managed
            wiphy 1
        """
        phy_info = """
        Wiphy phy1
            Supported interface modes:
                 * IBSS
                 * managed
                 * AP
                 * monitor
            Band 1:
                Frequencies:
                    * 2412 MHz [1] (20.0 dBm)
                    * 2437 MHz [6] (20.0 dBm)
                    * 2462 MHz [11] (20.0 dBm)
        """
        runner = FakeCommandRunner(
            {
                ("iw", "dev", "wlan1", "info"): CommandResult(0, iw_info, ""),
                ("iw", "phy", "phy1", "info"): CommandResult(0, phy_info, ""),
            }
        )
        mgr = WifiMonitorManager(
            interface="wlan1",
            channel=Channel24GHz(6),
            auto_enable_monitor=True,
            restore_on_exit=True,
            runner=runner,
        )

        with mgr as active_iface:
            self.assertEqual(active_iface, "wlan1")
            self.assertIn(("ip", "link", "set", "wlan1", "down"), runner.calls)
            self.assertIn(("iw", "dev", "wlan1", "set", "type", "monitor"), runner.calls)
            self.assertIn(("ip", "link", "set", "wlan1", "up"), runner.calls)
            self.assertIn(("iw", "dev", "wlan1", "set", "freq", "2437"), runner.calls)

        # Verify restoration to managed mode on context exit
        self.assertIn(("iw", "dev", "wlan1", "set", "type", "managed"), runner.calls)

    def test_rejects_wifi_card_without_monitor_mode_support(self) -> None:
        iw_info = "Interface wlan0\n\ttype managed\n\twiphy 0\n"
        phy_no_monitor = """
        Wiphy phy0
            Supported interface modes:
                 * managed
                 * AP
        """
        runner = FakeCommandRunner(
            {
                ("iw", "dev", "wlan0", "info"): CommandResult(0, iw_info, ""),
                ("iw", "phy", "phy0", "info"): CommandResult(0, phy_no_monitor, ""),
            }
        )
        mgr = WifiMonitorManager(
            interface="wlan0",
            channel=Channel24GHz(1),
            auto_enable_monitor=True,
            restore_on_exit=True,
            runner=runner,
        )
        with self.assertRaises(HardwareError):
            mgr.activate()

    def test_falls_back_to_virtual_monitor_interface_when_in_place_switch_busy(self) -> None:
        iw_info = "Interface wlan1\n\ttype managed\n\twiphy 2\n"
        phy_info = "Wiphy phy2\n\tSupported interface modes:\n\t\t * managed\n\t\t * monitor\n"
        runner = FakeCommandRunner(
            {
                ("iw", "dev", "wlan1", "info"): CommandResult(0, iw_info, ""),
                ("iw", "phy", "phy2", "info"): CommandResult(0, phy_info, ""),
                ("iw", "dev", "wlan1", "set", "type", "monitor"): CommandResult(
                    16, "", "command failed: Device or resource busy (-16)"
                ),
            }
        )
        mgr = WifiMonitorManager(
            interface="wlan1",
            channel=Channel24GHz(11),
            auto_enable_monitor=True,
            restore_on_exit=True,
            runner=runner,
        )

        active = mgr.activate()
        self.assertEqual(active, "wlan1mon")
        self.assertIn(
            ("iw", "phy", "phy2", "interface", "add", "wlan1mon", "type", "monitor"),
            runner.calls,
        )
        self.assertIn(("iw", "dev", "wlan1mon", "set", "freq", "2462"), runner.calls)

        mgr.restore()
        self.assertIn(("iw", "dev", "wlan1mon", "del"), runner.calls)

    def test_already_monitor_interface_only_locks_24ghz_frequency(self) -> None:
        iw_info = "Interface wlan1mon\n\ttype monitor\n\twiphy 1\n"
        runner = FakeCommandRunner(
            {
                ("iw", "dev", "wlan1mon", "info"): CommandResult(0, iw_info, ""),
                ("iw", "phy", "phy1", "info"): CommandResult(
                    0, "Supported interface modes:\n * monitor\n", ""
                ),
            }
        )
        mgr = WifiMonitorManager(
            interface="wlan1mon",
            channel=Channel24GHz(1),
            auto_enable_monitor=False,
            restore_on_exit=True,
            runner=runner,
        )
        active = mgr.activate()
        self.assertEqual(active, "wlan1mon")
        self.assertIn(("iw", "dev", "wlan1mon", "set", "freq", "2412"), runner.calls)
        self.assertNotIn(("iw", "dev", "wlan1mon", "set", "type", "monitor"), runner.calls)


if __name__ == "__main__":
    unittest.main()
