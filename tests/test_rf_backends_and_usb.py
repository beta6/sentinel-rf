# SPDX-License-Identifier: GPL-3.0-or-later
"""XP unit tests for 2.4 GHz USB dongle auto-discovery and RF spectrum backends."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sentinel.exceptions import BandViolationError, HardwareError
from sentinel.rf.backends import (
    HackRfSweepBackend,
    Nl80211UsbSurveyBackend,
    RtlPowerDownconverterBackend,
    SerialRssiUsbBackend,
    SimulatedSpectrumBackend,
    UbertoothSpecanBackend,
)
from sentinel.rf.usb_discovery import discover_24ghz_usb_dongle
from sentinel.wifi.monitor import CommandResult
from tests.test_wifi_monitor import FakeCommandRunner


class TestUsbDongleDiscovery(unittest.TestCase):
    """Test Linux sysfs USB VID:PID & serial/net discovery without root hardware."""

    def test_discovers_hackrf_usb_dongle_from_sysfs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            usb_root = Path(tmpdir) / "usb"
            dev1 = usb_root / "1-1"
            dev1.mkdir(parents=True)
            (dev1 / "idVendor").write_text("1d50\n", encoding="utf-8")
            (dev1 / "idProduct").write_text("6089\n", encoding="utf-8")
            (dev1 / "product").write_text("HackRF One\n", encoding="utf-8")

            detected = discover_24ghz_usb_dongle(
                exclude_wifi_iface="wlan0",
                sysfs_usb_dir=usb_root,
                sysfs_net_dir=Path(tmpdir) / "net",
                dev_dir=Path(tmpdir) / "dev",
            )
            self.assertEqual(detected.backend, "hackrf")

    def test_discovers_ubertooth_one_usb_dongle_from_sysfs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            usb_root = Path(tmpdir) / "usb"
            dev1 = usb_root / "1-2"
            dev1.mkdir(parents=True)
            (dev1 / "idVendor").write_text("1d50\n", encoding="utf-8")
            (dev1 / "idProduct").write_text("6002\n", encoding="utf-8")

            detected = discover_24ghz_usb_dongle(
                exclude_wifi_iface="wlan0",
                sysfs_usb_dir=usb_root,
                sysfs_net_dir=Path(tmpdir) / "net",
                dev_dir=Path(tmpdir) / "dev",
            )
            self.assertEqual(detected.backend, "ubertooth")

    def test_discovers_usb_serial_24ghz_scanner(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dev_dir = Path(tmpdir) / "dev"
            dev_dir.mkdir(parents=True)
            (dev_dir / "ttyUSB0").write_text("", encoding="utf-8")

            detected = discover_24ghz_usb_dongle(
                exclude_wifi_iface="wlan0",
                sysfs_usb_dir=Path(tmpdir) / "usb",
                sysfs_net_dir=Path(tmpdir) / "net",
                dev_dir=dev_dir,
            )
            self.assertEqual(detected.backend, "serial_rssi")
            self.assertEqual(detected.device, "/dev/ttyUSB0")

    def test_bare_rtlsdr_skipped_in_favor_of_24ghz_usb_serial_when_no_downconverter(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            usb_root = Path(tmpdir) / "usb"
            rtl_dev = usb_root / "1-1"
            rtl_dev.mkdir(parents=True)
            (rtl_dev / "idVendor").write_text("0bda\n", encoding="utf-8")
            (rtl_dev / "idProduct").write_text("2838\n", encoding="utf-8")

            dev_dir = Path(tmpdir) / "dev"
            dev_dir.mkdir(parents=True)
            (dev_dir / "ttyUSB0").write_text("", encoding="utf-8")

            detected = discover_24ghz_usb_dongle(
                exclude_wifi_iface="wlan0",
                downconverter_lo_mhz=0.0,
                sysfs_usb_dir=usb_root,
                sysfs_net_dir=Path(tmpdir) / "net",
                dev_dir=dev_dir,
            )
            self.assertEqual(detected.backend, "serial_rssi")

    def test_rtlsdr_selected_only_when_downconverter_lo_mhz_is_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            usb_root = Path(tmpdir) / "usb"
            rtl_dev = usb_root / "1-1"
            rtl_dev.mkdir(parents=True)
            (rtl_dev / "idVendor").write_text("0bda\n", encoding="utf-8")
            (rtl_dev / "idProduct").write_text("2838\n", encoding="utf-8")

            with self.assertRaises(HardwareError):
                discover_24ghz_usb_dongle(
                    exclude_wifi_iface="wlan0",
                    downconverter_lo_mhz=0.0,
                    sysfs_usb_dir=usb_root,
                    sysfs_net_dir=Path(tmpdir) / "net",
                    dev_dir=Path(tmpdir) / "dev",
                )

            detected = discover_24ghz_usb_dongle(
                exclude_wifi_iface="wlan0",
                downconverter_lo_mhz=1998.0,
                sysfs_usb_dir=usb_root,
                sysfs_net_dir=Path(tmpdir) / "net",
                dev_dir=Path(tmpdir) / "dev",
            )
            self.assertEqual(detected.backend, "rtlsdr_downconverter")


class TestRfSpectrumBackends24GHz(unittest.TestCase):
    """Test all 2.4 GHz USB spectrum backends and strict out-of-band rejection."""

    def test_hackrf_sweep_backend_locks_to_2400_2484_and_parses_bins(self) -> None:
        # hackrf_sweep CSV format: date, time, hz_low, hz_high, hz_bin_width, num_samples, dB...
        sample_csv = (
            "2026-12-15, 15:00:00.100, 2400000000, 2405000000, 1000000.0, 5, "
            "-82.1, -81.5, -80.0, -79.2, -83.0\n"
            "2026-12-15, 15:00:00.101, 2435000000, 2440000000, 1000000.0, 5, "
            "-41.0, -39.5, -38.2, -40.1, -42.0\n"
        )
        runner = FakeCommandRunner(
            {
                ("hackrf_sweep", "-f", "2400:2484", "-N", "1", "-w", "1000000"): CommandResult(
                    0, sample_csv, ""
                )
            }
        )
        backend = HackRfSweepBackend(runner=runner)
        sweep = backend.capture_sweep()
        self.assertEqual(sweep.source, "hackrf")
        self.assertTrue(all(2400.0 <= f <= 2484.0 for f in sweep.frequencies_mhz))
        self.assertEqual(len(sweep.frequencies_mhz), 10)
        self.assertAlmostEqual(max(sweep.power_dbm), -38.2)

    def test_ubertooth_backend_parses_24ghz_specan_output(self) -> None:
        specan_out = (
            "0.001, 2412, -84\n"
            "0.002, 2437, -45\n"
            "0.003, 2462, -86\n"
        )
        runner = FakeCommandRunner(
            {
                ("ubertooth-specan", "-l", "2402", "-u", "2480"): CommandResult(0, specan_out, "")
            }
        )
        backend = UbertoothSpecanBackend(runner=runner, single_shot_args=("-l", "2402", "-u", "2480"))
        sweep = backend.capture_sweep()
        self.assertEqual(sweep.frequencies_mhz, (2412.0, 2437.0, 2462.0))
        self.assertEqual(sweep.power_dbm, (-84.0, -45.0, -86.0))

    def test_rtlsdr_without_downconverter_rejected_for_24ghz(self) -> None:
        with self.assertRaises(BandViolationError):
            RtlPowerDownconverterBackend(downconverter_lo_mhz=0.0)

    def test_rtlsdr_with_24ghz_downconverter_maps_if_to_24ghz(self) -> None:
        # With LO = 1998 MHz, IF 402..406 MHz -> RF 2400..2404 MHz
        rtl_csv = "2026-12-15, 15:00:00, 402000000, 405000000, 1000000.0, 4, -78.0, -77.5, -79.0, -80.0\n"
        runner = FakeCommandRunner(
            {
                ("rtl_power", "-f", "402M:486M:1M", "-i", "1", "-1"): CommandResult(0, rtl_csv, "")
            }
        )
        backend = RtlPowerDownconverterBackend(downconverter_lo_mhz=1998.0, runner=runner)
        sweep = backend.capture_sweep()
        self.assertEqual(sweep.frequencies_mhz[0], 2400.0)
        self.assertTrue(all(2400.0 <= f <= 2484.0 for f in sweep.frequencies_mhz))

    def test_serial_rssi_usb_backend_parses_csv_and_filters_out_of_band_lines(self) -> None:
        lines = [
            "2412.0,-85.0\n",
            "5180.0,-60.0\n",  # Out-of-band 5 GHz line from buggy firmware must be discarded!
            '{"freq_mhz": 2437.0, "dbm": -39.5}\n',
            "2462.0,-84.0\n",
        ]
        backend = SerialRssiUsbBackend(
            device_path="/dev/ttyUSB0",
            line_provider=lambda: lines,
        )
        sweep = backend.capture_sweep()
        self.assertEqual(sweep.frequencies_mhz, (2412.0, 2437.0, 2462.0))
        self.assertEqual(sweep.power_dbm, (-85.0, -39.5, -84.0))

    def test_nl80211_usb_survey_backend_extracts_24ghz_only_and_busy_ratio(self) -> None:
        survey_dump = """
Survey data from wlan2
        frequency:                      2412 MHz
        noise:                          -91 dBm
        channel active time:            100 ms
        channel busy time:              15 ms
Survey data from wlan2
        frequency:                      2437 MHz [in use]
        noise:                          -46 dBm
        channel active time:            200 ms
        channel busy time:              190 ms
Survey data from wlan2
        frequency:                      5180 MHz
        noise:                          -90 dBm
        channel active time:            100 ms
        channel busy time:              10 ms
"""
        runner = FakeCommandRunner(
            {("iw", "dev", "wlan2", "survey", "dump"): CommandResult(0, survey_dump, "")}
        )
        backend = Nl80211UsbSurveyBackend(usb_interface="wlan2", runner=runner)
        sweep = backend.capture_sweep()
        # 5180 MHz MUST be excluded strictly!
        self.assertEqual(sweep.frequencies_mhz, (2412.0, 2437.0))
        self.assertEqual(sweep.power_dbm, (-91.0, -46.0))
        self.assertAlmostEqual(sweep.channel_busy_ratio or 0.0, 190.0 / 200.0)

    def test_simulated_backend_stays_strictly_within_24ghz(self) -> None:
        sim = SimulatedSpectrumBackend()
        sweep = sim.capture_sweep()
        self.assertGreaterEqual(min(sweep.frequencies_mhz), 2400.0)
        self.assertLessEqual(max(sweep.frequencies_mhz), 2484.0)
        sim.close()

    def test_hackrf_failure_raises_hardware_error(self) -> None:
        runner = FakeCommandRunner(
            {
                ("hackrf_sweep", "-f", "2400:2484", "-N", "1", "-w", "1000000"): CommandResult(
                    1, "", "hackrf_open() failed: HACKRF_ERROR_NOT_FOUND"
                )
            }
        )
        backend = HackRfSweepBackend(runner=runner)
        with self.assertRaises(HardwareError):
            backend.capture_sweep()


if __name__ == "__main__":
    unittest.main()
