# SPDX-License-Identifier: GPL-3.0-or-later
"""XP Test-First unit tests for domain models, 2.4 GHz invariants, and security primitives."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from sentinel.exceptions import (
    BandViolationError,
    SecurityValidationError,
)
from sentinel.models import (
     AlertEvent,
    AlertSeverity,
    AttackType,
    Channel24GHz,
    DeauthFrameInfo,
    FrameSubtype,
    SpectrumSweep,
    frequency_to_24ghz_channel,
    validate_24ghz_frequency,
)
from sentinel.security import (
    SecretStr,
    check_secure_file_permissions,
    resolve_trusted_binary,
    sanitize_log_text,
    validate_device_path,
    validate_https_url,
    validate_interface_name,
    validate_mac_address,
)


class TestSecurityPrimitives(unittest.TestCase):
    """Verify defensive and secure programming primitives."""

    def test_secret_str_never_leaks_in_repr_or_str(self) -> None:
        raw = "7123456789:AAH_super_secret_telegram_token_123"
        secret = SecretStr(raw)
        self.assertNotIn(raw, str(secret))
        self.assertNotIn(raw, repr(secret))
        self.assertNotIn(raw, f"token={secret!s} debug={secret!r}")
        self.assertEqual(secret.get_secret_value(), raw)

    def test_secret_str_rejects_empty_or_control_chars(self) -> None:
        with self.assertRaises(SecurityValidationError):
            SecretStr("")
        with self.assertRaises(SecurityValidationError):
            SecretStr("   ")
        with self.assertRaises(SecurityValidationError):
            SecretStr("bad\x00token")

    def test_secret_str_constant_time_equality(self) -> None:
        a = SecretStr("top-secret-value")
        b = SecretStr("top-secret-value")
        c = SecretStr("other-secret")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertNotEqual(a, "top-secret-value")

    def test_validate_interface_name_accepts_valid_linux_ifnames(self) -> None:
        self.assertEqual(validate_interface_name("wlan0"), "wlan0")
        self.assertEqual(validate_interface_name("wlan1mon"), "wlan1mon")
        self.assertEqual(validate_interface_name("wlx00c0ca981234"), "wlx00c0ca981234")

    def test_validate_interface_name_rejects_injection_and_invalid_lengths(self) -> None:
        malicious_inputs = [
            "",
            "-wlan0",
            "--help",
            ".hidden",
            "wlan0; rm -rf /",
            "wlan0 && id",
            "../wlan0",
            "wlan0/mon",
            "a" * 16,  # Linux IFNAMSIZ is 16 including NUL terminator -> max 15 chars
        ]
        for candidate in malicious_inputs:
            with self.subTest(candidate=candidate):
                with self.assertRaises(SecurityValidationError):
                    validate_interface_name(candidate)

    def test_validate_device_path_restricts_to_dev_hierarchy(self) -> None:
        self.assertEqual(validate_device_path("/dev/ttyUSB0"), "/dev/ttyUSB0")
        self.assertEqual(validate_device_path("/dev/ttyACM1"), "/dev/ttyACM1")
        self.assertEqual(
            validate_device_path("/dev/serial/by-id/usb-RF_Explorer-if00"),
            "/dev/serial/by-id/usb-RF_Explorer-if00",
        )
        for invalid in ["", "/etc/passwd", "/dev/../etc/shadow", "/dev/ttyUSB0;id", "ttyUSB0"]:
            with self.subTest(invalid=invalid):
                with self.assertRaises(SecurityValidationError):
                    validate_device_path(invalid)

    def test_validate_mac_address_normalizes_and_rejects_bad_formats(self) -> None:
        self.assertEqual(
            validate_mac_address("AA:BB:CC:11:22:33"),
            "aa:bb:cc:11:22:33",
        )
        for bad_mac in ["", "aa:bb:cc:11:22", "gg:bb:cc:11:22:33", "aa-bb-cc-11-22-33;id"]:
            with self.subTest(bad_mac=bad_mac):
                with self.assertRaises(SecurityValidationError):
                    validate_mac_address(bad_mac)

    def test_validate_https_url_enforces_tls_and_host_allowlist(self) -> None:
        url = validate_https_url(
            "https://api.telegram.org/bot123/sendMessage",
            allowed_hosts={"api.telegram.org"},
        )
        self.assertEqual(url, "https://api.telegram.org/bot123/sendMessage")

        # Reject plain HTTP by default
        with self.assertRaises(SecurityValidationError):
            validate_https_url("http://ntfy.sh/mytopic")

        # Reject unexpected host when allowlist set (SSRF protection)
        with self.assertRaises(SecurityValidationError):
            validate_https_url(
                "https://169.254.169.254/latest/meta-data",
                allowed_hosts={"api.telegram.org"},
            )

        # Reject embedded credentials in URL
        with self.assertRaises(SecurityValidationError):
            validate_https_url("https://user:pass@ntfy.sh/topic")

        # Allow local LAN HTTP only when explicitly opted-in for self-hosted LAN ntfy
        lan_url = validate_https_url(
            "http://192.168.1.50:8080/sentinel-alerts",
            allow_insecure_local_http=True,
        )
        self.assertEqual(lan_url, "http://192.168.1.50:8080/sentinel-alerts")

        # Even with allow_insecure_local_http=True, public non-private HTTP must be rejected!
        with self.assertRaises(SecurityValidationError):
            validate_https_url(
                "http://ntfy.sh/sentinel-alerts",
                allow_insecure_local_http=True,
            )

    def test_sanitize_log_text_strips_ansi_escapes_and_control_chars(self) -> None:
        attacker_ssid = "FreeWiFi\x1b[31m\r\nFAKE LOG ENTRY\x00\x07"
        cleaned = sanitize_log_text(attacker_ssid, max_length=64)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\n", cleaned)

    def test_check_secure_file_permissions_rejects_world_readable(self) -> None:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR)  # 0600
            check_secure_file_permissions(tmp_path)  # Should pass

            os.chmod(tmp_path, 0o644)  # World-readable secrets file
            with self.assertRaises(SecurityValidationError):
                check_secure_file_permissions(tmp_path)
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_resolve_trusted_binary_finds_ip(self) -> None:
        ip_bin = resolve_trusted_binary("ip")
        self.assertTrue(os.path.isabs(ip_bin))
        with self.assertRaises(SecurityValidationError):
            resolve_trusted_binary("../bin/sh")


class TestDomainModels24GHz(unittest.TestCase):
    """Verify strict 2.4 GHz band invariants across all domain models."""

    def test_channel_24ghz_valid_channels_1_to_13(self) -> None:
        ch1 = Channel24GHz(1)
        self.assertEqual(ch1.center_freq_mhz, 2412.0)
        self.assertEqual(ch1.passband_mhz, (2401.0, 2423.0))

        ch6 = Channel24GHz(6)
        self.assertEqual(ch6.center_freq_mhz, 2437.0)

        ch13 = Channel24GHz(13)
        self.assertEqual(ch13.center_freq_mhz, 2472.0)

    def test_channel_14_requires_explicit_regulatory_opt_in(self) -> None:
        with self.assertRaises(BandViolationError):
            Channel24GHz(14)

        ch14 = Channel24GHz(14, allow_channel_14=True)
        self.assertEqual(ch14.center_freq_mhz, 2484.0)

    def test_5ghz_and_invalid_channels_rejected(self) -> None:
        for non_24ghz_channel in [-1, 0, 15, 36, 40, 44, 48, 100, 149, 165]:
            with self.subTest(channel=non_24ghz_channel):
                with self.assertRaises(BandViolationError):
                    Channel24GHz(non_24ghz_channel, allow_channel_14=True)

    def test_validate_24ghz_frequency_strict_bounds(self) -> None:
        self.assertEqual(validate_24ghz_frequency(2400.0), 2400.0)
        self.assertEqual(validate_24ghz_frequency(2437.0), 2437.0)
        self.assertEqual(validate_24ghz_frequency(2483.5), 2483.5)
        self.assertEqual(validate_24ghz_frequency(2484.0), 2484.0)

        for out_of_band in [433.92, 868.0, 915.0, 2399.9, 2484.1, 5180.0, 5805.0, float("nan"), float("inf")]:
            with self.subTest(freq=out_of_band):
                with self.assertRaises(BandViolationError):
                    validate_24ghz_frequency(out_of_band)

    def test_frequency_to_24ghz_channel_mapping(self) -> None:
        self.assertEqual(frequency_to_24ghz_channel(2412.0), 1)
        self.assertEqual(frequency_to_24ghz_channel(2437.0), 6)
        self.assertEqual(frequency_to_24ghz_channel(2462.0), 11)
        self.assertEqual(frequency_to_24ghz_channel(2484.0), 14)
        with self.assertRaises(BandViolationError):
            frequency_to_24ghz_channel(5180.0)

    def test_spectrum_sweep_enforces_24ghz_only_and_matching_lengths(self) -> None:
        sweep = SpectrumSweep(
            timestamp=1700000000.0,
            frequencies_mhz=(2412.0, 2437.0, 2462.0),
            power_dbm=(-85.0, -42.5, -88.0),
            source="hackrf",
            channel_busy_ratio=0.92,
        )
        self.assertEqual(len(sweep.frequencies_mhz), 3)

        # Reject 5 GHz bin inside sweep
        with self.assertRaises(BandViolationError):
            SpectrumSweep(
                timestamp=1700000000.0,
                frequencies_mhz=(2412.0, 5180.0),
                power_dbm=(-80.0, -70.0),
                source="hackrf",
            )

        # Reject mismatched array lengths
        with self.assertRaises(ValueError):
            SpectrumSweep(
                timestamp=1700000000.0,
                frequencies_mhz=(2412.0, 2437.0),
                power_dbm=(-80.0,),
                source="hackrf",
            )

        # Reject empty sweep
        with self.assertRaises(ValueError):
            SpectrumSweep(
                timestamp=1700000000.0,
                frequencies_mhz=(),
                power_dbm=(),
                source="hackrf",
            )

    def test_deauth_frame_info_rejects_5ghz_radiotap_frequency(self) -> None:
        frame = DeauthFrameInfo(
            timestamp=1700000000.0,
            subtype=FrameSubtype.DEAUTH,
            source_mac="AA:BB:CC:00:11:22",
            dest_mac="FF:FF:FF:FF:FF:FF",
            bssid="AA:BB:CC:00:11:22",
            reason_code=7,
            rssi_dbm=-48,
            freq_mhz=2437.0,
            seq_num=102,
        )
        self.assertTrue(frame.is_broadcast)
        self.assertEqual(frame.source_mac, "aa:bb:cc:00:11:22")

        with self.assertRaises(BandViolationError):
            DeauthFrameInfo(
                timestamp=1700000000.0,
                subtype=FrameSubtype.DEAUTH,
                source_mac="aa:bb:cc:00:11:22",
                dest_mac="ff:ff:ff:ff:ff:ff",
                bssid="aa:bb:cc:00:11:22",
                reason_code=7,
                freq_mhz=5240.0,
            )

    def test_alert_event_sanitizes_summary_and_formats_text(self) -> None:
        alert = AlertEvent(
            attack_type=AttackType.DEAUTH_FLOOD,
            severity=AlertSeverity.CRITICAL,
            channel=Channel24GHz(6),
            summary="Deauth storm\x1b[31m detected!",
            details={"bssid": "aa:bb:cc:11:22:33", "frames_in_window": 45},
            node_id="rpi-zero-lab\r\ninjected",
            timestamp=1700000000.0,
        )
        self.assertNotIn("\x1b", alert.summary)
        self.assertNotIn("\n", alert.node_id)
        formatted = alert.format_message()
        self.assertIn("CRITICAL", formatted)
        self.assertIn("2437", formatted)
        self.assertIn("aa:bb:cc:11:22:33", formatted)


if __name__ == "__main__":
    unittest.main()
