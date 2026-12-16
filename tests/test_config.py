# SPDX-License-Identifier: GPL-3.0-or-later
"""XP unit tests for defensive TOML & environment configuration loading."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from sentinel.config import load_config
from sentinel.exceptions import BandViolationError, ConfigurationError, SecurityValidationError


class TestConfigLoader(unittest.TestCase):
    """Test TOML parsing, secret redaction, env overrides, and defensive validation."""

    def _write_temp_toml(self, content: str, mode: int = 0o600) -> Path:
        tmp = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False, encoding="utf-8")
        tmp.write(content)
        tmp.close()
        path = Path(tmp.name)
        os.chmod(path, mode)
        return path

    def test_valid_minimal_24ghz_configuration(self) -> None:
        toml_text = """
node_id = "rpi-zero-office"
log_level = "INFO"

[wifi]
interface = "wlan0"
channel = 6
deauth_threshold = 12
broadcast_threshold = 4
window_seconds = 8.0
protected_bssids = ["AA:BB:CC:11:22:33"]

[jamming]
enabled = true
backend = "hackrf"
poll_interval_seconds = 1.5
noise_floor_threshold_dbm = -52.0
consecutive_sweeps_required = 3
"""
        path = self._write_temp_toml(toml_text)
        try:
            cfg = load_config(path, env={})
            self.assertEqual(cfg.node_id, "rpi-zero-office")
            self.assertEqual(cfg.wifi.interface, "wlan0")
            self.assertEqual(cfg.wifi.channel.number, 6)
            self.assertEqual(cfg.wifi.channel.center_freq_mhz, 2437.0)
            self.assertIn("aa:bb:cc:11:22:33", cfg.wifi.protected_bssids)
            self.assertEqual(cfg.jamming.backend, "hackrf")
        finally:
            path.unlink(missing_ok=True)

    def test_rejects_5ghz_channel_in_config(self) -> None:
        toml_text = """
[wifi]
interface = "wlan0"
channel = 36
"""
        path = self._write_temp_toml(toml_text)
        try:
            with self.assertRaises(BandViolationError):
                load_config(path, env={})
        finally:
            path.unlink(missing_ok=True)

    def test_rejects_world_readable_config_when_enforced(self) -> None:
        toml_text = """
[wifi]
interface = "wlan0"
channel = 1
"""
        path = self._write_temp_toml(toml_text, mode=0o644)
        try:
            with self.assertRaises(SecurityValidationError):
                load_config(path, env={}, enforce_permissions=True)
        finally:
            path.unlink(missing_ok=True)

    def test_env_overrides_populate_secrets_safely(self) -> None:
        toml_text = """
[wifi]
interface = "wlan1mon"
channel = 11

[alerts]
cooldown_seconds = 45.0

[alerts.telegram]
enabled = true
chat_id = "123456789"

[alerts.ntfy]
enabled = true
server_url = "https://ntfy.sh"

[alerts.discord]
enabled = true

[alerts.smtp_email]
enabled = true
smtp_host = "smtp.gmail.com"
smtp_port = 587
username = "alerts@example.com"
sender = "alerts@example.com"
recipient = "android.owner@example.com"
"""
        env = {
            "SENTINEL_TELEGRAM_BOT_TOKEN": "998877:AAH_env_secret_token",
            "SENTINEL_NTFY_TOPIC": "sentinel-secret-topic-android",
            "SENTINEL_DISCORD_WEBHOOK_URL": "https://discord.com/api/webhooks/111/secret_hook",
            "SENTINEL_SMTP_PASSWORD": "abcd-efgh-ijkl-mnop",
        }
        path = self._write_temp_toml(toml_text)
        try:
            cfg = load_config(path, env=env)
            assert cfg.alerts.telegram.bot_token is not None
            self.assertEqual(
                cfg.alerts.telegram.bot_token.get_secret_value(),
                "998877:AAH_env_secret_token",
            )
            self.assertNotIn("998877", repr(cfg))

            assert cfg.alerts.ntfy.topic is not None
            self.assertEqual(
                cfg.alerts.ntfy.topic.get_secret_value(),
                "sentinel-secret-topic-android",
            )

            assert cfg.alerts.discord.webhook_url is not None
            self.assertIn("discord.com", cfg.alerts.discord.webhook_url.get_secret_value())

            assert cfg.alerts.smtp_email.password is not None
            self.assertEqual(cfg.alerts.smtp_email.password.get_secret_value(), "abcd-efgh-ijkl-mnop")
        finally:
            path.unlink(missing_ok=True)

    def test_enabled_alert_channel_missing_credentials_raises_config_error(self) -> None:
        toml_text = """
[wifi]
interface = "wlan0"
channel = 6

[alerts.telegram]
enabled = true
chat_id = "12345"
"""
        path = self._write_temp_toml(toml_text)
        try:
            with self.assertRaises(ConfigurationError):
                load_config(path, env={})
        finally:
            path.unlink(missing_ok=True)

    def test_invalid_jamming_backend_or_thresholds_rejected(self) -> None:
        toml_text = """
[wifi]
interface = "wlan0"
channel = 6

[jamming]
backend = "unknown_magic_dongle"
"""
        path = self._write_temp_toml(toml_text)
        try:
            with self.assertRaises(ConfigurationError):
                load_config(path, env={})
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
