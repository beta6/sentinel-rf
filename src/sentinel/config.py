# SPDX-License-Identifier: GPL-3.0-or-later
"""Validated TOML and environment configuration loader for Sentinel RF.

Uses Python 3.13's standard library `tomllib` to parse configuration files with zero
external parser dependencies, enforces strict file permissions when secrets are stored,
and allows overriding sensitive credentials via `SENTINEL_*` environment variables.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from sentinel.exceptions import ConfigurationError, SecurityValidationError
from sentinel.models import Channel24GHz
from sentinel.security import (
    SecretStr,
    check_secure_file_permissions,
    sanitize_log_text,
    validate_device_path,
    validate_https_url,
    validate_interface_name,
    validate_mac_address,
)

# Identifiers of all supported 2.4 GHz USB dongle spectrum backends.
SUPPORTED_JAMMING_BACKENDS: Final[frozenset[str]] = frozenset(
    {
        "auto",
        "hackrf",
        "ubertooth",
        "rtlsdr_downconverter",
        "serial_rssi",
        "nl80211_survey",
        "simulated",
    }
)

SUPPORTED_LOG_LEVELS: Final[frozenset[str]] = frozenset(
    {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
)

# Strict domain allowlists preventing SSRF via tampered webhook/API base URLs.
DISCORD_ALLOWED_HOSTS: Final[frozenset[str]] = frozenset(
    {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}
)
TELEGRAM_ALLOWED_HOSTS: Final[frozenset[str]] = frozenset({"api.telegram.org"})


@dataclass(frozen=True, slots=True)
class WifiDeauthConfig:
    """Settings for 2.4 GHz Wi-Fi monitor mode and Scapy Deauth/Disassoc detection."""

    interface: str
    channel: Channel24GHz
    auto_enable_monitor: bool = True
    restore_interface_on_exit: bool = True
    window_seconds: float = 10.0
    deauth_threshold: int = 15
    broadcast_threshold: int = 5
    protected_bssids: frozenset[str] = field(default_factory=frozenset)
    max_tracked_sources: int = 256

    def __post_init__(self) -> None:
        validate_interface_name(self.interface)
        if not (1.0 <= self.window_seconds <= 300.0):
            raise ConfigurationError("wifi.window_seconds must be between 1.0 and 300.0.")
        if self.deauth_threshold < 1 or self.broadcast_threshold < 1:
            raise ConfigurationError("Deauth thresholds must be positive integers >= 1.")
        # Cap tracked MAC buckets to keep memory footprint predictable on Raspberry Pi boards.
        if not (16 <= self.max_tracked_sources <= 4096):
            raise ConfigurationError("wifi.max_tracked_sources must be between 16 and 4096.")
        normalized_bssids = frozenset(validate_mac_address(mac) for mac in self.protected_bssids)
        object.__setattr__(self, "protected_bssids", normalized_bssids)


@dataclass(frozen=True, slots=True)
class UsbJammingConfig:
    """Settings for 2.4 GHz-only USB dongle RF spectrum polling and jamming detection."""

    enabled: bool = True
    backend: str = "auto"
    usb_device: str | None = None
    serial_baudrate: int = 115200
    downconverter_lo_mhz: float = 0.0
    poll_interval_seconds: float = 1.5
    noise_floor_threshold_dbm: float = -55.0
    snr_anomaly_margin_db: float = 18.0
    wideband_ratio_threshold: float = 0.40
    channel_busy_threshold: float = 0.88
    consecutive_sweeps_required: int = 3
    ema_alpha: float = 0.08

    def __post_init__(self) -> None:
        if self.backend not in SUPPORTED_JAMMING_BACKENDS:
            raise ConfigurationError(
                f"Unsupported jamming.backend {self.backend!r}. "
                f"Supported: {sorted(SUPPORTED_JAMMING_BACKENDS)}"
            )
        # Validate optional device path (/dev/ttyUSB*) or secondary USB Wi-Fi interface name.
        if self.usb_device is not None:
            if self.backend == "serial_rssi" or self.usb_device.startswith("/dev/"):
                validate_device_path(self.usb_device)
            elif self.backend == "nl80211_survey":
                validate_interface_name(self.usb_device)
        if not (0.2 <= self.poll_interval_seconds <= 60.0):
            raise ConfigurationError("jamming.poll_interval_seconds must be between 0.2 and 60.0.")
        if not (-120.0 <= self.noise_floor_threshold_dbm <= 10.0):
            raise ConfigurationError("jamming.noise_floor_threshold_dbm must be in [-120, 10] dBm.")
        if not (3.0 <= self.snr_anomaly_margin_db <= 80.0):
            raise ConfigurationError("jamming.snr_anomaly_margin_db must be in [3.0, 80.0] dB.")
        if not (0.05 <= self.wideband_ratio_threshold <= 1.0):
            raise ConfigurationError("jamming.wideband_ratio_threshold must be in [0.05, 1.0].")
        if not (0.50 <= self.channel_busy_threshold <= 1.0):
            raise ConfigurationError("jamming.channel_busy_threshold must be in [0.50, 1.0].")
        if not (1 <= self.consecutive_sweeps_required <= 30):
            raise ConfigurationError("jamming.consecutive_sweeps_required must be in [1, 30].")
        if not (0.01 <= self.ema_alpha <= 0.50):
            raise ConfigurationError("jamming.ema_alpha must be in [0.01, 0.50].")
        if self.downconverter_lo_mhz < 0.0 or self.downconverter_lo_mhz > 2400.0:
            raise ConfigurationError("jamming.downconverter_lo_mhz must be between 0.0 and 2400.0 MHz.")


@dataclass(frozen=True, slots=True)
class TelegramAlertConfig:
    """Telegram Bot API alert configuration (for the official Telegram Android app)."""

    enabled: bool = False
    bot_token: SecretStr | None = None
    chat_id: str = ""
    api_base_url: str = "https://api.telegram.org"

    def __post_init__(self) -> None:
        validate_https_url(self.api_base_url, allowed_hosts=TELEGRAM_ALLOWED_HOSTS)
        if self.enabled:
            if self.bot_token is None:
                raise ConfigurationError("Telegram alert enabled, but bot_token is missing.")
            if not self.chat_id.strip():
                raise ConfigurationError("Telegram alert enabled, but chat_id is missing.")


@dataclass(frozen=True, slots=True)
class NtfyAlertConfig:
    """ntfy push notification configuration (Android Method #1: Play Store / F-Droid)."""

    enabled: bool = False
    server_url: str = "https://ntfy.sh"
    topic: SecretStr | None = None
    access_token: SecretStr | None = None
    priority: str = "urgent"
    allow_insecure_local_http: bool = False

    def __post_init__(self) -> None:
        validate_https_url(
            self.server_url,
            allow_insecure_local_http=self.allow_insecure_local_http,
        )
        if self.priority not in {"min", "low", "default", "high", "urgent", "max"}:
            raise ConfigurationError(f"Invalid ntfy priority: {self.priority!r}")
        if self.enabled and self.topic is None:
            raise ConfigurationError("ntfy alert enabled, but topic is missing.")


@dataclass(frozen=True, slots=True)
class DiscordAlertConfig:
    """Discord Webhook alert configuration (Android Method #2: Discord Android client)."""

    enabled: bool = False
    webhook_url: SecretStr | None = None

    def __post_init__(self) -> None:
        if self.webhook_url is not None:
            validate_https_url(
                self.webhook_url.get_secret_value(),
                allowed_hosts=DISCORD_ALLOWED_HOSTS,
            )
        if self.enabled and self.webhook_url is None:
            raise ConfigurationError("Discord alert enabled, but webhook_url is missing.")


@dataclass(frozen=True, slots=True)
class SmtpEmailAlertConfig:
    """SMTP STARTTLS/TLS alert configuration (Android Method #3: Gmail / Thunderbird / K-9 Mail)."""

    enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    username: str = ""
    password: SecretStr | None = None
    sender: str = ""
    recipient: str = ""
    use_implicit_tls: bool = False

    def __post_init__(self) -> None:
        if not (1 <= self.smtp_port <= 65535):
            raise ConfigurationError("SMTP port must be between 1 and 65535.")
        if self.enabled:
            if not self.smtp_host.strip():
                raise ConfigurationError("SMTP email enabled, but smtp_host is missing.")
            if not self.sender.strip() or "@" not in self.sender:
                raise ConfigurationError("SMTP email enabled, but a valid sender address is missing.")
            if not self.recipient.strip() or "@" not in self.recipient:
                raise ConfigurationError("SMTP email enabled, but a valid recipient address is missing.")
            if self.username and self.password is None:
                raise ConfigurationError("SMTP username set, but password is missing.")


@dataclass(frozen=True, slots=True)
class AlertsConfig:
    """Aggregate configuration for the bounded dispatcher and all 4 alert channels."""

    cooldown_seconds: float = 60.0
    queue_maxsize: int = 64
    http_timeout_seconds: float = 8.0
    telegram: TelegramAlertConfig = field(default_factory=TelegramAlertConfig)
    ntfy: NtfyAlertConfig = field(default_factory=NtfyAlertConfig)
    discord: DiscordAlertConfig = field(default_factory=DiscordAlertConfig)
    smtp_email: SmtpEmailAlertConfig = field(default_factory=SmtpEmailAlertConfig)

    def __post_init__(self) -> None:
        if not (0.0 <= self.cooldown_seconds <= 86400.0):
            raise ConfigurationError("alerts.cooldown_seconds must be between 0 and 86400.")
        if not (4 <= self.queue_maxsize <= 1024):
            raise ConfigurationError("alerts.queue_maxsize must be between 4 and 1024.")
        if not (1.0 <= self.http_timeout_seconds <= 30.0):
            raise ConfigurationError("alerts.http_timeout_seconds must be between 1.0 and 30.0.")


@dataclass(frozen=True, slots=True)
class SentinelConfig:
    """Root immutable configuration object driving the Sentinel RF engine."""

    wifi: WifiDeauthConfig
    jamming: UsbJammingConfig = field(default_factory=UsbJammingConfig)
    alerts: AlertsConfig = field(default_factory=AlertsConfig)
    node_id: str = "sentinel-rpi"
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        cleaned_node = sanitize_log_text(self.node_id, 64)
        if not cleaned_node:
            raise ConfigurationError("node_id must not be empty.")
        object.__setattr__(self, "node_id", cleaned_node)
        upper_level = self.log_level.upper()
        if upper_level not in SUPPORTED_LOG_LEVELS:
            raise ConfigurationError(f"Unsupported log_level: {self.log_level!r}")
        object.__setattr__(self, "log_level", upper_level)


def _optional_secret(raw_value: Any, env_value: str | None) -> SecretStr | None:
    """Resolve a secret by preferring a non-empty environment variable over TOML text."""
    chosen = env_value if (env_value is not None and env_value.strip()) else raw_value
    if chosen is None or (isinstance(chosen, str) and not chosen.strip()):
        return None
    return SecretStr(str(chosen))


def load_config(
    path: str | Path,
    *,
    env: Mapping[str, str] | None = None,
    enforce_permissions: bool = True,
) -> SentinelConfig:
    """Load, validate, and construct `SentinelConfig` from a TOML file and environment variables."""
    cfg_path = Path(path)
    try:
        exists = cfg_path.is_file()
    except PermissionError as exc:
        raise SecurityValidationError(
            f"Permission denied traversing directory {cfg_path.parent} as UID={os.getuid()} GID={os.getgid()}. "
            f"Fix with: sudo chown root:sentinel {cfg_path.parent} {cfg_path} && "
            f"sudo chmod 0750 {cfg_path.parent} && sudo chmod 0640 {cfg_path}"
        ) from exc

    if not exists:
        raise ConfigurationError(f"Configuration file not found: {cfg_path}")

    # Refuse world-readable or group-writable config files in production deployments.
    if enforce_permissions:
        check_secure_file_permissions(cfg_path)

    environ = os.environ if env is None else env

    try:
        with cfg_path.open("rb") as fh:
            raw = tomllib.load(fh)
    except PermissionError as exc:
        raise SecurityValidationError(
            f"Permission denied reading {cfg_path} as UID={os.getuid()} GID={os.getgid()}. "
            f"Fix with: sudo chown root:sentinel {cfg_path} && sudo chmod 0640 {cfg_path}"
        ) from exc
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigurationError(f"Failed to parse TOML configuration {cfg_path}: {exc}") from exc

    wifi_raw = raw.get("wifi")
    if not isinstance(wifi_raw, dict):
        raise ConfigurationError("Missing required [wifi] section in configuration.")

    try:
        allow_ch14 = bool(wifi_raw.get("allow_channel_14", False))
        channel_num = wifi_raw.get("channel")
        if channel_num is None:
            raise ConfigurationError("Missing required wifi.channel (1-13 in 2.4 GHz).")
        channel = Channel24GHz(int(channel_num), allow_channel_14=allow_ch14)

        wifi_cfg = WifiDeauthConfig(
            interface=str(wifi_raw.get("interface", "")),
            channel=channel,
            auto_enable_monitor=bool(wifi_raw.get("auto_enable_monitor", True)),
            restore_interface_on_exit=bool(wifi_raw.get("restore_interface_on_exit", True)),
            window_seconds=float(wifi_raw.get("window_seconds", 10.0)),
            deauth_threshold=int(wifi_raw.get("deauth_threshold", 15)),
            broadcast_threshold=int(wifi_raw.get("broadcast_threshold", 5)),
            protected_bssids=frozenset(wifi_raw.get("protected_bssids", [])),
            max_tracked_sources=int(wifi_raw.get("max_tracked_sources", 256)),
        )

        jam_raw = raw.get("jamming", {})
        if not isinstance(jam_raw, dict):
            raise ConfigurationError("[jamming] section must be a TOML table.")
        jamming_cfg = UsbJammingConfig(
            enabled=bool(jam_raw.get("enabled", True)),
            backend=str(jam_raw.get("backend", "auto")),
            usb_device=jam_raw.get("usb_device"),
            serial_baudrate=int(jam_raw.get("serial_baudrate", 115200)),
            downconverter_lo_mhz=float(jam_raw.get("downconverter_lo_mhz", 0.0)),
            poll_interval_seconds=float(jam_raw.get("poll_interval_seconds", 1.5)),
            noise_floor_threshold_dbm=float(jam_raw.get("noise_floor_threshold_dbm", -55.0)),
            snr_anomaly_margin_db=float(jam_raw.get("snr_anomaly_margin_db", 18.0)),
            wideband_ratio_threshold=float(jam_raw.get("wideband_ratio_threshold", 0.40)),
            channel_busy_threshold=float(jam_raw.get("channel_busy_threshold", 0.88)),
            consecutive_sweeps_required=int(jam_raw.get("consecutive_sweeps_required", 3)),
            ema_alpha=float(jam_raw.get("ema_alpha", 0.08)),
        )

        alerts_raw = raw.get("alerts", {})
        if not isinstance(alerts_raw, dict):
            raise ConfigurationError("[alerts] section must be a TOML table.")

        tg_raw = alerts_raw.get("telegram", {})
        telegram_cfg = TelegramAlertConfig(
            enabled=bool(tg_raw.get("enabled", False)),
            bot_token=_optional_secret(
                tg_raw.get("bot_token"),
                environ.get("SENTINEL_TELEGRAM_BOT_TOKEN"),
            ),
            chat_id=str(environ.get("SENTINEL_TELEGRAM_CHAT_ID") or tg_raw.get("chat_id", "")),
            api_base_url=str(tg_raw.get("api_base_url", "https://api.telegram.org")),
        )

        ntfy_raw = alerts_raw.get("ntfy", {})
        ntfy_cfg = NtfyAlertConfig(
            enabled=bool(ntfy_raw.get("enabled", False)),
            server_url=str(ntfy_raw.get("server_url", "https://ntfy.sh")),
            topic=_optional_secret(
                ntfy_raw.get("topic"),
                environ.get("SENTINEL_NTFY_TOPIC"),
            ),
            access_token=_optional_secret(
                ntfy_raw.get("access_token"),
                environ.get("SENTINEL_NTFY_TOKEN"),
            ),
            priority=str(ntfy_raw.get("priority", "urgent")),
            allow_insecure_local_http=bool(ntfy_raw.get("allow_insecure_local_http", False)),
        )

        disc_raw = alerts_raw.get("discord", {})
        discord_cfg = DiscordAlertConfig(
            enabled=bool(disc_raw.get("enabled", False)),
            webhook_url=_optional_secret(
                disc_raw.get("webhook_url"),
                environ.get("SENTINEL_DISCORD_WEBHOOK_URL"),
            ),
        )

        smtp_raw = alerts_raw.get("smtp_email", {})
        smtp_cfg = SmtpEmailAlertConfig(
            enabled=bool(smtp_raw.get("enabled", False)),
            smtp_host=str(smtp_raw.get("smtp_host", "")),
            smtp_port=int(smtp_raw.get("smtp_port", 587)),
            username=str(smtp_raw.get("username", "")),
            password=_optional_secret(
                smtp_raw.get("password"),
                environ.get("SENTINEL_SMTP_PASSWORD"),
            ),
            sender=str(smtp_raw.get("sender", "")),
            recipient=str(smtp_raw.get("recipient", "")),
            use_implicit_tls=bool(smtp_raw.get("use_implicit_tls", False)),
        )

        alerts_cfg = AlertsConfig(
            cooldown_seconds=float(alerts_raw.get("cooldown_seconds", 60.0)),
            queue_maxsize=int(alerts_raw.get("queue_maxsize", 64)),
            http_timeout_seconds=float(alerts_raw.get("http_timeout_seconds", 8.0)),
            telegram=telegram_cfg,
            ntfy=ntfy_cfg,
            discord=discord_cfg,
            smtp_email=smtp_cfg,
        )

        return SentinelConfig(
            node_id=str(raw.get("node_id", "sentinel-rpi")),
            log_level=str(raw.get("log_level", "INFO")),
            wifi=wifi_cfg,
            jamming=jamming_cfg,
            alerts=alerts_cfg,
        )
    except (ValueError, TypeError) as exc:
        if isinstance(exc, (ConfigurationError, SecurityValidationError)):
            raise
        raise ConfigurationError(f"Invalid configuration parameter type: {exc}") from exc
