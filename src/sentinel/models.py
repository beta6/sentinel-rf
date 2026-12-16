# SPDX-License-Identifier: GPL-3.0-or-later
"""Immutable domain value objects and strict 2.4 GHz RF invariants.

Every packet observation, spectrum sweep, and alert event passes through the frozen
dataclasses in this module, guaranteeing at the type/domain boundary that non-2.4 GHz
frequencies (e.g., 5 GHz or sub-GHz bands) can never enter the detection pipeline.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Final

from sentinel.exceptions import BandViolationError
from sentinel.security import sanitize_log_text, validate_mac_address

# Strict 2.4 GHz ISM / IEEE 802.11b/g/n/ax frequency boundaries in MHz.
# 2400.0 - 2483.5 MHz covers Channels 1..13; 2484.0 MHz covers Channel 14 center.
BAND_24GHZ_MIN_MHZ: Final[float] = 2400.0
BAND_24GHZ_MAX_MHZ: Final[float] = 2484.0

# Half-width of a standard 22 MHz 2.4 GHz DSSS/OFDM Wi-Fi channel mask (+/- 11 MHz).
WIFI_CHANNEL_WIDTH_HALF_MHZ: Final[float] = 11.0
BROADCAST_MAC: Final[str] = "ff:ff:ff:ff:ff:ff"

# Physical sanity bounds for RF power readings (in dBm) to reject corrupt sensor frames.
MIN_PLAUSIBLE_DBM: Final[float] = -140.0
MAX_PLAUSIBLE_DBM: Final[float] = 30.0

# Python 3.13 type alias for structured key-value telemetry attached to alerts.
type ScalarDetail = str | int | float | bool


def validate_24ghz_frequency(freq_mhz: float) -> float:
    """Ensure a frequency (in MHz) is finite and lies strictly inside [2400.0, 2484.0] MHz."""
    value = float(freq_mhz)
    if not math.isfinite(value) or value < BAND_24GHZ_MIN_MHZ or value > BAND_24GHZ_MAX_MHZ:
        raise BandViolationError(
            f"Frequency {freq_mhz} MHz violates strict 2.4 GHz band policy "
            f"[{BAND_24GHZ_MIN_MHZ}, {BAND_24GHZ_MAX_MHZ}] MHz."
        )
    return value


def frequency_to_24ghz_channel(freq_mhz: float) -> int:
    """Convert an IEEE 802.11 2.4 GHz center frequency (MHz) to its channel number (1-14)."""
    validated = validate_24ghz_frequency(freq_mhz)
    rounded = round(validated)
    if rounded == 2484:
        return 14
    # Channels 1..13 follow the formula: f_center = 2407 + 5 * channel
    if 2412 <= rounded <= 2472 and (rounded - 2407) % 5 == 0:
        return (rounded - 2407) // 5
    raise BandViolationError(f"Frequency {freq_mhz} MHz is not a standard 2.4 GHz Wi-Fi center frequency.")


@dataclass(frozen=True, slots=True)
class Channel24GHz:
    """Validated IEEE 802.11 2.4 GHz channel value object (Channels 1-13, optional 14)."""

    number: int
    allow_channel_14: bool = False

    def __post_init__(self) -> None:
        # Reject booleans explicitly because `bool` is a subclass of `int` in Python.
        if isinstance(self.number, bool) or not isinstance(self.number, int):
            raise BandViolationError("Wi-Fi channel must be an integer.")
        max_ch = 14 if self.allow_channel_14 else 13
        if self.number < 1 or self.number > max_ch:
            raise BandViolationError(
                f"Channel {self.number} is outside allowed 2.4 GHz channels (1..{max_ch}). "
                "5 GHz and 6 GHz channels are strictly prohibited."
            )

    @property
    def center_freq_mhz(self) -> float:
        """Return the exact IEEE 802.11 center frequency in MHz for this 2.4 GHz channel."""
        if self.number == 14:
            return 2484.0
        return float(2407 + 5 * self.number)

    @property
    def passband_mhz(self) -> tuple[float, float]:
        """Return the 22 MHz channel passband (low_mhz, high_mhz) clipped to [2400.0, 2484.0]."""
        center = self.center_freq_mhz
        low = max(BAND_24GHZ_MIN_MHZ, center - WIFI_CHANNEL_WIDTH_HALF_MHZ)
        high = min(BAND_24GHZ_MAX_MHZ, center + WIFI_CHANNEL_WIDTH_HALF_MHZ)
        return (low, high)


class FrameSubtype(StrEnum):
    """IEEE 802.11 Management frame subtypes monitored for Layer-2 disconnection attacks."""

    DEAUTH = "deauth"
    DISASSOC = "disassoc"


@dataclass(frozen=True, slots=True)
class DeauthFrameInfo:
    """Validated 802.11 Deauthentication or Disassociation frame observation."""

    timestamp: float
    subtype: FrameSubtype
    source_mac: str
    dest_mac: str
    bssid: str
    reason_code: int = 0
    rssi_dbm: int | None = None
    freq_mhz: float | None = None
    seq_num: int | None = None

    def __post_init__(self) -> None:
        if not math.isfinite(self.timestamp) or self.timestamp < 0:
            raise ValueError("Frame timestamp must be a non-negative finite float.")
        # Normalize and validate all 3 MAC addresses from the 802.11 header.
        object.__setattr__(self, "source_mac", validate_mac_address(self.source_mac))
        object.__setattr__(self, "dest_mac", validate_mac_address(self.dest_mac))
        object.__setattr__(self, "bssid", validate_mac_address(self.bssid))
        # If RadioTap provided a channel frequency, enforce that it belongs to 2.4 GHz.
        if self.freq_mhz is not None:
            object.__setattr__(self, "freq_mhz", validate_24ghz_frequency(self.freq_mhz))

    @property
    def is_broadcast(self) -> bool:
        """Return True if the frame targets the broadcast MAC `ff:ff:ff:ff:ff:ff`."""
        return self.dest_mac == BROADCAST_MAC


@dataclass(frozen=True, slots=True)
class SpectrumSweep:
    """Immutable 2.4 GHz RF power spectrum snapshot captured from the USB dongle."""

    timestamp: float
    frequencies_mhz: tuple[float, ...]
    power_dbm: tuple[float, ...]
    source: str
    channel_busy_ratio: float | None = None

    def __post_init__(self) -> None:
        if not math.isfinite(self.timestamp) or self.timestamp < 0:
            raise ValueError("Sweep timestamp must be a non-negative finite float.")
        if not self.frequencies_mhz:
            raise ValueError("SpectrumSweep must contain at least one frequency bin.")
        if len(self.frequencies_mhz) != len(self.power_dbm):
            raise ValueError("frequencies_mhz and power_dbm must have identical length.")

        # Validate every single frequency bin against the [2400.0, 2484.0] MHz boundary.
        validated_freqs = tuple(validate_24ghz_frequency(f) for f in self.frequencies_mhz)

        # Validate every power measurement for finiteness and physical plausibility.
        validated_powers: list[float] = []
        for p in self.power_dbm:
            val = float(p)
            if not math.isfinite(val) or val < MIN_PLAUSIBLE_DBM or val > MAX_PLAUSIBLE_DBM:
                raise ValueError(f"Implausible RF power reading {p} dBm outside [-140, +30] dBm.")
            validated_powers.append(val)

        # Optional Clear Channel Assessment (CCA) busy time fraction [0.0, 1.0].
        if self.channel_busy_ratio is not None:
            ratio = float(self.channel_busy_ratio)
            if not math.isfinite(ratio) or ratio < 0.0 or ratio > 1.0:
                raise ValueError("channel_busy_ratio must be between 0.0 and 1.0.")
            object.__setattr__(self, "channel_busy_ratio", ratio)

        object.__setattr__(self, "frequencies_mhz", validated_freqs)
        object.__setattr__(self, "power_dbm", tuple(validated_powers))
        object.__setattr__(self, "source", sanitize_log_text(self.source, 32))


class AlertSeverity(StrEnum):
    """Alert severity tiers mapped to native urgency levels on Telegram and Android."""

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class AttackType(StrEnum):
    """Wireless Layer-1 (RF Jamming) and Layer-2 (802.11 Management) attack categories."""

    DEAUTH_FLOOD = "DEAUTH_FLOOD"
    DEAUTH_TARGETED = "DEAUTH_TARGETED"
    DISASSOC_FLOOD = "DISASSOC_FLOOD"
    RF_JAMMING_WIDEBAND = "RF_JAMMING_WIDEBAND"
    RF_JAMMING_CHANNEL = "RF_JAMMING_CHANNEL"
    RF_JAMMING_SWEEP = "RF_JAMMING_SWEEP"


@dataclass(frozen=True, slots=True)
class AlertEvent:
    """Sanitized, immutable alert payload ready for multi-channel notification dispatch."""

    attack_type: AttackType
    severity: AlertSeverity
    channel: Channel24GHz
    summary: str
    details: dict[str, ScalarDetail] = field(default_factory=dict)
    node_id: str = "sentinel-rpi"
    timestamp: float = field(default_factory=lambda: datetime.now(UTC).timestamp())

    def __post_init__(self) -> None:
        # Sanitize all free-form strings so attacker-crafted frame fields cannot inject control chars.
        object.__setattr__(self, "summary", sanitize_log_text(self.summary, 240))
        object.__setattr__(self, "node_id", sanitize_log_text(self.node_id, 64))
        safe_details: dict[str, ScalarDetail] = {}
        for key, val in self.details.items():
            safe_key = sanitize_log_text(str(key), 48)
            if isinstance(val, str):
                safe_details[safe_key] = sanitize_log_text(val, 120)
            elif isinstance(val, (int, float, bool)):
                safe_details[safe_key] = val
            else:
                safe_details[safe_key] = sanitize_log_text(str(val), 120)
        object.__setattr__(self, "details", safe_details)

    @property
    def iso_timestamp(self) -> str:
        """Return the event timestamp formatted as a UTC ISO-8601 string."""
        return datetime.fromtimestamp(self.timestamp, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def dedup_key(self) -> str:
        """Return a stable composite key used by the cooldown rate-limiter to suppress duplicates."""
        target = self.details.get("bssid", "band-2.4ghz")
        return f"{self.attack_type.value}:{self.channel.number}:{target}"

    def format_title(self) -> str:
        """Build a concise single-line title suited for Android push notification banners."""
        return (
            f"[{self.severity.value}] Sentinel 2.4GHz ({self.node_id}): "
            f"{self.attack_type.value}"
        )

    def format_message(self) -> str:
        """Build a structured human-readable alert body for Telegram, ntfy, Discord, and Email."""
        lines = [
            f"Alert: {self.attack_type.value} ({self.severity.value})",
            f"Sensor Node: {self.node_id}",
            f"Band / Channel: 2.4 GHz - Channel {self.channel.number} ({self.channel.center_freq_mhz:.0f} MHz)",
            f"Time (UTC): {self.iso_timestamp}",
            f"Summary: {self.summary}",
        ]
        if self.details:
            lines.append("Forensic Details:")
            for key, value in self.details.items():
                lines.append(f"  - {key}: {value}")
        return "\n".join(lines)
