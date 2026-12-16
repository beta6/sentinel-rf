# SPDX-License-Identifier: GPL-3.0-or-later
"""NumPy-accelerated 2.4 GHz RF Jamming Detection Engine with anti-poisoning baseline.

Detects three distinct Layer-1 2.4 GHz jamming waveforms:
  1. `RF_JAMMING_WIDEBAND` : Barrage jammer elevating >= `wideband_ratio_threshold` of 2.4 GHz bins.
  2. `RF_JAMMING_CHANNEL`  : Constant/reactive spot jammer saturating the monitored Wi-Fi channel
                             passband (+/- 11 MHz) or driving CCA busy time >= `channel_busy_threshold`.
  3. `RF_JAMMING_SWEEP`    : Chirp or frequency-hopping jammer sweeping narrow high-power spikes
                             across >= 15 MHz of the 2.4 GHz ISM band over consecutive sweeps.
"""

from __future__ import annotations

from collections import deque

import numpy as np
import numpy.typing as npt

from sentinel.config import UsbJammingConfig
from sentinel.models import (
    AlertEvent,
    AlertSeverity,
    AttackType,
    Channel24GHz,
    SpectrumSweep,
    validate_24ghz_frequency,
)


class JammingDetector:
    """Stateful statistical detector for 2.4 GHz RF jamming using compact `float32` vectors."""

    def __init__(
        self,
        config: UsbJammingConfig,
        *,
        target_channel: Channel24GHz,
        node_id: str = "sentinel-rpi",
    ) -> None:
        self._config = config
        self._target_channel = target_channel
        self._node_id = node_id

        # Per-bin adaptive Exponential Moving Average (EMA) noise floor baseline in dBm.
        self._baseline_freqs: npt.NDArray[np.float32] | None = None
        self._baseline_dbm: npt.NDArray[np.float32] | None = None

        # Persistence counter suppressing transient microwave oven or Bluetooth bursts.
        self._consecutive_anomalies: int = 0
        self._recent_peak_freqs: deque[float] = deque(maxlen=max(4, config.consecutive_sweeps_required + 2))

    @property
    def baseline_mean_dbm(self) -> float | None:
        """Return the mean adaptive 2.4 GHz noise floor baseline in dBm (`None` before first sweep)."""
        if self._baseline_dbm is None:
            return None
        return float(np.mean(self._baseline_dbm))

    def evaluate_sweep(
        self,
        sweep: SpectrumSweep,
        *,
        beacon_dropout: bool = False,
    ) -> AlertEvent | None:
        """Evaluate a 2.4 GHz `SpectrumSweep` and return an `AlertEvent` on sustained jamming."""
        # Double-check 2.4 GHz invariant defensively at detector entry.
        for f in sweep.frequencies_mhz:
            validate_24ghz_frequency(f)

        freqs = np.asarray(sweep.frequencies_mhz, dtype=np.float32)
        powers = np.asarray(sweep.power_dbm, dtype=np.float32)

        # Initialize the EMA baseline on the first sweep.
        if self._baseline_dbm is None or self._baseline_freqs is None:
            self._baseline_freqs = freqs.copy()
            # Clamp initial fallback baseline below anomaly threshold in case sensor boots mid-attack.
            self._baseline_dbm = np.minimum(
                powers,
                np.float32(self._config.noise_floor_threshold_dbm - self._config.snr_anomaly_margin_db),
            )
            if float(np.max(powers)) < self._config.noise_floor_threshold_dbm:
                self._baseline_dbm = powers.copy()
                return None

        # Re-interpolate baseline smoothly if the USB dongle reported a slightly shifted bin grid.
        if self._baseline_freqs.shape != freqs.shape or not np.allclose(self._baseline_freqs, freqs):
            interpolated = np.interp(freqs, self._baseline_freqs, self._baseline_dbm).astype(np.float32)
            self._baseline_freqs = freqs.copy()
            self._baseline_dbm = interpolated

        baseline = self._baseline_dbm
        elevation_db = powers - baseline

        # A frequency bin is considered jammed only when it breaches BOTH the absolute power floor
        # AND rises above its historical EMA baseline by `snr_anomaly_margin_db`.
        jammed_mask = (powers >= self._config.noise_floor_threshold_dbm) & (
            elevation_db >= self._config.snr_anomaly_margin_db
        )
        wideband_jammed_ratio = float(np.mean(jammed_mask))

        # Slice bins belonging to the monitored 2.4 GHz Wi-Fi channel passband (center +/- 11 MHz).
        low_mhz, high_mhz = self._target_channel.passband_mhz
        channel_mask = (freqs >= low_mhz) & (freqs <= high_mhz)
        if not np.any(channel_mask):
            nearest_idx = int(np.argmin(np.abs(freqs - self._target_channel.center_freq_mhz)))
            channel_mask = np.zeros_like(freqs, dtype=bool)
            channel_mask[nearest_idx] = True

        ch_powers = powers[channel_mask]
        ch_elevation = elevation_db[channel_mask]
        ch_p75_dbm = float(np.percentile(ch_powers, 75))
        ch_p75_elev_db = float(np.percentile(ch_elevation, 75))

        # Locate maximum power bin across the entire 2.4 GHz band to track swept/hopping jammers.
        peak_idx = int(np.argmax(powers))
        peak_freq_mhz = float(freqs[peak_idx])
        peak_power_dbm = float(powers[peak_idx])
        peak_elev_db = float(elevation_db[peak_idx])

        has_strong_peak = (
            peak_power_dbm >= self._config.noise_floor_threshold_dbm + 6.0
            and peak_elev_db >= self._config.snr_anomaly_margin_db
        )

        # Classify single-sweep anomaly signature.
        detected_type: AttackType | None = None

        if wideband_jammed_ratio >= self._config.wideband_ratio_threshold:
            detected_type = AttackType.RF_JAMMING_WIDEBAND
        elif (
            ch_p75_dbm >= self._config.noise_floor_threshold_dbm
            and ch_p75_elev_db >= self._config.snr_anomaly_margin_db
        ):
            detected_type = AttackType.RF_JAMMING_CHANNEL
        elif (
            sweep.channel_busy_ratio is not None
            and sweep.channel_busy_ratio >= self._config.channel_busy_threshold
            and (beacon_dropout or ch_p75_dbm >= self._config.noise_floor_threshold_dbm - 8.0)
        ):
            detected_type = AttackType.RF_JAMMING_CHANNEL
        elif has_strong_peak:
            detected_type = AttackType.RF_JAMMING_SWEEP

        if detected_type is None:
            # Clean spectrum: reset anomaly streak and update EMA baseline normally.
            self._consecutive_anomalies = 0
            self._recent_peak_freqs.clear()
            alpha = np.float32(self._config.ema_alpha)
            self._baseline_dbm = (np.float32(1.0) - alpha) * baseline + alpha * powers
            return None

        # Anomalous spectrum: FREEZE the EMA baseline so a slow-ramping jammer cannot poison it.
        self._consecutive_anomalies += 1
        if has_strong_peak:
            self._recent_peak_freqs.append(peak_freq_mhz)

        # Distinguish a true frequency-sweeping jammer (peaks moving >= 15 MHz across 2.4 GHz)
        # from a stationary narrowband carrier sitting on an adjacent unused channel.
        if detected_type == AttackType.RF_JAMMING_SWEEP and len(self._recent_peak_freqs) >= 2:
            freq_span = max(self._recent_peak_freqs) - min(self._recent_peak_freqs)
            if freq_span < 15.0:
                if low_mhz <= peak_freq_mhz <= high_mhz:
                    detected_type = AttackType.RF_JAMMING_CHANNEL
                elif self._consecutive_anomalies >= self._config.consecutive_sweeps_required:
                    return None

        # Require N consecutive anomalous sweeps before alerting to eliminate transient false positives.
        if self._consecutive_anomalies < self._config.consecutive_sweeps_required:
            return None

        details: dict[str, str | int | float | bool] = {
            "usb_source": sweep.source,
            "band": "2.4GHz",
            "consecutive_sweeps": self._consecutive_anomalies,
            "peak_freq_mhz": round(peak_freq_mhz, 2),
            "peak_power_dbm": round(peak_power_dbm, 1),
            "channel_p75_dbm": round(ch_p75_dbm, 1),
            "elevation_over_baseline_db": round(max(ch_p75_elev_db, peak_elev_db), 1),
            "wideband_jammed_ratio": round(wideband_jammed_ratio, 3),
        }
        if sweep.channel_busy_ratio is not None:
            details["cca_busy_ratio"] = round(sweep.channel_busy_ratio, 3)
        if beacon_dropout:
            details["beacon_dropout_correlated"] = True

        summary_map = {
            AttackType.RF_JAMMING_WIDEBAND: (
                f"Wideband 2.4 GHz RF jamming detected via USB ({sweep.source}): "
                f"{wideband_jammed_ratio * 100:.0f}% of spectrum saturated (peak {peak_power_dbm:.1f} dBm)"
            ),
            AttackType.RF_JAMMING_CHANNEL: (
                f"Channel {self._target_channel.number} ({self._target_channel.center_freq_mhz:.0f} MHz) "
                f"2.4 GHz RF jamming detected via USB ({sweep.source}, {ch_p75_dbm:.1f} dBm)"
            ),
            AttackType.RF_JAMMING_SWEEP: (
                f"Sweep/frequency-hopping 2.4 GHz RF jamming detected via USB ({sweep.source}, "
                f"peak {peak_power_dbm:.1f} dBm @ {peak_freq_mhz:.1f} MHz)"
            ),
        }

        return AlertEvent(
            attack_type=detected_type,
            severity=AlertSeverity.CRITICAL,
            channel=self._target_channel,
            summary=summary_map[detected_type],
            details=details,
            node_id=self._node_id,
            timestamp=sweep.timestamp,
        )
