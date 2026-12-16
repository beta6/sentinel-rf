# SPDX-License-Identifier: GPL-3.0-or-later
"""XP unit tests for numpy-based 2.4 GHz RF Jamming Detection Engine."""

from __future__ import annotations

import unittest

from sentinel.config import UsbJammingConfig
from sentinel.models import AlertSeverity, AttackType, Channel24GHz, SpectrumSweep
from sentinel.rf.jamming_detector import JammingDetector


def _make_24ghz_bins() -> tuple[float, ...]:
    """85 bins of 1 MHz resolution across 2400..2484 MHz."""
    return tuple(float(2400 + i) for i in range(85))


class TestJammingDetector24GHz(unittest.TestCase):
    """Verify wideband, spot-channel, sweep jamming, persistence, and anti-poisoning."""

    def _make_detector(self, consecutive: int = 3) -> JammingDetector:
        cfg = UsbJammingConfig(
            enabled=True,
            backend="simulated",
            noise_floor_threshold_dbm=-55.0,
            snr_anomaly_margin_db=18.0,
            wideband_ratio_threshold=0.40,
            channel_busy_threshold=0.88,
            consecutive_sweeps_required=consecutive,
            ema_alpha=0.10,
        )
        return JammingDetector(cfg, target_channel=Channel24GHz(6), node_id="rpi-rf-test")

    def test_clean_24ghz_spectrum_establishes_baseline_with_zero_alerts(self) -> None:
        detector = self._make_detector(consecutive=2)
        freqs = _make_24ghz_bins()
        clean_powers = tuple(-88.0 for _ in freqs)

        for step in range(10):
            sweep = SpectrumSweep(
                timestamp=1000.0 + step,
                frequencies_mhz=freqs,
                power_dbm=clean_powers,
                source="hackrf",
            )
            self.assertIsNone(detector.evaluate_sweep(sweep))

    def test_detects_wideband_barrage_jamming_across_24ghz_after_persistence(self) -> None:
        detector = self._make_detector(consecutive=3)
        freqs = _make_24ghz_bins()
        # Establish clean -88 dBm baseline
        clean_sweep = SpectrumSweep(
            timestamp=100.0,
            frequencies_mhz=freqs,
            power_dbm=tuple(-88.0 for _ in freqs),
            source="hackrf",
        )
        detector.evaluate_sweep(clean_sweep)

        # Barrage jammer raises 60% of 2.4 GHz band to -42 dBm
        jammed_powers = tuple(-42.0 if idx < 52 else -88.0 for idx in range(len(freqs)))

        self.assertIsNone(
            detector.evaluate_sweep(
                SpectrumSweep(101.0, freqs, jammed_powers, source="hackrf")
            )
        )
        self.assertIsNone(
            detector.evaluate_sweep(
                SpectrumSweep(102.0, freqs, jammed_powers, source="hackrf")
            )
        )
        alert = detector.evaluate_sweep(
            SpectrumSweep(103.0, freqs, jammed_powers, source="hackrf")
        )
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.attack_type, AttackType.RF_JAMMING_WIDEBAND)
        self.assertEqual(alert.severity, AlertSeverity.CRITICAL)

    def test_detects_narrowband_spot_jamming_on_target_wifi_channel_6(self) -> None:
        detector = self._make_detector(consecutive=3)
        freqs = _make_24ghz_bins()  # Channel 6 center is 2437 MHz (passband 2426..2448 MHz)
        detector.evaluate_sweep(
            SpectrumSweep(200.0, freqs, tuple(-90.0 for _ in freqs), source="ubertooth")
        )

        # Jam ONLY Channel 6 passband (2428..2446 MHz -> 19 bins out of 85 = 22% < 40% wideband)
        spot_powers = tuple(
            -40.0 if 2428.0 <= f <= 2446.0 else -90.0 for f in freqs
        )
        alert = None
        for i in range(3):
            alert = detector.evaluate_sweep(
                SpectrumSweep(201.0 + i, freqs, spot_powers, source="ubertooth")
            )
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.attack_type, AttackType.RF_JAMMING_CHANNEL)
        self.assertEqual(alert.channel.number, 6)

    def test_detects_cca_busy_saturation_with_beacon_dropout_from_usb_survey(self) -> None:
        detector = self._make_detector(consecutive=2)
        freqs = (2412.0, 2437.0, 2462.0)
        detector.evaluate_sweep(
            SpectrumSweep(300.0, freqs, (-90.0, -90.0, -90.0), source="nl80211_survey", channel_busy_ratio=0.12)
        )

        # Constant carrier jammer saturates CCA busy time to 96% and elevates channel noise, beacons drop to 0
        jam_s1 = SpectrumSweep(
            301.0, freqs, (-90.0, -60.0, -90.0), source="nl80211_survey", channel_busy_ratio=0.96
        )
        jam_s2 = SpectrumSweep(
            302.0, freqs, (-90.0, -59.0, -90.0), source="nl80211_survey", channel_busy_ratio=0.97
        )
        self.assertIsNone(detector.evaluate_sweep(jam_s1, beacon_dropout=True))
        alert = detector.evaluate_sweep(jam_s2, beacon_dropout=True)
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.attack_type, AttackType.RF_JAMMING_CHANNEL)

    def test_detects_frequency_hopping_sweep_jammer_across_24ghz(self) -> None:
        detector = self._make_detector(consecutive=3)
        freqs = _make_24ghz_bins()
        detector.evaluate_sweep(
            SpectrumSweep(400.0, freqs, tuple(-88.0 for _ in freqs), source="hackrf")
        )

        # Sweep jammer blasts narrow 4 MHz spike hopping from 2408 -> 2442 -> 2474 MHz
        hop_centers = [2408.0, 2442.0, 2474.0]
        alert = None
        for idx, center in enumerate(hop_centers):
            powers = tuple(-35.0 if abs(f - center) <= 2.0 else -88.0 for f in freqs)
            alert = detector.evaluate_sweep(
                SpectrumSweep(401.0 + idx, freqs, powers, source="hackrf")
            )

        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.attack_type, AttackType.RF_JAMMING_SWEEP)

    def test_baseline_freeze_prevents_slow_jammer_poisoning(self) -> None:
        detector = self._make_detector(consecutive=3)
        freqs = _make_24ghz_bins()
        detector.evaluate_sweep(
            SpectrumSweep(500.0, freqs, tuple(-90.0 for _ in freqs), source="hackrf")
        )
        initial_baseline = detector.baseline_mean_dbm
        self.assertIsNotNone(initial_baseline)

        # Sustain 15 jammed sweeps; baseline MUST remain frozen near -90 dBm!
        jammed = tuple(-40.0 for _ in freqs)
        for i in range(15):
            detector.evaluate_sweep(SpectrumSweep(501.0 + i, freqs, jammed, source="hackrf"))

        self.assertAlmostEqual(detector.baseline_mean_dbm or 0.0, -90.0, places=2)


if __name__ == "__main__":
    unittest.main()
