# SPDX-License-Identifier: GPL-3.0-or-later
"""XP unit tests for Scapy 2.4 GHz Deauthentication & Disassociation detector."""

from __future__ import annotations

import struct
import unittest

from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas, RadioTap

from sentinel.config import WifiDeauthConfig
from sentinel.models import AlertSeverity, AttackType, Channel24GHz
from sentinel.wifi.deauth_detector import DeauthDetector, extract_deauth_frame


def _build_radiotap_deauth(
    *,
    src: str = "aa:bb:cc:11:22:33",
    dst: str = "ff:ff:ff:ff:ff:ff",
    bssid: str = "aa:bb:cc:11:22:33",
    reason: int = 7,
    freq_mhz: int = 2437,
    rssi_dbm: int = -45,
    disassoc: bool = False,
) -> RadioTap:
    """Build a realistic Scapy RadioTap + 802.11 Deauth/Disassoc packet."""
    rt = RadioTap(
        present="Channel+dBm_AntSignal",
        ChannelFrequency=freq_mhz,
        ChannelFlags=0x0080,  # 2.4 GHz spectrum flag
        dBm_AntSignal=rssi_dbm,
    )
    subtype = 10 if disassoc else 12
    dot11 = Dot11(type=0, subtype=subtype, addr1=dst, addr2=src, addr3=bssid, SC=160)
    payload = Dot11Disas(reason=reason) if disassoc else Dot11Deauth(reason=reason)
    return rt / dot11 / payload


class TestScapyDeauthDetector(unittest.TestCase):
    """Verify packet parsing, 2.4 GHz filtering, sliding windows, and memory bounds."""

    def _make_detector(
        self,
        *,
        deauth_threshold: int = 10,
        broadcast_threshold: int = 4,
        window_seconds: float = 10.0,
        protected_bssids: frozenset[str] = frozenset(),
        max_tracked_sources: int = 32,
    ) -> DeauthDetector:
        cfg = WifiDeauthConfig(
            interface="wlan1mon",
            channel=Channel24GHz(6),
            window_seconds=window_seconds,
            deauth_threshold=deauth_threshold,
            broadcast_threshold=broadcast_threshold,
            protected_bssids=protected_bssids,
            max_tracked_sources=max_tracked_sources,
        )
        return DeauthDetector(cfg, node_id="rpi-test")

    def test_extracts_valid_24ghz_scapy_deauth_packet(self) -> None:
        pkt = _build_radiotap_deauth(freq_mhz=2437, rssi_dbm=-42, reason=7)
        info = extract_deauth_frame(pkt, timestamp=1000.0)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertTrue(info.is_broadcast)
        self.assertEqual(info.freq_mhz, 2437.0)
        self.assertEqual(info.rssi_dbm, -42)
        self.assertEqual(info.reason_code, 7)
        self.assertEqual(info.seq_num, 10)

    def test_ignores_5ghz_scapy_deauth_packet_strictly(self) -> None:
        pkt_5ghz = _build_radiotap_deauth(freq_mhz=5180)
        detector = self._make_detector(broadcast_threshold=1)
        alert = detector.inspect_scapy_packet(pkt_5ghz, now=1000.0)
        self.assertIsNone(alert)
        self.assertEqual(detector.ignored_out_of_band_count, 1)

    def test_detects_broadcast_deauth_flood_within_sliding_window(self) -> None:
        detector = self._make_detector(broadcast_threshold=4, window_seconds=10.0)
        pkt = _build_radiotap_deauth(dst="ff:ff:ff:ff:ff:ff")

        for i in range(3):
            self.assertIsNone(detector.inspect_scapy_packet(pkt, now=100.0 + i))

        alert = detector.inspect_scapy_packet(pkt, now=103.5)
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.attack_type, AttackType.DEAUTH_FLOOD)
        self.assertEqual(alert.severity, AlertSeverity.CRITICAL)
        self.assertEqual(alert.channel.number, 6)
        self.assertEqual(alert.details["frame_count"], 4)

    def test_sliding_window_expires_old_frames_preventing_false_positives(self) -> None:
        detector = self._make_detector(broadcast_threshold=4, window_seconds=5.0)
        pkt = _build_radiotap_deauth(dst="ff:ff:ff:ff:ff:ff")

        # 3 frames at t=0..2, then 1 frame at t=10 -> only 1 active frame in 5s window!
        for t in (0.0, 1.0, 2.0):
            self.assertIsNone(detector.inspect_scapy_packet(pkt, now=t))
        self.assertIsNone(detector.inspect_scapy_packet(pkt, now=10.0))

    def test_detects_targeted_unicast_deauth_attack(self) -> None:
        detector = self._make_detector(deauth_threshold=5, broadcast_threshold=3)
        pkt = _build_radiotap_deauth(
            src="aa:bb:cc:11:22:33",
            dst="11:22:33:44:55:66",
            bssid="aa:bb:cc:11:22:33",
        )
        alert = None
        for i in range(5):
            alert = detector.inspect_scapy_packet(pkt, now=200.0 + i * 0.2)
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.attack_type, AttackType.DEAUTH_TARGETED)
        self.assertEqual(alert.details["target_mac"], "11:22:33:44:55:66")

    def test_detects_disassociation_flood(self) -> None:
        detector = self._make_detector(broadcast_threshold=3)
        pkt = _build_radiotap_deauth(disassoc=True, dst="ff:ff:ff:ff:ff:ff")
        alert = None
        for i in range(3):
            alert = detector.inspect_scapy_packet(pkt, now=300.0 + i * 0.1)
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.attack_type, AttackType.DISASSOC_FLOOD)

    def test_protected_bssids_filter_ignores_unrelated_networks(self) -> None:
        detector = self._make_detector(
            broadcast_threshold=2,
            protected_bssids=frozenset({"00:11:22:33:44:55"}),
        )
        foreign_pkt = _build_radiotap_deauth(
            src="de:ad:be:ef:00:01",
            bssid="de:ad:be:ef:00:01",
        )
        for i in range(5):
            self.assertIsNone(detector.inspect_scapy_packet(foreign_pkt, now=50.0 + i))

        own_pkt = _build_radiotap_deauth(
            src="00:11:22:33:44:55",
            bssid="00:11:22:33:44:55",
        )
        self.assertIsNone(detector.inspect_scapy_packet(own_pkt, now=60.0))
        alert = detector.inspect_scapy_packet(own_pkt, now=60.5)
        self.assertIsNotNone(alert)

    def test_random_mac_flood_respects_bounded_memory_cap_and_triggers_channel_flood(self) -> None:
        detector = self._make_detector(
            broadcast_threshold=4,
            max_tracked_sources=16,
        )
        alerts = []
        for idx in range(25):
            mac = f"02:00:00:00:00:{idx:02x}"
            pkt = _build_radiotap_deauth(src=mac, bssid=mac, dst="ff:ff:ff:ff:ff:ff")
            res = detector.inspect_scapy_packet(pkt, now=500.0 + idx * 0.05)
            if res is not None:
                alerts.append(res)
        # Memory table never exceeds max_tracked_sources (16)
        self.assertLessEqual(detector.tracked_bucket_count, 16)
        # MDK4 random-BSSID broadcast flood is still caught by global channel bucket!
        self.assertGreaterEqual(len(alerts), 1)

    def test_tracks_beacon_heartbeat_and_handles_corrupt_packets_defensively(self) -> None:
        detector = self._make_detector()
        beacon = (
            RadioTap(present="Channel", ChannelFrequency=2437)
            / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="aa:bb:cc:00:00:01", addr3="aa:bb:cc:00:00:01")
            / Dot11Beacon()
        )
        self.assertIsNone(detector.inspect_scapy_packet(beacon, now=100.0))
        self.assertIsNone(detector.inspect_scapy_packet(beacon, now=100.5))
        self.assertGreater(detector.recent_beacon_rate(now=101.0), 0.0)

        # Malformed/arbitrary object must never crash packet handler
        self.assertIsNone(detector.inspect_scapy_packet(struct.pack("!I", 0xDEADBEEF), now=102.0))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
