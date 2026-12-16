# SPDX-License-Identifier: GPL-3.0-or-later
"""Scapy-based 2.4 GHz IEEE 802.11 Deauthentication & Disassociation IDS.

Designed for low-memory Raspberry Pi boards:
  - Uses kernel-level BPF filtering and `store=False` so Scapy never buffers packets in RAM.
  - Uses a fixed-capacity LRU `OrderedDict` of bounded `deque` sliding windows so randomized
    source MAC floods (e.g., MDK3/MDK4) run in strictly bounded O(1) memory.
  - Rejects any frame whose RadioTap header reports a non-2.4 GHz frequency.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from typing import Any, Final

from scapy.config import conf
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas, RadioTap
from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer

from sentinel.config import WifiDeauthConfig
from sentinel.exceptions import BandViolationError, HardwareError, SecurityValidationError
from sentinel.models import (
    BAND_24GHZ_MAX_MHZ,
    BAND_24GHZ_MIN_MHZ,
    AlertEvent,
    AlertSeverity,
    AttackType,
    DeauthFrameInfo,
    FrameSubtype,
)

logger = logging.getLogger(__name__)

# Kernel BPF filter dropping data/control traffic in kernel space before reaching Python.
BPF_MGT_FILTER: Final[str] = (
    "type mgt subtype deauth or type mgt subtype disassoc or type mgt subtype beacon"
)


def extract_deauth_frame(packet: Packet, *, timestamp: float | None = None) -> DeauthFrameInfo | None:
    """Defensively extract a `DeauthFrameInfo` from a Scapy 802.11 management frame."""
    if not isinstance(packet, Packet) or not packet.haslayer(Dot11):
        return None

    dot11 = packet.getlayer(Dot11)
    # IEEE 802.11 Management frames always carry type == 0.
    if dot11 is None or getattr(dot11, "type", None) != 0:
        return None

    # Subtype 12 = Deauthentication, Subtype 10 = Disassociation.
    subtype_num = getattr(dot11, "subtype", None)
    if subtype_num == 12 and packet.haslayer(Dot11Deauth):
        subtype = FrameSubtype.DEAUTH
        sub_layer = packet.getlayer(Dot11Deauth)
    elif subtype_num == 10 and packet.haslayer(Dot11Disas):
        subtype = FrameSubtype.DISASSOC
        sub_layer = packet.getlayer(Dot11Disas)
    else:
        return None

    # addr1 = Receiver/Destination, addr2 = Transmitter/Source, addr3 = BSSID.
    addr1 = getattr(dot11, "addr1", None)
    addr2 = getattr(dot11, "addr2", None)
    addr3 = getattr(dot11, "addr3", None) or addr2
    if not addr1 or not addr2 or not addr3:
        return None

    # Extract optional RadioTap physical layer telemetry (channel frequency MHz and RSSI dBm).
    freq_mhz: float | None = None
    rssi_dbm: int | None = None
    if packet.haslayer(RadioTap):
        rt = packet.getlayer(RadioTap)
        raw_freq = getattr(rt, "ChannelFrequency", None)
        if isinstance(raw_freq, (int, float)) and raw_freq > 0:
            freq_mhz = float(raw_freq)
        raw_rssi = getattr(rt, "dBm_AntSignal", None)
        if isinstance(raw_rssi, (int, float)):
            rssi_dbm = int(raw_rssi)

    # Upper 12 bits of the 16-bit Sequence Control (SC) field hold the 802.11 sequence number.
    sc_val = getattr(dot11, "SC", None)
    seq_num = (int(sc_val) >> 4) if isinstance(sc_val, int) else None
    reason_code = int(getattr(sub_layer, "reason", 0) or 0)
    pkt_ts = timestamp if timestamp is not None else float(getattr(packet, "time", time.time()))

    return DeauthFrameInfo(
        timestamp=pkt_ts,
        subtype=subtype,
        source_mac=str(addr2),
        dest_mac=str(addr1),
        bssid=str(addr3),
        reason_code=reason_code,
        rssi_dbm=rssi_dbm,
        freq_mhz=freq_mhz,
        seq_num=seq_num,
    )


class DeauthDetector:
    """Bounded-memory sliding-window detector for 2.4 GHz Deauth & Disassoc attacks."""

    def __init__(self, config: WifiDeauthConfig, *, node_id: str = "sentinel-rpi") -> None:
        self._config = config
        self._node_id = node_id
        self._lock = threading.Lock()

        # Bounded LRU dictionary mapping per-BSSID/client bucket keys to timestamped frame deques.
        self._buckets: OrderedDict[str, deque[DeauthFrameInfo]] = OrderedDict()

        # Channel-wide broadcast timestamp ring buffer catching randomized-BSSID floods (MDK4).
        self._global_broadcast_timestamps: deque[float] = deque(maxlen=512)

        # Lightweight 2.4 GHz beacon arrival ring buffer used to detect sudden RF jamming silence.
        self._beacon_timestamps: deque[float] = deque(maxlen=256)
        self._ignored_out_of_band_count: int = 0

    @property
    def ignored_out_of_band_count(self) -> int:
        """Return total packets discarded because RadioTap reported a non-2.4 GHz frequency."""
        with self._lock:
            return self._ignored_out_of_band_count

    @property
    def tracked_bucket_count(self) -> int:
        """Return active BSSID/client sliding windows currently held in RAM."""
        with self._lock:
            return len(self._buckets)

    def recent_beacon_rate(self, *, now: float | None = None, lookback_seconds: float = 5.0) -> float:
        """Calculate observed 2.4 GHz beacons/sec over `lookback_seconds` for jamming correlation."""
        current = time.time() if now is None else now
        cutoff = current - lookback_seconds
        with self._lock:
            while self._beacon_timestamps and self._beacon_timestamps[0] < cutoff:
                self._beacon_timestamps.popleft()
            return len(self._beacon_timestamps) / max(lookback_seconds, 0.1)

    def inspect_scapy_packet(self, packet: Packet, *, now: float | None = None) -> AlertEvent | None:
        """Defensively inspect any live Scapy frame; never raises on corrupt over-the-air traffic."""
        try:
            if not isinstance(packet, Packet) or not packet.haslayer(Dot11):
                return None

            current = time.time() if now is None else now

            # Strictly drop frames captured outside [2400.0, 2484.0] MHz (e.g., dual-band card drift).
            if packet.haslayer(RadioTap):
                rt = packet.getlayer(RadioTap)
                raw_freq = getattr(rt, "ChannelFrequency", None)
                if isinstance(raw_freq, (int, float)) and raw_freq > 0:
                    if raw_freq < BAND_24GHZ_MIN_MHZ or raw_freq > BAND_24GHZ_MAX_MHZ:
                        with self._lock:
                            self._ignored_out_of_band_count += 1
                        return None

            # Record 802.11 Beacon timestamps (type 0, subtype 8) for cross-layer jamming correlation.
            dot11 = packet.getlayer(Dot11)
            if getattr(dot11, "type", None) == 0 and getattr(dot11, "subtype", None) == 8:
                if packet.haslayer(Dot11Beacon):
                    with self._lock:
                        self._beacon_timestamps.append(current)
                return None

            frame = extract_deauth_frame(packet, timestamp=current)
            if frame is None:
                return None
            return self.process_frame(frame)
        except BandViolationError:
            with self._lock:
                self._ignored_out_of_band_count += 1
            return None
        except (SecurityValidationError, ValueError, AttributeError, TypeError):
            # Malformed air frames are expected in hostile RF environments; ignore safely.
            return None

    def process_frame(self, frame: DeauthFrameInfo) -> AlertEvent | None:
        """Update sliding windows with `frame` and emit an `AlertEvent` if thresholds are exceeded."""
        protected = self._config.protected_bssids
        if protected and not (
            frame.bssid in protected
            or frame.source_mac in protected
            or frame.dest_mac in protected
        ):
            return None

        cutoff = frame.timestamp - self._config.window_seconds
        bucket_key = (
            f"{frame.subtype.value}:bcast:{frame.bssid}"
            if frame.is_broadcast
            else f"{frame.subtype.value}:ucast:{frame.bssid}:{frame.dest_mac}"
        )
        max_frames_per_bucket = max(self._config.deauth_threshold, self._config.broadcast_threshold) * 4

        with self._lock:
            # Refresh LRU order or evict least-recently-seen bucket when at capacity.
            if bucket_key in self._buckets:
                self._buckets.move_to_end(bucket_key)
                window = self._buckets[bucket_key]
            else:
                if len(self._buckets) >= self._config.max_tracked_sources:
                    self._buckets.popitem(last=False)
                window = deque(maxlen=max_frames_per_bucket)
                self._buckets[bucket_key] = window

            # Expire frames older than the configured sliding window.
            while window and window[0].timestamp < cutoff:
                window.popleft()
            window.append(frame)
            count = len(window)

            # Maintain global broadcast flood counter across all BSSIDs on this 2.4 GHz channel.
            global_bcast_count = 0
            if frame.is_broadcast:
                while (
                    self._global_broadcast_timestamps
                    and self._global_broadcast_timestamps[0] < cutoff
                ):
                    self._global_broadcast_timestamps.popleft()
                self._global_broadcast_timestamps.append(frame.timestamp)
                global_bcast_count = len(self._global_broadcast_timestamps)

            rssi_samples = [f.rssi_dbm for f in window if f.rssi_dbm is not None]

        avg_rssi = round(sum(rssi_samples) / len(rssi_samples), 1) if rssi_samples else None

        # Evaluate broadcast flood threshold (lower threshold since APs rarely send broadcast deauths).
        if frame.is_broadcast:
            channel_storm_threshold = self._config.broadcast_threshold * 2
            if count >= self._config.broadcast_threshold or global_bcast_count >= channel_storm_threshold:
                attack_type = (
                    AttackType.DISASSOC_FLOOD
                    if frame.subtype == FrameSubtype.DISASSOC
                    else AttackType.DEAUTH_FLOOD
                )
                effective_count = max(count, global_bcast_count)
                return self._build_alert(
                    attack_type=attack_type,
                    severity=AlertSeverity.CRITICAL,
                    frame=frame,
                    frame_count=effective_count,
                    avg_rssi=avg_rssi,
                    summary=(
                        f"Broadcast {frame.subtype.value.upper()} flood detected on 2.4 GHz "
                        f"channel {self._config.channel.number} ({effective_count} frames in "
                        f"{self._config.window_seconds:.0f}s)"
                    ),
                )
        # Evaluate targeted unicast Deauth/Disassoc threshold against a specific client station.
        elif count >= self._config.deauth_threshold:
            attack_type = (
                AttackType.DISASSOC_FLOOD
                if frame.subtype == FrameSubtype.DISASSOC
                else AttackType.DEAUTH_TARGETED
            )
            severity = (
                AlertSeverity.CRITICAL
                if count >= self._config.deauth_threshold * 2
                else AlertSeverity.WARNING
            )
            return self._build_alert(
                attack_type=attack_type,
                severity=severity,
                frame=frame,
                frame_count=count,
                avg_rssi=avg_rssi,
                summary=(
                    f"Targeted {frame.subtype.value.upper()} attack against {frame.dest_mac} "
                    f"from BSSID {frame.bssid} ({count} frames in {self._config.window_seconds:.0f}s)"
                ),
            )

        return None

    def _build_alert(
        self,
        *,
        attack_type: AttackType,
        severity: AlertSeverity,
        frame: DeauthFrameInfo,
        frame_count: int,
        avg_rssi: float | None,
        summary: str,
    ) -> AlertEvent:
        """Assemble a sanitized `AlertEvent` enriched with Layer-2 forensic metadata."""
        details: dict[str, str | int | float | bool] = {
            "bssid": frame.bssid,
            "source_mac": frame.source_mac,
            "target_mac": frame.dest_mac,
            "subtype": frame.subtype.value,
            "reason_code": frame.reason_code,
            "frame_count": frame_count,
            "window_seconds": self._config.window_seconds,
        }
        if avg_rssi is not None:
            details["avg_rssi_dbm"] = avg_rssi
        if frame.freq_mhz is not None:
            details["radiotap_freq_mhz"] = frame.freq_mhz

        return AlertEvent(
            attack_type=attack_type,
            severity=severity,
            channel=self._config.channel,
            summary=summary,
            details=details,
            node_id=self._node_id,
            timestamp=frame.timestamp,
        )


class ScapyDeauthSniffer:
    """Zero-accumulation Scapy `AsyncSniffer` adapter (`store=False`) for Raspberry Pi deployments."""

    def __init__(
        self,
        *,
        interface: str,
        detector: DeauthDetector,
        on_alert: Callable[[AlertEvent], None],
    ) -> None:
        self._interface = interface
        self._detector = detector
        self._on_alert = on_alert
        self._sniffer: AsyncSniffer | None = None

    def _handle_packet(self, packet: Any) -> None:
        alert = self._detector.inspect_scapy_packet(packet)
        if alert is not None:
            self._on_alert(alert)

    def start(self) -> None:
        """Start asynchronous packet capture with kernel BPF filtering and user-space fallback."""
        if self._sniffer is not None:
            return

        # Reload Scapy's cached interface table so it observes the newly activated 802.11
        # radiotap monitor link-layer type rather than stale pre-monitor Ethernet metadata.
        try:
            conf.ifaces.reload()
        except Exception:
            pass

        sniffer = self._try_start_sniffer(use_bpf=True)
        if sniffer is None:
            sniffer = self._try_start_sniffer(use_bpf=False)
        if sniffer is None:
            raise HardwareError(
                f"Failed to start Scapy packet capture on {self._interface}. "
                "Verify CAP_NET_RAW capability and monitor interface state."
            )
        self._sniffer = sniffer

    def _try_start_sniffer(self, *, use_bpf: bool) -> AsyncSniffer | None:
        """Attempt starting `AsyncSniffer` and verify its worker thread did not abort."""
        kwargs: dict[str, Any] = {
            "iface": self._interface,
            "prn": self._handle_packet,
            "store": False,
        }
        if use_bpf:
            kwargs["filter"] = BPF_MGT_FILTER

        try:
            sniffer = AsyncSniffer(**kwargs)
            sniffer.start()
            # Give the background capture thread a brief window to open AF_PACKET & compile BPF.
            time.sleep(0.12)
            bg_exc = getattr(sniffer, "exception", None)
            if bg_exc is not None:
                raise bg_exc
            return sniffer
        except PermissionError as exc:
            raise HardwareError(
                f"Permission denied opening raw packet socket on {self._interface} "
                f"(CAP_NET_RAW required): {exc}"
            ) from exc
        except Exception as exc:
            if use_bpf:
                logger.warning(
                    "Kernel BPF filter unsupported on %s (%s); falling back to user-space filter.",
                    self._interface,
                    exc,
                )
                return None
            raise HardwareError(f"Scapy capture failed on {self._interface}: {exc}") from exc

    def stop(self) -> None:
        """Stop background Scapy capture thread safely."""
        if self._sniffer is None:
            return
        try:
            if getattr(self._sniffer, "running", False):
                self._sniffer.stop()
        except Exception as exc:
            logger.debug("Scapy sniffer stop warning: %s", exc)
        finally:
            self._sniffer = None
