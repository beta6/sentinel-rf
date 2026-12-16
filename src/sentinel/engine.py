# SPDX-License-Identifier: GPL-3.0-or-later
"""Cooperative low-resource IDS orchestrator combining Scapy Wi-Fi & 2.4 GHz USB RF.

`SentinelEngine` coordinates the lifecycle of:
  1. The Linux Wi-Fi monitor interface (`WifiMonitorManager`),
  2. The asynchronous Scapy 802.11 Deauth/Disassoc sniffer (`ScapyDeauthSniffer`),
  3. The periodic 2.4 GHz USB spectrum sweeper and `JammingDetector`, and
  4. The bounded background `AlertDispatcher` delivering notifications to Telegram & Android.
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
from collections.abc import Callable
from typing import Protocol

from sentinel.alerts.dispatcher import AlertDispatcher, build_notifiers_from_config
from sentinel.config import SentinelConfig
from sentinel.exceptions import BandViolationError, HardwareError
from sentinel.models import AlertEvent
from sentinel.rf.backends import SpectrumBackend, create_spectrum_backend
from sentinel.rf.jamming_detector import JammingDetector
from sentinel.wifi.deauth_detector import DeauthDetector, ScapyDeauthSniffer
from sentinel.wifi.monitor import WifiMonitorManager

logger = logging.getLogger(__name__)


class PacketSnifferPort(Protocol):
    """Port interface decoupling asynchronous wireless packet capture for TDD testing."""

    def start(self) -> None: ...
    def stop(self) -> None: ...


def _notify_systemd(state: str) -> None:
    """Send a systemd readiness/watchdog datagram over `NOTIFY_SOCKET` using stdlib sockets."""
    notify_addr = os.environ.get("NOTIFY_SOCKET")
    if not notify_addr:
        return
    # Linux abstract namespace sockets begin with '@' -> leading NUL byte.
    if notify_addr.startswith("@"):
        notify_addr = "\0" + notify_addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(state.encode("utf-8"), notify_addr)
    except OSError as exc:
        logger.debug("systemd NOTIFY_SOCKET send skipped: %s", exc)


class SentinelEngine:
    """Main 2.4 GHz Deauth & USB RF Jamming IDS engine optimized for Raspberry Pi boards."""

    def __init__(
        self,
        config: SentinelConfig,
        *,
        dispatcher: AlertDispatcher | None = None,
        monitor_manager: WifiMonitorManager | None = None,
        spectrum_backend: SpectrumBackend | None = None,
        sniffer_factory: Callable[[str, DeauthDetector, Callable[[AlertEvent], None]], PacketSnifferPort]
        | None = None,
    ) -> None:
        self._config = config
        # Threading Event allows zero-CPU sleeping between RF sweeps and instant SIGTERM wakeup.
        self._stop_event = threading.Event()

        # Layer-2 (802.11 Deauth/Disassoc) and Layer-1 (2.4 GHz RF Jamming) stateful detectors.
        self.deauth_detector = DeauthDetector(config.wifi, node_id=config.node_id)
        self.jamming_detector = JammingDetector(
            config.jamming,
            target_channel=config.wifi.channel,
            node_id=config.node_id,
        )

        # Build outbound notification dispatcher unless a test double was injected.
        if dispatcher is not None:
            self._dispatcher = dispatcher
        else:
            notifiers = build_notifiers_from_config(config.alerts)
            self._dispatcher = AlertDispatcher(
                notifiers=notifiers,
                cooldown_seconds=config.alerts.cooldown_seconds,
                queue_maxsize=config.alerts.queue_maxsize,
            )

        # Manage monitor mode activation, 2.4 GHz frequency locking, and teardown restoration.
        self._monitor = (
            monitor_manager
            if monitor_manager is not None
            else WifiMonitorManager(
                interface=config.wifi.interface,
                channel=config.wifi.channel,
                auto_enable_monitor=config.wifi.auto_enable_monitor,
                restore_on_exit=config.wifi.restore_interface_on_exit,
            )
        )
        self._injected_spectrum_backend = spectrum_backend
        self._sniffer_factory = (
            sniffer_factory
            if sniffer_factory is not None
            else lambda iface, det, cb: ScapyDeauthSniffer(
                interface=iface,
                detector=det,
                on_alert=cb,
            )
        )
        # Tracks whether beacons have ever been heard on this channel to detect sudden RF blackout.
        self._saw_beacons: bool = False

    def request_stop(self) -> None:
        """Signal the main monitoring loop to exit cleanly (safe to invoke from signal handlers)."""
        self._stop_event.set()

    def _on_alert(self, alert: AlertEvent) -> None:
        """Non-blocking callback forwarding detected alerts to the background queue."""
        self._dispatcher.submit(alert)

    def run(
        self,
        *,
        max_cycles: int | None = None,
        sleep_interval_override: float | None = None,
    ) -> None:
        """Activate hardware, run the 2.4 GHz IDS loop, and guarantee cleanup in `finally`."""
        self._stop_event.clear()
        self._dispatcher.start()
        sniffer: PacketSnifferPort | None = None
        rf_backend: SpectrumBackend | None = None

        try:
            # Step 1: Switch the Wi-Fi card to monitor mode and tune to the 2.4 GHz channel.
            active_iface = self._monitor.activate()

            # Step 2: Open or auto-discover the 2.4 GHz USB RF dongle (excluding the Wi-Fi monitor card).
            rf_backend = self._try_init_rf_backend(active_iface)

            # Step 3: Start non-buffering Scapy 802.11 management frame capture in background thread.
            sniffer = self._sniffer_factory(active_iface, self.deauth_detector, self._on_alert)
            sniffer.start()
            _notify_systemd("READY=1")
            logger.info(
                "Sentinel RF active on %s (2.4 GHz CH %d / %.0f MHz) | Alert channels: %s",
                active_iface,
                self._config.wifi.channel.number,
                self._config.wifi.channel.center_freq_mhz,
                self._dispatcher.active_channels or ("log-only",),
            )

            poll_seconds = (
                sleep_interval_override
                if sleep_interval_override is not None
                else self._config.jamming.poll_interval_seconds
            )
            cycles = 0

            # Step 4: Cooperative low-CPU polling loop for USB 2.4 GHz spectrum sweeps & watchdog pings.
            while not self._stop_event.is_set():
                # Hot-plug resilience: if `backend = "auto"` booted before the USB dongle was plugged in,
                # retry discovery periodically so plugging in the dongle activates jamming IDS automatically.
                if rf_backend is None and self._config.jamming.enabled:
                    rf_backend = self._try_init_rf_backend(active_iface, quiet_retry=True)

                if rf_backend is not None:
                    self._poll_usb_rf_once(rf_backend)

                _notify_systemd("WATCHDOG=1")
                cycles += 1
                if max_cycles is not None and cycles >= max_cycles:
                    break

                if poll_seconds > 0.0:
                    # Wait in <=10s chunks so systemd WatchdogSec always receives timely heartbeats.
                    remaining = poll_seconds
                    while remaining > 0.0 and not self._stop_event.is_set():
                        chunk = min(remaining, 10.0)
                        self._stop_event.wait(timeout=chunk)
                        remaining -= chunk
                        if remaining > 0.0 and not self._stop_event.is_set():
                            _notify_systemd("WATCHDOG=1")
        finally:
            # Step 5: Always stop sniffer, close USB dongle, restore Wi-Fi mode, and flush queued alerts.
            _notify_systemd("STOPPING=1")
            if sniffer is not None:
                sniffer.stop()
            if rf_backend is not None:
                rf_backend.close()
            self._monitor.restore()
            self._dispatcher.stop()

    def _try_init_rf_backend(
        self,
        active_iface: str,
        *,
        quiet_retry: bool = False,
    ) -> SpectrumBackend | None:
        """Initialize the 2.4 GHz USB RF dongle backend, allowing hot-plug deferral in `auto` mode."""
        if not self._config.jamming.enabled:
            return None
        if self._injected_spectrum_backend is not None:
            return self._injected_spectrum_backend

        try:
            backend = create_spectrum_backend(
                self._config.jamming,
                exclude_wifi_iface=active_iface,
            )
            if quiet_retry:
                logger.info("Hot-plugged 2.4 GHz USB RF dongle detected and activated.")
            return backend
        except (HardwareError, BandViolationError) as exc:
            if self._config.jamming.backend == "auto":
                if not quiet_retry:
                    logger.warning(
                        "2.4 GHz USB RF jamming sensor inactive (%s); Wi-Fi 2.4 GHz Deauth IDS "
                        "is active and will auto-attach a 2.4 GHz USB dongle upon hot-plug.",
                        exc,
                    )
                return None
            raise

    def _poll_usb_rf_once(self, rf_backend: SpectrumBackend) -> None:
        """Capture a single 2.4 GHz USB spectrum sweep and correlate it with Wi-Fi beacon loss."""
        try:
            sweep = rf_backend.capture_sweep()
        except HardwareError as exc:
            # Log transient USB bus hiccups without crashing the continuous Wi-Fi Deauth sniffer.
            logger.warning("Transient 2.4 GHz USB RF sweep warning: %s", exc)
            return

        # Cross-layer heuristic: if regular 802.11 beacons suddenly vanish while CCA/noise spikes,
        # Layer-1 constant/reactive RF jamming is starving the MAC layer.
        beacon_rate = self.deauth_detector.recent_beacon_rate()
        if beacon_rate > 0.2:
            self._saw_beacons = True
        beacon_dropout = self._saw_beacons and (beacon_rate < 0.05)

        alert = self.jamming_detector.evaluate_sweep(sweep, beacon_dropout=beacon_dropout)
        if alert is not None:
            self._on_alert(alert)
            # Yield briefly so the background worker thread dequeues alerts during bounded test runs.
            time.sleep(0.005)
