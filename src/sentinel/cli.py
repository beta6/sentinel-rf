# SPDX-License-Identifier: GPL-3.0-or-later
"""Command-line interface (CLI) entry point for Sentinel RF on Debian / Raspberry Pi.

Supports four operational modes:
  1. Continuous 2.4 GHz IDS daemon (`sentinel-rf --config /etc/sentinel/sentinel.toml`)
  2. Configuration & 2.4 GHz policy verification (`--validate-config`)
  3. Offline end-to-end Scapy + NumPy detection self-diagnostics (`--self-test`)
  4. Live outbound notification verification to Telegram & Android (`--test-alerts`)
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
from collections.abc import Sequence
from types import FrameType

from scapy.layers.dot11 import Dot11, Dot11Deauth, RadioTap

from sentinel import __version__
from sentinel.alerts.dispatcher import AlertDispatcher, build_notifiers_from_config
from sentinel.config import SentinelConfig, load_config
from sentinel.engine import SentinelEngine
from sentinel.exceptions import SentinelError
from sentinel.models import AlertEvent, AlertSeverity, AttackType, SpectrumSweep


def _configure_logging(level_name: str) -> None:
    """Initialize structured timestamped stderr logging."""
    logging.basicConfig(
        level=getattr(logging, level_name.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def _run_self_test(config: SentinelConfig) -> int:
    """Run an offline 2.4 GHz Deauth + USB Jamming self-diagnostic without root or RF TX."""
    engine_det = SentinelEngine(config)

    # 1. Verify Scapy 2.4 GHz RadioTap + Dot11Deauth broadcast flood detection pipeline.
    pkt = (
        RadioTap(
            present="Channel+dBm_AntSignal",
            ChannelFrequency=int(config.wifi.channel.center_freq_mhz),
            dBm_AntSignal=-44,
        )
        / Dot11(
            type=0,
            subtype=12,
            addr1="ff:ff:ff:ff:ff:ff",
            addr2="aa:bb:cc:00:11:22",
            addr3="aa:bb:cc:00:11:22",
        )
        / Dot11Deauth(reason=7)
    )
    deauth_alert: AlertEvent | None = None
    for idx in range(config.wifi.broadcast_threshold):
        deauth_alert = engine_det.deauth_detector.inspect_scapy_packet(pkt, now=1000.0 + idx * 0.1)
    if deauth_alert is None or deauth_alert.attack_type != AttackType.DEAUTH_FLOOD:
        logging.error("Self-test FAILED: Scapy 2.4 GHz Deauth pipeline did not trigger alert.")
        return 2

    # 2. Verify NumPy 2.4 GHz USB spectrum baseline & wideband jamming detection pipeline.
    freqs = tuple(float(2400 + i) for i in range(85))
    engine_det.jamming_detector.evaluate_sweep(
        SpectrumSweep(1000.0, freqs, tuple(-90.0 for _ in freqs), source="self-test-usb")
    )
    jam_alert: AlertEvent | None = None
    jam_level = config.jamming.noise_floor_threshold_dbm + 15.0
    for step in range(config.jamming.consecutive_sweeps_required):
        jam_alert = engine_det.jamming_detector.evaluate_sweep(
            SpectrumSweep(
                1001.0 + step,
                freqs,
                tuple(jam_level for _ in freqs),
                source="self-test-usb",
            )
        )
    if jam_alert is None:
        logging.error("Self-test FAILED: 2.4 GHz USB Jamming pipeline did not trigger alert.")
        return 2

    print("SELF-TEST OK: Scapy 2.4 GHz Deauth & USB 2.4 GHz Jamming pipelines verified.")
    return 0


def _run_test_alerts(config: SentinelConfig) -> int:
    """Dispatch a synthetic INFO notification across all enabled Telegram / Android channels."""
    notifiers = build_notifiers_from_config(config.alerts)
    dispatcher = AlertDispatcher(notifiers=notifiers, cooldown_seconds=0.0)
    test_event = AlertEvent(
        attack_type=AttackType.DEAUTH_FLOOD,
        severity=AlertSeverity.INFO,
        channel=config.wifi.channel,
        summary="Sentinel RF 2.4 GHz end-to-end connectivity test for Telegram and Android.",
        details={"self_check": True, "active_channels": len(notifiers)},
        node_id=config.node_id,
    )
    ok = dispatcher.dispatch_sync(test_event)
    if not ok:
        logging.error("Test alert delivery failed on all configured channels.")
        return 3
    print(f"TEST ALERTS OK: Delivered across {dispatcher.active_channels or ('log-only',)}.")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="sentinel-rf",
        description=(
            "Sentinel RF: Lightweight 2.4 GHz-only Wi-Fi Deauth (Scapy) & "
            "USB RF Jamming IDS for Debian / Raspberry Pi."
        ),
    )
    parser.add_argument(
        "-c",
        "--config",
        required=True,
        help="Path to TOML configuration file (e.g., /etc/sentinel/sentinel.toml)",
    )
    parser.add_argument(
        "--validate-config",
        action="store_true",
        help="Validate configuration file, permissions, and 2.4 GHz invariants, then exit.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline 2.4 GHz Scapy + NumPy detection self-diagnostics and exit.",
    )
    parser.add_argument(
        "--test-alerts",
        action="store_true",
        help="Send a test notification to configured Telegram / Android channels and exit.",
    )
    parser.add_argument(
        "--no-enforce-permissions",
        action="store_true",
        help="Skip 0600/0640 file permission check (for local development/testing only).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI entry point returning a POSIX exit code (0 on success, non-zero on error)."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(
            args.config,
            enforce_permissions=not args.no_enforce_permissions,
        )
    except SentinelError as exc:
        print(f"Configuration/Security Error: {exc}", file=sys.stderr)
        return 1

    _configure_logging(config.log_level)

    if args.validate_config:
        print(
            f"CONFIG OK: node={config.node_id} iface={config.wifi.interface} "
            f"2.4GHz_channel={config.wifi.channel.number} ({config.wifi.channel.center_freq_mhz:.0f} MHz) "
            f"usb_backend={config.jamming.backend}"
        )
        return 0

    if args.self_test:
        return _run_self_test(config)

    if args.test_alerts:
        return _run_test_alerts(config)

    engine = SentinelEngine(config)

    # Register POSIX signal handlers so Ctrl+C or `systemctl stop` restores the Wi-Fi card cleanly.
    def _signal_handler(signum: int, _frame: FrameType | None) -> None:
        logging.info("Received signal %d; stopping Sentinel RF gracefully...", signum)
        engine.request_stop()

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    try:
        engine.run()
    except SentinelError as exc:
        logging.critical("Sentinel RF halted due to hardware/security error: %s", exc)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
