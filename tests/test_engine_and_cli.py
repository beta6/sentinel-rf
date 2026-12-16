# SPDX-License-Identifier: GPL-3.0-or-later
"""XP integration & unit tests for SentinelEngine orchestrator and CLI commands."""

from __future__ import annotations

import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth, RadioTap

from sentinel.alerts.dispatcher import AlertDispatcher
from sentinel.cli import main
from sentinel.config import SentinelConfig, UsbJammingConfig, WifiDeauthConfig
from sentinel.engine import SentinelEngine
from sentinel.exceptions import BandViolationError, HardwareError
from sentinel.models import AttackType, Channel24GHz, SpectrumSweep
from tests.test_alerts import RecordingNotifier


class FakeSniffer:
    def __init__(self) -> None:
        self.started = False
        self.stopped = False

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True


class FakeMonitor:
    def __init__(self) -> None:
        self.activated = False
        self.restored = False

    def activate(self) -> str:
        self.activated = True
        return "wlan1mon"

    def restore(self) -> None:
        self.restored = True


class SequenceSpectrumBackend:
    def __init__(self, sweeps: list[SpectrumSweep]) -> None:
        self._sweeps = list(sweeps)
        self._idx = 0
        self.closed = False

    def capture_sweep(self) -> SpectrumSweep:
        sweep = self._sweeps[min(self._idx, len(self._sweeps) - 1)]
        self._idx += 1
        return sweep

    def close(self) -> None:
        self.closed = True


class TestSentinelEngineAndCli(unittest.TestCase):
    """Test full Layer-1 USB jamming + Layer-2 Scapy deauth orchestration and CLI."""

    def test_engine_correlates_deauth_and_usb_24ghz_jamming_and_cleans_up(self) -> None:
        cfg = SentinelConfig(
            node_id="rpi-lab-01",
            wifi=WifiDeauthConfig(
                interface="wlan1",
                channel=Channel24GHz(6),
                broadcast_threshold=3,
                deauth_threshold=5,
            ),
            jamming=UsbJammingConfig(
                enabled=True,
                backend="simulated",
                poll_interval_seconds=0.2,
                consecutive_sweeps_required=2,
            ),
        )
        notifier = RecordingNotifier("ntfy")
        dispatcher = AlertDispatcher(notifiers=[notifier], cooldown_seconds=0.0)

        freqs = tuple(float(2400 + i) for i in range(85))
        clean = SpectrumSweep(1000.0, freqs, tuple(-90.0 for _ in freqs), source="hackrf")
        jam1 = SpectrumSweep(1001.0, freqs, tuple(-38.0 for _ in freqs), source="hackrf")
        jam2 = SpectrumSweep(1002.0, freqs, tuple(-37.0 for _ in freqs), source="hackrf")
        rf_backend = SequenceSpectrumBackend([clean, jam1, jam2])
        fake_monitor = FakeMonitor()
        fake_sniffer = FakeSniffer()

        engine = SentinelEngine(
            cfg,
            dispatcher=dispatcher,
            monitor_manager=fake_monitor,  # type: ignore[arg-type]
            spectrum_backend=rf_backend,
            sniffer_factory=lambda iface, det, cb: fake_sniffer,  # type: ignore[return-value]
        )

        # Feed synthetic Scapy beacon + broadcast deauth burst into engine detector
        beacon = (
            RadioTap(present="Channel", ChannelFrequency=2437)
            / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="aa:bb:cc:11:22:33", addr3="aa:bb:cc:11:22:33")
            / Dot11Beacon()
        )
        engine.deauth_detector.inspect_scapy_packet(beacon, now=995.0)

        deauth_pkt = (
            RadioTap(present="Channel+dBm_AntSignal", ChannelFrequency=2437, dBm_AntSignal=-40)
            / Dot11(type=0, subtype=12, addr1="ff:ff:ff:ff:ff:ff", addr2="aa:bb:cc:11:22:33", addr3="aa:bb:cc:11:22:33")
            / Dot11Deauth(reason=7)
        )
        for i in range(3):
            alert = engine.deauth_detector.inspect_scapy_packet(deauth_pkt, now=1000.0 + i * 0.1)
            if alert is not None:
                dispatcher.dispatch_sync(alert)

        # Run 3 RF polling cycles synchronously without waiting on wall-clock timers
        engine.run(max_cycles=3, sleep_interval_override=0.0)

        self.assertTrue(fake_monitor.activated)
        self.assertTrue(fake_monitor.restored)
        self.assertTrue(fake_sniffer.started)
        self.assertTrue(fake_sniffer.stopped)
        self.assertTrue(rf_backend.closed)

        attack_types = {a.attack_type for a in notifier.received}
        self.assertIn(AttackType.DEAUTH_FLOOD, attack_types)
        self.assertIn(AttackType.RF_JAMMING_WIDEBAND, attack_types)

    def test_engine_auto_backend_survives_missing_usb_and_attaches_on_hotplug(self) -> None:
        cfg = SentinelConfig(
            node_id="rpi-hotplug",
            wifi=WifiDeauthConfig(interface="wlan1", channel=Channel24GHz(6)),
            jamming=UsbJammingConfig(
                enabled=True,
                backend="auto",
                consecutive_sweeps_required=1,
            ),
        )
        notifier = RecordingNotifier("ntfy")
        dispatcher = AlertDispatcher(notifiers=[notifier], cooldown_seconds=0.0)
        freqs = tuple(float(2400 + i) for i in range(85))
        clean = SpectrumSweep(1000.0, freqs, tuple(-90.0 for _ in freqs), source="hackrf")
        jam = SpectrumSweep(1001.0, freqs, tuple(-38.0 for _ in freqs), source="hackrf")
        hotplugged_backend = SequenceSpectrumBackend([clean, jam])

        # Boot without USB dongle (raises HardwareError twice), then user plugs in HackRF on cycle 2!
        side_effects = [
            HardwareError("No USB dongle yet"),
            HardwareError("Still unplugged"),
            hotplugged_backend,
        ]
        fake_monitor = FakeMonitor()
        fake_sniffer = FakeSniffer()
        engine = SentinelEngine(
            cfg,
            dispatcher=dispatcher,
            monitor_manager=fake_monitor,  # type: ignore[arg-type]
            sniffer_factory=lambda iface, det, cb: fake_sniffer,  # type: ignore[return-value]
        )
        with patch("sentinel.engine.create_spectrum_backend", side_effect=side_effects):
            engine.run(max_cycles=3, sleep_interval_override=0.0)

        self.assertTrue(fake_monitor.restored)
        self.assertTrue(hotplugged_backend.closed)
        self.assertEqual(len(notifier.received), 1)
        self.assertEqual(notifier.received[0].attack_type, AttackType.RF_JAMMING_WIDEBAND)

    def test_engine_auto_backend_keeps_deauth_ids_running_when_bare_rtlsdr_attached(self) -> None:
        cfg = SentinelConfig(
            node_id="bothouse-rpi",
            wifi=WifiDeauthConfig(interface="wlan0", channel=Channel24GHz(6), broadcast_threshold=2),
            jamming=UsbJammingConfig(enabled=True, backend="auto", downconverter_lo_mhz=0.0),
        )
        notifier = RecordingNotifier("ntfy")
        dispatcher = AlertDispatcher(notifiers=[notifier], cooldown_seconds=0.0)
        fake_monitor = FakeMonitor()
        fake_sniffer = FakeSniffer()
        engine = SentinelEngine(
            cfg,
            dispatcher=dispatcher,
            monitor_manager=fake_monitor,  # type: ignore[arg-type]
            sniffer_factory=lambda iface, det, cb: fake_sniffer,  # type: ignore[return-value]
        )
        # Simulate bare RTL2832U raising BandViolationError in auto mode -> must NOT crash daemon!
        with patch(
            "sentinel.engine.create_spectrum_backend",
            side_effect=BandViolationError("Bare RTL2832U USB dongles top out at ~1766 MHz"),
        ):
            engine.run(max_cycles=2, sleep_interval_override=0.0)

        self.assertTrue(fake_monitor.activated)
        self.assertTrue(fake_sniffer.started)
        self.assertTrue(fake_monitor.restored)

    def test_cli_validate_config_and_self_test_succeed(self) -> None:
        toml_content = """
node_id = "rpi-cli-test"
log_level = "WARNING"

[wifi]
interface = "wlan0"
channel = 11

[jamming]
enabled = true
backend = "simulated"
"""
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False, encoding="utf-8") as fh:
            fh.write(toml_content)
            cfg_path = Path(fh.name)
        os.chmod(cfg_path, 0o600)
        try:
            rc_val = main(["--config", str(cfg_path), "--validate-config"])
            self.assertEqual(rc_val, 0)

            rc_self = main(["--config", str(cfg_path), "--self-test"])
            self.assertEqual(rc_self, 0)

            rc_alert = main(["--config", str(cfg_path), "--test-alerts"])
            self.assertEqual(rc_alert, 0)
        finally:
            cfg_path.unlink(missing_ok=True)


class TestDockerDeploymentSecurity(unittest.TestCase):
    """Verify Dockerfile, .dockerignore, and docker-compose.yml defensive invariants."""

    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parent.parent

    def test_dockerfile_enforces_multistage_python313_gpl3_and_nonroot_user(self) -> None:
        dockerfile_text = (self.repo_root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", dockerfile_text)
        self.assertIn("FROM python:3.13-slim-bookworm AS builder", dockerfile_text)
        self.assertIn("FROM python:3.13-slim-bookworm AS runtime", dockerfile_text)
        self.assertIn("HEALTHCHECK", dockerfile_text)
        self.assertIn("USER sentinel", dockerfile_text)
        self.assertIn('ENTRYPOINT ["sentinel-rf"]', dockerfile_text)

    def test_dockerignore_blocks_secret_env_and_custom_toml_leakage(self) -> None:
        dockerignore_text = (self.repo_root / ".dockerignore").read_text(encoding="utf-8")
        self.assertIn("*.env", dockerignore_text)
        self.assertIn("config/*.toml", dockerignore_text)
        self.assertIn("!config/sentinel.example.toml", dockerignore_text)

    def test_docker_compose_enforces_least_privilege_without_privileged_flag(self) -> None:
        import yaml

        compose_data = yaml.safe_load(
            (self.repo_root / "docker-compose.yml").read_text(encoding="utf-8")
        )
        svc = compose_data["services"]["sentinel-rf"]
        self.assertFalse(svc.get("privileged", False))
        self.assertEqual(svc["network_mode"], "host")
        self.assertEqual(svc["cap_drop"], ["ALL"])
        self.assertEqual(set(svc["cap_add"]), {"NET_RAW", "NET_ADMIN"})
        self.assertTrue(svc["read_only"])
        self.assertIn("no-new-privileges:true", svc["security_opt"])
        self.assertEqual(svc["mem_limit"], "128m")

    def test_installer_sh_syntax_dry_run_and_5ghz_rejection(self) -> None:
        installer = self.repo_root / "installer.sh"
        self.assertTrue(installer.is_file())

        syntax_res = subprocess.run(
            ["bash", "-n", str(installer)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syntax_res.returncode, 0, msg=syntax_res.stderr)

        dry_res = subprocess.run(
            ["bash", str(installer), "--dry-run", "--channel", "6"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry_res.returncode, 0, msg=dry_res.stderr + dry_res.stdout)
        self.assertIn("SELF-TEST OK", dry_res.stdout)

        bad_ch_res = subprocess.run(
            ["bash", str(installer), "--dry-run", "--channel", "36"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_ch_res.returncode, 0)

    def test_installer_sh_enforces_umask_022_venv_0755_and_sentinel_user_checks(self) -> None:
        installer_text = (self.repo_root / "installer.sh").read_text(encoding="utf-8")
        # Must use umask 022 globally so /opt/sentinel/venv is never locked as 0750 root:root
        self.assertIn("\numask 022\n", installer_text)
        self.assertIn("find /opt/sentinel -type d -exec chmod 0755 {} +", installer_text)
        self.assertIn("find /opt/sentinel -type f -exec chmod 0644 {} +", installer_text)
        self.assertIn("find /opt/sentinel/venv/bin -type f -exec chmod 0755 {} +", installer_text)
        self.assertIn("--home-dir /var/lib/sentinel", installer_text)
        self.assertIn("run_as_sentinel", installer_text)
        self.assertTrue(os.access(self.repo_root / "installer.sh", os.X_OK))
        self.assertTrue(os.access(self.repo_root / "deploy" / "install_debian.sh", os.X_OK))

    def test_systemd_service_defines_writable_state_cache_dirs_and_accessible_xdg_env(self) -> None:
        raw_lines = (self.repo_root / "deploy" / "sentinel.service").read_text(encoding="utf-8").splitlines()
        svc_text = "\n".join(line for line in raw_lines if not line.lstrip().startswith("#"))
        self.assertIn("Type=simple", svc_text)
        self.assertNotIn("Type=notify", svc_text)
        self.assertNotIn("network-online.target", svc_text)
        self.assertNotIn("CPUQuota=45%", svc_text)
        self.assertNotIn("ReadPaths=", svc_text)
        self.assertIn("After=network.target systemd-udevd.service", svc_text)
        self.assertIn("User=sentinel", svc_text)
        self.assertIn("Group=sentinel", svc_text)
        self.assertIn("SupplementaryGroups=plugdev dialout netdev", svc_text)
        self.assertIn("StateDirectory=sentinel", svc_text)
        self.assertIn("CacheDirectory=sentinel", svc_text)
        self.assertIn("RuntimeDirectory=sentinel", svc_text)
        self.assertIn('Environment="HOME=/var/lib/sentinel"', svc_text)
        self.assertIn('Environment="XDG_CACHE_HOME=/var/cache/sentinel"', svc_text)
        self.assertIn('Environment="XDG_CONFIG_HOME=/var/lib/sentinel/.config"', svc_text)
        self.assertNotIn("PrivateDevices=yes", svc_text)

    def test_inaccessible_mode_0000_home_under_protect_home_does_not_crash_scapy_or_cli(self) -> None:
        blocked_parent = Path(tempfile.mkdtemp())
        os.chmod(blocked_parent, 0o000)
        try:
            env = dict(os.environ)
            env["HOME"] = str(blocked_parent / "sentinel")
            env["PYTHONPATH"] = str(self.repo_root / "src")
            env.pop("XDG_CACHE_HOME", None)
            env.pop("XDG_CONFIG_HOME", None)

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "sentinel",
                    "--config",
                    str(self.repo_root / "config" / "sentinel.example.toml"),
                    "--no-enforce-permissions",
                    "--self-test",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("SELF-TEST OK", proc.stdout)
        finally:
            os.chmod(blocked_parent, stat.S_IRWXU)
            blocked_parent.rmdir()

    def test_stdlib_systemd_notify_socket_delivers_ready_and_watchdog_datagrams(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = os.path.join(tmpdir, "notify.sock")
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server_sock:
                server_sock.bind(sock_path)
                server_sock.settimeout(2.0)

                cfg = SentinelConfig(
                    node_id="rpi-notify",
                    wifi=WifiDeauthConfig(interface="wlan1", channel=Channel24GHz(6)),
                    jamming=UsbJammingConfig(enabled=False),
                )
                engine = SentinelEngine(
                    cfg,
                    dispatcher=AlertDispatcher(notifiers=[], cooldown_seconds=0.0),
                    monitor_manager=FakeMonitor(),  # type: ignore[arg-type]
                    sniffer_factory=lambda iface, det, cb: FakeSniffer(),  # type: ignore[return-value]
                )
                with patch.dict(os.environ, {"NOTIFY_SOCKET": sock_path}):
                    engine.run(max_cycles=1, sleep_interval_override=0.0)

                datagrams: list[str] = []
                while True:
                    try:
                        data = server_sock.recv(256)
                        datagrams.append(data.decode("utf-8"))
                    except TimeoutError:
                        break

                self.assertIn("READY=1", datagrams)
                self.assertIn("WATCHDOG=1", datagrams)
                self.assertIn("STOPPING=1", datagrams)

    def test_uninstall_sh_syntax_permissions_and_dry_run(self) -> None:
        uninstaller = self.repo_root / "uninstall.sh"
        self.assertTrue(uninstaller.is_file())
        self.assertTrue(os.access(uninstaller, os.X_OK))

        text = uninstaller.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", text)
        self.assertNotIn("groupdel plugdev", text)
        self.assertNotIn("groupdel dialout", text)

        syntax_res = subprocess.run(
            ["bash", "-n", str(uninstaller)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syntax_res.returncode, 0, msg=syntax_res.stderr)

        dry_res = subprocess.run(
            ["bash", str(uninstaller), "--dry-run"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry_res.returncode, 0, msg=dry_res.stderr + dry_res.stdout)
        self.assertIn("[DRY-RUN] Uninstall preview completed", dry_res.stdout)


if __name__ == "__main__":
    unittest.main()
