# SPDX-License-Identifier: GPL-3.0-or-later
"""2.4 GHz-only USB RF spectrum backends.

Implements Hexagonal Architecture adapters (`SpectrumBackend` Protocol) for:
  - `HackRfSweepBackend`         : HackRF One USB SDR locked to `-f 2400:2484` MHz
  - `UbertoothSpecanBackend`     : Ubertooth One USB 2.4 GHz ISM spectrum analyzer
  - `RtlPowerDownconverterBackend`: RTL-SDR USB + mandatory 2.4 GHz MMDS downconverter
  - `SerialRssiUsbBackend`       : ESP32 / nRF24L01+ / CC2500 / RF Explorer USB serial scanners
  - `Nl80211UsbSurveyBackend`    : Secondary USB Wi-Fi dongle `iw survey dump` (2.4 GHz noise + CCA)
  - `SimulatedSpectrumBackend`   : Deterministic 2.4 GHz sweep generator for testing

Every adapter filters and enforces `[2400.0, 2484.0]` MHz before returning a `SpectrumSweep`.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from collections.abc import Callable, Iterable
from typing import Any, Final, Protocol

from sentinel.config import UsbJammingConfig
from sentinel.exceptions import BandViolationError, HardwareError
from sentinel.models import (
    BAND_24GHZ_MAX_MHZ,
    BAND_24GHZ_MIN_MHZ,
    SpectrumSweep,
)
from sentinel.rf.usb_discovery import discover_24ghz_usb_dongle
from sentinel.security import (
    resolve_trusted_binary,
    sanitize_log_text,
    validate_device_path,
    validate_interface_name,
)
from sentinel.wifi.monitor import CommandRunner, SubprocessCommandRunner

# Regular expressions parsing `iw dev <iface> survey dump` stanzas.
_SURVEY_FREQ_RE: Final[re.Pattern[str]] = re.compile(r"frequency:\s+(\d+)\s+MHz")
_SURVEY_NOISE_RE: Final[re.Pattern[str]] = re.compile(r"noise:\s+(-?\d+)\s+dBm")
_SURVEY_ACTIVE_RE: Final[re.Pattern[str]] = re.compile(r"channel active time:\s+(\d+)\s+ms")
_SURVEY_BUSY_RE: Final[re.Pattern[str]] = re.compile(r"channel busy time:\s+(\d+)\s+ms")


class SpectrumBackend(Protocol):
    """Port interface implemented by all 2.4 GHz USB dongle RF spectrum adapters."""

    def capture_sweep(self) -> SpectrumSweep:
        """Capture one 2.4 GHz spectrum sweep strictly within [2400.0, 2484.0] MHz."""

    def close(self) -> None:
        """Release any open USB or serial file descriptors."""


def _is_in_24ghz_band(freq_mhz: float) -> bool:
    """Return True if `freq_mhz` lies within the permitted 2.4 GHz band."""
    return BAND_24GHZ_MIN_MHZ <= freq_mhz <= BAND_24GHZ_MAX_MHZ


class HackRfSweepBackend:
    """USB HackRF One backend invoking `hackrf_sweep` locked strictly to `2400:2484` MHz."""

    def __init__(self, *, runner: CommandRunner | None = None, timeout: float = 8.0) -> None:
        self._runner = runner if runner is not None else SubprocessCommandRunner()
        self._timeout = timeout

    def capture_sweep(self) -> SpectrumSweep:
        # `-f 2400:2484` restricts tuning to 2.4 GHz; `-N 1` performs a single sweep; `-w 1000000` = 1 MHz bins.
        res = self._runner.run(
            ["hackrf_sweep", "-f", "2400:2484", "-N", "1", "-w", "1000000"],
            timeout=self._timeout,
        )
        if res.returncode != 0:
            raise HardwareError(
                f"hackrf_sweep failed: {sanitize_log_text(res.stderr or 'non-zero exit')}"
            )

        bin_map: dict[float, float] = {}
        # CSV format: date, time, hz_low, hz_high, hz_bin_width, num_samples, dB_0, dB_1, ...
        for raw_line in res.stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 7:
                continue
            try:
                hz_low = float(parts[2])
                bin_width_hz = float(parts[4])
                db_values = [float(x) for x in parts[6:]]
            except ValueError:
                continue
            for idx, dbm in enumerate(db_values):
                freq_mhz = round((hz_low + idx * bin_width_hz) / 1_000_000.0, 3)
                if _is_in_24ghz_band(freq_mhz):
                    bin_map[freq_mhz] = dbm

        if not bin_map:
            raise HardwareError("hackrf_sweep produced no valid 2.4 GHz spectrum bins.")

        sorted_freqs = tuple(sorted(bin_map))
        sorted_powers = tuple(bin_map[f] for f in sorted_freqs)
        return SpectrumSweep(
            timestamp=time.time(),
            frequencies_mhz=sorted_freqs,
            power_dbm=sorted_powers,
            source="hackrf",
        )

    def close(self) -> None:
        return None


class UbertoothSpecanBackend:
    """USB Ubertooth One 2.4 GHz ISM spectrum analyzer backend (`ubertooth-specan`)."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        timeout: float = 4.0,
        max_lines: int = 85,
        single_shot_args: tuple[str, ...] = ("-l", "2402", "-u", "2480"),
    ) -> None:
        self._injected_runner = runner
        self._timeout = timeout
        self._max_lines = max_lines
        self._args = single_shot_args

    def _collect_specan_output(self) -> str:
        """Read one bounded 2.4 GHz sweep from streaming `ubertooth-specan` and terminate cleanly."""
        if self._injected_runner is not None:
            res = self._injected_runner.run(["ubertooth-specan", *self._args], timeout=self._timeout)
            if res.returncode != 0 and not res.stdout.strip():
                raise HardwareError(
                    f"ubertooth-specan failed: {sanitize_log_text(res.stderr or 'device error')}"
                )
            return res.stdout

        binary_path = resolve_trusted_binary("ubertooth-specan")
        collected: list[str] = []
        deadline = time.monotonic() + self._timeout
        try:
            proc = subprocess.Popen(
                [binary_path, *self._args],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                shell=False,
            )
        except OSError as exc:
            raise HardwareError(f"Cannot launch ubertooth-specan: {sanitize_log_text(str(exc))}") from exc

        try:
            assert proc.stdout is not None
            while len(collected) < self._max_lines and time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                collected.append(line)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.0)

        if not collected:
            stderr_txt = proc.stderr.read() if proc.stderr is not None else ""
            raise HardwareError(
                f"ubertooth-specan failed: {sanitize_log_text(stderr_txt or 'no spectrum output')}"
            )
        return "".join(collected)

    def capture_sweep(self) -> SpectrumSweep:
        stdout_text = self._collect_specan_output()

        bin_map: dict[float, float] = {}
        # Output format per line: timestamp, frequency_mhz, rssi_dbm
        for raw_line in stdout_text.splitlines():
            parts = [p.strip() for p in raw_line.split(",")]
            if len(parts) < 3:
                continue
            try:
                freq_mhz = float(parts[1])
                rssi_dbm = float(parts[2])
            except ValueError:
                continue
            if _is_in_24ghz_band(freq_mhz):
                bin_map[freq_mhz] = rssi_dbm

        if not bin_map:
            raise HardwareError("ubertooth-specan returned no valid 2.4 GHz readings.")

        sorted_freqs = tuple(sorted(bin_map))
        sorted_powers = tuple(bin_map[f] for f in sorted_freqs)
        return SpectrumSweep(
            timestamp=time.time(),
            frequencies_mhz=sorted_freqs,
            power_dbm=sorted_powers,
            source="ubertooth",
        )

    def close(self) -> None:
        return None


class RtlPowerDownconverterBackend:
    """USB RTL-SDR + 2.4 GHz MMDS downconverter backend mapping IF bins back to 2400..2484 MHz."""

    def __init__(
        self,
        *,
        downconverter_lo_mhz: float,
        runner: CommandRunner | None = None,
        timeout: float = 8.0,
    ) -> None:
        # Defensive RF check: standard RTL2832U/R820T tuners top out around 1766 MHz.
        # Require an explicit downconverter Local Oscillator frequency so users never scan VHF/UHF by mistake.
        if downconverter_lo_mhz <= 0.0:
            raise BandViolationError(
                "Bare RTL2832U USB dongles top out at ~1766 MHz and cannot tune 2.4 GHz directly. "
                "Set jamming.downconverter_lo_mhz (e.g. 1998.0 MHz) when using a 2.4 GHz downconverter, "
                "or use HackRF / Ubertooth / Serial 2.4G / USB Wi-Fi survey."
            )
        if_low = BAND_24GHZ_MIN_MHZ - downconverter_lo_mhz
        if_high = BAND_24GHZ_MAX_MHZ - downconverter_lo_mhz
        if if_low < 24.0 or if_high > 1766.0:
            raise BandViolationError(
                f"Downconverter LO {downconverter_lo_mhz} MHz maps 2.4 GHz to IF "
                f"[{if_low}, {if_high}] MHz outside RTL-SDR tuning range [24, 1766] MHz."
            )
        self._lo_mhz = downconverter_lo_mhz
        self._if_range_arg = f"{int(round(if_low))}M:{int(round(if_high))}M:1M"
        self._runner = runner if runner is not None else SubprocessCommandRunner()
        self._timeout = timeout

    def capture_sweep(self) -> SpectrumSweep:
        res = self._runner.run(
            ["rtl_power", "-f", self._if_range_arg, "-i", "1", "-1"],
            timeout=self._timeout,
        )
        if res.returncode != 0:
            raise HardwareError(f"rtl_power failed: {sanitize_log_text(res.stderr)}")

        bin_map: dict[float, float] = {}
        for raw_line in res.stdout.splitlines():
            parts = [p.strip() for p in raw_line.split(",")]
            if len(parts) < 7:
                continue
            try:
                if_hz_low = float(parts[2])
                step_hz = float(parts[4])
                powers = [float(x) for x in parts[6:]]
            except ValueError:
                continue
            for idx, dbm in enumerate(powers):
                # Reconstruct true 2.4 GHz RF frequency: f_RF = f_IF + f_LO
                rf_mhz = round((if_hz_low + idx * step_hz) / 1_000_000.0 + self._lo_mhz, 3)
                if _is_in_24ghz_band(rf_mhz):
                    bin_map[rf_mhz] = dbm

        if not bin_map:
            raise HardwareError("rtl_power produced no valid downconverted 2.4 GHz bins.")

        sorted_freqs = tuple(sorted(bin_map))
        return SpectrumSweep(
            timestamp=time.time(),
            frequencies_mhz=sorted_freqs,
            power_dbm=tuple(bin_map[f] for f in sorted_freqs),
            source="rtlsdr_downconverter",
        )

    def close(self) -> None:
        return None


class SerialRssiUsbBackend:
    """USB Serial 2.4 GHz RSSI dongle backend (ESP32 / nRF24L01+ / CC2500 / RF Explorer USB).

    Accepts either CSV lines (`2437.0,-42.5`) or JSON lines (`{"freq_mhz": 2437.0, "dbm": -42.5}`)
    from a validated `/dev/ttyUSB*` or `/dev/ttyACM*` serial port and discards out-of-band readings.
    """

    def __init__(
        self,
        *,
        device_path: str,
        baudrate: int = 115200,
        max_lines_per_sweep: int = 90,
        timeout: float = 2.0,
        line_provider: Callable[[], Iterable[str]] | None = None,
    ) -> None:
        self._device_path = validate_device_path(device_path)
        self._baudrate = baudrate
        self._max_lines = max_lines_per_sweep
        self._timeout = timeout
        self._line_provider = line_provider
        self._serial_handle: object | None = None

    def _read_lines_from_serial(self) -> list[str]:
        if self._line_provider is not None:
            return list(self._line_provider())

        try:
            import serial  # type: ignore[import-not-found]
        except ImportError as exc:
            raise HardwareError(
                "pyserial is required for serial_rssi USB backend (`apt install python3-serial`)."
            ) from exc

        if self._serial_handle is None:
            try:
                self._serial_handle = serial.Serial(
                    self._device_path,
                    baudrate=self._baudrate,
                    timeout=self._timeout,
                )
            except Exception as exc:
                raise HardwareError(
                    f"Cannot open USB serial dongle {self._device_path}: {sanitize_log_text(str(exc))}"
                ) from exc

        lines: list[str] = []
        handle: Any = self._serial_handle
        for _ in range(self._max_lines):
            raw = handle.readline()
            if not raw:
                break
            lines.append(raw.decode("utf-8", errors="ignore"))
        return lines

    def capture_sweep(self) -> SpectrumSweep:
        lines = self._read_lines_from_serial()
        bin_map: dict[float, float] = {}

        for raw_line in lines:
            text = raw_line.strip()
            if not text:
                continue
            freq_mhz: float | None = None
            dbm: float | None = None
            if text.startswith("{"):
                try:
                    payload = json.loads(text)
                    freq_mhz = float(payload["freq_mhz"])
                    dbm = float(payload["dbm"])
                except (ValueError, KeyError, TypeError):
                    continue
            elif "," in text:
                parts = text.split(",", maxsplit=1)
                try:
                    freq_mhz = float(parts[0].strip())
                    dbm = float(parts[1].strip())
                except ValueError:
                    continue

            # Ignore any out-of-band frequency lines emitted by dual-band serial firmware.
            if freq_mhz is not None and dbm is not None and _is_in_24ghz_band(freq_mhz):
                bin_map[round(freq_mhz, 3)] = dbm

        if not bin_map:
            raise HardwareError(
                f"USB serial dongle {self._device_path} emitted no valid 2.4 GHz RSSI samples."
            )

        sorted_freqs = tuple(sorted(bin_map))
        return SpectrumSweep(
            timestamp=time.time(),
            frequencies_mhz=sorted_freqs,
            power_dbm=tuple(bin_map[f] for f in sorted_freqs),
            source="serial_rssi",
        )

    def close(self) -> None:
        if self._serial_handle is not None:
            try:
                getattr(self._serial_handle, "close")()
            except Exception:
                pass
            self._serial_handle = None


class Nl80211UsbSurveyBackend:
    """Secondary USB Wi-Fi dongle backend measuring 2.4 GHz noise floor & CCA busy ratio via `iw`."""

    def __init__(
        self,
        *,
        usb_interface: str,
        runner: CommandRunner | None = None,
        timeout: float = 5.0,
    ) -> None:
        self._iface = validate_interface_name(usb_interface)
        self._runner = runner if runner is not None else SubprocessCommandRunner()
        self._timeout = timeout

    def capture_sweep(self) -> SpectrumSweep:
        res = self._runner.run(["iw", "dev", self._iface, "survey", "dump"], timeout=self._timeout)
        if res.returncode != 0:
            raise HardwareError(
                f"iw survey dump failed on USB dongle {self._iface}: {sanitize_log_text(res.stderr)}"
            )

        bin_map: dict[float, float] = {}
        max_busy_ratio: float | None = None

        blocks = res.stdout.split("Survey data from")
        for block in blocks:
            freq_match = _SURVEY_FREQ_RE.search(block)
            if not freq_match:
                continue
            freq_mhz = float(freq_match.group(1))
            # Strictly discard 5 GHz and 6 GHz survey entries reported by dual-band USB adapters.
            if not _is_in_24ghz_band(freq_mhz):
                continue

            noise_match = _SURVEY_NOISE_RE.search(block)
            active_match = _SURVEY_ACTIVE_RE.search(block)
            busy_match = _SURVEY_BUSY_RE.search(block)

            busy_ratio: float | None = None
            if active_match and busy_match:
                active_ms = float(active_match.group(1))
                busy_ms = float(busy_match.group(1))
                if active_ms > 0:
                    busy_ratio = min(1.0, max(0.0, busy_ms / active_ms))
                    if "[in use]" in block or max_busy_ratio is None or busy_ratio > max_busy_ratio:
                        max_busy_ratio = busy_ratio

            if noise_match:
                bin_map[freq_mhz] = float(noise_match.group(1))
            elif busy_ratio is not None:
                # Synthesize an equivalent noise elevation for chipsets that only expose CCA busy counters.
                bin_map[freq_mhz] = -92.0 + busy_ratio * 42.0

        if not bin_map:
            raise HardwareError(
                f"USB Wi-Fi dongle {self._iface} returned no 2.4 GHz channel survey data."
            )

        sorted_freqs = tuple(sorted(bin_map))
        return SpectrumSweep(
            timestamp=time.time(),
            frequencies_mhz=sorted_freqs,
            power_dbm=tuple(bin_map[f] for f in sorted_freqs),
            source="nl80211_survey",
            channel_busy_ratio=max_busy_ratio,
        )

    def close(self) -> None:
        return None


class SimulatedSpectrumBackend:
    """Deterministic 2.4 GHz-only synthetic spectrum generator for unit tests and dry runs."""

    def __init__(self, *, jammed_dbm: float | None = None) -> None:
        # 85 bins at 1 MHz spacing covering 2400.0 MHz through 2484.0 MHz inclusive.
        self._freqs = tuple(float(2400 + i) for i in range(85))
        self._jammed_dbm = jammed_dbm

    def capture_sweep(self) -> SpectrumSweep:
        level = self._jammed_dbm if self._jammed_dbm is not None else -89.0
        powers = tuple(level for _ in self._freqs)
        return SpectrumSweep(
            timestamp=time.time(),
            frequencies_mhz=self._freqs,
            power_dbm=powers,
            source="simulated",
        )

    def close(self) -> None:
        return None


def create_spectrum_backend(
    config: UsbJammingConfig,
    *,
    exclude_wifi_iface: str,
    runner: CommandRunner | None = None,
) -> SpectrumBackend:
    """Factory instantiating the configured or auto-discovered 2.4 GHz USB spectrum backend."""
    backend_name = config.backend
    device = config.usb_device

    if backend_name == "auto":
        discovered = discover_24ghz_usb_dongle(
            exclude_wifi_iface=exclude_wifi_iface,
            downconverter_lo_mhz=config.downconverter_lo_mhz,
        )
        backend_name = discovered.backend
        if device is None:
            device = discovered.device

    if backend_name == "hackrf":
        return HackRfSweepBackend(runner=runner)
    if backend_name == "ubertooth":
        return UbertoothSpecanBackend(runner=runner)
    if backend_name == "rtlsdr_downconverter":
        return RtlPowerDownconverterBackend(
            downconverter_lo_mhz=config.downconverter_lo_mhz,
            runner=runner,
        )
    if backend_name == "serial_rssi":
        if not device:
            raise HardwareError("serial_rssi backend requires jamming.usb_device (e.g. /dev/ttyUSB0).")
        return SerialRssiUsbBackend(device_path=device, baudrate=config.serial_baudrate)
    if backend_name == "nl80211_survey":
        if not device:
            raise HardwareError("nl80211_survey backend requires jamming.usb_device (e.g. wlan2).")
        return Nl80211UsbSurveyBackend(usb_interface=device, runner=runner)
    if backend_name == "simulated":
        return SimulatedSpectrumBackend()

    raise HardwareError(f"Unknown 2.4 GHz USB backend: {backend_name!r}")
