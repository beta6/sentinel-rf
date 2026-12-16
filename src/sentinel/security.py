# SPDX-License-Identifier: GPL-3.0-or-later
"""Defensive and secure programming primitives for Sentinel RF.

This module centralizes input sanitization, credential protection, SSRF prevention,
file permission verification, and trusted binary resolution so untrusted wireless
frames or misconfigured settings cannot compromise the host Raspberry Pi.
"""

from __future__ import annotations

import hmac
import ipaddress
import os
import re
import stat
from pathlib import Path
from typing import Final
from urllib.parse import urlparse

from sentinel.exceptions import SecurityValidationError

# Linux IFNAMSIZ is 16 bytes including the trailing NUL byte, so valid interface names
# are 1..15 characters and must begin with an alphanumeric character (prevents flag injection like "--help").
_IFACE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$")

# Restrict character device paths strictly to the /dev/ hierarchy without shell metacharacters.
_DEV_PATH_PATTERN: Final[re.Pattern[str]] = re.compile(r"^/dev/[a-zA-Z0-9._/-]{1,128}$")

# Standard colon-delimited 48-bit IEEE 802.11 MAC address format.
_MAC_PATTERN: Final[re.Pattern[str]] = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")

# Allowed bare executable names (no slashes or relative path segments allowed).
_BINARY_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9._+-]{1,64}$")

# Regexes used to strip terminal ANSI escape codes and ASCII/C1 control characters from logs.
_ANSI_ESCAPE_PATTERN: Final[re.Pattern[str]] = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_CONTROL_CHARS_PATTERN: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f-\x9f]")

# Root-managed directories searched when resolving external utilities (ignores untrusted $PATH entries).
TRUSTED_BIN_DIRS: Final[tuple[str, ...]] = (
    "/usr/sbin",
    "/sbin",
    "/usr/bin",
    "/bin",
    "/usr/local/sbin",
    "/usr/local/bin",
)


class SecretStr:
    """Immutable secret wrapper preventing accidental credential leakage in logs or tracebacks.

    Any attempt to print, format, or inspect a `SecretStr` returns a masked placeholder.
    Callers must explicitly invoke `.get_secret_value()` at the exact boundary of I/O.
    """

    __slots__ = ("_secret_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str):
            raise SecurityValidationError("Secret value must be a string.")
        stripped = value.strip()
        if not stripped:
            raise SecurityValidationError("Secret value must not be empty.")
        # Reject embedded NULs, newlines, or control characters that could cause header injection.
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in stripped):
            raise SecurityValidationError("Secret value contains forbidden control characters.")
        object.__setattr__(self, "_secret_value", stripped)

    def get_secret_value(self) -> str:
        """Unwrap and return the underlying secret string for authenticated I/O."""
        return self._secret_value

    def __str__(self) -> str:
        return "***REDACTED***"

    def __repr__(self) -> str:
        return "SecretStr('***REDACTED***')"

    def __format__(self, format_spec: str) -> str:
        return format("***REDACTED***", format_spec)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecretStr):
            return False
        # Use constant-time comparison to avoid timing side-channel leaks.
        return hmac.compare_digest(self._secret_value, other._secret_value)

    def __hash__(self) -> int:
        return hash("***REDACTED_SECRET***")


def validate_interface_name(interface: str) -> str:
    """Validate a Linux network interface name against command or option injection."""
    if not isinstance(interface, str) or not _IFACE_PATTERN.fullmatch(interface):
        raise SecurityValidationError(
            f"Invalid Linux network interface name: {sanitize_log_text(str(interface), 32)!r}"
        )
    return interface


def validate_device_path(device_path: str) -> str:
    """Validate that a USB serial/character device path resides safely inside `/dev/`."""
    if not isinstance(device_path, str) or not _DEV_PATH_PATTERN.fullmatch(device_path):
        raise SecurityValidationError(
            f"Invalid device path (must reside strictly under /dev/): {sanitize_log_text(str(device_path), 64)!r}"
        )
    # Reject `..` path traversal segments such as `/dev/../etc/shadow`.
    parts = Path(device_path).parts
    if ".." in parts or len(parts) < 2 or parts[0] != "/" or parts[1] != "dev":
        raise SecurityValidationError("Path traversal detected in device path.")
    return device_path


def validate_mac_address(mac: str) -> str:
    """Validate and normalize an IEEE 802.11 48-bit MAC address to lowercase colon notation."""
    if not isinstance(mac, str) or not _MAC_PATTERN.fullmatch(mac.strip()):
        raise SecurityValidationError(
            f"Malformed MAC address: {sanitize_log_text(str(mac), 32)!r}"
        )
    return mac.strip().lower()


def _is_private_or_loopback_host(hostname: str) -> bool:
    """Return True only if `hostname` is a private RFC1918/ULA LAN address, loopback, or `.local`/`.lan`."""
    if hostname == "localhost" or hostname.endswith(".local") or hostname.endswith(".lan"):
        return True
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        return False
    # Explicitly exclude link-local (169.254.0.0/16 cloud metadata), multicast, and 0.0.0.0.
    return (
        (ip.is_private or ip.is_loopback)
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_unspecified
    )


def validate_https_url(
    url: str,
    *,
    allowed_hosts: set[str] | frozenset[str] | None = None,
    allow_insecure_local_http: bool = False,
) -> str:
    """Validate webhook and API URLs against SSRF, embedded credentials, and cleartext HTTP."""
    if not isinstance(url, str) or not url.strip():
        raise SecurityValidationError("URL must be a non-empty string.")
    cleaned = url.strip()
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in cleaned):
        raise SecurityValidationError("URL contains whitespace or control characters.")

    parsed = urlparse(cleaned)
    # Disallow `https://user:pass@host/` syntax to prevent credential leaks in URL parsers.
    if parsed.username or parsed.password:
        raise SecurityValidationError("Embedded credentials in URL are prohibited.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise SecurityValidationError("URL is missing a valid hostname.")

    # Require HTTPS everywhere, with an optional opt-in solely for self-hosted LAN ntfy servers.
    if parsed.scheme == "https":
        pass
    elif parsed.scheme == "http" and allow_insecure_local_http:
        if not _is_private_or_loopback_host(hostname):
            raise SecurityValidationError(
                "Plain HTTP is restricted strictly to private LAN / loopback hosts."
            )
    else:
        raise SecurityValidationError(
            f"Disallowed URL scheme {parsed.scheme!r}; HTTPS is required."
        )

    # Guard against Server-Side Request Forgery (SSRF) targeting link-local metadata endpoints.
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
            raise SecurityValidationError("Link-local, multicast, or unspecified IP blocked (SSRF guard).")
    except ValueError:
        pass

    # Enforce strict domain allowlisting when talking to known services (Telegram / Discord).
    if allowed_hosts is not None:
        normalized_allowed = {h.lower() for h in allowed_hosts}
        if hostname not in normalized_allowed:
            raise SecurityValidationError(
                f"URL host {hostname!r} is not in allowed host list {sorted(normalized_allowed)}."
            )

    return cleaned


def sanitize_log_text(text: str, max_length: int = 256) -> str:
    """Strip ANSI escape sequences and control characters to prevent log/terminal injection."""
    without_ansi = _ANSI_ESCAPE_PATTERN.sub("", text)
    without_ctrl = _CONTROL_CHARS_PATTERN.sub(" ", without_ansi)
    collapsed = " ".join(without_ctrl.split())
    if len(collapsed) > max_length:
        return collapsed[: max_length - 3] + "..."
    return collapsed


def check_secure_file_permissions(path: Path) -> None:
    """Verify that a configuration file is readable, not world-accessible, and not group-writable."""
    try:
        st = os.stat(path)
    except PermissionError as exc:
        raise SecurityValidationError(
            f"Permission denied accessing {path} as UID={os.getuid()} GID={os.getgid()}. "
            "Fix directory and file permissions with: "
            f"sudo chown root:sentinel {path.parent} {path} && "
            f"sudo chmod 0750 {path.parent} && sudo chmod 0640 {path}"
        ) from exc
    except OSError as exc:
        raise SecurityValidationError(f"Cannot stat configuration file {path}: {exc}") from exc

    mode = stat.S_IMODE(st.st_mode)
    # Fail closed if 'other' has any rwx bit (0o007) or 'group' has write permission (0o020).
    if mode & (stat.S_IRWXO | stat.S_IWGRP):
        raise SecurityValidationError(
            f"Insecure permissions {oct(mode)} on {path}. "
            "Secrets file must not be world-accessible or group-writable (use chmod 600 or 640)."
        )
    if not os.access(path, os.R_OK):
        raise SecurityValidationError(
            f"Current user (UID={os.getuid()}, GID={os.getgid()}) lacks read (+r) permission on {path} "
            f"(mode {oct(mode)}). Fix with: sudo chown root:sentinel {path} && sudo chmod 0640 {path}"
        )


def resolve_trusted_binary(binary_name: str, search_dirs: tuple[str, ...] = TRUSTED_BIN_DIRS) -> str:
    """Locate an executable strictly inside trusted root-owned system directories."""
    if not isinstance(binary_name, str) or not _BINARY_NAME_PATTERN.fullmatch(binary_name):
        raise SecurityValidationError(f"Invalid binary name requested: {binary_name!r}")

    for directory in search_dirs:
        candidate = os.path.join(directory, binary_name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate

    raise SecurityValidationError(
        f"Trusted system binary {binary_name!r} was not found in {search_dirs}."
    )
