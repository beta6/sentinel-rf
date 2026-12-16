# SPDX-License-Identifier: GPL-3.0-or-later
"""Domain, hardware, and security exception hierarchy for Sentinel RF.

All custom exceptions inherit from `SentinelError` so top-level CLI and daemon
handlers can catch expected operational failures cleanly without masking bugs.
"""

from __future__ import annotations


class SentinelError(Exception):
    """Base exception class for all Sentinel RF domain and operational errors."""


class SecurityValidationError(SentinelError):
    """Raised when an input, file permission, path, URL, or secret violates security policy."""


class BandViolationError(SentinelError):
    """Raised when a channel or frequency falls outside the 2.4 GHz band (2400-2484 MHz)."""


class ConfigurationError(SentinelError):
    """Raised when TOML/environment configuration parsing or constraint validation fails."""


class HardwareError(SentinelError):
    """Raised when a Wi-Fi monitor interface or 2.4 GHz USB dongle operation fails."""


class AlertDeliveryError(SentinelError):
    """Raised when an outbound notification channel fails to deliver an alert."""
