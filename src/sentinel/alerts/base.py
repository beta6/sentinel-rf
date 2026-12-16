# SPDX-License-Identifier: GPL-3.0-or-later
"""Base contract and credential-redacting helper for outbound notification channels."""

from __future__ import annotations

from abc import ABC, abstractmethod

from sentinel.models import AlertEvent
from sentinel.security import SecretStr, sanitize_log_text


class AlertNotifier(ABC):
    """Abstract port implemented by all outbound alert delivery channels."""

    @property
    @abstractmethod
    def channel_name(self) -> str:
        """Return a short human-readable identifier for this notification channel."""

    @abstractmethod
    def send(self, alert: AlertEvent) -> None:
        """Deliver `alert` synchronously; raise `AlertDeliveryError` on transport/API failure."""


def redact_secrets(message: str, *secrets: SecretStr | None) -> str:
    """Scrub any raw secret substrings from HTTP/SMTP exception messages before logging.

    Libraries such as `urllib3` and `requests` routinely include the full request URL
    inside `ConnectionError` strings—which for Telegram or Discord embeds the secret
    token in the path. Calling `redact_secrets` prevents accidental credential leaks.
    """
    redacted = message
    for secret in secrets:
        if secret is not None:
            raw = secret.get_secret_value()
            if raw:
                redacted = redacted.replace(raw, "***REDACTED***")
    return sanitize_log_text(redacted, 240)
