# SPDX-License-Identifier: GPL-3.0-or-later
"""Discord Webhook notifier (Android Method #2: official Discord Android push notifications)."""

from __future__ import annotations

import requests

from sentinel.alerts.base import AlertNotifier, redact_secrets
from sentinel.config import DISCORD_ALLOWED_HOSTS, DiscordAlertConfig
from sentinel.exceptions import AlertDeliveryError
from sentinel.models import AlertEvent, AlertSeverity
from sentinel.security import validate_https_url


class DiscordWebhookNotifier(AlertNotifier):
    """Send rich color-coded embed alerts to an Android-monitored Discord channel webhook."""

    def __init__(
        self,
        config: DiscordAlertConfig,
        *,
        timeout_seconds: float = 8.0,
        session: requests.Session | None = None,
    ) -> None:
        if config.webhook_url is None:
            raise AlertDeliveryError("DiscordWebhookNotifier requires webhook_url.")
        validate_https_url(
            config.webhook_url.get_secret_value(),
            allowed_hosts=DISCORD_ALLOWED_HOSTS,
        )
        self._config = config
        self._timeout = timeout_seconds
        self._session = session if session is not None else requests.Session()

    @property
    def channel_name(self) -> str:
        return "discord"

    def send(self, alert: AlertEvent) -> None:
        assert self._config.webhook_url is not None
        url = self._config.webhook_url.get_secret_value()
        # Crimson red (0xE74C3C) for CRITICAL attacks, amber (0xF39C12) for WARNING/INFO.
        color = 0xE74C3C if alert.severity == AlertSeverity.CRITICAL else 0xF39C12

        fields = [
            {"name": "Node", "value": alert.node_id, "inline": True},
            {
                "name": "2.4 GHz Channel",
                "value": f"CH {alert.channel.number} ({alert.channel.center_freq_mhz:.0f} MHz)",
                "inline": True,
            },
            {"name": "UTC", "value": alert.iso_timestamp, "inline": True},
        ]
        for key, val in list(alert.details.items())[:8]:
            fields.append({"name": str(key), "value": str(val), "inline": True})

        payload = {
            "content": alert.format_title(),
            "embeds": [
                {
                    "title": f"{alert.attack_type.value} ({alert.severity.value})",
                    "description": alert.summary,
                    "color": color,
                    "fields": fields,
                }
            ],
        }

        try:
            resp = self._session.post(
                url,
                json=payload,
                timeout=self._timeout,
                verify=True,
            )
        except Exception as exc:
            safe_err = redact_secrets(str(exc), self._config.webhook_url)
            raise AlertDeliveryError(f"Discord webhook delivery error: {safe_err}") from exc

        if not (200 <= resp.status_code < 300):
            safe_body = redact_secrets(resp.text, self._config.webhook_url)
            raise AlertDeliveryError(f"Discord returned HTTP {resp.status_code}: {safe_body}")
