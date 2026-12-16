# SPDX-License-Identifier: GPL-3.0-or-later
"""Telegram Bot API notifier (delivers push alerts to the official Telegram Android app)."""

from __future__ import annotations

import requests

from sentinel.alerts.base import AlertNotifier, redact_secrets
from sentinel.config import TELEGRAM_ALLOWED_HOSTS, TelegramAlertConfig
from sentinel.exceptions import AlertDeliveryError
from sentinel.models import AlertEvent
from sentinel.security import validate_https_url


class TelegramNotifier(AlertNotifier):
    """Send 2.4 GHz intrusion alerts to Telegram via the official HTTPS Bot API."""

    def __init__(
        self,
        config: TelegramAlertConfig,
        *,
        timeout_seconds: float = 8.0,
        session: requests.Session | None = None,
    ) -> None:
        if config.bot_token is None or not config.chat_id.strip():
            raise AlertDeliveryError("TelegramNotifier requires bot_token and chat_id.")
        validate_https_url(config.api_base_url, allowed_hosts=TELEGRAM_ALLOWED_HOSTS)
        self._config = config
        self._timeout = timeout_seconds
        self._session = session if session is not None else requests.Session()

    @property
    def channel_name(self) -> str:
        return "telegram"

    def send(self, alert: AlertEvent) -> None:
        assert self._config.bot_token is not None
        token = self._config.bot_token.get_secret_value()
        base = self._config.api_base_url.rstrip("/")
        endpoint = f"{base}/bot{token}/sendMessage"
        payload = {
            "chat_id": self._config.chat_id,
            "text": f"{alert.format_title()}\n\n{alert.format_message()}",
            "disable_web_page_preview": True,
        }

        try:
            # Enforce TLS certificate verification (`verify=True`) and bounded timeout.
            resp = self._session.post(
                endpoint,
                json=payload,
                timeout=self._timeout,
                verify=True,
            )
        except Exception as exc:
            safe_err = redact_secrets(str(exc), self._config.bot_token)
            raise AlertDeliveryError(f"Telegram delivery error: {safe_err}") from exc

        if not (200 <= resp.status_code < 300):
            safe_body = redact_secrets(resp.text, self._config.bot_token)
            raise AlertDeliveryError(
                f"Telegram API returned HTTP {resp.status_code}: {safe_body}"
            )
