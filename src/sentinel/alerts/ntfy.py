# SPDX-License-Identifier: GPL-3.0-or-later
"""ntfy push notifier (Android Method #1: free open-source ntfy app on Play Store / F-Droid)."""

from __future__ import annotations

import requests

from sentinel.alerts.base import AlertNotifier, redact_secrets
from sentinel.config import NtfyAlertConfig
from sentinel.exceptions import AlertDeliveryError
from sentinel.models import AlertEvent, AlertSeverity
from sentinel.security import validate_https_url


class NtfyNotifier(AlertNotifier):
    """Send instant high-priority push notifications to Android devices via ntfy."""

    def __init__(
        self,
        config: NtfyAlertConfig,
        *,
        timeout_seconds: float = 8.0,
        session: requests.Session | None = None,
    ) -> None:
        if config.topic is None:
            raise AlertDeliveryError("NtfyNotifier requires a secret topic.")
        validate_https_url(
            config.server_url,
            allow_insecure_local_http=config.allow_insecure_local_http,
        )
        self._config = config
        self._timeout = timeout_seconds
        self._session = session if session is not None else requests.Session()

    @property
    def channel_name(self) -> str:
        return "ntfy"

    def send(self, alert: AlertEvent) -> None:
        assert self._config.topic is not None
        topic_val = self._config.topic.get_secret_value().strip("/")
        endpoint = f"{self._config.server_url.rstrip('/')}/{topic_val}"

        # Map CRITICAL alerts to urgent priority so Android wakes up immediately.
        priority = (
            self._config.priority
            if alert.severity == AlertSeverity.CRITICAL
            else "high"
        )
        headers: dict[str, str] = {
            "Title": alert.format_title(),
            "Priority": priority,
            "Tags": "rotating_light,satellite",
        }
        if self._config.access_token is not None:
            headers["Authorization"] = f"Bearer {self._config.access_token.get_secret_value()}"

        try:
            resp = self._session.post(
                endpoint,
                data=alert.format_message().encode("utf-8"),
                headers=headers,
                timeout=self._timeout,
                verify=True,
            )
        except Exception as exc:
            safe_err = redact_secrets(str(exc), self._config.topic, self._config.access_token)
            raise AlertDeliveryError(f"ntfy delivery error: {safe_err}") from exc

        if not (200 <= resp.status_code < 300):
            safe_body = redact_secrets(resp.text, self._config.topic, self._config.access_token)
            raise AlertDeliveryError(f"ntfy returned HTTP {resp.status_code}: {safe_body}")
