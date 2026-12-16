# SPDX-License-Identifier: GPL-3.0-or-later
"""SMTP STARTTLS/TLS email notifier (Android Method #3: Gmail / Thunderbird / K-9 Mail)."""

from __future__ import annotations

import smtplib
import ssl
from collections.abc import Callable
from email.message import EmailMessage
from typing import Any

from sentinel.alerts.base import AlertNotifier, redact_secrets
from sentinel.config import SmtpEmailAlertConfig
from sentinel.exceptions import AlertDeliveryError
from sentinel.models import AlertEvent
from sentinel.security import sanitize_log_text


class SmtpEmailNotifier(AlertNotifier):
    """Deliver TLS-encrypted email alerts directly to any native Android mail client."""

    def __init__(
        self,
        config: SmtpEmailAlertConfig,
        *,
        timeout_seconds: float = 10.0,
        smtp_factory: Callable[[str, int, float], Any] | None = None,
    ) -> None:
        if not config.smtp_host.strip() or not config.sender or not config.recipient:
            raise AlertDeliveryError("SmtpEmailNotifier requires smtp_host, sender, and recipient.")
        self._config = config
        self._timeout = timeout_seconds
        self._smtp_factory = smtp_factory

    @property
    def channel_name(self) -> str:
        return "smtp_email"

    def _create_tls_context(self) -> ssl.SSLContext:
        """Build a strict SSLContext verifying CA certificates and enforcing TLS 1.2+."""
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def send(self, alert: AlertEvent) -> None:
        msg = EmailMessage()
        # Strip any control characters from headers to prevent SMTP header injection.
        msg["Subject"] = sanitize_log_text(alert.format_title(), 160)
        msg["From"] = sanitize_log_text(self._config.sender, 128)
        msg["To"] = sanitize_log_text(self._config.recipient, 128)
        msg.set_content(alert.format_message())

        tls_ctx = self._create_tls_context()

        try:
            if self._smtp_factory is not None:
                client_cm = self._smtp_factory(
                    self._config.smtp_host,
                    self._config.smtp_port,
                    self._timeout,
                )
            elif self._config.use_implicit_tls:
                client_cm = smtplib.SMTP_SSL(
                    self._config.smtp_host,
                    self._config.smtp_port,
                    timeout=self._timeout,
                    context=tls_ctx,
                )
            else:
                client_cm = smtplib.SMTP(
                    self._config.smtp_host,
                    self._config.smtp_port,
                    timeout=self._timeout,
                )

            with client_cm as server:
                server.ehlo()
                # Upgrade plaintext port 587 connection via mandatory STARTTLS before login.
                if not self._config.use_implicit_tls:
                    server.starttls(context=tls_ctx)
                    server.ehlo()
                if self._config.username and self._config.password is not None:
                    server.login(
                        self._config.username,
                        self._config.password.get_secret_value(),
                    )
                server.send_message(msg)
        except Exception as exc:
            safe_err = redact_secrets(str(exc), self._config.password)
            raise AlertDeliveryError(f"SMTP email delivery error: {safe_err}") from exc
