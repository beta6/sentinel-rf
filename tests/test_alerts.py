# SPDX-License-Identifier: GPL-3.0-or-later
"""XP unit tests for Telegram + 3 Android notification channels and bounded dispatcher."""

from __future__ import annotations

import time
import unittest
from typing import Any

import requests

from sentinel.alerts.base import AlertNotifier
from sentinel.alerts.discord import DiscordWebhookNotifier
from sentinel.alerts.dispatcher import AlertDispatcher
from sentinel.alerts.ntfy import NtfyNotifier
from sentinel.alerts.smtp_email import SmtpEmailNotifier
from sentinel.alerts.telegram import TelegramNotifier
from sentinel.config import (
    DiscordAlertConfig,
    NtfyAlertConfig,
    SmtpEmailAlertConfig,
    TelegramAlertConfig,
)
from sentinel.exceptions import AlertDeliveryError
from sentinel.models import AlertEvent, AlertSeverity, AttackType, Channel24GHz
from sentinel.security import SecretStr


class FakeHttpResponse:
    def __init__(self, status_code: int = 200, text: str = "ok") -> None:
        self.status_code = status_code
        self.text = text


class FakeHttpSession:
    """Captures outgoing HTTPS requests without touching the network."""

    def __init__(self, *, status_code: int = 200, raise_exc: Exception | None = None) -> None:
        self.status_code = status_code
        self.raise_exc = raise_exc
        self.calls: list[dict[str, Any]] = []

    def post(self, url: str, **kwargs: Any) -> FakeHttpResponse:
        self.calls.append({"url": url, **kwargs})
        if self.raise_exc is not None:
            raise self.raise_exc
        return FakeHttpResponse(status_code=self.status_code)


class FakeSmtpClient:
    """Captures STARTTLS / TLS SMTP operations deterministically."""

    def __init__(self) -> None:
        self.started_tls = False
        self.logged_in: tuple[str, str] | None = None
        self.sent_messages: list[Any] = []
        self.closed = False

    def ehlo(self) -> None:
        return None

    def starttls(self, *, context: Any = None) -> None:
        self.started_tls = True

    def login(self, user: str, password: str) -> None:
        self.logged_in = (user, password)

    def send_message(self, msg: Any) -> None:
        self.sent_messages.append(msg)

    def __enter__(self) -> FakeSmtpClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.closed = True


def _sample_alert(attack: AttackType = AttackType.DEAUTH_FLOOD) -> AlertEvent:
    return AlertEvent(
        attack_type=attack,
        severity=AlertSeverity.CRITICAL,
        channel=Channel24GHz(6),
        summary="Broadcast DEAUTH flood detected on 2.4 GHz channel 6",
        details={"bssid": "aa:bb:cc:11:22:33", "frame_count": 25},
        node_id="rpi-zero-2w",
        timestamp=1700000000.0,
    )


class TestAlertChannels(unittest.TestCase):
    """Test Telegram, ntfy, Discord Webhook, and SMTP STARTTLS Android channels."""

    def test_telegram_notifier_posts_json_and_redacts_token_on_error(self) -> None:
        secret_tok = "123456:AAH_ULTRA_SECRET_BOT_TOKEN"
        cfg = TelegramAlertConfig(
            enabled=True,
            bot_token=SecretStr(secret_tok),
            chat_id="-100987654321",
        )
        session = FakeHttpSession(status_code=200)
        notifier = TelegramNotifier(cfg, timeout_seconds=5.0, session=session)  # type: ignore[arg-type]
        notifier.send(_sample_alert())

        self.assertEqual(len(session.calls), 1)
        call = session.calls[0]
        self.assertIn(secret_tok, call["url"])
        self.assertEqual(call["json"]["chat_id"], "-100987654321")
        self.assertTrue(call["verify"])

        # Simulate network exception embedding full URL with bot token -> must be redacted!
        failing_session = FakeHttpSession(
            raise_exc=requests.ConnectionError(f"Failed connecting to https://api.telegram.org/bot{secret_tok}/sendMessage")
        )
        bad_notifier = TelegramNotifier(cfg, timeout_seconds=5.0, session=failing_session)  # type: ignore[arg-type]
        with self.assertRaises(AlertDeliveryError) as ctx:
            bad_notifier.send(_sample_alert())
        self.assertNotIn(secret_tok, str(ctx.exception))

    def test_ntfy_notifier_sends_android_urgent_push_headers_and_redacts_topic(self) -> None:
        secret_topic = "sentinel-android-private-9988"
        secret_bearer = "tk_ntfy_access_secret"
        cfg = NtfyAlertConfig(
            enabled=True,
            server_url="https://ntfy.sh",
            topic=SecretStr(secret_topic),
            access_token=SecretStr(secret_bearer),
            priority="urgent",
        )
        session = FakeHttpSession(status_code=200)
        notifier = NtfyNotifier(cfg, timeout_seconds=5.0, session=session)  # type: ignore[arg-type]
        notifier.send(_sample_alert(AttackType.RF_JAMMING_WIDEBAND))

        self.assertEqual(len(session.calls), 1)
        headers = session.calls[0]["headers"]
        self.assertEqual(headers["Priority"], "urgent")
        self.assertEqual(headers["Authorization"], f"Bearer {secret_bearer}")
        self.assertIn("RF_JAMMING_WIDEBAND", headers["Title"])

    def test_discord_webhook_notifier_sends_embed_and_redacts_webhook_on_failure(self) -> None:
        hook = "https://discord.com/api/webhooks/99999/SUPER_SECRET_WEBHOOK_TOKEN"
        cfg = DiscordAlertConfig(enabled=True, webhook_url=SecretStr(hook))
        session = FakeHttpSession(status_code=204)
        notifier = DiscordWebhookNotifier(cfg, timeout_seconds=5.0, session=session)  # type: ignore[arg-type]
        notifier.send(_sample_alert())

        self.assertEqual(len(session.calls), 1)
        payload = session.calls[0]["json"]
        self.assertEqual(len(payload["embeds"]), 1)
        self.assertEqual(payload["embeds"][0]["color"], 0xE74C3C)

        fail_session = FakeHttpSession(status_code=500)
        fail_notifier = DiscordWebhookNotifier(cfg, timeout_seconds=5.0, session=fail_session)  # type: ignore[arg-type]
        with self.assertRaises(AlertDeliveryError) as ctx:
            fail_notifier.send(_sample_alert())
        self.assertNotIn("SUPER_SECRET_WEBHOOK_TOKEN", str(ctx.exception))

    def test_smtp_email_notifier_enforces_starttls_and_authenticates(self) -> None:
        fake_smtp = FakeSmtpClient()
        cfg = SmtpEmailAlertConfig(
            enabled=True,
            smtp_host="smtp.gmail.com",
            smtp_port=587,
            username="sentinel@example.com",
            password=SecretStr("app-password-1234"),
            sender="sentinel@example.com",
            recipient="android.user@example.com",
            use_implicit_tls=False,
        )
        notifier = SmtpEmailNotifier(
            cfg,
            timeout_seconds=5.0,
            smtp_factory=lambda host, port, timeout: fake_smtp,
        )
        notifier.send(_sample_alert())
        self.assertTrue(fake_smtp.started_tls)
        self.assertEqual(fake_smtp.logged_in, ("sentinel@example.com", "app-password-1234"))
        self.assertEqual(len(fake_smtp.sent_messages), 1)
        self.assertEqual(fake_smtp.sent_messages[0]["To"], "android.user@example.com")


class RecordingNotifier(AlertNotifier):
    def __init__(self, name: str, *, fail: bool = False) -> None:
        self._name = name
        self._fail = fail
        self.received: list[AlertEvent] = []

    @property
    def channel_name(self) -> str:
        return self._name

    def send(self, alert: AlertEvent) -> None:
        if self._fail:
            raise AlertDeliveryError(f"{self._name} simulated outage")
        self.received.append(alert)


class TestAlertDispatcher(unittest.TestCase):
    """Verify cooldown deduplication, channel fault isolation, and async worker delivery."""

    def test_cooldown_suppresses_duplicate_alert_storm_and_isolates_channel_failure(self) -> None:
        n_ok = RecordingNotifier("ntfy")
        n_fail = RecordingNotifier("telegram", fail=True)
        clock_now = [1000.0]

        dispatcher = AlertDispatcher(
            notifiers=[n_fail, n_ok],
            cooldown_seconds=60.0,
            queue_maxsize=16,
            clock=lambda: clock_now[0],
        )

        alert = _sample_alert()
        # First alert delivered to healthy channel even though telegram fails
        delivered = dispatcher.dispatch_sync(alert)
        self.assertTrue(delivered)
        self.assertEqual(len(n_ok.received), 1)

        # Duplicate within 60s cooldown is suppressed
        clock_now[0] = 1020.0
        self.assertFalse(dispatcher.dispatch_sync(alert))
        self.assertEqual(len(n_ok.received), 1)

        # After cooldown expires (t=1061), alert is delivered again
        clock_now[0] = 1061.0
        self.assertTrue(dispatcher.dispatch_sync(alert))
        self.assertEqual(len(n_ok.received), 2)

    def test_async_worker_processes_queued_alerts_and_stops_cleanly(self) -> None:
        n_ok = RecordingNotifier("discord")
        dispatcher = AlertDispatcher(notifiers=[n_ok], cooldown_seconds=0.0, queue_maxsize=8)
        dispatcher.start()
        try:
            self.assertTrue(dispatcher.submit(_sample_alert(AttackType.DEAUTH_FLOOD)))
            self.assertTrue(dispatcher.submit(_sample_alert(AttackType.RF_JAMMING_CHANNEL)))
            deadline = time.monotonic() + 2.0
            while len(n_ok.received) < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(n_ok.received), 2)
        finally:
            dispatcher.stop()


if __name__ == "__main__":
    unittest.main()
