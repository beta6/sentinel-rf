# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded non-blocking multi-channel alert dispatcher with anti-storm cooldown.

Decouples slow outbound network calls (HTTPS/SMTP) from time-critical Scapy packet
capture and RF spectrum sweeping using a fixed-capacity `queue.Queue` and a single
daemon worker thread.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence

from sentinel.alerts.base import AlertNotifier
from sentinel.alerts.discord import DiscordWebhookNotifier
from sentinel.alerts.ntfy import NtfyNotifier
from sentinel.alerts.smtp_email import SmtpEmailNotifier
from sentinel.alerts.telegram import TelegramNotifier
from sentinel.config import AlertsConfig
from sentinel.exceptions import AlertDeliveryError
from sentinel.models import AlertEvent

logger = logging.getLogger(__name__)


def build_notifiers_from_config(config: AlertsConfig) -> list[AlertNotifier]:
    """Instantiate all enabled notification channels (Telegram + 3 Android methods)."""
    notifiers: list[AlertNotifier] = []
    timeout = config.http_timeout_seconds

    if config.telegram.enabled:
        notifiers.append(TelegramNotifier(config.telegram, timeout_seconds=timeout))
    if config.ntfy.enabled:
        notifiers.append(NtfyNotifier(config.ntfy, timeout_seconds=timeout))
    if config.discord.enabled:
        notifiers.append(DiscordWebhookNotifier(config.discord, timeout_seconds=timeout))
    if config.smtp_email.enabled:
        notifiers.append(SmtpEmailNotifier(config.smtp_email, timeout_seconds=timeout))

    return notifiers


class AlertDispatcher:
    """Thread-safe cooldown deduplicator and bounded background notification worker."""

    def __init__(
        self,
        *,
        notifiers: Sequence[AlertNotifier],
        cooldown_seconds: float = 60.0,
        queue_maxsize: int = 64,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._notifiers = tuple(notifiers)
        self._cooldown = cooldown_seconds
        self._clock = clock
        self._queue: queue.Queue[AlertEvent | None] = queue.Queue(maxsize=queue_maxsize)
        # Bounded LRU map storing monotonic timestamps of the most recent alert per dedup_key.
        self._last_sent: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None
        self._dropped_count: int = 0
        self._delivered_count: int = 0

    @property
    def active_channels(self) -> tuple[str, ...]:
        """Return tuple of enabled notification channel names."""
        return tuple(n.channel_name for n in self._notifiers)

    @property
    def dropped_count(self) -> int:
        """Return total alerts dropped due to a full queue during prolonged network outages."""
        with self._lock:
            return self._dropped_count

    @property
    def delivered_count(self) -> int:
        """Return total deduplicated alert events dispatched."""
        with self._lock:
            return self._delivered_count

    def _should_send(self, alert: AlertEvent) -> bool:
        """Return True if `alert` is outside its cooldown window, updating the LRU timestamp."""
        now = self._clock()
        key = alert.dedup_key
        with self._lock:
            last = self._last_sent.get(key)
            if last is not None and self._cooldown > 0.0 and (now - last) < self._cooldown:
                return False
            self._last_sent[key] = now
            self._last_sent.move_to_end(key)
            if len(self._last_sent) > 256:
                self._last_sent.popitem(last=False)
            return True

    def dispatch_sync(self, alert: AlertEvent) -> bool:
        """Apply cooldown filter and synchronously fan out `alert` to every enabled channel."""
        if not self._should_send(alert):
            logger.debug("Alert %s suppressed by %.1fs cooldown.", alert.dedup_key, self._cooldown)
            return False

        logger.warning("%s | %s", alert.format_title(), alert.summary)
        if not self._notifiers:
            with self._lock:
                self._delivered_count += 1
            return True

        # Fault isolation: an outage on one service (e.g., Telegram) never blocks the remaining channels.
        any_succeeded = False
        for notifier in self._notifiers:
            try:
                notifier.send(alert)
                any_succeeded = True
                logger.info("Alert delivered via %s", notifier.channel_name)
            except AlertDeliveryError as exc:
                logger.error("Channel %s failed: %s", notifier.channel_name, exc)
            except Exception as exc:
                logger.error("Unexpected error in channel %s: %s", notifier.channel_name, exc)

        if any_succeeded:
            with self._lock:
                self._delivered_count += 1
        return any_succeeded

    def submit(self, alert: AlertEvent) -> bool:
        """Non-blocking enqueue called by Scapy/RF detector callbacks; drops safely when full."""
        try:
            self._queue.put_nowait(alert)
            return True
        except queue.Full:
            with self._lock:
                self._dropped_count += 1
            logger.error("Alert queue full; dropping %s to protect Raspberry Pi memory.", alert.dedup_key)
            return False

    def _worker_loop(self) -> None:
        """Background thread loop draining queued alerts until a `None` sentinel arrives."""
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                self.dispatch_sync(item)
            finally:
                self._queue.task_done()

    def start(self) -> None:
        """Start the single lightweight daemon worker thread."""
        if self._worker is not None:
            return
        worker = threading.Thread(target=self._worker_loop, name="sentinel-alert-worker", daemon=True)
        worker.start()
        self._worker = worker

    def stop(self, timeout: float = 5.0) -> None:
        """Send stop sentinel, flush remaining alerts, and join the worker thread."""
        if self._worker is None:
            return
        try:
            self._queue.put(None, timeout=1.0)
        except queue.Full:
            pass
        self._worker.join(timeout=timeout)
        self._worker = None
