"""Delivery transport seam for remediation notifications (EXPERIMENTAL).

Only ``FakeNotificationTransport`` exists. It keeps messages in memory and
never opens a connection. ``require_fake_transport`` refuses every other
object, so wiring cannot attach a real channel without a reviewed change to
this module. External channels (mail, chat, webhooks) are not implemented
and stay off.

A transport reports failure only with a bounded code, never with remote text,
so nothing a remote system says reaches stored state.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Protocol

from .remediation_notification_contracts import TRANSPORT_ERROR_CODES


@dataclass(frozen=True)
class NotificationMessage:
    delivery_id: str
    # Stable across retries of one delivery, so a receiver can drop duplicates.
    idempotency_key: str
    site_id: str
    operator_id: str
    channel: str
    subject: str
    text: str
    html: str
    template_version: str
    attempt: int
    lease_token: str = ""


class TransportFailure(Exception):
    """A delivery attempt failed with a bounded, caller-safe code."""

    def __init__(self, code: str) -> None:
        if code not in TRANSPORT_ERROR_CODES or code == "lease_expired":
            raise ValueError("transport failures use a bounded code")
        super().__init__(code)
        self.code = code


class NotificationTransport(Protocol):
    def send(self, message: NotificationMessage) -> None: ...


@dataclass
class FakeNotificationTransport:
    """An in-memory transport for tests and demonstrations. It never sends anything anywhere.

    ``failures`` is consumed one code per call before any message is accepted;
    ``raise_unexpected`` simulates a transport bug that raises any exception.
    """

    failures: list[str] = field(default_factory=list)
    raise_unexpected: BaseException | None = None
    accepted: list[NotificationMessage] = field(default_factory=list)
    duplicates: int = 0
    _keys: set[str] = field(default_factory=set)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def send(self, message: NotificationMessage) -> None:
        with self._lock:
            if self.raise_unexpected is not None:
                raise self.raise_unexpected
            if self.failures:
                raise TransportFailure(self.failures.pop(0))
            if message.idempotency_key in self._keys:
                self.duplicates += 1
                return
            self._keys.add(message.idempotency_key)
            self.accepted.append(message)


def require_fake_transport(transport: object | None) -> FakeNotificationTransport | None:
    """Accept no transport or the explicitly fake one; refuse anything else."""

    if transport is None or type(transport) is FakeNotificationTransport:
        return transport  # type: ignore[return-value]
    raise TypeError("only the explicitly fake remediation notification transport is permitted")
