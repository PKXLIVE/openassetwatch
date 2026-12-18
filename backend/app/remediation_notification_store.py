"""Persistence for remediation notifications (EXPERIMENTAL).

Every row belongs to one site and every query names that site. Settings and
recipient changes are administrator actions re-authorized inside the writing
transaction against the live session, so a session revoked mid-request
cannot commit. Events are deduplicated by (site, type, source, revision);
replaying one changes nothing but its replay counter. Each eligible recipient
gets one delivery, which a dispatcher claims under a lease, sends through the
explicitly fake transport, and completes only while it still holds that
lease. Failures back off on a bounded schedule and then become dead; every
attempt and every operator action is kept in append-only history.

Nothing here changes findings, work items, verification or risk.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta
from typing import Any, Callable, Sequence
from uuid import uuid4

from sqlalchemy import text

from .operator_access import SITE_ROLES, OperatorAccessError, site_permissions
from .remediation_notification_contracts import (
    EVENT_TYPES,
    LEASE_SECONDS,
    MAX_ATTEMPTS,
    MAX_DISPATCH_BATCH,
    MAX_MANUAL_RETRIES,
    RecipientAddRequest,
    RemediationEventInput,
    SettingsUpdateRequest,
    backoff_after,
)
from .remediation_notification_render import TEMPLATE_VERSION, render, sanitize_facts
from .remediation_notification_transport import NotificationMessage, TransportFailure

MAX_PAGE = 200
MAX_OFFSET = 10_000
DELIVERY_STATUSES = ("pending", "delivering", "delivered", "dead", "cancelled")
READ_PERMISSION = "work.read"
LEASE = timedelta(seconds=LEASE_SECONDS)


class RemediationNotificationError(OperatorAccessError):
    """A bounded, caller-safe refusal, returned as ``{detail, code}``."""


def _database_clock(connection: Any) -> datetime:
    return connection.execute(text("SELECT clock_timestamp()")).scalar_one()


def _page(limit: int, offset: int) -> tuple[int, int]:
    return max(1, min(int(limit), MAX_PAGE)), max(0, min(int(offset), MAX_OFFSET))


def _readers() -> list[str]:
    return [role for role in SITE_ROLES if READ_PERMISSION in site_permissions(role)]


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex}"


# An operator may receive a site's notifications only while active and able to read that site's work.
_ELIGIBLE = """
    a.status = 'active' AND (a.administrator OR EXISTS (
        SELECT 1 FROM operator_site_grants g
        WHERE g.operator_id = a.operator_id AND g.site_id = :site_id AND g.role = ANY(:roles)))
"""


class SqlRemediationNotificationStore:
    def __init__(self, *, clock: Callable[[Any], datetime] | None = None,
                 operator_context: dict[str, Any] | None = None, engine: Any = None) -> None:
        self._clock = clock or _database_clock
        self._engine_override = engine
        self._operator = None if operator_context is None else {
            key: operator_context[key] for key in ("operator_id", "session_id", "administrator")
        }

    # ------------------------------------------------------------------ plumbing

    def _engine(self):
        if self._engine_override is not None:
            return self._engine_override
        from .database import get_engine

        return get_engine()

    def _require_site(self, connection: Any, site_id: str, *, lock: bool = False) -> None:
        suffix = " FOR SHARE" if lock else ""
        if connection.execute(text("SELECT 1 FROM sites WHERE site_id = :site_id" + suffix),
                              {"site_id": site_id}).scalar_one_or_none() is None:
            raise RemediationNotificationError(404, None, "site not found")

    def _authorize_administrator(self, connection: Any) -> str:
        """Hold the administrator's account and session until this transaction commits."""

        if self._operator is None or not self._operator["administrator"]:
            raise RemediationNotificationError(403, "permission_denied", "this action is not allowed")
        active = connection.execute(text("""
            SELECT a.operator_id FROM operator_accounts a
            JOIN operator_sessions s ON a.operator_id = s.operator_id
            WHERE a.operator_id = :operator_id AND s.session_id = :session_id
              AND a.administrator AND a.status = 'active' AND NOT a.must_change_password
              AND s.revoked_at IS NULL AND LEAST(s.expires_at, s.idle_expires_at) > clock_timestamp()
            FOR SHARE OF a, s
        """), self._operator).scalar_one_or_none()
        if active is None:
            raise RemediationNotificationError(401, "session_expired", "the session has ended; sign in again")
        return str(active)

    def _settings_row(self, connection: Any, site_id: str, *, lock: str | None = None) -> dict[str, Any] | None:
        suffix = f" FOR {lock}" if lock else ""
        row = connection.execute(text(
            "SELECT site_id, enabled, event_types, revision, updated_principal, updated_at "
            "FROM remediation_notification_settings WHERE site_id = :site_id" + suffix),
            {"site_id": site_id}).mappings().one_or_none()
        return None if row is None else dict(row)

    @staticmethod
    def _settings_view(site_id: str, row: dict[str, Any] | None) -> dict[str, Any]:
        return {
            "site_id": site_id,
            "enabled": bool(row["enabled"]) if row else False,
            "event_types": sorted(row["event_types"]) if row else [],
            "revision": int(row["revision"]) if row else 0,
            "updated_at": row["updated_at"] if row else None,
            "available_event_types": list(EVENT_TYPES),
            "channels": ["in_app"],
            "external_channels": "off",
            "status": "experimental",
        }

    def _write_settings(self, connection: Any, site_id: str, row: dict[str, Any] | None, principal: str,
                        now: datetime, *, enabled: bool | None = None,
                        event_types: Sequence[str] | None = None) -> dict[str, Any]:
        """Store new settings, or only bump the revision, and return the stored row."""

        new_enabled = bool(row["enabled"]) if enabled is None and row else bool(enabled)
        new_types = list(event_types) if event_types is not None else (list(row["event_types"]) if row else [])
        if row is None:
            connection.execute(text("""
                INSERT INTO remediation_notification_settings
                    (site_id, enabled, event_types, revision, updated_principal, updated_at)
                VALUES (:site_id, :enabled, CAST(:event_types AS JSONB), 1, :principal, :now)
            """), {"site_id": site_id, "enabled": new_enabled, "event_types": _canonical(new_types),
                   "principal": principal, "now": now})
        else:
            connection.execute(text("""
                UPDATE remediation_notification_settings
                SET enabled = :enabled, event_types = CAST(:event_types AS JSONB), revision = revision + 1,
                    updated_principal = :principal, updated_at = :now
                WHERE site_id = :site_id
            """), {"site_id": site_id, "enabled": new_enabled, "event_types": _canonical(new_types),
                   "principal": principal, "now": now})
        stored = self._settings_row(connection, site_id)
        assert stored is not None
        return stored

    def _lock_for_change(self, connection: Any, site_id: str, expected_revision: int) -> dict[str, Any] | None:
        self._require_site(connection, site_id, lock=True)
        # Serializes every settings and recipient change for the site, including the very first one, when there is
        # no settings row yet for FOR UPDATE to lock.
        connection.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                           {"key": "oaw-remediation-notification-settings:" + site_id})
        row = self._settings_row(connection, site_id, lock="UPDATE")
        if (int(row["revision"]) if row else 0) != expected_revision:
            raise RemediationNotificationError(409, "stale_revision", "the notification settings changed; reload")
        return row

    def _audit(self, connection: Any, *, site_id: str, action: str, principal: str, revision: int,
               target_id: str | None, detail: dict[str, Any], now: datetime) -> None:
        connection.execute(text("""
            INSERT INTO remediation_notification_audit
                (site_id, action, principal, settings_revision, target_id, detail, occurred_at)
            VALUES (:site_id, :action, :principal, :revision, :target_id, CAST(:detail AS JSONB), :now)
        """), {"site_id": site_id, "action": action, "principal": principal, "revision": revision,
               "target_id": target_id, "detail": _canonical(detail), "now": now})

    # ------------------------------------------------------------------ settings

    def settings(self, site_id: str) -> dict[str, Any]:
        with self._engine().connect() as connection:
            self._require_site(connection, site_id)
            return self._settings_view(site_id, self._settings_row(connection, site_id))

    def update_settings(self, site_id: str, request: SettingsUpdateRequest) -> dict[str, Any]:
        with self._engine().begin() as connection:
            principal = self._authorize_administrator(connection)
            row = self._lock_for_change(connection, site_id, request.expected_revision)
            now = self._clock(connection)
            stored = self._write_settings(connection, site_id, row, principal, now, enabled=request.enabled,
                                          event_types=request.event_types)
            self._audit(connection, site_id=site_id, action="settings_changed", principal=principal,
                        revision=int(stored["revision"]), target_id=None,
                        detail={"enabled": request.enabled, "event_types": list(request.event_types)}, now=now)
            return self._settings_view(site_id, stored)

    # ------------------------------------------------------------------ recipients

    def _recipient_rows(self, connection: Any, site_id: str, *, recipient_id: str | None = None,
                        lock: bool = False) -> list[dict[str, Any]]:
        clause = " AND r.recipient_id = :recipient_id" if recipient_id else ""
        suffix = " FOR UPDATE OF r" if lock else ""
        rows = connection.execute(text(f"""
            SELECT r.recipient_id, r.site_id, r.operator_id, r.channel, r.status, r.added_at, r.removed_at,
                   a.display_name, ({_ELIGIBLE}) AS eligible
            FROM remediation_notification_recipients r
            JOIN operator_accounts a ON a.operator_id = r.operator_id
            WHERE r.site_id = :site_id{clause}
            ORDER BY r.added_at, r.recipient_id{suffix}
        """), {"site_id": site_id, "recipient_id": recipient_id, "roles": _readers()}).mappings().all()
        return [{**dict(row), "eligible": bool(row["eligible"]) and row["status"] == "active"} for row in rows]

    def recipients(self, site_id: str) -> dict[str, Any]:
        with self._engine().connect() as connection:
            self._require_site(connection, site_id)
            row = self._settings_row(connection, site_id)
            return {"site_id": site_id, "revision": int(row["revision"]) if row else 0,
                    "items": self._recipient_rows(connection, site_id)}

    def add_recipient(self, site_id: str, request: RecipientAddRequest) -> dict[str, Any]:
        with self._engine().begin() as connection:
            principal = self._authorize_administrator(connection)
            row = self._lock_for_change(connection, site_id, request.expected_revision)
            eligible = connection.execute(text(f"""
                SELECT a.operator_id FROM operator_accounts a
                WHERE a.operator_id = :operator_id AND {_ELIGIBLE}
                FOR SHARE
            """), {"operator_id": request.operator_id, "site_id": site_id,
                   "roles": _readers()}).scalar_one_or_none()
            if eligible is None:
                raise RemediationNotificationError(
                    409, "recipient_not_eligible", "the operator cannot read remediation work on this site")
            now = self._clock(connection)
            existing = connection.execute(text("""
                SELECT recipient_id, status FROM remediation_notification_recipients
                WHERE site_id = :site_id AND operator_id = :operator_id AND channel = :channel FOR UPDATE
            """), {"site_id": site_id, "operator_id": request.operator_id,
                   "channel": request.channel}).mappings().one_or_none()
            if existing is not None and existing["status"] == "active":
                raise RemediationNotificationError(409, "recipient_exists", "the operator is already a recipient")
            if existing is None:
                recipient_id = _new_id("rnr")
                connection.execute(text("""
                    INSERT INTO remediation_notification_recipients
                        (recipient_id, site_id, operator_id, channel, status, added_principal, added_at)
                    VALUES (:recipient_id, :site_id, :operator_id, :channel, 'active', :principal, :now)
                """), {"recipient_id": recipient_id, "site_id": site_id, "operator_id": request.operator_id,
                       "channel": request.channel, "principal": principal, "now": now})
            else:
                recipient_id = existing["recipient_id"]
                connection.execute(text("""
                    UPDATE remediation_notification_recipients
                    SET status = 'active', added_principal = :principal, added_at = :now,
                        removed_principal = NULL, removed_at = NULL
                    WHERE recipient_id = :recipient_id AND site_id = :site_id
                """), {"recipient_id": recipient_id, "site_id": site_id, "principal": principal, "now": now})
            stored = self._write_settings(connection, site_id, row, principal, now)
            revision = int(stored["revision"])
            self._audit(connection, site_id=site_id, action="recipient_added", principal=principal,
                        revision=revision, target_id=recipient_id,
                        detail={"operator_id": request.operator_id, "channel": request.channel}, now=now)
            view = self._recipient_rows(connection, site_id, recipient_id=recipient_id)[0]
            return {**view, "revision": revision}

    def remove_recipient(self, site_id: str, recipient_id: str, expected_revision: int) -> dict[str, Any]:
        with self._engine().begin() as connection:
            principal = self._authorize_administrator(connection)
            row = self._lock_for_change(connection, site_id, expected_revision)
            found = self._recipient_rows(connection, site_id, recipient_id=recipient_id, lock=True)
            if not found or found[0]["status"] != "active":
                raise RemediationNotificationError(404, None, "recipient not found")
            now = self._clock(connection)
            connection.execute(text("""
                UPDATE remediation_notification_recipients
                SET status = 'removed', removed_principal = :principal, removed_at = :now
                WHERE recipient_id = :recipient_id AND site_id = :site_id
            """), {"recipient_id": recipient_id, "site_id": site_id, "principal": principal, "now": now})
            cancelled = connection.execute(text("""
                UPDATE remediation_notification_deliveries
                SET status = 'cancelled', outcome_reason = 'recipient_removed', next_attempt_at = NULL,
                    lease_token = NULL, lease_expires_at = NULL, updated_at = GREATEST(:now, created_at)
                WHERE site_id = :site_id AND recipient_id = :recipient_id AND status IN ('pending', 'delivering')
            """), {"site_id": site_id, "recipient_id": recipient_id, "now": now}).rowcount
            stored = self._write_settings(connection, site_id, row, principal, now)
            revision = int(stored["revision"])
            self._audit(connection, site_id=site_id, action="recipient_removed", principal=principal,
                        revision=revision, target_id=recipient_id,
                        detail={"operator_id": found[0]["operator_id"], "cancelled_deliveries": int(cancelled)},
                        now=now)
            view = self._recipient_rows(connection, site_id, recipient_id=recipient_id)[0]
            return {**view, "revision": revision, "cancelled_deliveries": int(cancelled)}

    def eligible_recipient_count(self, site_id: str) -> int:
        with self._engine().connect() as connection:
            self._require_site(connection, site_id)
            return sum(1 for row in self._recipient_rows(connection, site_id) if row["eligible"])

    # ------------------------------------------------------------------ events

    def record_event(self, event: RemediationEventInput, *, connection: Any = None) -> dict[str, Any]:
        """Record one remediation change and queue its deliveries, exactly once per change.

        Pass ``connection`` to join the transaction that commits the change
        itself, so the event exists if and only if the change does.
        """

        if connection is not None:
            return self._record(connection, event)
        with self._engine().begin() as owned:
            return self._record(owned, event)

    def _record(self, connection: Any, event: RemediationEventInput) -> dict[str, Any]:
        facts, redactions = sanitize_facts(event.event_type, event.facts)
        facts_sha256 = hashlib.sha256(_canonical({"event_type": event.event_type, "facts": facts}).encode()).hexdigest()
        dedup_key = event.dedup_key()
        self._require_site(connection, event.site_id, lock=True)
        now = self._clock(connection)
        settings = self._settings_row(connection, event.site_id, lock="SHARE")
        recipients: list[dict[str, Any]] = []
        if settings is None or not settings["enabled"]:
            disposition = "suppressed_disabled"
        elif event.event_type not in settings["event_types"]:
            disposition = "suppressed_unsubscribed"
        else:
            recipients = [row for row in self._recipient_rows(connection, event.site_id) if row["eligible"]]
            disposition = "queued" if recipients else "suppressed_no_recipients"
        event_id = _new_id("rne")
        inserted = connection.execute(text("""
            INSERT INTO remediation_notification_events
                (event_id, site_id, event_type, source_id, source_revision, dedup_key, facts, facts_sha256,
                 redactions, template_version, disposition, occurred_at, recorded_at, replay_count)
            VALUES (:event_id, :site_id, :event_type, :source_id, :source_revision, :dedup_key,
                    CAST(:facts AS JSONB), :facts_sha256, CAST(:redactions AS JSONB), :template_version,
                    :disposition, :occurred_at, :now, 0)
            ON CONFLICT (site_id, dedup_key) DO NOTHING
            RETURNING event_id
        """), {"event_id": event_id, "site_id": event.site_id, "event_type": event.event_type,
               "source_id": event.source_id, "source_revision": event.source_revision, "dedup_key": dedup_key,
               "facts": _canonical(facts), "facts_sha256": facts_sha256, "redactions": _canonical(redactions),
               "template_version": TEMPLATE_VERSION, "disposition": disposition, "occurred_at": event.occurred_at,
               "now": now}).scalar_one_or_none()
        if inserted is None:
            existing = connection.execute(text("""
                SELECT event_id, facts_sha256 FROM remediation_notification_events
                WHERE site_id = :site_id AND dedup_key = :dedup_key FOR UPDATE
            """), {"site_id": event.site_id, "dedup_key": dedup_key}).mappings().one()
            if existing["facts_sha256"] != facts_sha256:
                raise RemediationNotificationError(
                    409, "event_replay_mismatch", "a different change was already recorded for this source revision")
            connection.execute(text("""
                UPDATE remediation_notification_events
                SET replay_count = replay_count + 1, last_replayed_at = :now
                WHERE event_id = :event_id AND site_id = :site_id
            """), {"event_id": existing["event_id"], "site_id": event.site_id, "now": now})
            return {"event": self._event(connection, event.site_id, existing["event_id"]), "replayed": True}
        for recipient in recipients:
            connection.execute(text("""
                INSERT INTO remediation_notification_deliveries
                    (delivery_id, site_id, event_id, recipient_id, operator_id, channel, status, attempts,
                     max_attempts, manual_retries, next_attempt_at, created_at, updated_at)
                VALUES (:delivery_id, :site_id, :event_id, :recipient_id, :operator_id, :channel, 'pending', 0,
                        :max_attempts, 0, :now, :now, :now)
            """), {"delivery_id": _new_id("rnd"), "site_id": event.site_id, "event_id": event_id,
                   "recipient_id": recipient["recipient_id"], "operator_id": recipient["operator_id"],
                   "channel": recipient["channel"], "max_attempts": MAX_ATTEMPTS, "now": now})
        return {"event": self._event(connection, event.site_id, event_id), "replayed": False}

    _EVENT_COLUMNS = """
        e.event_id, e.site_id, e.event_type, e.source_id, e.source_revision, e.disposition, e.facts,
        e.redactions, e.template_version, e.occurred_at, e.recorded_at, e.replay_count, e.last_replayed_at
    """

    @staticmethod
    def _event_view(row: dict[str, Any], counts: dict[str, int] | None = None) -> dict[str, Any]:
        view = {key: row[key] for key in ("event_id", "site_id", "event_type", "source_id", "disposition",
                                          "template_version", "occurred_at", "recorded_at", "last_replayed_at")}
        view.update(source_revision=int(row["source_revision"]), replay_count=int(row["replay_count"]),
                    redactions=list(row["redactions"]))
        view["deliveries"] = {status: int((counts or {}).get(status, 0)) for status in DELIVERY_STATUSES}
        return view

    def _event(self, connection: Any, site_id: str, event_id: str) -> dict[str, Any]:
        row = connection.execute(text(f"SELECT {self._EVENT_COLUMNS} FROM remediation_notification_events e "
                                      "WHERE e.site_id = :site_id AND e.event_id = :event_id"),
                                 {"site_id": site_id, "event_id": event_id}).mappings().one_or_none()
        if row is None:
            raise RemediationNotificationError(404, None, "event not found")
        counts = dict(connection.execute(text("""
            SELECT status, count(*) FROM remediation_notification_deliveries
            WHERE site_id = :site_id AND event_id = :event_id GROUP BY status
        """), {"site_id": site_id, "event_id": event_id}).all())
        return self._event_view(dict(row), counts)

    def event_for_preview(self, site_id: str, event_id: str) -> dict[str, Any]:
        with self._engine().connect() as connection:
            self._require_site(connection, site_id)
            row = connection.execute(text(f"SELECT {self._EVENT_COLUMNS} FROM remediation_notification_events e "
                                          "WHERE e.site_id = :site_id AND e.event_id = :event_id"),
                                     {"site_id": site_id, "event_id": event_id}).mappings().one_or_none()
            if row is None:
                raise RemediationNotificationError(404, None, "event not found")
            return dict(row)

    def list_events(self, site_id: str, *, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        limit, offset = _page(limit, offset)
        with self._engine().connect() as connection:
            self._require_site(connection, site_id)
            total = connection.execute(text("SELECT count(*) FROM remediation_notification_events "
                                            "WHERE site_id = :site_id"), {"site_id": site_id}).scalar_one()
            rows = connection.execute(text(f"""
                SELECT {self._EVENT_COLUMNS} FROM remediation_notification_events e
                WHERE e.site_id = :site_id ORDER BY e.recorded_at DESC, e.event_id DESC
                LIMIT :limit OFFSET :offset
            """), {"site_id": site_id, "limit": limit, "offset": offset}).mappings().all()
            counts: dict[str, dict[str, int]] = {}
            if rows:
                for event_id, status, count in connection.execute(text("""
                    SELECT event_id, status, count(*) FROM remediation_notification_deliveries
                    WHERE site_id = :site_id AND event_id = ANY(:ids) GROUP BY event_id, status
                """), {"site_id": site_id, "ids": [row["event_id"] for row in rows]}).all():
                    counts.setdefault(event_id, {})[status] = int(count)
            items = [self._event_view(dict(row), counts.get(row["event_id"])) for row in rows]
        return {"site_id": site_id, "items": items, "total": int(total), "limit": limit, "offset": offset,
                "truncated": offset + len(items) < int(total)}

    # ------------------------------------------------------------------ deliveries

    _DELIVERY_COLUMNS = """
        d.delivery_id, d.site_id, d.event_id, d.recipient_id, d.operator_id, d.channel, d.status, d.attempts,
        d.max_attempts, d.manual_retries, d.next_attempt_at, d.lease_expires_at, d.last_error_code,
        d.outcome_reason, d.created_at, d.updated_at, d.delivered_at
    """

    def _delivery_views(self, connection: Any, site_id: str, rows: Sequence[Any]) -> list[dict[str, Any]]:
        history: dict[str, list[dict[str, Any]]] = {}
        if rows:
            for attempt in connection.execute(text("""
                SELECT delivery_id, attempt_number, outcome, error_code, started_at, finished_at
                FROM remediation_notification_attempts
                WHERE site_id = :site_id AND delivery_id = ANY(:ids) ORDER BY delivery_id, attempt_number
            """), {"site_id": site_id, "ids": [row["delivery_id"] for row in rows]}).mappings().all():
                entry = dict(attempt)
                history.setdefault(entry.pop("delivery_id"), []).append(entry)
        return [{**dict(row), "history": history.get(row["delivery_id"], [])} for row in rows]

    def list_deliveries(self, site_id: str, *, status: str | None = None, limit: int = 50,
                        offset: int = 0, reveal_recipients: bool = False) -> dict[str, Any]:
        """Deliveries of one site. Who receives them is shown only when ``reveal_recipients`` is set."""

        limit, offset = _page(limit, offset)
        if status is not None and status not in DELIVERY_STATUSES:
            raise RemediationNotificationError(400, None, "unknown delivery status")
        clause = " AND d.status = :status" if status else ""
        params = {"site_id": site_id, "status": status, "limit": limit, "offset": offset}
        with self._engine().connect() as connection:
            self._require_site(connection, site_id)
            total = connection.execute(text("SELECT count(*) FROM remediation_notification_deliveries d "
                                            "WHERE d.site_id = :site_id" + clause), params).scalar_one()
            rows = connection.execute(text(f"""
                SELECT {self._DELIVERY_COLUMNS} FROM remediation_notification_deliveries d
                WHERE d.site_id = :site_id{clause}
                ORDER BY d.created_at DESC, d.delivery_id DESC LIMIT :limit OFFSET :offset
            """), params).mappings().all()
            items = self._delivery_views(connection, site_id, rows)
        if not reveal_recipients:
            items = [{**item, "recipient_id": None, "operator_id": None} for item in items]
        return {"site_id": site_id, "items": items, "total": int(total), "limit": limit, "offset": offset,
                "truncated": offset + len(items) < int(total)}

    def retry_delivery(self, site_id: str, delivery_id: str, expected_attempts: int) -> dict[str, Any]:
        """Give a delivery whose retries ran out exactly one more attempt."""

        with self._engine().begin() as connection:
            principal = self._authorize_administrator(connection)
            self._require_site(connection, site_id, lock=True)
            row = connection.execute(text(f"""
                SELECT {self._DELIVERY_COLUMNS} FROM remediation_notification_deliveries d
                WHERE d.site_id = :site_id AND d.delivery_id = :delivery_id FOR UPDATE
            """), {"site_id": site_id, "delivery_id": delivery_id}).mappings().one_or_none()
            if row is None:
                raise RemediationNotificationError(404, None, "delivery not found")
            if int(row["attempts"]) != expected_attempts:
                raise RemediationNotificationError(409, "stale_revision", "the delivery changed; reload")
            if (row["status"] != "dead" or row["outcome_reason"] != "retries_exhausted"
                    or int(row["manual_retries"]) >= MAX_MANUAL_RETRIES):
                raise RemediationNotificationError(409, "delivery_not_retryable", "this delivery cannot be retried")
            now = self._clock(connection)
            connection.execute(text("""
                UPDATE remediation_notification_deliveries
                SET status = 'pending', next_attempt_at = :now, outcome_reason = NULL,
                    max_attempts = attempts + 1, manual_retries = manual_retries + 1,
                    updated_at = GREATEST(:now, created_at)
                WHERE site_id = :site_id AND delivery_id = :delivery_id
            """), {"site_id": site_id, "delivery_id": delivery_id, "now": now})
            settings = self._settings_row(connection, site_id)
            self._audit(connection, site_id=site_id, action="delivery_retried", principal=principal,
                        revision=int(settings["revision"]) if settings else 0, target_id=delivery_id,
                        detail={"attempts": int(row["attempts"]), "manual_retry": int(row["manual_retries"]) + 1},
                        now=now)
            updated = connection.execute(text(f"""
                SELECT {self._DELIVERY_COLUMNS} FROM remediation_notification_deliveries d
                WHERE d.site_id = :site_id AND d.delivery_id = :delivery_id
            """), {"site_id": site_id, "delivery_id": delivery_id}).mappings().all()
            return self._delivery_views(connection, site_id, updated)[0]

    # ------------------------------------------------------------------ dispatch

    def _claim(self, site_id: str, limit: int) -> tuple[str, list[NotificationMessage], dict[str, int]]:
        counts = {"cancelled": 0, "recovered": 0, "dead": 0}
        limit = max(1, min(int(limit), MAX_DISPATCH_BATCH))
        with self._engine().begin() as connection:
            # An operator-requested dispatch is re-authorized here, so a session revoked after the HTTP check
            # claims and sends nothing; its audit row commits with the claims it describes.
            principal = self._authorize_administrator(connection) if self._operator is not None else None
            self._require_site(connection, site_id)
            settings = self._settings_row(connection, site_id, lock="SHARE")
            now = self._clock(connection)
            if settings is None or not settings["enabled"]:
                self._audit_dispatch(connection, site_id, principal, settings, "disabled", 0, counts, now)
                return "disabled", [], counts
            rows = connection.execute(text("""
                SELECT d.delivery_id, d.recipient_id, d.operator_id, d.channel, d.status, d.attempts,
                       d.max_attempts, d.lease_expires_at, e.event_type, e.facts
                FROM remediation_notification_deliveries d
                JOIN remediation_notification_events e ON e.site_id = d.site_id AND e.event_id = d.event_id
                WHERE d.site_id = :site_id
                  AND ((d.status = 'pending' AND d.next_attempt_at <= :now)
                       OR (d.status = 'delivering' AND d.lease_expires_at <= :now))
                ORDER BY COALESCE(d.next_attempt_at, d.lease_expires_at), d.delivery_id
                LIMIT :limit
                FOR UPDATE OF d SKIP LOCKED
            """), {"site_id": site_id, "now": now, "limit": limit}).mappings().all()
            eligible = {row["recipient_id"]: row for row in self._recipient_rows(connection, site_id)}
            messages: list[NotificationMessage] = []
            for row in rows:
                key = {"site_id": site_id, "delivery_id": row["delivery_id"], "now": now}
                attempts = int(row["attempts"])
                if row["status"] == "delivering":
                    # The previous worker never reported back: that attempt failed.
                    counts["recovered"] += 1
                    self._attempt(connection, site_id, row["delivery_id"], attempts, "lease_expired",
                                  "lease_expired", row["lease_expires_at"] - LEASE, now)
                    if attempts >= int(row["max_attempts"]):
                        counts["dead"] += 1
                        connection.execute(text("""
                            UPDATE remediation_notification_deliveries
                            SET status = 'dead', outcome_reason = 'retries_exhausted', lease_token = NULL,
                                lease_expires_at = NULL, last_error_code = 'lease_expired', updated_at = GREATEST(:now, created_at)
                            WHERE site_id = :site_id AND delivery_id = :delivery_id
                        """), key)
                        continue
                recipient = eligible.get(row["recipient_id"])
                if recipient is None or not recipient["eligible"]:
                    reason = "recipient_removed" if recipient is None or recipient["status"] != "active" \
                        else "recipient_unauthorized"
                    counts["cancelled"] += 1
                    connection.execute(text("""
                        UPDATE remediation_notification_deliveries
                        SET status = 'cancelled', outcome_reason = :reason, next_attempt_at = NULL,
                            lease_token = NULL, lease_expires_at = NULL, updated_at = GREATEST(:now, created_at)
                        WHERE site_id = :site_id AND delivery_id = :delivery_id
                    """), {**key, "reason": reason})
                    continue
                token = uuid4().hex
                connection.execute(text("""
                    UPDATE remediation_notification_deliveries
                    SET status = 'delivering', attempts = attempts + 1, next_attempt_at = NULL,
                        lease_token = :token, lease_expires_at = :expires, updated_at = GREATEST(:now, created_at),
                        last_error_code = CASE WHEN status = 'delivering' THEN 'lease_expired'
                                               ELSE last_error_code END
                    WHERE site_id = :site_id AND delivery_id = :delivery_id
                """), {**key, "token": token, "expires": now + LEASE})
                rendered = render(row["event_type"], dict(row["facts"]), site_id=site_id)
                messages.append(NotificationMessage(
                    delivery_id=row["delivery_id"], idempotency_key=row["delivery_id"], site_id=site_id,
                    operator_id=row["operator_id"], channel=row["channel"], subject=rendered["subject"],
                    text=rendered["text"], html=rendered["html"], template_version=rendered["template_version"],
                    attempt=attempts + 1, lease_token=token))
            self._audit_dispatch(connection, site_id, principal, settings, "completed", len(messages), counts, now)
            return "completed", messages, counts

    def _audit_dispatch(self, connection: Any, site_id: str, principal: str | None, settings: dict[str, Any] | None,
                        state: str, claimed: int, counts: dict[str, int], now: datetime) -> None:
        if principal is None:
            return
        self._audit(connection, site_id=site_id, action="dispatch_run", principal=principal,
                    revision=int(settings["revision"]) if settings else 0, target_id=None,
                    detail={"state": state, "claimed": claimed, **counts}, now=now)

    def claim_due(self, site_id: str, *, limit: int = 20) -> list[NotificationMessage]:
        """Lease due deliveries for sending. Each must be completed with ``complete_delivery``."""

        return self._claim(site_id, limit)[1]

    @staticmethod
    def _attempt(connection: Any, site_id: str, delivery_id: str, number: int, outcome: str,
                 error_code: str | None, started_at: datetime, finished_at: datetime) -> None:
        connection.execute(text("""
            INSERT INTO remediation_notification_attempts
                (delivery_id, attempt_number, site_id, outcome, error_code, started_at, finished_at)
            VALUES (:delivery_id, :number, :site_id, :outcome, :error_code, :started_at, :finished_at)
        """), {"delivery_id": delivery_id, "number": number, "site_id": site_id, "outcome": outcome,
               "error_code": error_code, "started_at": min(started_at, finished_at), "finished_at": finished_at})

    def complete_delivery(self, message: NotificationMessage, *, error: str | None) -> str | bool:
        """Record the outcome of a leased attempt. False when the lease was lost to another worker."""

        with self._engine().begin() as connection:
            row = connection.execute(text("""
                SELECT attempts, max_attempts, lease_expires_at FROM remediation_notification_deliveries
                WHERE site_id = :site_id AND delivery_id = :delivery_id AND status = 'delivering'
                  AND lease_token = :token
                FOR UPDATE
            """), {"site_id": message.site_id, "delivery_id": message.delivery_id,
                   "token": message.lease_token}).mappings().one_or_none()
            if row is None:
                return False
            now = self._clock(connection)
            attempts = int(row["attempts"])
            started = row["lease_expires_at"] - LEASE
            key = {"site_id": message.site_id, "delivery_id": message.delivery_id, "now": now}
            if error is None:
                self._attempt(connection, message.site_id, message.delivery_id, attempts, "delivered", None,
                              started, now)
                connection.execute(text("""
                    UPDATE remediation_notification_deliveries
                    SET status = 'delivered', delivered_at = :now, lease_token = NULL, lease_expires_at = NULL,
                        updated_at = GREATEST(:now, created_at)
                    WHERE site_id = :site_id AND delivery_id = :delivery_id
                """), key)
                return "delivered"
            self._attempt(connection, message.site_id, message.delivery_id, attempts, "failed", error, started, now)
            if attempts >= int(row["max_attempts"]):
                connection.execute(text("""
                    UPDATE remediation_notification_deliveries
                    SET status = 'dead', outcome_reason = 'retries_exhausted', last_error_code = :error,
                        lease_token = NULL, lease_expires_at = NULL, updated_at = GREATEST(:now, created_at)
                    WHERE site_id = :site_id AND delivery_id = :delivery_id
                """), {**key, "error": error})
                return "dead"
            connection.execute(text("""
                UPDATE remediation_notification_deliveries
                SET status = 'pending', next_attempt_at = :next, last_error_code = :error,
                    lease_token = NULL, lease_expires_at = NULL, updated_at = GREATEST(:now, created_at)
                WHERE site_id = :site_id AND delivery_id = :delivery_id
            """), {**key, "error": error, "next": now + backoff_after(attempts)})
            return "failed"

    def dispatch(self, site_id: str, transport: Any, *, limit: int = 20) -> dict[str, Any]:
        """Send the site's due deliveries once each through ``transport``."""

        state, messages, counts = self._claim(site_id, limit)
        summary = {"site_id": site_id, "state": state, "claimed": len(messages), "delivered": 0, "failed": 0,
                   **counts}
        for message in messages:
            try:
                transport.send(message)
                error = None
            except TransportFailure as failure:
                error = failure.code
            except Exception:  # A transport bug is a failed attempt; its text is never stored.
                error = "transport_error"
            outcome = self.complete_delivery(message, error=error)
            if outcome in ("delivered", "failed", "dead"):
                summary[outcome] += 1
        return summary

    # ------------------------------------------------------------------ audit

    def list_audit(self, site_id: str, *, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        limit, offset = _page(limit, offset)
        with self._engine().connect() as connection:
            self._require_site(connection, site_id)
            total = connection.execute(text("SELECT count(*) FROM remediation_notification_audit "
                                            "WHERE site_id = :site_id"), {"site_id": site_id}).scalar_one()
            rows = connection.execute(text("""
                SELECT audit_id, site_id, action, principal, settings_revision, target_id, detail, occurred_at
                FROM remediation_notification_audit WHERE site_id = :site_id
                ORDER BY audit_id LIMIT :limit OFFSET :offset
            """), {"site_id": site_id, "limit": limit, "offset": offset}).mappings().all()
        items = [dict(row) for row in rows]
        return {"site_id": site_id, "items": items, "total": int(total), "limit": limit, "offset": offset,
                "truncated": offset + len(items) < int(total)}
