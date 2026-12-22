"""Persistence for web page monitoring (EXPERIMENTAL lane).

Watches, immutable captures, and an append-only digest-chained event history
live in migration ``0027_web_monitoring``. Nothing here performs
a network call: captures are imported metadata.

Authority and scope. Every change runs in one READ COMMITTED transaction
that, after taking the watch's advisory lock and reading the database clock:

- re-reads the signed-in operator's active account, current session and site
  grant ``FOR SHARE`` and requires the needed permissions, holding those rows
  until commit, so a revocation either commits first and the change is
  refused, or waits for the change;
- evaluates the existing external scope guard for the watch's exact host
  (capability ``provider-observation-lookup``, provider = the watch's source)
  on the scope row read ``FOR SHARE``, so a scope change cannot interleave;
- refuses a watch whose history disagrees with its audit chain.

Reads take the advisory lock shared, judge the scope at the database clock,
and disclose a capture only while the scope is current and only if it was
recorded under the current approval (a scope revision at or after the latest
``verified`` event; a renewal continues an approval, a rejection ends it).
Everything else is counted as withheld.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime
from typing import Any, Callable, Mapping

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from .external_scope import ScopeValueError, evaluate_guard, normalize_scope
from .external_scope_store import SqlExternalScopeStore
from .operator_access import global_permissions, site_permissions
from .web_monitoring import (
    GENESIS_DIGEST,
    MAX_CAPTURES_PER_WATCH,
    MAX_WATCHES_PER_SITE,
    WebMonitoringValueError,
    _aware,
    capture_digest,
    check_history,
    derive_watch,
    event_digest,
    normalize_capture,
    normalize_watch_url,
    watch_state_digest,
)

CAPABILITY = "provider-observation-lookup"
READ_PERMISSIONS = ("exposure.read", "scope.read")
WRITE_PERMISSIONS = ("exposure.manage", "scope.read")
# First key of the two-key advisory locks of this lane ("OAWM").
_LOCK_NAMESPACE = 0x4F41574D
Clock = Callable[[Any], datetime]

_WATCH_FIELDS = ("watch_id", "site_id", "url", "scheme", "host", "port", "source", "asset_id", "enabled",
                 "revision", "created_by", "created_at", "updated_at")
_CAPTURE_FIELDS = (
    "capture_id", "watch_id", "site_id", "source", "source_record_id", "request_sha256", "captured_at",
    "recorded_at", "recorded_by", "outcome", "kind", "status_code", "content_type", "final_url", "body_sha256",
    "body_bytes", "truncated", "scripts", "screenshot_sha256", "content_hash", "scope_id", "scope_revision",
)
_EVENT_FIELDS = ("event_id", "watch_id", "site_id", "revision", "event_type", "capture_id", "subject_digest",
                 "actor_id", "reason", "occurred_at", "previous_digest", "event_digest")


class WebMonitoringError(Exception):
    """Bounded, caller-safe failure with an HTTP status and a stable code."""

    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


def database_clock(connection: Any) -> datetime:
    return connection.execute(text("SELECT clock_timestamp()")).scalar_one()


def project_watch(row: Mapping[str, Any]) -> dict[str, Any]:
    watch = {field: row[field] for field in _WATCH_FIELDS}
    watch["port"], watch["revision"] = int(watch["port"]), int(watch["revision"])
    watch["service_key"] = f"tcp/{watch['port']}"
    return watch


def project_capture(row: Mapping[str, Any]) -> dict[str, Any]:
    capture = {field: row[field] for field in _CAPTURE_FIELDS}
    capture["scripts"] = list(capture["scripts"])
    capture["scope_revision"] = int(capture["scope_revision"])
    if capture["body_bytes"] is not None:
        capture["body_bytes"] = int(capture["body_bytes"])
    return capture


def project_event(row: Mapping[str, Any]) -> dict[str, Any]:
    return {field: (int(row[field]) if field in {"event_id", "revision"} else row[field]) for field in _EVENT_FIELDS}


def approval_start(events: list[Mapping[str, Any]]) -> int | None:
    """The scope revision the current approval began at.

    A verification starts an approval. A renewal continues it only while the
    previous approval had not yet expired; a renewal after the lapse starts a
    new one, so captures recorded before the lapse stay withheld.
    """

    start, previous = None, None
    for event in events:
        if event["event_type"] == "verified":
            start = int(event["revision"])
        elif event["event_type"] == "renewed" and (
                previous is None or previous["expires_at"] is None
                or event["occurred_at"] >= previous["expires_at"]):
            start = int(event["revision"])
        previous = event
    return start


def disclosed(record: Mapping[str, Any], decision: Mapping[str, Any], start: int | None) -> bool:
    """Whether a capture may be shown: recorded under the scope approval that is current now."""

    return (bool(decision["allowed"]) and record["scope_id"] == decision["scope_id"] and start is not None
            and int(record["scope_revision"]) >= start)


_DUPLICATE_SOURCE_RECORD = "web_monitor_captures_site_id_source_source_record_id_key"


def integrity_refusal(exc: IntegrityError) -> WebMonitoringError | None:
    """The caller-safe refusal for an integrity failure, or None when it is not the caller's to fix."""

    orig = getattr(exc, "orig", None)
    pgcode = getattr(orig, "pgcode", None)
    constraint = getattr(getattr(orig, "diag", None), "constraint_name", None)
    if pgcode == "23505" and constraint == _DUPLICATE_SOURCE_RECORD:
        # Another watch took this source record identity concurrently.
        return WebMonitoringError(409, "replay_mismatch", "this source record was recorded differently")
    if pgcode == "23503":
        # The watch or its site was removed while the capture was written.
        return WebMonitoringError(404, "not_found", "watch not found in this site")
    return None


class SqlWebMonitoringStore:
    def __init__(self, *, clock: Clock = database_clock) -> None:
        self._clock = clock

    def _engine(self):
        from .database import get_engine

        return get_engine()

    def _transaction(self):
        return self._engine().execution_options(isolation_level="READ COMMITTED").begin()

    # ------------------------------------------------------------- helpers

    @staticmethod
    def _site_exists(connection: Any, site_id: str) -> bool:
        return connection.execute(text("SELECT 1 FROM sites WHERE site_id = :site FOR KEY SHARE"),
                                  {"site": site_id}).first() is not None

    @staticmethod
    def _lock(connection: Any, key: list[str], *, shared: bool) -> None:
        function = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
        connection.execute(text(f"SELECT {function}(:namespace, hashtext(:key))"),
                           {"namespace": _LOCK_NAMESPACE, "key": json.dumps(key)})

    def _hold_operator(self, connection: Any, operator: Mapping[str, Any], site_id: str,
                       permissions: tuple[str, ...]) -> datetime:
        """Re-check, and hold until commit, the account, session and grant that authorize this change."""

        account = connection.execute(
            text("SELECT administrator FROM operator_accounts WHERE operator_id = :id AND status = 'active'"
                 " FOR SHARE"), {"id": operator["operator_id"]}).mappings().first()
        session = connection.execute(
            text("SELECT idle_expires_at, expires_at FROM operator_sessions WHERE session_id = :sid AND operator_id = :id"
                 " AND revoked_at IS NULL FOR SHARE"),
            {"sid": operator["session_id"], "id": operator["operator_id"]}).mappings().first()
        if account is None or session is None:
            raise WebMonitoringError(401, "session_expired", "the session has ended; sign in again")
        administrator = bool(account["administrator"])
        if administrator != bool(operator["administrator"]):
            raise WebMonitoringError(403, "permission_denied", "this action is not allowed")
        if administrator:
            granted = set(global_permissions(True))
        else:
            role = connection.execute(
                text("SELECT role FROM operator_site_grants WHERE operator_id = :id AND site_id = :site FOR SHARE"),
                {"id": operator["operator_id"], "site": site_id}).scalar()
            if role is None:
                raise WebMonitoringError(404, "not_found", "site not found")
            granted = set(site_permissions(role))
        if not set(permissions) <= granted:
            raise WebMonitoringError(403, "permission_denied", "this action is not allowed")
        # The session may expire while waiting for any of the authority locks.
        now = _aware(self._clock(connection), "now")
        if session["idle_expires_at"] <= now or session["expires_at"] <= now:
            raise WebMonitoringError(401, "session_expired", "the session has ended; sign in again")
        return now

    @staticmethod
    def _asset_host_bound(connection: Any, site_id: str, asset_id: str, host: str) -> bool | None:
        """Require an exact current inventory hostname; never infer host ownership from a capture."""
        asset = connection.execute(
            text("SELECT hostname FROM control_tower_assets WHERE site_id = :site AND asset_id = :asset FOR SHARE"),
            {"site": site_id, "asset": asset_id}).mappings().first()
        if asset is None:
            return None
        if not asset["hostname"]:
            return False
        try:
            return normalize_scope("fqdn", asset["hostname"]) == host
        except ScopeValueError:
            return False

    def _scope(self, connection: Any, site_id: str, host: str, source: str, *, lock: bool,
               operator: Mapping[str, Any] | None = None):
        """The guard decision for the watch's exact host, and the revision its current approval began at."""

        row = connection.execute(
            text("SELECT * FROM external_scopes WHERE site_id = :site AND scope_type = 'fqdn'"
                 " AND scope_value = :host" + (" FOR SHARE" if lock else "")),
            {"site": site_id, "host": host}).mappings().first()
        row = dict(row) if row is not None else None
        latest = SqlExternalScopeStore._latest_event(connection, row["scope_id"]) if row is not None else None
        start = None
        if row is not None:
            events = connection.execute(
                text("SELECT revision, event_type, expires_at, occurred_at FROM external_scope_events"
                     " WHERE scope_id = :id ORDER BY revision"), {"id": row["scope_id"]}).mappings().all()
            start = approval_start(events)
        # Sample the clock after the scope row lock, and recheck the already-locked session for writes.
        now = (self._hold_operator(connection, operator, site_id, WRITE_PERMISSIONS)
               if operator is not None else _aware(self._clock(connection), "now"))
        decision = evaluate_guard(row, latest, capability=CAPABILITY, provider=source, at=now)
        return decision, start, now

    @staticmethod
    def _load(connection: Any, site_id: str, watch_id: str, *, lock: bool):
        watch = connection.execute(
            text("SELECT * FROM web_monitor_watches WHERE site_id = :site AND watch_id = :id"
                 + (" FOR UPDATE" if lock else "")), {"site": site_id, "id": watch_id}).mappings().first()
        if watch is None:
            return None, [], []
        params = {"site": site_id, "id": watch_id}
        captures = [project_capture(row) for row in connection.execute(
            text("SELECT * FROM web_monitor_captures WHERE site_id = :site AND watch_id = :id"
                 " ORDER BY captured_at, recorded_at, capture_id"), params).mappings()]
        events = [project_event(row) for row in connection.execute(
            text("SELECT * FROM web_monitor_events WHERE site_id = :site AND watch_id = :id ORDER BY revision"),
            params).mappings()]
        return dict(watch), captures, events

    def _locked(self, connection: Any, site_id: str, watch_id: str, operator: Mapping[str, Any]):
        """Lock one watch for a change; return its state, history, and the database clock."""

        if not self._site_exists(connection, site_id):
            raise WebMonitoringError(404, "not_found", "watch not found in this site")
        self._lock(connection, ["watch", watch_id], shared=False)
        self._hold_operator(connection, operator, site_id, WRITE_PERMISSIONS)
        watch, captures, events = self._load(connection, site_id, watch_id, lock=True)
        now = self._hold_operator(connection, operator, site_id, WRITE_PERMISSIONS)
        if watch is None:
            raise WebMonitoringError(404, "not_found", "watch not found in this site")
        ok, _ = check_history(watch, captures, events)
        if not ok:
            raise WebMonitoringError(409, "history_inconsistent",
                                     "this watch disagrees with its history; changes are refused")
        if events and now < events[-1]["occurred_at"]:
            raise WebMonitoringError(409, "clock_backwards", "the database clock is behind this watch; retry later")
        return watch, captures, events, now

    @staticmethod
    def _append(connection: Any, watch: Mapping[str, Any], events: list[dict[str, Any]], *, event_type: str,
                subject: str, capture_id: str | None, actor: str, reason: str, at: datetime) -> dict[str, Any]:
        event = {"watch_id": watch["watch_id"], "site_id": watch["site_id"], "revision": len(events) + 1,
                 "event_type": event_type, "capture_id": capture_id, "subject_digest": subject, "actor_id": actor,
                 "reason": reason, "occurred_at": at,
                 "previous_digest": events[-1]["event_digest"] if events else GENESIS_DIGEST}
        event["event_digest"] = event_digest(event)
        row = connection.execute(
            text("INSERT INTO web_monitor_events (watch_id, site_id, revision, event_type, capture_id,"
                 " subject_digest, actor_id, reason, occurred_at, previous_digest, event_digest) VALUES"
                 " (:watch_id, :site_id, :revision, :event_type, :capture_id, :subject_digest, :actor_id, :reason,"
                 " :occurred_at, :previous_digest, :event_digest) RETURNING *"), event).mappings().one()
        return project_event(row)

    @staticmethod
    def _advance(connection: Any, watch: Mapping[str, Any], *, enabled: bool, at: datetime) -> dict[str, Any]:
        row = connection.execute(
            text("UPDATE web_monitor_watches SET enabled = :enabled, revision = revision + 1,"
                 " updated_at = GREATEST(updated_at, :at) WHERE watch_id = :id AND revision = :revision"
                 " RETURNING *"),
            {"enabled": enabled, "at": at, "id": watch["watch_id"], "revision": watch["revision"]}).mappings().first()
        if row is None:
            raise WebMonitoringError(409, "revision_conflict", "the watch changed concurrently")
        return dict(row)

    # --------------------------------------------------------------- reads

    def list_watches(self, site_id: str, *, limit: int, offset: int) -> dict[str, Any] | None:
        limit, offset = max(1, min(int(limit), 200)), max(0, min(int(offset), 10_000))
        with self._transaction() as connection:
            if not self._site_exists(connection, site_id):
                return None
            total = int(connection.execute(text("SELECT count(*) FROM web_monitor_watches WHERE site_id = :site"),
                                           {"site": site_id}).scalar_one())
            rows = connection.execute(
                text("SELECT * FROM web_monitor_watches WHERE site_id = :site ORDER BY url, watch_id"
                     " LIMIT :limit OFFSET :offset"), {"site": site_id, "limit": limit, "offset": offset}).mappings()
            items = [project_watch(row) for row in rows]
        return {"items": items, "total": total, "limit": limit, "offset": offset,
                "truncated": offset + len(items) < total}

    def watch_view(self, site_id: str, watch_id: str, *, as_of: datetime | None = None,
                   include_asset_binding: bool = False) -> dict[str, Any] | None:
        """The watch and its history as known before ``as_of``; None when the watch is not in the site."""

        if as_of is not None:
            try:
                as_of = _aware(as_of, "as_of")
            except WebMonitoringValueError as exc:
                raise WebMonitoringError(400, "invalid_cutoff", str(exc)) from exc
        with self._transaction() as connection:
            if not self._site_exists(connection, site_id):
                return None
            self._lock(connection, ["watch", watch_id], shared=True)
            now = _aware(self._clock(connection), "now")
            if as_of is None:
                as_of = now
            elif as_of > now:
                raise WebMonitoringError(400, "invalid_cutoff", "as_of cannot be in the future")
            watch, captures, events = self._load(connection, site_id, watch_id, lock=False)
            if watch is None:
                return None
            asset_bound = (include_asset_binding and watch["asset_id"] is not None and
                           self._asset_host_bound(connection, site_id, watch["asset_id"], watch["host"]) is True)
            # Shared lock: a concurrent scope change cannot land between the row and its latest event.
            decision, start, _ = self._scope(connection, site_id, watch["host"], watch["source"], lock=True)
        ok, marked = check_history(watch, captures, events)
        known = [item for item in marked if item["recorded_at"] < as_of]
        current = bool(decision["allowed"])
        shown = [item for item in known if disclosed(item, decision, start)]
        withdrawals = [event for event in events if event["event_type"] == "capture-withdrawn"]
        result = derive_watch(shown, withdrawals, as_of=as_of, history_consistent=ok, scope_current=current,
                              withheld=len(known) - len(shown))
        return {"site_id": site_id, "watch": project_watch(watch),
                "integrity_state": "consistent" if ok else "inconsistent",
                "scope": {"scope_id": decision["scope_id"], "reason_code": decision["reason_code"],
                          "current": current},
                "captures_total": len(captures), "result": result,
                **({"asset_host_bound": asset_bound, "scope_approval_start": start} if include_asset_binding else {})}

    # ----------------------------------------------------------- mutations

    def create_watch(self, site_id: str, *, url: str, source: str, asset_id: str | None, reason: str,
                     operator: Mapping[str, Any]) -> dict[str, Any]:
        try:
            canonical = normalize_watch_url(url)
        except WebMonitoringValueError as exc:
            raise WebMonitoringError(422, "invalid_watch", str(exc)) from exc
        with self._transaction() as connection:
            if not self._site_exists(connection, site_id):
                raise WebMonitoringError(404, "not_found", "site not found")
            # One writer per site: the capacity count and the duplicate check cannot race.
            self._lock(connection, ["site", site_id], shared=False)
            self._hold_operator(connection, operator, site_id, WRITE_PERMISSIONS)
            if asset_id is not None:
                asset_bound = self._asset_host_bound(connection, site_id, asset_id, canonical["host"])
                if asset_bound is None:
                    raise WebMonitoringError(404, "asset_not_found", "asset not found in this site")
                if not asset_bound:
                    raise WebMonitoringError(409, "asset_host_unverified", "asset hostname does not match this watch")
            count = int(connection.execute(text("SELECT count(*) FROM web_monitor_watches WHERE site_id = :site"),
                                           {"site": site_id}).scalar_one())
            if count >= MAX_WATCHES_PER_SITE:
                raise WebMonitoringError(409, "capacity", "this site has the maximum number of watches")
            if connection.execute(text("SELECT 1 FROM web_monitor_watches WHERE site_id = :site AND url = :url"),
                                  {"site": site_id, "url": canonical["url"]}).first() is not None:
                raise WebMonitoringError(409, "watch_exists", "this page is already watched")
            decision, _, now = self._scope(connection, site_id, canonical["host"], source, lock=True, operator=operator)
            if not decision["allowed"]:
                raise WebMonitoringError(409, "scope_refused", f"scope refused: {decision['reason_code']}")
            watch = dict(connection.execute(
                text("INSERT INTO web_monitor_watches (watch_id, site_id, url, scheme, host, port, source, asset_id,"
                     " enabled, revision, created_by, created_at, updated_at) VALUES (:watch_id, :site, :url,"
                     " :scheme, :host, :port, :source, :asset, TRUE, 1, :actor, :at, :at) RETURNING *"),
                {"watch_id": "wmw_" + secrets.token_hex(16), "site": site_id, "url": canonical["url"],
                 "scheme": canonical["scheme"], "host": canonical["host"], "port": canonical["port"],
                 "source": source, "asset": asset_id, "actor": operator["operator_id"], "at": now},
            ).mappings().one())
            event = self._append(connection, watch, [], event_type="created", subject=watch_state_digest(watch),
                                 capture_id=None, actor=operator["operator_id"], reason=reason, at=now)
            return {"watch": project_watch(watch), "event": event, "capture": None, "replayed": False}

    def set_enabled(self, site_id: str, watch_id: str, *, enabled: bool, expected_revision: int, reason: str,
                    operator: Mapping[str, Any]) -> dict[str, Any]:
        with self._transaction() as connection:
            watch, _, events, now = self._locked(connection, site_id, watch_id, operator)
            if int(watch["revision"]) != expected_revision or bool(watch["enabled"]) == enabled:
                raise WebMonitoringError(409, "revision_conflict",
                                         "the watch revision does not match or the watch is already in that state")
            updated = self._advance(connection, watch, enabled=enabled, at=now)
            event = self._append(connection, updated, events, event_type="resumed" if enabled else "paused",
                                 subject=watch_state_digest(updated), capture_id=None,
                                 actor=operator["operator_id"], reason=reason, at=now)
            return {"watch": project_watch(updated), "event": event, "capture": None, "replayed": False}

    def record_capture(self, site_id: str, watch_id: str, *, raw: Mapping[str, Any],
                       operator: Mapping[str, Any]) -> dict[str, Any]:
        try:
            with self._transaction() as connection:
                return self._record(connection, site_id, watch_id, raw, operator)
        except IntegrityError as exc:
            refusal = integrity_refusal(exc)
            if refusal is None:
                raise
            raise refusal from exc

    def _record(self, connection: Any, site_id: str, watch_id: str, raw: Mapping[str, Any],
                operator: Mapping[str, Any]) -> dict[str, Any]:
        watch, captures, events, now = self._locked(connection, site_id, watch_id, operator)
        try:
            capture = normalize_capture(watch, raw)
        except WebMonitoringValueError as exc:
            raise WebMonitoringError(422, "invalid_capture", str(exc)) from exc
        decision, start, now = self._scope(connection, site_id, watch["host"], watch["source"], lock=True, operator=operator)
        if events and now < events[-1]["occurred_at"]:
            raise WebMonitoringError(409, "clock_backwards", "the database clock is behind this watch; retry later")
        if capture["captured_at"] > now:
            raise WebMonitoringError(422, "invalid_capture", "captured_at cannot be in the future")
        withdrawn = {event["capture_id"] for event in events if event["event_type"] == "capture-withdrawn"}
        existing = connection.execute(
            text("SELECT * FROM web_monitor_captures WHERE site_id = :site AND source = :source"
                 " AND source_record_id = :record"),
            {"site": site_id, "source": capture["source"], "record": capture["source_record_id"]}).mappings().first()
        if existing is not None:
            existing = project_capture(existing)
            if existing["watch_id"] != watch_id or existing["request_sha256"] != capture["request_sha256"]:
                raise WebMonitoringError(409, "replay_mismatch", "this source record was recorded differently")
            if existing["capture_id"] in withdrawn:
                raise WebMonitoringError(409, "capture_withdrawn", "this capture was withdrawn")
            if not decision["allowed"]:
                raise WebMonitoringError(409, "scope_refused", f"scope refused: {decision['reason_code']}")
            if not disclosed(existing, decision, start):
                raise WebMonitoringError(409, "capture_superseded",
                                         "this capture was recorded under an earlier scope approval")
            recorded = next(event for event in events if event["capture_id"] == existing["capture_id"]
                            and event["event_type"] == "capture-recorded")
            return {"watch": project_watch(watch), "event": recorded, "capture": existing, "replayed": True}
        if not watch["enabled"]:
            raise WebMonitoringError(409, "watch_paused", "this watch is paused")
        if not decision["allowed"]:
            raise WebMonitoringError(409, "scope_refused", f"scope refused: {decision['reason_code']}")
        if len(captures) >= MAX_CAPTURES_PER_WATCH:
            raise WebMonitoringError(409, "capacity", "this watch has the maximum number of captures")
        active = [item for item in captures if item["capture_id"] not in withdrawn]
        if active and capture["captured_at"] <= max(item["captured_at"] for item in active):
            raise WebMonitoringError(409, "capture_out_of_order", "a later capture of this page is already recorded")
        record = {**capture, "capture_id": "wmc_" + secrets.token_hex(16), "watch_id": watch_id, "site_id": site_id,
                  "recorded_at": now, "recorded_by": operator["operator_id"], "scope_id": decision["scope_id"],
                  "scope_revision": decision["revision"]}
        params = {**record, "scripts": json.dumps(record["scripts"])}
        row = connection.execute(
            text("INSERT INTO web_monitor_captures (" + ", ".join(_CAPTURE_FIELDS) + ") VALUES ("
                 + ", ".join("CAST(:scripts AS JSONB)" if field == "scripts" else f":{field}"
                             for field in _CAPTURE_FIELDS) + ") RETURNING *"), params).mappings().one()
        stored = project_capture(row)
        updated = self._advance(connection, watch, enabled=True, at=now)
        event = self._append(connection, updated, events, event_type="capture-recorded",
                             subject=capture_digest(stored), capture_id=stored["capture_id"],
                             actor=operator["operator_id"], reason="capture recorded", at=now)
        return {"watch": project_watch(updated), "event": event, "capture": stored, "replayed": False}

    def withdraw_capture(self, site_id: str, capture_id: str, *, expected_revision: int, reason: str,
                         operator: Mapping[str, Any]) -> dict[str, Any]:
        with self._transaction() as connection:
            if not self._site_exists(connection, site_id):
                raise WebMonitoringError(404, "not_found", "capture not found in this site")
            watch_id = connection.execute(
                text("SELECT watch_id FROM web_monitor_captures WHERE site_id = :site AND capture_id = :id"),
                {"site": site_id, "id": capture_id}).scalar()
            if watch_id is None:
                raise WebMonitoringError(404, "not_found", "capture not found in this site")
            watch, captures, events, now = self._locked(connection, site_id, watch_id, operator)
            if any(event["event_type"] == "capture-withdrawn" and event["capture_id"] == capture_id
                   for event in events):
                raise WebMonitoringError(409, "capture_withdrawn", "this capture was already withdrawn")
            if int(watch["revision"]) != expected_revision:
                raise WebMonitoringError(409, "revision_conflict", "the watch revision does not match")
            record = next(item for item in captures if item["capture_id"] == capture_id)
            decision, start, now = self._scope(connection, site_id, watch["host"], watch["source"], lock=True, operator=operator)
            if events and now < events[-1]["occurred_at"]:
                raise WebMonitoringError(409, "clock_backwards", "the database clock is behind this watch; retry later")
            updated = self._advance(connection, watch, enabled=bool(watch["enabled"]), at=now)
            event = self._append(connection, updated, events, event_type="capture-withdrawn",
                                 subject=capture_digest(record), capture_id=capture_id,
                                 actor=operator["operator_id"], reason=reason, at=now)
            # A withdrawal is always allowed, but it discloses the capture only as a view would.
            shown = record if disclosed(record, decision, start) else None
            return {"watch": project_watch(updated), "event": event, "capture": shown,
                    "replayed": False}
