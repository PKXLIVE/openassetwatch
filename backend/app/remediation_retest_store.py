"""Persistence for the remediation retest queue (``oaw.remediation_retest.v1``, EXPERIMENTAL).

Every method runs as one signed-in operator on one site. Inside its own
transaction it re-checks the account, the session and the site grant (held
``FOR SHARE`` until commit), so a grant revoked mid-request cannot write. The
site always comes from the authorized context; a request or finding of
another site is reported exactly like a missing one.

This store reads ``findings`` but never writes it, nor any work-tracking or
evidence table. Time comes from the database clock so that leases agree
across workers. Each state change bumps ``revision`` and appends exactly one
immutable audit event for that revision.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any, Callable
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from . import remediation_retest_contracts as c


FUTURE_SKEW = timedelta(minutes=5)
RECONCILE_BATCH = 500


class RetestError(Exception):
    """A bounded, caller-safe refusal."""

    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


def _not_found(what: str = "retest request") -> RetestError:
    return RetestError(404, "not_found" if what == "retest request" else "finding_not_found", f"{what} not found")


def _db_clock(connection: Any) -> datetime:
    return connection.execute(text("SELECT clock_timestamp()")).scalar_one()


_COLUMNS = """
    r.request_id, r.site_id, r.finding_id, r.method, r.state, r.revision, r.attempts, r.max_attempts,
    r.available_at, r.assignee_operator_id, r.lease_owner, r.lease_claimed_at, r.lease_expires_at,
    r.last_error_code, r.observation, r.evidence, r.result_attempt, r.submitted_by, r.submitted_at,
    r.review_outcome, r.reviewed_by, r.reviewed_at, r.created_by, r.created_at, r.updated_at,
    r.finding_status_at_request, r.finding_updated_at_request, f.status AS finding_status,
    f.last_seen_at AS finding_last_seen_at, f.evidence_observed_at AS finding_evidence_observed_at
"""


def _project(row: Any) -> dict[str, Any]:
    item = dict(row)
    evidence = item.get("evidence")
    if isinstance(evidence, str):
        item["evidence"] = json.loads(evidence)
    item["finding_effect"] = "none"
    item["contract_version"] = c.CONTRACT_VERSION
    return item


class SqlRemediationRetestStore:
    def __init__(self, operator_context: dict[str, Any], *, clock: Callable[[Any], datetime] | None = None):
        self._operator = {key: operator_context[key]
                          for key in ("operator_id", "session_id", "site_id", "administrator")}
        self._clock = clock or _db_clock

    # ------------------------------------------------------------ plumbing

    def _engine(self):
        from .database import get_engine

        return get_engine()

    def _authorize(self, connection: Any, permission: str) -> datetime:
        from .operator_access import SITE_ROLES, site_permissions

        params = self._operator
        active = connection.execute(text("""
            SELECT a.operator_id FROM operator_accounts a
            JOIN operator_sessions s ON a.operator_id = s.operator_id
            WHERE a.operator_id = :operator_id AND s.session_id = :session_id
              AND a.administrator = :administrator AND a.status = 'active'
              AND NOT a.must_change_password AND s.revoked_at IS NULL
              AND LEAST(s.expires_at, s.idle_expires_at) > clock_timestamp()
            FOR SHARE OF a, s
        """), params).scalar_one_or_none()
        if active is None:
            raise RetestError(404, "not_found", "site not found")
        site = connection.execute(text("SELECT site_id FROM sites WHERE site_id = :site_id FOR SHARE"),
                                  params).scalar_one_or_none()
        if site is None:
            raise RetestError(404, "not_found", "site not found")
        if not params["administrator"]:
            role = connection.execute(text("""
                SELECT role FROM operator_site_grants
                WHERE operator_id = :operator_id AND site_id = :site_id FOR SHARE
            """), params).scalar_one_or_none()
            if role not in SITE_ROLES:
                raise RetestError(404, "not_found", "site not found")
            if permission not in site_permissions(role):
                raise RetestError(403, "permission_denied", "this action is not allowed")
        return self._clock(connection)

    def _load(self, connection: Any, request_id: str, *, lock: bool = False) -> dict[str, Any]:
        row = connection.execute(text(f"""
            SELECT {_COLUMNS}, r.lease_digest, r.result_digest
            FROM remediation_retest_requests r
            JOIN findings f ON f.finding_id = r.finding_id AND f.site_id = r.site_id
            WHERE r.request_id = :request_id AND r.site_id = :site_id
            {"FOR UPDATE OF r" if lock else ""}
        """), {"request_id": request_id, "site_id": self._operator["site_id"]}).mappings().first()
        if row is None:
            raise _not_found()
        return dict(row)

    @staticmethod
    def _public(row: dict[str, Any]) -> dict[str, Any]:
        hidden = {"lease_digest", "result_digest"}
        return _project({k: v for k, v in row.items() if k not in hidden})

    def _transition(self, connection: Any, row: dict[str, Any], *, to_state: str, event_type: str,
                    now: datetime, actor: str | None, detail: dict[str, Any] | None = None,
                    **changes: Any) -> dict[str, Any]:
        """Apply one guarded change: bump the revision and append its audit event."""

        from_state = row["state"]
        if to_state != from_state and to_state not in c.STATE_TRANSITIONS[from_state]:
            raise RetestError(409, "invalid_state", f"a {from_state} retest cannot become {to_state}")
        revision = int(row["revision"]) + 1
        assignments = ", ".join(f"{column} = :{column}" for column in changes)
        updated = connection.execute(text(f"""
            UPDATE remediation_retest_requests
            SET state = :to_state, revision = :revision, updated_at = :now{", " + assignments if assignments else ""}
            WHERE request_id = :request_id AND site_id = :site_id AND revision = :current
        """), {**changes, "to_state": to_state, "revision": revision, "now": now,
               "request_id": row["request_id"], "site_id": row["site_id"], "current": row["revision"]})
        if updated.rowcount != 1:
            raise RetestError(409, "revision_conflict", "the retest changed; reload and try again")
        attempts = changes.get("attempts", row["attempts"])
        self._event(connection, row["request_id"], row["site_id"], revision, event_type, from_state, to_state,
                    actor, attempts, detail or {}, now)
        row.update(changes, state=to_state, revision=revision, updated_at=now)
        return row

    @staticmethod
    def _event(connection: Any, request_id: str, site_id: str, revision: int, event_type: str,
               from_state: str | None, to_state: str, actor: str | None, attempt: int,
               detail: dict[str, Any], now: datetime) -> None:
        connection.execute(text("""
            INSERT INTO remediation_retest_events (request_id, site_id, revision, event_type, from_state, to_state,
                actor_kind, actor_id, attempt, detail, occurred_at)
            VALUES (:request_id, :site_id, :revision, :event_type, :from_state, :to_state,
                :actor_kind, :actor_id, :attempt, CAST(:detail AS JSONB), :now)
        """), {"request_id": request_id, "site_id": site_id, "revision": revision, "event_type": event_type,
               "from_state": from_state, "to_state": to_state,
               "actor_kind": "operator" if actor else "system", "actor_id": actor, "attempt": attempt,
               "detail": json.dumps(detail, sort_keys=True, default=str), "now": now})

    def _expire_leases(self, connection: Any, now: datetime) -> tuple[int, int]:
        """Return expired leases to the queue with backoff, or exhaust them. Idempotent."""

        rows = connection.execute(text(f"""
            SELECT {_COLUMNS}, r.lease_digest, r.result_digest
            FROM remediation_retest_requests r
            JOIN findings f ON f.finding_id = r.finding_id AND f.site_id = r.site_id
            WHERE r.site_id = :site_id AND r.state = 'claimed' AND r.lease_expires_at <= :now
            ORDER BY r.lease_expires_at LIMIT {RECONCILE_BATCH}
            FOR UPDATE OF r SKIP LOCKED
        """), {"site_id": self._operator["site_id"], "now": now}).mappings().all()
        expired = exhausted = 0
        for found in rows:
            row = dict(found)
            lease = {"lease": row["lease_digest"]}
            release = dict(lease_owner=None, lease_digest=None, lease_claimed_at=None, lease_expires_at=None)
            if row["attempts"] < row["max_attempts"]:
                self._transition(connection, row, to_state="queued", event_type="lease-expired", now=now, actor=None,
                                 detail=lease, available_at=now + c.retry_delay(row["attempts"]), **release)
            else:
                self._transition(connection, row, to_state="exhausted", event_type="lease-expired", now=now,
                                 actor=None, detail=lease, **release)
                exhausted += 1
            expired += 1
        return expired, exhausted

    def _supersede_closed(self, connection: Any, now: datetime) -> int:
        rows = connection.execute(text(f"""
            SELECT {_COLUMNS}, r.lease_digest, r.result_digest
            FROM remediation_retest_requests r
            JOIN findings f ON f.finding_id = r.finding_id AND f.site_id = r.site_id
            WHERE r.site_id = :site_id AND r.state IN ('queued', 'claimed')
              AND f.status NOT IN ('active', 'acknowledged')
            ORDER BY r.created_at LIMIT {RECONCILE_BATCH}
            FOR UPDATE OF r SKIP LOCKED
        """), {"site_id": self._operator["site_id"]}).mappings().all()
        for found in rows:
            row = dict(found)
            self._transition(connection, row, to_state="superseded", event_type="superseded", now=now, actor=None,
                             detail={"finding_status": row["finding_status"]}, lease_owner=None, lease_digest=None,
                             lease_claimed_at=None, lease_expires_at=None)
        return len(rows)

    # ------------------------------------------------------------ reads

    def list(self, *, state: str | None, limit: int, offset: int) -> dict[str, Any]:
        limit = max(1, min(limit, c.MAX_PAGE))
        offset = max(0, min(offset, c.MAX_OFFSET))
        with self._engine().begin() as connection:
            self._authorize(connection, "work.read")
            params = {"site_id": self._operator["site_id"], "state": state, "limit": limit, "offset": offset}
            where = "r.site_id = :site_id AND (CAST(:state AS TEXT) IS NULL OR r.state = :state)"
            total = connection.execute(text(f"SELECT COUNT(*) FROM remediation_retest_requests r WHERE {where}"),
                                       params).scalar_one()
            rows = connection.execute(text(f"""
                SELECT {_COLUMNS} FROM remediation_retest_requests r
                JOIN findings f ON f.finding_id = r.finding_id AND f.site_id = r.site_id
                WHERE {where} ORDER BY r.created_at DESC, r.request_id LIMIT :limit OFFSET :offset
            """), params).mappings().all()
        items = [_project(row) for row in rows]
        return {"site_id": self._operator["site_id"], "items": items, "total": int(total), "limit": limit,
                "offset": offset, "truncated": offset + len(items) < total}

    def get(self, request_id: str) -> dict[str, Any]:
        with self._engine().begin() as connection:
            self._authorize(connection, "work.read")
            row = self._load(connection, request_id)
            params = {"request_id": request_id, "site_id": self._operator["site_id"], "limit": c.MAX_PAGE}
            total = connection.execute(text("""
                SELECT COUNT(*) FROM remediation_retest_events WHERE request_id = :request_id AND site_id = :site_id
            """), params).scalar_one()
            # The newest page, shown oldest first: the latest state change is never hidden.
            events = connection.execute(text("""
                SELECT * FROM (
                    SELECT event_id, request_id, site_id, revision, event_type, from_state, to_state, actor_kind,
                           actor_id, attempt, detail - 'lease' AS detail, occurred_at
                    FROM remediation_retest_events WHERE request_id = :request_id AND site_id = :site_id
                    ORDER BY event_id DESC LIMIT :limit
                ) newest ORDER BY event_id
            """), params).mappings().all()
        return {"request": self._public(row), "events": [dict(e) for e in events], "events_total": int(total),
                "events_truncated": int(total) > len(events)}

    # ------------------------------------------------------------ operator actions

    def create(self, payload: c.RetestCreate) -> tuple[dict[str, Any], bool]:
        body = payload.model_dump(mode="json")
        fingerprint = c.request_fingerprint(body)
        actor = self._operator["operator_id"]
        with self._engine().begin() as connection:
            now = self._authorize(connection, "work.update")
            replay = self._replay(connection, payload.idempotency_key, fingerprint)
            if replay is not None:
                return replay, True
            finding = connection.execute(text("""
                SELECT finding_id, site_id, status, updated_at, last_seen_at FROM findings
                WHERE finding_id = :finding_id AND site_id = :site_id FOR SHARE
            """), {"finding_id": payload.finding_id, "site_id": self._operator["site_id"]}).mappings().first()
            if finding is None:
                raise _not_found("finding")
            if (finding["status"] != payload.expected_finding_status
                    or finding["updated_at"] != payload.expected_finding_updated_at):
                raise RetestError(409, "stale_finding", "the finding changed; reload it before requesting a retest")
            if finding["status"] not in c.RETESTABLE_FINDING_STATUSES:
                raise RetestError(409, "finding_not_retestable", "only an open finding can be retested")
            request_id = "rrt_" + uuid4().hex
            try:
                with connection.begin_nested():
                    connection.execute(text("""
                        INSERT INTO remediation_retest_requests (request_id, site_id, finding_id, idempotency_key,
                            request_fingerprint, method, state, revision, finding_status_at_request,
                            finding_updated_at_request, finding_last_seen_at_request, attempts, max_attempts,
                            available_at, created_by, created_at, updated_at)
                        VALUES (:request_id, :site_id, :finding_id, :key, :fingerprint, :method, 'queued', 1,
                            :status, :updated_at, :last_seen_at, 0, :max_attempts, :now, :actor, :now, :now)
                    """), {"request_id": request_id, "site_id": finding["site_id"], "finding_id": finding["finding_id"],
                           "key": payload.idempotency_key, "fingerprint": fingerprint, "method": payload.method,
                           "status": finding["status"], "updated_at": finding["updated_at"],
                           "last_seen_at": finding["last_seen_at"], "max_attempts": payload.max_attempts,
                           "now": now, "actor": actor})
            except IntegrityError:
                replay = self._replay(connection, payload.idempotency_key, fingerprint)
                if replay is not None:
                    return replay, True
                raise RetestError(409, "retest_already_active", "this finding already has an active retest") from None
            self._event(connection, request_id, finding["site_id"], 1, "requested", None, "queued", actor, 0,
                        {"method": payload.method, "max_attempts": payload.max_attempts, "note": payload.note}, now)
            return self._public(self._load(connection, request_id)), False

    def _replay(self, connection: Any, key: str, fingerprint: str) -> dict[str, Any] | None:
        existing = connection.execute(text("""
            SELECT request_id, request_fingerprint FROM remediation_retest_requests
            WHERE site_id = :site_id AND idempotency_key = :key
        """), {"site_id": self._operator["site_id"], "key": key}).mappings().first()
        if existing is None:
            return None
        if existing["request_fingerprint"] != fingerprint:
            raise RetestError(409, "idempotency_conflict", "this idempotency key was used for a different request")
        return self._public(self._load(connection, existing["request_id"]))

    def _guarded(self, connection: Any, request_id: str, expected_revision: int) -> dict[str, Any]:
        row = self._load(connection, request_id, lock=True)
        if int(row["revision"]) != expected_revision:
            raise RetestError(409, "revision_conflict", "the retest changed; reload and try again")
        return row

    def assign(self, request_id: str, payload: c.RetestAssign) -> dict[str, Any]:
        with self._engine().begin() as connection:
            now = self._authorize(connection, "work.update")
            row = self._guarded(connection, request_id, payload.expected_revision)
            if row["state"] not in ("queued", "claimed"):
                raise RetestError(409, "invalid_state", f"a {row['state']} retest cannot be reassigned")
            assignee = payload.assignee_operator_id
            if assignee is not None and not self._eligible(connection, assignee):
                raise RetestError(422, "assignee_not_eligible", "the assignee cannot update work on this site")
            self._transition(connection, row, to_state=row["state"], event_type="assigned", now=now,
                             actor=self._operator["operator_id"], detail={"assignee": assignee},
                             assignee_operator_id=assignee)
            return self._public(self._load(connection, request_id))

    def _eligible(self, connection: Any, operator_id: str) -> bool:
        from .operator_access import SITE_ROLES, site_permissions

        account = connection.execute(text("""
            SELECT a.administrator, g.role FROM operator_accounts a
            LEFT JOIN operator_site_grants g ON g.operator_id = a.operator_id AND g.site_id = :site_id
            WHERE a.operator_id = :operator_id AND a.status = 'active' AND NOT a.must_change_password
            FOR SHARE OF a
        """), {"operator_id": operator_id, "site_id": self._operator["site_id"]}).mappings().first()
        if account is None:
            return False
        if account["administrator"]:
            return True
        return account["role"] in SITE_ROLES and "work.update" in site_permissions(account["role"])

    def cancel(self, request_id: str, payload: c.RetestCancel) -> dict[str, Any]:
        with self._engine().begin() as connection:
            now = self._authorize(connection, "work.update")
            row = self._guarded(connection, request_id, payload.expected_revision)
            self._transition(connection, row, to_state="cancelled", event_type="cancelled", now=now,
                             actor=self._operator["operator_id"], detail={"note": payload.note},
                             lease_owner=None, lease_digest=None, lease_claimed_at=None, lease_expires_at=None)
            return self._public(self._load(connection, request_id))

    # ------------------------------------------------------------ worker contract

    def claim(self, payload: c.RetestClaim) -> dict[str, Any] | None:
        """Claim the next eligible request, or replay this worker's own live claim.

        A claim ID is single-use: once it has named a lease (live or ended),
        reusing it never claims anything else.
        """

        digest = c.claim_digest(payload.claim_id)
        me = self._operator["operator_id"]
        with self._engine().begin() as connection:
            self._authorize(connection, "work.update")
            # Concurrent retries of one claim ID are serialized, so a lost response is replayed rather than
            # claiming a second request. Unrelated claims never wait on each other (hash collisions only
            # serialize them).
            connection.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                               {"key": f"oaw-remediation-retest-claim:{self._operator['site_id']}:{digest}"})
            # Lock the same row that is returned. Read Committed rechecks the
            # state and digest after a competing transition releases the lock.
            held = connection.execute(text(f"""
                SELECT {_COLUMNS}, r.lease_digest, r.result_digest
                FROM remediation_retest_requests r
                JOIN findings f ON f.finding_id = r.finding_id AND f.site_id = r.site_id
                WHERE r.site_id = :site_id AND r.state = 'claimed' AND r.lease_digest = :digest
                FOR UPDATE OF r
            """), {"site_id": self._operator["site_id"], "digest": digest}).mappings().first()
            if held is not None:
                if held["lease_owner"] != me:
                    raise RetestError(409, "claim_reused", "this claim ID belongs to another lease")
                if held["lease_expires_at"] > self._clock(connection):
                    return self._public(dict(held))
            used = connection.execute(text("""
                SELECT 1 FROM remediation_retest_events
                WHERE site_id = :site_id AND event_type = 'claimed' AND detail ->> 'lease' = :digest LIMIT 1
            """), {"site_id": self._operator["site_id"], "digest": digest}).first()
            if used is not None:
                raise RetestError(409, "claim_reused", "this claim ID was already used")
            now = self._clock(connection)
            self._expire_leases(connection, now)
            found = connection.execute(text(f"""
                SELECT {_COLUMNS}, r.lease_digest, r.result_digest
                FROM remediation_retest_requests r
                JOIN findings f ON f.finding_id = r.finding_id AND f.site_id = r.site_id
                WHERE r.site_id = :site_id AND r.state = 'queued' AND r.available_at <= :now
                  AND (r.assignee_operator_id IS NULL OR r.assignee_operator_id = :me)
                  AND f.status IN ('active', 'acknowledged')
                ORDER BY r.available_at, r.created_at, r.request_id
                LIMIT 1 FOR UPDATE OF r SKIP LOCKED
            """), {"site_id": self._operator["site_id"], "now": now, "me": me}).mappings().first()
            if found is None:
                return None
            row = dict(found)
            # Lease time starts after the advisory and request locks, never
            # before waiting for another claim/recovery transaction.
            now = self._clock(connection)
            self._transition(connection, row, to_state="claimed", event_type="claimed", now=now, actor=me,
                             detail={"lease": digest, "lease_seconds": payload.lease_seconds},
                             attempts=row["attempts"] + 1, lease_owner=me, lease_digest=digest,
                             lease_claimed_at=now, lease_expires_at=now + timedelta(seconds=payload.lease_seconds))
            return self._public(self._load(connection, row["request_id"]))

    def _require_lease(self, row: dict[str, Any], claim_id: str, now: datetime) -> None:
        # Callers hold the request row lock and obtained now after acquiring it.
        if (row["state"] != "claimed" or row["lease_digest"] != c.claim_digest(claim_id)
                or row["lease_owner"] != self._operator["operator_id"] or row["lease_expires_at"] <= now):
            raise RetestError(409, "lease_lost", "this worker no longer holds the lease")

    def heartbeat(self, request_id: str, payload: c.RetestHeartbeat) -> dict[str, Any]:
        with self._engine().begin() as connection:
            self._authorize(connection, "work.update")
            row = self._load(connection, request_id, lock=True)
            now = self._clock(connection)
            self._require_lease(row, payload.claim_id, now)
            limit = row["lease_claimed_at"] + timedelta(seconds=c.MAX_ATTEMPT_SECONDS)
            expires = min(now + timedelta(seconds=payload.lease_seconds), limit)
            if expires <= row["lease_expires_at"]:
                raise RetestError(409, "lease_limit_reached", "this attempt has reached its maximum lease time")
            self._transition(connection, row, to_state="claimed", event_type="lease-extended", now=now,
                             actor=self._operator["operator_id"], detail={"lease_seconds": payload.lease_seconds},
                             lease_expires_at=expires)
            return self._public(self._load(connection, request_id))

    def submit(self, request_id: str, payload: c.RetestResult) -> dict[str, Any]:
        me = self._operator["operator_id"]
        body = payload.model_dump(mode="json")
        digest = c.request_fingerprint(body)
        with self._engine().begin() as connection:
            self._authorize(connection, "work.update")
            row = self._load(connection, request_id, lock=True)
            if row["observation"] is not None and row["submitted_by"] == me:
                if row["result_digest"] == digest:
                    return self._public(row)
                raise RetestError(409, "result_conflict", "a different result was already submitted")
            now = self._clock(connection)
            self._require_lease(row, payload.claim_id, now)
            observed = payload.evidence.observed_at
            if payload.evidence.method != row["method"]:
                raise RetestError(422, "evidence_method_mismatch", "evidence must use the method the retest requested")
            if observed < row["created_at"]:
                raise RetestError(422, "evidence_predates_request",
                                  "evidence collected before the request cannot show a change")
            if observed > now + FUTURE_SKEW:
                raise RetestError(422, "evidence_in_future", "evidence cannot be observed in the future")
            evidence = payload.evidence.model_dump(mode="json")
            self._transition(connection, row, to_state="submitted", event_type="submitted", now=now, actor=me,
                             detail={"observation": payload.observation, "lease": row["lease_digest"]},
                             observation=payload.observation, evidence=json.dumps(evidence),
                             result_digest=digest, result_attempt=row["attempts"], submitted_by=me,
                             submitted_at=now, lease_owner=None, lease_digest=None, lease_claimed_at=None,
                             lease_expires_at=None)
            return self._public(self._load(connection, request_id))

    def fail(self, request_id: str, payload: c.RetestFailure) -> dict[str, Any]:
        me = self._operator["operator_id"]
        digest = c.claim_digest(payload.claim_id)
        with self._engine().begin() as connection:
            self._authorize(connection, "work.update")
            row = self._load(connection, request_id, lock=True)
            reported = connection.execute(text("""
                SELECT 1 FROM remediation_retest_events
                WHERE request_id = :request_id AND site_id = :site_id AND event_type = 'failed'
                  AND actor_id = :me AND detail ->> 'lease' = :digest
                  AND detail ->> 'error_code' = :code AND (detail ->> 'retryable')::boolean = :retryable
            """), {"request_id": request_id, "site_id": row["site_id"], "me": me, "digest": digest,
                   "code": payload.error_code, "retryable": payload.retryable}).first()
            if reported is not None and row["lease_digest"] != digest:
                return self._public(row)
            now = self._clock(connection)
            self._require_lease(row, payload.claim_id, now)
            release = dict(lease_owner=None, lease_digest=None, lease_claimed_at=None, lease_expires_at=None)
            detail = {"lease": digest, "error_code": payload.error_code, "retryable": payload.retryable}
            if payload.retryable and row["attempts"] < row["max_attempts"]:
                self._transition(connection, row, to_state="queued", event_type="failed", now=now, actor=me,
                                 detail=detail, last_error_code=payload.error_code,
                                 available_at=now + c.retry_delay(row["attempts"]), **release)
            else:
                self._transition(connection, row, to_state="claimed", event_type="failed", now=now, actor=me,
                                 detail=detail, last_error_code=payload.error_code)
                self._transition(connection, row, to_state="exhausted", event_type="exhausted", now=now, actor=None,
                                 detail={"attempts": row["attempts"], "max_attempts": row["max_attempts"]},
                                 **release)
            return self._public(self._load(connection, request_id))

    def review(self, request_id: str, payload: c.RetestReview) -> dict[str, Any]:
        me = self._operator["operator_id"]
        with self._engine().begin() as connection:
            self._authorize(connection, "work.update")
            # Lock the finding first, following creation and the existing
            # finding-work store's finding-before-work ordering. FOR SHARE
            # prevents evidence reconciliation from changing the observation
            # between our stale-evidence decision and the recorded review.
            finding = connection.execute(text("""
                SELECT f.finding_id FROM findings f
                JOIN remediation_retest_requests r ON r.finding_id = f.finding_id AND r.site_id = f.site_id
                WHERE r.request_id = :request_id AND r.site_id = :site_id FOR SHARE OF f
            """), {"request_id": request_id, "site_id": self._operator["site_id"]}).scalar_one_or_none()
            if finding is None:
                raise _not_found()
            row = self._guarded(connection, request_id, payload.expected_revision)
            now = self._clock(connection)
            if row["state"] != "submitted":
                raise RetestError(409, "invalid_state", f"a {row['state']} retest cannot be reviewed")
            if row["submitted_by"] == me:
                raise RetestError(403, "second_reviewer_required",
                                  "a result must be reviewed by an operator other than its submitter")
            if not c.outcome_supported(row["observation"], payload.outcome):
                raise RetestError(422, "outcome_not_supported", "the outcome does not follow from the observation")
            evidence = row["evidence"] if isinstance(row["evidence"], dict) else json.loads(row["evidence"])
            observed = datetime.fromisoformat(evidence["observed_at"])
            # Collection time, not evaluation time: re-evaluating older evidence is not a new observation.
            # An unknown collection time establishes nothing either way.
            collected = row["finding_evidence_observed_at"]
            seen_after = collected is not None and collected > observed
            if not c.outcome_supported(row["observation"], payload.outcome, finding_seen_after_evidence=seen_after):
                raise RetestError(409, "finding_observed_after_evidence",
                                  "deterministic evaluation observed the finding after this evidence")
            self._transition(connection, row, to_state="reviewed", event_type="reviewed", now=now, actor=me,
                             detail={"outcome": payload.outcome, "note": payload.note,
                                     "finding_status": row["finding_status"], "finding_effect": "none"},
                             review_outcome=payload.outcome, reviewed_by=me, reviewed_at=now)
            return self._public(self._load(connection, request_id))

    def reconcile(self) -> dict[str, Any]:
        with self._engine().begin() as connection:
            now = self._authorize(connection, "work.update")
            expired, exhausted = self._expire_leases(connection, now)
            superseded = self._supersede_closed(connection, now)
        return {"site_id": self._operator["site_id"], "lease_expired": expired, "exhausted": exhausted,
                "superseded": superseded}
