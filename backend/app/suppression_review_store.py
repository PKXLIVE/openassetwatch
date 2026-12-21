"""PostgreSQL persistence for reviewed false-positive suppression.

Every query names the site. Every read runs in one REPEATABLE READ snapshot that first proves, in that snapshot,
that the presenting session is live and holds the read permission on the site. Every write runs in one
transaction that, in order:

1. rechecks and share-locks the actor's account, session and site grant (``findings.suppress``), so a revoke,
   disable or sign-out that commits first refuses the write and one that arrives later waits for it;
2. takes the finding's subject lock (``suppression_review_subjects`` FOR UPDATE), serializing all writers for it;
3. answers an identical replay of the actor's ``Idempotency-Key`` with the original receipt, and refuses the key
   reused for a different request;
4. checks ``expected_revision``, then share-locks the finding and its cited evidence and checks the change;
5. writes the record, the append-only event and the subject revision together, or nothing.

Nothing here writes findings, evidence, decisions, verification, risk or remediation work. Refused changes write
nothing here; the API layer audits them.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime
from typing import Any, Callable

from sqlalchemy import text

from . import advisory_projection as admission
from . import suppression_review_contracts as c
from .operator_access import RECENT_AUTHENTICATION, SITE_ROLES, global_permissions, site_permissions

_GRANTED = """EXISTS (SELECT 1 FROM operator_site_grants g JOIN operator_accounts x ON x.operator_id = g.operator_id
                      WHERE g.operator_id = {column} AND g.site_id = {site} AND x.status = 'active')"""


def _person(prefix: str, column: str) -> str:
    return (f"{prefix}.display_name AS {prefix}_name, "
            f"{column} IS NOT NULL AND {_GRANTED.format(column=column, site='r.site_id')} AS {prefix}_granted")


# Current subject of the reviewed finding (NULL columns when it is gone) and whether every citation survives.
# Preserve ordinary deleted-finding audit history, but never disclose advisory history when current native
# admission cannot be proven; a changed rule cannot establish admission for an old advisory review.
_RECORD_ADMITTED = f"""((f.finding_id IS NOT NULL AND {admission.DECISION}
    AND (r.subject->>'rule_id' NOT IN {admission.RULE_SQL} OR r.subject->>'rule_id' = f.rule_id))
    OR (f.finding_id IS NULL AND r.subject->>'rule_id' NOT IN {admission.RULE_SQL}))"""
_RECORD_JOIN = " FROM suppression_reviews r LEFT JOIN findings f ON f.finding_id = r.finding_id AND f.site_id = r.site_id "
_RECORDS = f"""
    SELECT r.*,
           {_person('ow', 'r.owner_id')}, {_person('iss', 'r.issuer_id')}, {_person('apr', 'r.approver_id')},
           {_person('lrv', 'r.last_reviewed_by')}, {_person('cls', 'r.closed_by')},
           f.finding_id AS current_finding_id, f.dedupe_key AS current_dedupe_key, f.rule_id AS current_rule_id,
           f.rule_version AS current_rule_version, f.subject_type AS current_subject_type,
           f.asset_id AS current_asset_id, f.sensor_id AS current_sensor_id, f.reopen_count AS current_reopen_count,
           f.severity AS current_severity,
           (SELECT count(*) FROM jsonb_array_elements(r.citations) AS cite
             WHERE EXISTS (SELECT 1 FROM finding_evidence e WHERE e.finding_id = r.finding_id
                             AND e.evidence_ref = cite->>'evidence_ref' AND e.evidence_type = cite->>'evidence_type'
                             AND e.source = cite->>'source')) = jsonb_array_length(r.citations) AS citations_present,
           (SELECT count(*) FROM jsonb_array_elements(r.citations) AS cite
             WHERE EXISTS (SELECT 1 FROM finding_evidence e WHERE e.finding_id = r.finding_id
                             AND e.evidence_ref = cite->>'evidence_ref' AND e.evidence_type = cite->>'evidence_type'
                             AND e.source = cite->>'source'
                             AND encode(sha256(convert_to(e.summary, 'UTF8')), 'hex') = cite->>'summary_digest'))
             = jsonb_array_length(r.citations) AS citations_current
    FROM suppression_reviews r
    JOIN operator_accounts ow ON ow.operator_id = r.owner_id
    JOIN operator_accounts iss ON iss.operator_id = r.issuer_id
    LEFT JOIN operator_accounts apr ON apr.operator_id = r.approver_id
    LEFT JOIN operator_accounts lrv ON lrv.operator_id = r.last_reviewed_by
    LEFT JOIN operator_accounts cls ON cls.operator_id = r.closed_by
    LEFT JOIN findings f ON f.finding_id = r.finding_id AND f.site_id = r.site_id
    WHERE r.site_id = :site_id AND {_RECORD_ADMITTED}
"""

_EVENTS = f"""
    SELECT ev.event_id, ev.site_id, ev.finding_id, ev.review_id, ev.revision, ev.action, ev.actor_id, ev.actor_role,
           ev.occurred_at, ev.note, ev.snapshot, ev.payload_digest,
           act.display_name AS actor_name, {_GRANTED.format(column='ev.actor_id', site='ev.site_id')} AS actor_granted
    FROM suppression_review_events ev
    JOIN operator_accounts act ON act.operator_id = ev.actor_id
    WHERE ev.site_id = :site_id
"""

_FINDING = """
    SELECT finding_id, site_id, dedupe_key, rule_id, rule_version, subject_type, asset_id, sensor_id, reopen_count,
           status, severity, title, category, evidence_freshness, last_seen_at
    FROM findings WHERE finding_id = :finding_id AND site_id = :site_id AND
""" + admission.VISIBLE


def _iso(value: Any) -> str | None:
    return value.isoformat() if isinstance(value, datetime) else value


def _who(row: dict[str, Any], prefix: str, column: str) -> dict[str, Any] | None:
    if row.get(column) is None:
        return None
    return {"operator_id": row[column], "display_name": row[f"{prefix}_name"] if row[f"{prefix}_granted"] else None}


def _current_digest(row: dict[str, Any]) -> str | None:
    if row.get("current_finding_id") is None:
        return None
    return c.subject_digest({"site_id": row["site_id"], "finding_id": row["finding_id"],
                             **{field: row[f"current_{field}"] for field in c.SUBJECT_FIELDS
                                if field not in ("site_id", "finding_id")}})


def _snapshot(row: dict[str, Any]) -> dict[str, Any]:
    """The complete stored record, as copied into each history event."""

    keys = ("review_id", "site_id", "finding_id", "disposition", "state", "revision", "subject_digest", "subject",
            "citations", "rationale", "owner_id", "issuer_id", "issued_at", "review_by", "expires_at", "approver_id",
            "approved_at", "last_reviewed_by", "last_reviewed_at", "last_review_note", "closed_by", "closed_at",
            "close_reason")
    return {key: _iso(row[key]) for key in keys}


def _key(cite: dict[str, Any]) -> tuple[str, str, str]:
    return (cite["evidence_ref"], cite["evidence_type"], cite["source"])


def project_record(row: dict[str, Any], now: datetime, present: dict[tuple[str, str, str], str] | None = None
                   ) -> dict[str, Any]:
    """``present`` maps each surviving cited evidence identity to its current content digest (detail views)."""

    derived = c.derive_status(row["state"], expires_at=row["expires_at"], review_by=row["review_by"], now=now,
                              record_digest=row["subject_digest"], current_digest=_current_digest(row),
                              citations_present=bool(row["citations_present"]),
                              citations_current=bool(row["citations_current"]))
    citations = []
    for cite in row["citations"]:
        if present is None:
            flags = {"present": bool(row["citations_present"]), "current": bool(row["citations_current"])}
        else:
            flags = {"present": _key(cite) in present, "current": present.get(_key(cite)) == cite["summary_digest"]}
        citations.append({**{k: cite[k] for k in ("evidence_ref", "evidence_type", "source", "observed_at")}, **flags})
    return {
        "review_id": row["review_id"], "site_id": row["site_id"], "finding_id": row["finding_id"],
        "disposition": row["disposition"], "stored_state": row["state"], "status": derived["status"],
        "status_reason": derived["reason"], "review_overdue": derived["review_overdue"],
        "revision": int(row["revision"]), "subject_digest": row["subject_digest"], "subject": row["subject"],
        "citations": citations, "rationale": row["rationale"],
        "owner": _who(row, "ow", "owner_id"), "issuer": _who(row, "iss", "issuer_id"),
        "issued_at": _iso(row["issued_at"]), "review_by": _iso(row["review_by"]),
        "expires_at": _iso(row["expires_at"]), "approver": _who(row, "apr", "approver_id"),
        "approved_at": _iso(row["approved_at"]), "last_reviewed_by": _who(row, "lrv", "last_reviewed_by"),
        "last_reviewed_at": _iso(row["last_reviewed_at"]), "last_review_note": row["last_review_note"],
        "closed_by": _who(row, "cls", "closed_by"), "closed_at": _iso(row["closed_at"]),
        "close_reason": row["close_reason"], "evaluated_at": now.isoformat(),
    }


def project_event(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_id": int(row["event_id"]), "site_id": row["site_id"], "finding_id": row["finding_id"],
        "review_id": row["review_id"], "revision": int(row["revision"]), "action": row["action"],
        "actor": {"operator_id": row["actor_id"],
                  "display_name": row["actor_name"] if row["actor_granted"] else None},
        "actor_role": row["actor_role"], "occurred_at": _iso(row["occurred_at"]), "note": row["note"],
        "snapshot": row["snapshot"],
    }


class SqlSuppressionReviewStore:
    """``context`` holds the site and the presenting session's token digest; writes also carry the gate's
    operator, session and administrator flag, which must still match inside the transaction."""

    def __init__(self, context: dict[str, Any]) -> None:
        self._ctx = {key: context.get(key) for key in
                     ("site_id", "token_digest", "operator_id", "session_id", "administrator")}

    @staticmethod
    def _engine():
        from .database import get_engine

        return get_engine()

    # -------------------------------------------------------------- authority

    def _authorize(self, connection: Any, permission: str, *, lock: bool) -> dict[str, Any]:
        """Prove, in this transaction, a live session holding ``permission`` on the site; else 404 like unknown."""

        row = connection.execute(text(f"""
            SELECT a.operator_id, a.administrator, s.session_id, s.authenticated_at, clock_timestamp() AS now
            FROM operator_sessions s JOIN operator_accounts a ON a.operator_id = s.operator_id
            WHERE s.token_digest = :token_digest AND a.status = 'active' AND NOT a.must_change_password
              AND s.revoked_at IS NULL AND LEAST(s.expires_at, s.idle_expires_at) > clock_timestamp()
            {"FOR SHARE OF a, s" if lock else ""}
        """), {"token_digest": self._ctx["token_digest"] or ""}).mappings().first()
        if row is None:
            raise c.not_found("site")
        actor = dict(row)
        expected = (self._ctx["operator_id"], self._ctx["session_id"], bool(self._ctx["administrator"]))
        if lock and expected != (actor["operator_id"], actor["session_id"], bool(actor["administrator"])):
            raise c.not_found("site")
        site = {"site_id": self._ctx["site_id"]}
        if actor["administrator"]:
            exists = connection.execute(text("SELECT 1 FROM sites WHERE site_id = :site_id"
                                             + (" FOR KEY SHARE" if lock else "")), site).first()
            if exists is None or permission not in global_permissions(True):
                raise c.not_found("site")
            return {**actor, "role": "administrator"}
        role = connection.execute(text("SELECT role FROM operator_site_grants WHERE operator_id = :o AND site_id = "
                                       ":site_id" + (" FOR SHARE" if lock else "")),
                                  {**site, "o": actor["operator_id"]}).scalar_one_or_none()
        if role not in SITE_ROLES or permission not in site_permissions(role):
            raise c.not_found("site")
        return {**actor, "role": role}

    def _refresh_actor(self, connection: Any, actor: dict[str, Any]) -> datetime:
        """A lock wait does not pause expiry or recent-authentication time."""

        actor.update(self._authorize(connection, c.WRITE_PERMISSION, lock=True))
        return actor["now"]

    def _snapshot(self):
        return self._engine().execution_options(isolation_level="REPEATABLE READ").begin()

    # ------------------------------------------------------------------ reads

    def _finding(self, connection: Any, finding_id: str, *, lock: bool = False) -> dict[str, Any] | None:
        row = connection.execute(text(_FINDING + (" FOR SHARE" if lock else "")),
                                 {"finding_id": finding_id, "site_id": self._ctx["site_id"],
                                  **admission.bindings(connection)}).mappings().first()
        return None if row is None else dict(row)

    def _record(self, connection: Any, review_id: str) -> dict[str, Any] | None:
        row = connection.execute(text(_RECORDS + " AND r.review_id = :review_id"),
                                 {"site_id": self._ctx["site_id"], "review_id": review_id,
                                  **admission.bindings(connection)}).mappings().first()
        return None if row is None else dict(row)

    def _present(self, connection: Any, finding_id: str, citations: list[dict[str, Any]], *,
                 lock: bool = False) -> dict[tuple[str, str, str], str]:
        """Surviving cited evidence identities and the content digest each has now."""

        rows = connection.execute(text(
            "SELECT evidence_ref, evidence_type, source, summary FROM finding_evidence WHERE finding_id = :f "
            "AND evidence_ref = ANY(:refs) ORDER BY evidence_id" + (" FOR SHARE" if lock else "")),
            {"f": finding_id, "refs": [cite["evidence_ref"] for cite in citations]}).all()
        return {(row[0], row[1], row[2]): c.content_digest(row[3]) for row in rows}

    def _subject_revision(self, connection: Any, finding_id: str) -> int:
        value = connection.execute(text("SELECT revision FROM suppression_review_subjects WHERE site_id = :s AND "
                                        "finding_id = :f"), {"s": self._ctx["site_id"], "f": finding_id}).scalar()
        return int(value or 0)

    def _records_for(self, connection: Any, finding_id: str, now: datetime) -> list[dict[str, Any]]:
        rows = connection.execute(text(_RECORDS + " AND r.finding_id = :f ORDER BY r.issued_at DESC, r.review_id "
                                       "LIMIT :limit"),
                                  {"site_id": self._ctx["site_id"], "f": finding_id,
                                   "limit": c.MAX_FINDING_RECORDS, **admission.bindings(connection)}).mappings().all()
        return [project_record(dict(row), now) for row in rows]

    def _live(self, connection: Any, finding_id: str, now: datetime) -> dict[str, Any] | None:
        row = connection.execute(text(_RECORDS + " AND r.finding_id = :f AND r.state IN ('proposed', 'approved')"),
                                 {"site_id": self._ctx["site_id"], "f": finding_id,
                                  **admission.bindings(connection)}).mappings().first()
        return None if row is None else project_record(dict(row), now)

    def list_reviews(self, *, state: str | None, finding_id: str | None, limit: int, offset: int) -> dict[str, Any]:
        clauses, params = "", {"site_id": self._ctx["site_id"], "limit": limit, "offset": offset}
        if state is not None:
            clauses += " AND r.state = :state"
            params["state"] = state
        if finding_id is not None:
            clauses += " AND r.finding_id = :finding_id"
            params["finding_id"] = finding_id
        with self._snapshot() as connection:
            now = self._authorize(connection, c.READ_PERMISSION, lock=False)["now"]
            params.update(admission.bindings(connection))
            total = connection.execute(text("SELECT count(*)" + _RECORD_JOIN + "WHERE r.site_id = :site_id AND "
                                             + _RECORD_ADMITTED + clauses), params).scalar_one()
            rows = connection.execute(text(_RECORDS + clauses + " ORDER BY r.issued_at DESC, r.review_id "
                                           "LIMIT :limit OFFSET :offset"), params).mappings().all()
            return {"site_id": self._ctx["site_id"], "items": [project_record(dict(r), now) for r in rows],
                    "total": int(total), "limit": limit, "offset": offset, "evaluated_at": now.isoformat()}

    def detail(self, review_id: str) -> dict[str, Any]:
        with self._snapshot() as connection:
            now = self._authorize(connection, c.READ_PERMISSION, lock=False)["now"]
            row = self._record(connection, review_id)
            if row is None:
                raise c.not_found("suppression review")
            return project_record(row, now, self._present(connection, row["finding_id"], row["citations"]))

    def history(self, review_id: str, *, limit: int, offset: int) -> dict[str, Any]:
        params = {"site_id": self._ctx["site_id"], "review_id": review_id, "limit": limit, "offset": offset}
        with self._snapshot() as connection:
            self._authorize(connection, c.READ_PERMISSION, lock=False)
            if self._record(connection, review_id) is None:
                raise c.not_found("suppression review")
            total = connection.execute(text("SELECT count(*) FROM suppression_review_events WHERE site_id = :site_id "
                                            "AND review_id = :review_id"), params).scalar_one()
            rows = connection.execute(text(_EVENTS + " AND ev.review_id = :review_id ORDER BY ev.revision DESC "
                                           "LIMIT :limit OFFSET :offset"), params).mappings().all()
        return {"site_id": self._ctx["site_id"], "review_id": review_id,
                "items": [project_event(dict(row)) for row in rows], "total": int(total), "limit": limit,
                "offset": offset}

    def finding_view(self, finding_id: str) -> dict[str, Any]:
        """The finding's own state, its risk decision, its technical verification and the suppression review,
        each reported separately. Suppression never alters the other three."""

        with self._snapshot() as connection:
            actor = self._authorize(connection, c.READ_PERMISSION, lock=False)
            now = actor["now"]
            finding = self._finding(connection, finding_id)
            if finding is None:
                raise c.not_found("finding")
            permitted = (global_permissions(True) if actor["role"] == "administrator"
                         else site_permissions(actor["role"]))
            decision: dict[str, Any] = {"disclosed": False}
            if c.DECISION_PERMISSION in permitted:
                row = connection.execute(text("""
                    SELECT decision_state, action_band, urgency, prioritization_excluded, ruleset_version, evaluated_at
                    FROM finding_decisions WHERE finding_id = :f AND site_id = :s
                """), {"f": finding_id, "s": self._ctx["site_id"]}).mappings().first()
                decision = ({"disclosed": True, "state": "not_evaluated"} if row is None else
                            {"disclosed": True, **{k: _iso(v) for k, v in dict(row).items()}})
            verification: dict[str, Any] = {"state": "not_disclosed"}
            if c.VERIFICATION_PERMISSION in permitted:
                recorded = connection.execute(text("""
                    SELECT verification_state, evaluated_at FROM finding_verification_history
                    WHERE finding_id = :f AND site_id = :s
                    ORDER BY evaluated_at DESC, history_id DESC LIMIT 1
                """), {"f": finding_id, "s": self._ctx["site_id"]}).mappings().first()
                # The verification store evaluates today's inputs separately; a historical outcome is never
                # current technical proof. This lane does not duplicate that engine or claim current state.
                verification = {"state": "unknown", "last_recorded": None if recorded is None else
                                {"state": recorded["verification_state"], "evaluated_at": _iso(recorded["evaluated_at"])}}
            records = self._records_for(connection, finding_id, now)
            applicable = next((r for r in records if r["status"] == "effective"), None)
            return {
                "site_id": self._ctx["site_id"], "finding_id": finding_id, "evaluated_at": now.isoformat(),
                "finding": {key: _iso(finding[key]) for key in ("finding_id", "status", "severity", "title",
                                                                 "category", "subject_type", "asset_id", "sensor_id",
                                                                 "rule_id", "evidence_freshness", "last_seen_at")},
                "decision": decision,
                "verification": verification,
                "suppression": {
                    "state": "reviewed_false_positive" if applicable else "none",
                    "applicable": None if applicable is None else {
                        key: applicable[key] for key in ("review_id", "revision", "review_by", "expires_at",
                                                         "review_overdue", "approved_at")},
                    "subject_revision": self._subject_revision(connection, finding_id),
                },
                "records": records,
            }

    def preview(self, finding_id: str) -> dict[str, Any]:
        """What a proposal would bind to. Writes nothing."""

        with self._snapshot() as connection:
            now = self._authorize(connection, c.WRITE_PERMISSION, lock=False)["now"]
            finding = self._finding(connection, finding_id)
            if finding is None:
                raise c.not_found("finding")
            evidence = connection.execute(text("""
                SELECT evidence_ref, evidence_type, source, observed_at, freshness, left(summary, 200) AS summary
                FROM finding_evidence WHERE finding_id = :f ORDER BY evidence_ref, evidence_id LIMIT :limit
            """), {"f": finding_id, "limit": c.MAX_PREVIEW_EVIDENCE + 1}).mappings().all()
            live = self._live(connection, finding_id, now)
            blocking = live is not None and live["status"] in ("proposed", "effective")
            return {
                "site_id": self._ctx["site_id"], "evaluated_at": now.isoformat(),
                "finding": {key: _iso(finding[key]) for key in ("finding_id", "status", "severity", "title",
                                                                 "subject_type", "asset_id", "sensor_id", "rule_id",
                                                                 "rule_version", "reopen_count")},
                "subject_digest": c.subject_digest(finding),
                "subject_revision": self._subject_revision(connection, finding_id),
                "evidence": [{k: _iso(v) for k, v in dict(row).items()}
                             for row in evidence[:c.MAX_PREVIEW_EVIDENCE]],
                "evidence_truncated": len(evidence) > c.MAX_PREVIEW_EVIDENCE,
                "live": None if live is None else {"review_id": live["review_id"], "status": live["status"],
                                                   "revision": live["revision"]},
                "proposal_allowed": not blocking,
                "blocking_reason": "overlap_active" if blocking else None,
                "effects": list(c.EFFECTS),
                "limits": {"max_lifetime_days": c.MAX_LIFETIME.days, "max_citations": c.MAX_CITATIONS},
            }

    # ----------------------------------------------------------------- writes

    def _lock_subject(self, connection: Any, finding_id: str, at: datetime) -> int:
        params = {"s": self._ctx["site_id"], "f": finding_id, "at": at}
        connection.execute(text("""
            INSERT INTO suppression_review_subjects (site_id, finding_id, revision, updated_at)
            VALUES (:s, :f, 0, :at) ON CONFLICT DO NOTHING
        """), params)
        return int(connection.execute(text("SELECT revision FROM suppression_review_subjects WHERE site_id = :s "
                                           "AND finding_id = :f FOR UPDATE"), params).scalar_one())

    def _replay(self, connection: Any, actor_id: str, receipt: str, request: str, now: datetime
                ) -> dict[str, Any] | None:
        prior = connection.execute(text(_EVENTS + " AND ev.actor_id = :a AND ev.idempotency_digest = :d"),
                                   {"site_id": self._ctx["site_id"], "a": actor_id, "d": receipt}).mappings().first()
        if prior is None:
            return None
        if prior["payload_digest"] != request:
            raise c.conflict("idempotency_key_reused", "this idempotency key was used for a different request")
        visible = self._record(connection, prior["review_id"])
        if visible is None:
            raise c.not_found("suppression review")
        return {"replayed": True, "event": project_event(dict(prior)),
                "review": project_record(visible, now)}

    @staticmethod
    def _owner_eligible(connection: Any, site_id: str, owner_id: str) -> bool:
        """An active account with a grant on the site, share-locked so neither can change before commit."""

        return connection.execute(text("""
            SELECT a.operator_id FROM operator_accounts a
            JOIN operator_site_grants g ON g.operator_id = a.operator_id AND g.site_id = :s
            WHERE a.operator_id = :o AND a.status = 'active' FOR SHARE OF a, g
        """), {"s": site_id, "o": owner_id}).first() is not None

    def _bind(self, connection: Any, finding_id: str, request: Any, actor: dict[str, Any]) -> dict[str, Any]:
        """Check a proposal or amendment against the locked finding, evidence, owner and window."""

        finding = self._finding(connection, finding_id, lock=True)
        if finding is None:
            raise c.not_found("finding")
        digest = c.subject_digest(finding)
        if digest != request.expected_subject_digest:
            raise c.conflict("subject_changed", "the finding changed; preview it again")
        cited = [{"evidence_ref": cite.evidence_ref, "evidence_type": cite.evidence_type, "source": cite.source}
                 for cite in request.citations]
        present = self._present(connection, finding_id, cited, lock=True)
        if any(tuple(cite.values()) not in present for cite in cited):
            raise c.conflict("citation_missing", "cite only current evidence of this finding")
        observed = {(r[0], r[1], r[2]): r[3] for r in connection.execute(text(
            "SELECT evidence_ref, evidence_type, source, observed_at FROM finding_evidence WHERE finding_id = :f "
            "AND evidence_ref = ANY(:refs)"), {"f": finding_id, "refs": [x["evidence_ref"] for x in cited]}).all()}
        for cite in cited:
            cite["summary_digest"] = present[tuple(cite.values())]
        if not self._owner_eligible(connection, self._ctx["site_id"], request.owner_id):
            raise c.conflict("owner_ineligible", "the owner must be an active operator granted on this site")
        now = self._refresh_actor(connection, actor)
        # The native admission proof is re-evaluated after any evidence/owner lock wait.
        if self._finding(connection, finding_id, lock=True) is None:
            raise c.not_found("finding")
        c.check_window(now, request.review_by, request.expires_at)
        return {"subject_digest": digest, "subject": c.subject_snapshot(finding),
                "citations": [{**cite, "observed_at": _iso(observed.get(_key(cite)))} for cite in cited]}

    def _event(self, connection: Any, row: dict[str, Any], action: str, actor: dict[str, Any], at: datetime,
               note: str | None, receipt: str | None, request: str | None) -> None:
        connection.execute(text("""
            INSERT INTO suppression_review_events (site_id, finding_id, review_id, revision, action, actor_id,
                actor_role, occurred_at, note, snapshot, idempotency_digest, payload_digest)
            VALUES (:site_id, :finding_id, :review_id, :revision, :action, :actor_id, :actor_role, :at, :note,
                CAST(:snapshot AS JSONB), :receipt, :request)
        """), {"site_id": row["site_id"], "finding_id": row["finding_id"], "review_id": row["review_id"],
               "revision": row["revision"], "action": action, "actor_id": actor["operator_id"],
               "actor_role": actor["role"], "at": at, "note": note, "snapshot": json.dumps(_snapshot(row)),
               "receipt": receipt, "request": request})

    def _stored(self, connection: Any, review_id: str, *, lock: bool) -> dict[str, Any] | None:
        row = connection.execute(text("SELECT * FROM suppression_reviews WHERE review_id = :r AND site_id = :s"
                                      + (" FOR UPDATE" if lock else "")),
                                 {"r": review_id, "s": self._ctx["site_id"]}).mappings().first()
        return None if row is None else dict(row)

    def _save(self, connection: Any, row: dict[str, Any]) -> None:
        connection.execute(text("""
            UPDATE suppression_reviews SET state = :state, revision = :revision, subject_digest = :subject_digest,
                subject = CAST(:subject AS JSONB), citations = CAST(:citations AS JSONB), rationale = :rationale,
                owner_id = :owner_id, review_by = :review_by, expires_at = :expires_at, approver_id = :approver_id,
                approved_at = :approved_at, last_reviewed_by = :last_reviewed_by,
                last_reviewed_at = :last_reviewed_at, last_review_note = :last_review_note, closed_by = :closed_by,
                closed_at = :closed_at, close_reason = :close_reason
            WHERE review_id = :review_id AND site_id = :site_id
        """), {**row, "subject": json.dumps(row["subject"]), "citations": json.dumps(row["citations"])})

    def _write(self, finding_of: Callable[[Any], str], action: str, fields: dict[str, Any], key: str,
               change: Callable[[Any, dict[str, Any], int, datetime], tuple[dict[str, Any], str, str | None]]
               ) -> dict[str, Any]:
        with self._engine().begin() as connection:
            actor = self._authorize(connection, c.WRITE_PERMISSION, lock=True)
            finding_id = finding_of(connection)
            now = actor["now"]
            subject_revision = self._lock_subject(connection, finding_id, now)
            # Guard every write, including close/review and replay; do not disclose or mutate a quarantined subject.
            if self._finding(connection, finding_id, lock=True) is None:
                raise c.not_found("finding")
            now = self._refresh_actor(connection, actor)
            receipt = c.idempotency_digest(self._ctx["site_id"], actor["operator_id"], key)
            request = c.payload_digest(action, fields)
            replay = self._replay(connection, actor["operator_id"], receipt, request, now)
            if replay is not None:
                self._authorize(connection, c.WRITE_PERMISSION, lock=True)
                return replay
            row, event_action, note = change(connection, actor, subject_revision, now)
            now = actor["now"]
            if row["revision"] > c.MAX_REVISION:
                raise c.conflict("history_full", "this review has reached its revision limit; propose a new one")
            self._event(connection, row, event_action, actor, now, note, receipt, request)
            connection.execute(text("UPDATE suppression_review_subjects SET revision = revision + 1, updated_at = :at "
                                    "WHERE site_id = :s AND finding_id = :f"),
                               {"at": now, "s": self._ctx["site_id"], "f": finding_id})
            event = connection.execute(text(_EVENTS + " AND ev.review_id = :r AND ev.revision = :v"),
                                       {"site_id": self._ctx["site_id"], "r": row["review_id"],
                                        "v": row["revision"]}).mappings().one()
            stored = self._record(connection, row["review_id"])
            if stored is None or self._finding(connection, finding_id, lock=True) is None:
                raise c.not_found("finding")
            # If a contended DB write itself consumed the remaining session lifetime, roll back the transaction.
            final_now = self._authorize(connection, c.WRITE_PERMISSION, lock=True)["now"]
            if event_action == "approved":
                if final_now >= row["expires_at"]:
                    raise c.conflict("expired", "this proposal expired; propose a new review")
                if not 0 <= (final_now - actor["authenticated_at"]).total_seconds() <= RECENT_AUTHENTICATION.total_seconds():
                    raise c.SuppressionReviewError(403, "recent_authentication_required", "confirm your password to continue")
            if event_action in ("proposed", "amended", "approved", "reviewed"):
                c.check_window(final_now, row["review_by"], row["expires_at"])
            return {"replayed": False, "event": project_event(dict(event)),
                    "review": project_record(stored, now, self._present(connection, finding_id,
                                                                        stored["citations"]))}

    def propose(self, request: c.ProposeRequest, key: str) -> dict[str, Any]:
        fields = request.model_dump(mode="json")

        def change(connection: Any, actor: dict[str, Any], subject_revision: int, now: datetime):
            if subject_revision != request.expected_revision:
                raise c.conflict("revision_conflict", "reviews of this finding changed; preview it again")
            binding = self._bind(connection, request.finding_id, request, actor)
            now = actor["now"]
            live = self._live(connection, request.finding_id, now)
            if live is not None:
                if live["status"] in ("proposed", "effective"):
                    raise c.conflict("overlap_active", "this finding already has a live suppression review")
                # A lapsed (expired or invalidated) record is closed by this explicit proposal, in this transaction.
                old = self._stored(connection, live["review_id"], lock=True)
                now = self._refresh_actor(connection, actor)
                c.check_window(now, request.review_by, request.expires_at)
                if old["revision"] + 1 > c.MAX_REVISION:  # unreachable: open records stop at MAX_OPEN_REVISION
                    raise c.conflict("history_full", "the lapsed review cannot be closed")
                old.update(state="superseded", revision=old["revision"] + 1, closed_by=actor["operator_id"],
                           closed_at=now, close_reason=f"superseded by a new review ({live['status']})")
                self._save(connection, old)
                self._event(connection, old, "superseded", actor, now, old["close_reason"], None, None)
            row = {"review_id": "srv_" + secrets.token_hex(16), "site_id": self._ctx["site_id"],
                   "finding_id": request.finding_id, "disposition": c.DISPOSITION, "state": "proposed",
                   "revision": 1, **binding, "rationale": request.rationale, "owner_id": request.owner_id,
                   "issuer_id": actor["operator_id"], "issued_at": now, "review_by": request.review_by,
                   "expires_at": request.expires_at, "approver_id": None, "approved_at": None,
                   "last_reviewed_by": None, "last_reviewed_at": None, "last_review_note": None,
                   "closed_by": None, "closed_at": None, "close_reason": None}
            connection.execute(text("""
                INSERT INTO suppression_reviews (review_id, site_id, finding_id, disposition, state, revision,
                    subject_digest, subject, citations, rationale, owner_id, issuer_id, issued_at, review_by,
                    expires_at)
                VALUES (:review_id, :site_id, :finding_id, :disposition, :state, :revision, :subject_digest,
                    CAST(:subject AS JSONB), CAST(:citations AS JSONB), :rationale, :owner_id, :issuer_id,
                    :issued_at, :review_by, :expires_at)
            """), {**row, "subject": json.dumps(row["subject"]), "citations": json.dumps(row["citations"])})
            return row, "proposed", None

        return self._write(lambda _connection: request.finding_id, "propose", fields, key, change)

    def act(self, review_id: str, action: str, payload: dict[str, Any], key: str) -> dict[str, Any]:
        if action not in c.ACTIONS:
            raise c.not_found("action")
        request = c.ACTION_MODELS[action].model_validate(payload)
        fields = {**request.model_dump(mode="json"), "review_id": review_id}

        def finding_of(connection: Any) -> str:
            row = self._record(connection, review_id)
            if row is None:
                raise c.not_found("suppression review")
            return row["finding_id"]

        def change(connection: Any, actor: dict[str, Any], _subject_revision: int, now: datetime):
            row = self._stored(connection, review_id, lock=True)
            if row["revision"] != request.expected_revision:
                raise c.conflict("revision_conflict", "the review changed; reload it and try again")
            visible = self._record(connection, review_id)
            if visible is None:
                raise c.not_found("suppression review")
            now = self._refresh_actor(connection, actor)
            view = project_record(visible, now)
            status = view["status"]
            note = None
            row["revision"] += 1
            if action == "amend":
                if row["state"] != "proposed":
                    raise c.conflict("invalid_state", "only a proposed review can be amended")
                if actor["operator_id"] != row["issuer_id"]:
                    raise c.SuppressionReviewError(403, "not_issuer", "only the issuer may amend a proposal")
                if status == "expired":
                    raise c.conflict("expired", "this proposal expired; propose a new review")
                previous_expiry = row["expires_at"]
                row.update(self._bind(connection, row["finding_id"], request, actor), rationale=request.rationale,
                           owner_id=request.owner_id, review_by=request.review_by, expires_at=request.expires_at)
                now = actor["now"]
                if now >= previous_expiry:
                    raise c.conflict("expired", "this proposal expired; propose a new review")
                if row["expires_at"] > row["issued_at"] + c.MAX_LIFETIME:
                    raise c.SuppressionReviewError(400, "invalid_window", "the expiry is too far from issue")
                event_action = "amended"
            elif action == "approve":
                if row["state"] != "proposed":
                    raise c.conflict("invalid_state", "only a proposed review can be approved")
                if actor["operator_id"] == row["issuer_id"]:
                    raise c.SuppressionReviewError(403, "self_approval", "a second reviewer must approve")
                # The finding and cited evidence are share-locked so they cannot change before commit.
                finding = self._finding(connection, row["finding_id"], lock=True)
                present = self._present(connection, row["finding_id"], row["citations"], lock=True)
                if finding is None:
                    raise c.conflict("subject_changed", "the finding no longer exists")
                if c.subject_digest(finding) != row["subject_digest"]:
                    raise c.conflict("subject_changed", "the finding changed after this proposal")
                if any(_key(x) not in present for x in row["citations"]):
                    raise c.conflict("citation_missing", "cited evidence is no longer present")
                if any(present[_key(x)] != x["summary_digest"] for x in row["citations"]):
                    raise c.conflict("citation_changed", "cited evidence changed after this proposal")
                if not self._owner_eligible(connection, row["site_id"], row["owner_id"]):
                    raise c.conflict("owner_ineligible", "the owner must be an active operator granted on this site")
                now = self._refresh_actor(connection, actor)
                if self._finding(connection, row["finding_id"], lock=True) is None:
                    raise c.not_found("finding")
                if not 0 <= (now - actor["authenticated_at"]).total_seconds() <= RECENT_AUTHENTICATION.total_seconds():
                    raise c.SuppressionReviewError(403, "recent_authentication_required", "confirm your password to continue")
                if now >= row["expires_at"]:
                    raise c.conflict("expired", "this proposal expired; propose a new review")
                c.check_window(now, row["review_by"], row["expires_at"])
                row.update(state="approved", approver_id=actor["operator_id"], approved_at=now)
                event_action = "approved"
            elif action == "reject":
                if row["state"] != "proposed":
                    raise c.conflict("invalid_state", "only a proposed review can be rejected")
                note = request.reason
                row.update(state="rejected", closed_by=actor["operator_id"], closed_at=now, close_reason=note)
                event_action = "rejected"
            elif action == "revoke":
                if row["state"] != "approved":
                    raise c.conflict("invalid_state", "only an approved review can be revoked")
                note = request.reason
                row.update(state="revoked", closed_by=actor["operator_id"], closed_at=now, close_reason=note)
                event_action = "revoked"
            else:  # review
                if row["state"] != "approved" or status != "effective":
                    raise c.conflict("invalid_state", "only an effective review can be reviewed")
                c.check_window(now, request.review_by, row["expires_at"])
                note = request.note
                row.update(review_by=request.review_by, last_reviewed_by=actor["operator_id"],
                           last_reviewed_at=now, last_review_note=note)
                event_action = "reviewed"
            limit = c.MAX_REVISION if event_action in ("rejected", "revoked") else c.MAX_OPEN_REVISION
            if row["revision"] > limit:
                raise c.conflict("history_full", "this review has reached its revision limit; revoke or reject it")
            self._save(connection, row)
            return row, event_action, note

        return self._write(finding_of, action, fields, key, change)
