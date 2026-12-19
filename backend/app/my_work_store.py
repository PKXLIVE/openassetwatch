"""PostgreSQL persistence for My Work assignments (migration ``migration_sql/0024_my_work.sql``).

Every call carries the session context of one operator and proves it inside its own transaction: the session is
unrevoked and unexpired, the account active, the administrator flag unchanged and, for a site, the grant's role
still holds the permission. Reads run in one REPEATABLE READ snapshot, so the proof, the counts and the rows all
come from the same instant and a count can never cover a site the rows exclude. Writes run at READ COMMITTED and
hold the actor's account, session and grant, the work item and the assignee's account and grant with row locks
until the change and its event commit, so a concurrent revocation either waits or is seen.

This store never writes ``findings`` or any ``finding_work_*`` table: finding status, evidence and risk stay owned
by deterministic evaluation, and work status, owner labels and references stay owned by ``finding_work_store``.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError  # noqa: F401  (re-exported for callers and tests)

from . import my_work_contracts as contracts
from .operator_access import OperatorAccessError, global_permissions


class MyWorkError(OperatorAccessError):
    """A refusal returned to the caller as ``{detail, code}``."""


def _not_found(what: str) -> MyWorkError:
    return MyWorkError(404, None, f"{what} not found")


_DENIED = ("permission_denied", "this action is not allowed")
_SEVERITY_ORDER = "array_position(ARRAY['critical','high','medium','low','informational']::text[], f.severity)"

# Display names are disclosed only for operators who are active and either hold a grant on the record's site or
# are administrators (who act on every site); anyone else appears by opaque operator ID only.
_NAME = ("(SELECT a.display_name FROM operator_accounts a WHERE a.operator_id = {col} AND a.status = 'active' "
         "AND (a.administrator OR EXISTS (SELECT 1 FROM operator_site_grants g WHERE g.operator_id = a.operator_id "
         "AND g.site_id = {site})))")
# An assignee is eligible while active and granted a role that may work the site.
_ELIGIBLE = ("EXISTS (SELECT 1 FROM operator_accounts a JOIN operator_site_grants g ON g.operator_id = a.operator_id "
             "WHERE a.operator_id = {col} AND a.status = 'active' AND g.site_id = {site} "
             "AND g.role = ANY(CAST(:take_roles AS text[])))")

_ITEM_COLUMNS = f"""
    w.work_item_id, w.finding_id, w.site_id, w.work_status, f.status AS finding_status, f.severity,
    regexp_replace(left(f.title, {contracts.TITLE_LIMIT}), '[[:cntrl:]]', ' ', 'g') AS title, COALESCE(m.revision, 0) AS revision,
    m.assignee_operator_id, {_NAME.format(col="m.assignee_operator_id", site="w.site_id")} AS assignee_name,
    {_ELIGIBLE.format(col="m.assignee_operator_id", site="w.site_id")} AS assignee_eligible,
    m.updated_by, {_NAME.format(col="m.updated_by", site="w.site_id")} AS updated_by_name, m.updated_at
"""
_ITEM_FROM = """
    FROM finding_work_items w
    JOIN findings f ON f.finding_id = w.finding_id AND f.site_id = w.site_id
    LEFT JOIN my_work_assignments m ON m.work_item_id = w.work_item_id
"""
_ITEM_ORDER = f" ORDER BY {_SEVERITY_ORDER}, COALESCE(m.updated_at, w.updated_at) DESC, w.work_item_id"

_EVENT_SELECT = f"""
    SELECT e.event_id, e.work_item_id, e.site_id, e.revision, e.action, e.actor_authority, e.reason,
           e.work_status, e.finding_status, e.occurred_at, e.request_sha256,
           e.from_operator_id, {_NAME.format(col="e.from_operator_id", site="e.site_id")} AS from_name,
           e.to_operator_id, {_NAME.format(col="e.to_operator_id", site="e.site_id")} AS to_name,
           e.actor_operator_id, {_NAME.format(col="e.actor_operator_id", site="e.site_id")} AS actor_name
    FROM my_work_assignment_events e
"""


def _identity(operator_id: str | None, name: str | None) -> dict[str, Any] | None:
    return None if operator_id is None else {"operator_id": operator_id, "display_name": name}


def _project_item(row: Any) -> dict[str, Any]:
    if row["assignee_operator_id"] is None:
        state = "unassigned"
    else:
        state = "eligible" if row["assignee_eligible"] else "ineligible"
    return {
        "work_item_id": row["work_item_id"], "finding_id": row["finding_id"], "site_id": row["site_id"],
        "work_status": row["work_status"], "finding_status": row["finding_status"], "severity": row["severity"],
        "title": row["title"], "revision": int(row["revision"]),
        "assignee": _identity(row["assignee_operator_id"], row["assignee_name"]), "assignee_state": state,
        "updated_by": _identity(row["updated_by"], row["updated_by_name"]), "updated_at": row["updated_at"],
    }


def _project_event(row: Any) -> dict[str, Any]:
    return {
        "event_id": int(row["event_id"]), "work_item_id": row["work_item_id"], "site_id": row["site_id"],
        "revision": int(row["revision"]), "action": row["action"],
        "from": _identity(row["from_operator_id"], row["from_name"]),
        "to": _identity(row["to_operator_id"], row["to_name"]),
        "actor": _identity(row["actor_operator_id"], row["actor_name"]),
        "actor_authority": row["actor_authority"], "reason": row["reason"], "work_status": row["work_status"],
        "finding_status": row["finding_status"], "occurred_at": row["occurred_at"],
    }


def _page(items: list[dict[str, Any]], total: int, limit: int, offset: int) -> dict[str, Any]:
    return {"items": items, "total": total, "limit": limit, "offset": offset, "truncated": offset + len(items) < total}


class SqlMyWorkStore:
    def __init__(self, context: dict[str, Any]) -> None:
        self._actor = {key: context[key] for key in ("operator_id", "session_id", "administrator")}
        self._actor["administrator"] = bool(self._actor["administrator"])
        self._site = context.get("site_id")

    @staticmethod
    def _engine():
        from .database import get_engine

        return get_engine()

    def _read(self):
        return self._engine().execution_options(isolation_level="REPEATABLE READ").begin()

    def _write(self):
        return self._engine().execution_options(isolation_level="READ COMMITTED").begin()

    # ----- authority -----------------------------------------------------------

    def _prove_session(self, connection: Any, *, lock: bool) -> None:
        found = connection.execute(text(f"""
            SELECT a.operator_id FROM operator_accounts a
            JOIN operator_sessions s ON s.operator_id = a.operator_id
            WHERE a.operator_id = :operator_id AND s.session_id = :session_id
              AND a.administrator = :administrator AND a.status = 'active' AND NOT a.must_change_password
              AND s.revoked_at IS NULL AND LEAST(s.expires_at, s.idle_expires_at) > clock_timestamp()
            {"FOR SHARE OF a, s" if lock else ""}
        """), self._actor).scalar_one_or_none()
        if found is None:
            raise MyWorkError(401, "session_expired", "the session has ended; sign in again")

    def _holds(self, role: str | None, permission: str) -> bool:
        if self._actor["administrator"]:
            return permission in global_permissions(True)
        return role is not None and role in contracts.roles_with(permission)

    def _site_role(self, connection: Any, site_id: str, *, lock: bool) -> str | None:
        """The actor's role on the site (``administrator`` for an administrator); 404 when the site is not theirs."""

        suffix = " FOR SHARE" if lock else ""
        if self._actor["administrator"]:
            found = connection.execute(text("SELECT site_id FROM sites WHERE site_id = :site" + suffix),
                                       {"site": site_id}).scalar_one_or_none()
            role = "administrator" if found is not None else None
        else:
            role = connection.execute(text("SELECT role FROM operator_site_grants WHERE operator_id = :operator "
                                           "AND site_id = :site" + suffix),
                                      {"operator": self._actor["operator_id"], "site": site_id}).scalar_one_or_none()
        if role is None:
            raise _not_found("site")
        return role

    def _readable(self) -> tuple[str, dict[str, Any]]:
        """SQL selecting the sites the actor may read work on, and its parameters."""

        if self._actor["administrator"]:
            if not all(p in global_permissions(True) for p in contracts.READ_PERMISSIONS):
                raise MyWorkError(403, *_DENIED)
            return "SELECT site_id FROM sites", {}
        return ("SELECT g.site_id FROM operator_site_grants g WHERE g.operator_id = :actor_id "
                "AND g.role = ANY(CAST(:read_roles AS text[]))",
                {"actor_id": self._actor["operator_id"], "read_roles": list(contracts.roles_with(*contracts.READ_PERMISSIONS))})

    def _readable_site(self, connection: Any, site_id: str) -> dict[str, Any]:
        readable, params = self._readable()
        found = connection.execute(text(f"SELECT 1 FROM ({readable}) r WHERE r.site_id = :site"),
                                   {**params, "site": site_id}).first()
        if found is None:
            raise _not_found("site")
        return params

    @staticmethod
    def _take_roles() -> dict[str, Any]:
        return {"take_roles": list(contracts.roles_with(contracts.TAKE_PERMISSION))}

    # ----- reads -----------------------------------------------------------------

    def _mine_where(self, readable: str, *, site_id: str | None, statuses: tuple[str, ...],
                    severity: str | None) -> tuple[str, dict[str, Any]]:
        clauses = ["m.assignee_operator_id = :actor_id", f"w.site_id IN ({readable})",
                   "w.work_status = ANY(CAST(:statuses AS text[]))"]
        params: dict[str, Any] = {"actor_id": self._actor["operator_id"], "statuses": list(statuses)}
        if site_id is not None:
            clauses.append("w.site_id = :site")
            params["site"] = site_id
        if severity is not None:
            clauses.append("f.severity = :severity")
            params["severity"] = severity
        return " WHERE " + " AND ".join(clauses), params

    def my_work(self, *, state: str, site_id: str | None, severity: str | None, limit: int,
                offset: int) -> dict[str, Any]:
        """The actor's own assigned work on sites they may read now. Its total is the summary's count."""

        statuses = contracts.statuses_for(state)
        with self._read() as connection:
            self._prove_session(connection, lock=False)
            readable, readable_params = self._readable()
            if site_id is not None:
                self._readable_site(connection, site_id)
            where, params = self._mine_where(readable, site_id=site_id, statuses=statuses, severity=severity)
            params = {**params, **readable_params, **self._take_roles()}
            total = int(connection.execute(text("SELECT count(*)" + _ITEM_FROM + where), params).scalar_one())
            rows = connection.execute(text("SELECT" + _ITEM_COLUMNS + _ITEM_FROM + where + _ITEM_ORDER
                                           + " LIMIT :limit OFFSET :offset"),
                                      {**params, "limit": limit, "offset": offset}).mappings().all()
        return {"state": state, **_page([_project_item(r) for r in rows], total, limit, offset)}

    def summary(self) -> dict[str, Any]:
        """Counts of the actor's own work, with exactly the predicates ``my_work`` lists."""

        with self._read() as connection:
            self._prove_session(connection, lock=False)
            readable, readable_params = self._readable()
            where, params = self._mine_where(readable, site_id=None, statuses=contracts.WORK_STATUSES, severity=None)
            params = {**params, **readable_params}
            by_status = dict.fromkeys(contracts.WORK_STATUSES, 0)
            for row in connection.execute(text("SELECT w.work_status, count(*) AS n" + _ITEM_FROM + where
                                               + " GROUP BY w.work_status"), params).mappings():
                by_status[row["work_status"]] = int(row["n"])
            active_where, active_params = self._mine_where(readable, site_id=None,
                                                           statuses=contracts.ASSIGNABLE_STATUSES, severity=None)
            active_params = {**active_params, **readable_params}
            by_severity = dict.fromkeys(contracts.SEVERITIES, 0)
            for row in connection.execute(text("SELECT f.severity, count(*) AS n" + _ITEM_FROM + active_where
                                               + " GROUP BY f.severity"), active_params).mappings():
                by_severity[row["severity"]] = int(row["n"])
            sites = [{"site_id": row["site_id"], "active": int(row["n"])} for row in connection.execute(
                text("SELECT w.site_id, count(*) AS n" + _ITEM_FROM + active_where
                     + " GROUP BY w.site_id ORDER BY w.site_id LIMIT :cap"),
                {**active_params, "cap": contracts.MAX_SUMMARY_SITES + 1}).mappings()]
        return {"total_active": sum(by_status[s] for s in contracts.ASSIGNABLE_STATUSES), "by_status": by_status,
                "by_severity": by_severity, "sites": sites[:contracts.MAX_SUMMARY_SITES],
                "sites_truncated": len(sites) > contracts.MAX_SUMMARY_SITES}

    def queue(self, site_id: str, *, assignment: str, assignee_id: str | None, state: str, severity: str | None,
              limit: int, offset: int) -> dict[str, Any]:
        """Work items of one readable site with their current assignment."""

        statuses = contracts.statuses_for(state)
        with self._read() as connection:
            self._prove_session(connection, lock=False)
            self._readable_site(connection, site_id)
            clauses = ["w.site_id = :site", "w.work_status = ANY(CAST(:statuses AS text[]))"]
            params: dict[str, Any] = {"site": site_id, "statuses": list(statuses), **self._take_roles()}
            if assignment == "unassigned":
                clauses.append("m.assignee_operator_id IS NULL")
            elif assignment == "assigned":
                clauses.append("m.assignee_operator_id IS NOT NULL")
            elif assignment == "ineligible":
                clauses.append("m.assignee_operator_id IS NOT NULL AND NOT "
                               + _ELIGIBLE.format(col="m.assignee_operator_id", site="w.site_id"))
            if assignee_id is not None:
                clauses.append("m.assignee_operator_id = :assignee")
                params["assignee"] = assignee_id
            if severity is not None:
                clauses.append("f.severity = :severity")
                params["severity"] = severity
            where = " WHERE " + " AND ".join(clauses)
            total = int(connection.execute(text("SELECT count(*)" + _ITEM_FROM + where), params).scalar_one())
            rows = connection.execute(text("SELECT" + _ITEM_COLUMNS + _ITEM_FROM + where + _ITEM_ORDER
                                           + " LIMIT :limit OFFSET :offset"),
                                      {**params, "limit": limit, "offset": offset}).mappings().all()
        return {"site_id": site_id, **_page([_project_item(r) for r in rows], total, limit, offset)}

    def history(self, site_id: str, work_item_id: str, *, limit: int, offset: int) -> dict[str, Any]:
        with self._read() as connection:
            self._prove_session(connection, lock=False)
            self._readable_site(connection, site_id)
            found = connection.execute(text("SELECT 1 FROM finding_work_items WHERE work_item_id = :w AND site_id = :s"),
                                       {"w": work_item_id, "s": site_id}).first()
            if found is None:
                raise _not_found("work item")
            params = {"w": work_item_id, "s": site_id}
            total = int(connection.execute(text("SELECT count(*) FROM my_work_assignment_events "
                                                "WHERE work_item_id = :w AND site_id = :s"), params).scalar_one())
            rows = connection.execute(text(_EVENT_SELECT + " WHERE e.work_item_id = :w AND e.site_id = :s "
                                           "ORDER BY e.revision, e.event_id LIMIT :limit OFFSET :offset"),
                                      {**params, "limit": limit, "offset": offset}).mappings().all()
        return {"site_id": site_id, "work_item_id": work_item_id,
                **_page([_project_event(r) for r in rows], total, limit, offset)}

    def candidates(self, site_id: str) -> dict[str, Any]:
        """Operators who may hold work on the site. Only for actors who may assign others there."""

        with self._read() as connection:
            self._prove_session(connection, lock=False)
            self._readable_site(connection, site_id)
            role = self._site_role(connection, site_id, lock=False)
            if not self._holds(role, contracts.ASSIGN_PERMISSION):
                raise MyWorkError(403, *_DENIED)
            rows = connection.execute(text("""
                SELECT a.operator_id, a.display_name FROM operator_accounts a
                JOIN operator_site_grants g ON g.operator_id = a.operator_id
                WHERE a.status = 'active' AND g.site_id = :site AND g.role = ANY(CAST(:take_roles AS text[]))
                ORDER BY a.display_name, a.operator_id LIMIT :cap
            """), {"site": site_id, "cap": contracts.MAX_CANDIDATES, **self._take_roles()}).mappings().all()
        return {"site_id": site_id, "items": [_identity(r["operator_id"], r["display_name"]) for r in rows]}

    # ----- writes ------------------------------------------------------------------

    def assign(self, *, work_item_id: str, assignee: str, expected_revision: int, reason: str,
               idempotency_key: str) -> dict[str, Any]:
        return self._change("assign", work_item_id, assignee, expected_revision, reason, idempotency_key)

    def release(self, *, work_item_id: str, expected_revision: int, reason: str,
                idempotency_key: str) -> dict[str, Any]:
        return self._change("release", work_item_id, None, expected_revision, reason, idempotency_key)

    def _item(self, connection: Any, work_item_id: str) -> dict[str, Any]:
        row = connection.execute(text("SELECT" + _ITEM_COLUMNS + _ITEM_FROM + " WHERE w.work_item_id = :w"),
                                 {"w": work_item_id, **self._take_roles()}).mappings().one()
        return _project_item(row)

    @staticmethod
    def _event(connection: Any, event_id: int) -> dict[str, Any]:
        return _project_event(connection.execute(text(_EVENT_SELECT + " WHERE e.event_id = :id"),
                                                 {"id": event_id}).mappings().one())

    @staticmethod
    def _append_event(connection: Any, **fields: Any) -> int:
        return int(connection.execute(text("""
            INSERT INTO my_work_assignment_events (assignment_id, work_item_id, finding_id, site_id, revision, action,
                from_operator_id, to_operator_id, actor_operator_id, actor_authority, reason, work_status,
                finding_status, idempotency_key, request_sha256, occurred_at)
            VALUES (:assignment_id, :work_item_id, :finding_id, :site_id, :revision, :action, :from_operator_id,
                :to_operator_id, :actor_operator_id, :actor_authority, :reason, :work_status, :finding_status,
                :idempotency_key, :request_sha256, :occurred_at)
            RETURNING event_id
        """), fields).scalar_one())

    def _change(self, action: str, work_item_id: str, target: str | None, expected_revision: int, reason: str,
                key: str) -> dict[str, Any]:
        site_id = self._site
        if not site_id:
            raise MyWorkError(400, "site_required", "select exactly one site")
        actor = self._actor["operator_id"]
        digest = contracts.request_digest(action=action, site_id=site_id, work_item_id=work_item_id, assignee=target,
                                          expected_revision=expected_revision, reason=reason)
        with self._write() as connection:
            self._prove_session(connection, lock=True)
            role = self._site_role(connection, site_id, lock=True)
            if not self._holds(role, contracts.TAKE_PERMISSION):
                raise MyWorkError(403, *_DENIED)

            # The receipt is read under the work item's lock, so a retry that waited behind its own original request
            # sees the committed receipt and replays it instead of colliding with it.
            connection.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": contracts.work_lock_key(work_item_id)})
            prior = connection.execute(text("SELECT event_id, work_item_id, request_sha256, actor_operator_id, "
                                            "from_operator_id, to_operator_id "
                                            "FROM my_work_assignment_events "
                                            "WHERE actor_operator_id = :actor AND idempotency_key = :key"),
                                       {"actor": actor, "key": key}).mappings().first()
            if prior is not None:
                if prior["request_sha256"] != digest:
                    raise MyWorkError(409, "idempotency_key_reused",
                                      "this idempotency key was used for a different request")
                # A replay discloses the change only while the actor still holds the authority it needed. That
                # authority comes from the immutable event itself, not from ``actor_authority``, which records an
                # administrator's attribution rather than whether the change was a self take or release.
                needed = contracts.required_authority(actor=prior["actor_operator_id"],
                                                      current=prior["from_operator_id"],
                                                      target=prior["to_operator_id"])
                if not self._holds(role, contracts.permission_for(needed)):
                    raise MyWorkError(403, *_DENIED)
                return {"replayed": True, "item": self._item(connection, prior["work_item_id"]),
                        "event": self._event(connection, prior["event_id"])}
            work = connection.execute(text("""
                SELECT w.work_item_id, w.finding_id, w.site_id, w.work_status, f.status AS finding_status
                FROM finding_work_items w JOIN findings f ON f.finding_id = w.finding_id AND f.site_id = w.site_id
                WHERE w.work_item_id = :w AND w.site_id = :s
                FOR SHARE OF w
            """), {"w": work_item_id, "s": site_id}).mappings().first()
            if work is None:
                raise _not_found("work item")
            current = connection.execute(text("SELECT assignment_id, assignee_operator_id, revision "
                                              "FROM my_work_assignments WHERE work_item_id = :w FOR UPDATE"),
                                         {"w": work_item_id}).mappings().first()
            holder = None if current is None else current["assignee_operator_id"]
            if action == "release" and holder is None:
                raise MyWorkError(409, "not_assigned", "the work is not assigned")
            if (0 if current is None else int(current["revision"])) != expected_revision:
                raise MyWorkError(409, "revision_conflict", "the assignment changed; reload it and try again")
            authority = contracts.required_authority(actor=actor, current=holder, target=target)
            if not self._holds(role, contracts.permission_for(authority)):
                raise MyWorkError(403, *_DENIED)
            if action == "assign":
                if work["work_status"] not in contracts.ASSIGNABLE_STATUSES:
                    raise MyWorkError(409, "work_not_assignable", "finished or cancelled work cannot be assigned")
                if holder == target:
                    raise MyWorkError(409, "already_assigned", "the work is already assigned to that operator")
                eligible = connection.execute(text("""
                    SELECT a.operator_id FROM operator_accounts a
                    JOIN operator_site_grants g ON g.operator_id = a.operator_id
                    WHERE a.operator_id = :t AND a.status = 'active' AND g.site_id = :s
                      AND g.role = ANY(CAST(:take_roles AS text[]))
                    FOR SHARE OF a, g
                """), {"t": target, "s": site_id, **self._take_roles()}).scalar_one_or_none()
                if eligible is None:
                    raise MyWorkError(409, "assignee_ineligible", "that operator cannot hold work on this site")

            now = connection.execute(text("SELECT clock_timestamp()")).scalar_one()
            if current is None:
                assignment_id, revision = "mwa_" + uuid4().hex, 1
                connection.execute(text("""
                    INSERT INTO my_work_assignments (assignment_id, work_item_id, finding_id, site_id,
                        assignee_operator_id, revision, updated_by, created_at, updated_at)
                    VALUES (:a, :w, :f, :s, :t, 1, :actor, :now, :now)
                """), {"a": assignment_id, "w": work_item_id, "f": work["finding_id"], "s": site_id, "t": target,
                       "actor": actor, "now": now})
            else:
                assignment_id, revision = current["assignment_id"], int(current["revision"]) + 1
                connection.execute(text("UPDATE my_work_assignments SET assignee_operator_id = :t, revision = :r, "
                                        "updated_by = :actor, updated_at = GREATEST(:now, updated_at) "
                                        "WHERE assignment_id = :a"),
                                   {"t": target, "r": revision, "actor": actor, "now": now, "a": assignment_id})
            event_id = self._append_event(
                connection, assignment_id=assignment_id, work_item_id=work_item_id, finding_id=work["finding_id"],
                site_id=site_id, revision=revision,
                action="released" if target is None else ("assigned" if holder is None else "reassigned"),
                from_operator_id=holder, to_operator_id=target, actor_operator_id=actor,
                actor_authority="administrator" if self._actor["administrator"] else authority, reason=reason,
                work_status=work["work_status"], finding_status=work["finding_status"], idempotency_key=key,
                request_sha256=digest, occurred_at=now)
            return {"replayed": False, "item": self._item(connection, work_item_id),
                    "event": self._event(connection, event_id)}
