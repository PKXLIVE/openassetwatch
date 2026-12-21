"""PostgreSQL persistence for site-scoped asset ownership.

Every query names the site. Every write runs in one transaction that, in order:

1. rechecks and share-locks the actor's account, session and site grant (``ownership.manage``), so a revoke,
   disable or sign-out that commits first refuses the write and one that arrives later waits for it;
2. key-share-locks the canonical asset on that site (unknown and foreign assets are refused alike);
3. takes the asset's ownership revision lock, which serializes all writers for the asset, then rechecks step 1:
   held locks stop a revoke, disable or sign-out, but not the session's idle or absolute expiry during the wait;
4. answers an identical replay of the actor's ``Idempotency-Key`` with the original receipt, and refuses the key
   reused for a different request;
5. checks ``expected_revision``, then the change itself, share-locking the owner's account and grant;
6. writes the link, the append-only event and the new revision together, or nothing, rechecking step 1 once more
   after every lock wait and before commit.

Ownership never changes the asset, findings, decisions or access. Refused changes write nothing here.
"""

from __future__ import annotations

import secrets
from typing import Any, Callable

from sqlalchemy import text

from . import asset_owner_contracts as contracts
from .operator_access import OperatorAccessError

MAX_ACTIVE_OWNERS = 20
MAX_CANDIDATES = 200
_ROLE_ORDER = {role: index for index, role in enumerate(contracts.OWNER_ROLES)}

_GRANTED = """EXISTS (SELECT 1 FROM operator_site_grants g JOIN operator_accounts x ON x.operator_id = g.operator_id
                      WHERE g.operator_id = {column} AND g.site_id = {site} AND x.status = 'active')"""

_LINKS = f"""
    SELECT l.link_id, l.site_id, l.asset_id, l.owner_id, l.role, l.state, l.reason, l.assigned_by, l.assigned_at,
           l.removed_by, l.removed_at,
           o.display_name AS owner_name, o.status = 'active' AS owner_active,
           {_GRANTED.format(column="l.owner_id", site="l.site_id")} AS owner_granted,
           a.display_name AS actor_name, {_GRANTED.format(column="l.assigned_by", site="l.site_id")} AS actor_granted,
           r.display_name AS remover_name,
           l.removed_by IS NOT NULL AND {_GRANTED.format(column="l.removed_by", site="l.site_id")} AS remover_granted
    FROM asset_owner_links l
    JOIN operator_accounts o ON o.operator_id = l.owner_id
    JOIN operator_accounts a ON a.operator_id = l.assigned_by
    LEFT JOIN operator_accounts r ON r.operator_id = l.removed_by
    WHERE l.site_id = :site_id
"""

_EVENTS = f"""
    SELECT e.event_id, e.site_id, e.asset_id, e.link_id, e.revision, e.action, e.owner_id, e.role, e.previous_role,
           e.reason, e.actor_id, e.actor_role, e.occurred_at,
           o.display_name AS owner_name, {_GRANTED.format(column="e.owner_id", site="e.site_id")} AS owner_granted,
           a.display_name AS actor_name, {_GRANTED.format(column="e.actor_id", site="e.site_id")} AS actor_granted
    FROM asset_owner_events e
    LEFT JOIN operator_accounts o ON o.operator_id = e.owner_id
    LEFT JOIN operator_accounts a ON a.operator_id = e.actor_id
    WHERE e.site_id = :site_id
"""


# The highest revision ever recorded for a (site, asset) pair, including earlier incarnations of the asset.
_PRIOR = """SELECT COALESCE(MAX(revision), 0) FROM asset_owner_events
             WHERE site_id = :site_id AND asset_id = :asset_id"""


class AssetOwnerError(OperatorAccessError):
    """A refusal returned as ``{detail, code}``; 404s carry no code so unknown and foreign look alike."""


def _not_found(what: str) -> AssetOwnerError:
    return AssetOwnerError(404, None, f"{what} not found")


def _conflict(code: str, detail: str) -> AssetOwnerError:
    return AssetOwnerError(409, code, detail)


def project_event(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_id": int(row["event_id"]),
        "site_id": row["site_id"],
        "asset_id": row["asset_id"],
        "link_id": row["link_id"],
        "revision": int(row["revision"]),
        "action": row["action"],
        "role": row["role"],
        "previous_role": row["previous_role"],
        "reason": row["reason"],
        "owner": {"operator_id": row["owner_id"],
                  "display_name": row["owner_name"] if row["owner_granted"] else None},
        "actor": {"operator_id": row["actor_id"],
                  "display_name": row["actor_name"] if row["actor_granted"] else None},
        "actor_role": row["actor_role"],
        "occurred_at": row["occurred_at"].isoformat(),
    }


class SqlAssetOwnerStore:
    def __init__(self, operator_context: dict[str, Any] | None = None) -> None:
        self._operator = None if operator_context is None else {
            key: operator_context[key] for key in ("operator_id", "session_id", "site_id", "administrator")
        }

    @staticmethod
    def _engine():
        from .database import get_engine

        return get_engine()

    def _snapshot(self):
        """One read-only snapshot, so counts, pages, revisions and owners always agree with each other."""

        return self._engine().execution_options(isolation_level="REPEATABLE READ").begin()

    # ------------------------------------------------------------------ reads

    @staticmethod
    def _site_exists(connection: Any, site_id: str) -> bool:
        return connection.execute(text("SELECT 1 FROM sites WHERE site_id = :site_id"),
                                  {"site_id": site_id}).first() is not None

    @staticmethod
    def _asset_exists(connection: Any, site_id: str, asset_id: str, *, lock: bool = False) -> bool:
        sql = "SELECT 1 FROM control_tower_assets WHERE site_id = :site_id AND asset_id = :asset_id"
        return connection.execute(text(sql + (" FOR KEY SHARE" if lock else "")),
                                  {"site_id": site_id, "asset_id": asset_id}).first() is not None

    @staticmethod
    def _revision(connection: Any, site_id: str, asset_id: str) -> tuple[int, int]:
        """The asset's ownership revision and the revision its current incarnation's history starts after."""

        row = connection.execute(text(
            "SELECT revision, base_revision FROM asset_owner_sets WHERE site_id = :site_id AND asset_id = :asset_id"),
            {"site_id": site_id, "asset_id": asset_id}).first()
        if row is not None:
            return int(row[0]), int(row[1])
        prior = int(connection.execute(text(_PRIOR), {"site_id": site_id, "asset_id": asset_id}).scalar_one())
        return prior, prior

    def _detail(self, connection: Any, site_id: str, asset_id: str) -> dict[str, Any]:
        # The revision is read before the owners, so a concurrent change can only make it look older (a false
        # conflict), never newer than the owners shown.
        revision, _ = self._revision(connection, site_id, asset_id)
        rows = connection.execute(text(_LINKS + " AND l.asset_id = :asset_id AND l.state = 'active'"),
                                  {"site_id": site_id, "asset_id": asset_id}).mappings().all()
        owners = sorted((contracts.project_link(dict(row)) for row in rows),
                        key=lambda link: (_ROLE_ORDER[link["role"]], link["assigned_at"], link["link_id"]))
        return {"site_id": site_id, "asset_id": asset_id, "revision": revision,
                "responsibility": contracts.responsibility(owners), "owners": owners}

    def asset_detail(self, site_id: str, asset_id: str) -> dict[str, Any] | None:
        with self._snapshot() as connection:
            if not self._asset_exists(connection, site_id, asset_id):
                return None
            return self._detail(connection, site_id, asset_id)

    def list_links(self, site_id: str, *, asset_id: str | None, owner_id: str | None, role: str | None,
                   include_removed: bool, limit: int, offset: int) -> dict[str, Any] | None:
        clauses, params = [], {"site_id": site_id}
        for column, value in (("asset_id", asset_id), ("owner_id", owner_id), ("role", role)):
            if value is not None:
                clauses.append(f"l.{column} = :{column}")
                params[column] = value
        if not include_removed:
            clauses.append("l.state = 'active'")
        where = "".join(f" AND {clause}" for clause in clauses)
        with self._snapshot() as connection:
            if not self._site_exists(connection, site_id):
                return None
            total = connection.execute(text(f"SELECT count(*) FROM ({_LINKS}{where}) AS page"), params).scalar_one()
            rows = connection.execute(
                text(f"{_LINKS}{where} ORDER BY l.assigned_at DESC, l.link_id LIMIT :limit OFFSET :offset"),
                {**params, "limit": limit, "offset": offset}).mappings().all()
        return {"site_id": site_id, "items": [contracts.project_link(dict(row)) for row in rows],
                "total": int(total), "limit": limit, "offset": offset}

    def history(self, site_id: str, asset_id: str, *, limit: int, offset: int) -> dict[str, Any] | None:
        params: dict[str, Any] = {"site_id": site_id, "asset_id": asset_id}
        with self._snapshot() as connection:
            if not self._asset_exists(connection, site_id, asset_id):
                return None
            # Only this incarnation of the asset: history of an earlier asset with the same id stays recorded
            # but is never shown for the new one.
            _, params["base"] = self._revision(connection, site_id, asset_id)
            total = connection.execute(text(
                "SELECT count(*) FROM asset_owner_events WHERE site_id = :site_id AND asset_id = :asset_id"
                " AND revision > :base"), params).scalar_one()
            rows = connection.execute(
                text(_EVENTS + " AND e.asset_id = :asset_id AND e.revision > :base"
                     " ORDER BY e.revision DESC LIMIT :limit OFFSET :offset"),
                {**params, "limit": limit, "offset": offset}).mappings().all()
        return {"site_id": site_id, "asset_id": asset_id, "items": [project_event(dict(row)) for row in rows],
                "total": int(total), "limit": limit, "offset": offset}

    def candidates(self, site_id: str) -> dict[str, Any] | None:
        """Active accounts with a grant on this site: the only operators who may be named owners."""

        with self._snapshot() as connection:
            if not self._site_exists(connection, site_id):
                return None
            rows = connection.execute(text("""
                SELECT a.operator_id, a.display_name, g.role AS site_role
                FROM operator_site_grants g JOIN operator_accounts a ON a.operator_id = g.operator_id
                WHERE g.site_id = :site_id AND a.status = 'active'
                ORDER BY a.display_name, a.operator_id LIMIT :limit
            """), {"site_id": site_id, "limit": MAX_CANDIDATES}).mappings().all()
        return {"site_id": site_id, "items": [dict(row) for row in rows]}

    # ----------------------------------------------------------------- writes

    def _authorize(self, connection: Any) -> str:
        """Recheck and hold the actor's authority until commit; return the role recorded on the event."""

        from .operator_access import SITE_ROLES, global_permissions, site_permissions

        if self._operator is None:
            raise _not_found("site")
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
            raise _not_found("site")
        if params["administrator"]:
            site = connection.execute(text("SELECT 1 FROM sites WHERE site_id = :site_id FOR KEY SHARE"),
                                      params).first()
            if site is None or contracts.MANAGE_PERMISSION not in global_permissions(True):
                raise _not_found("site")
            return "administrator"
        role = connection.execute(text("""
            SELECT role FROM operator_site_grants WHERE operator_id = :operator_id AND site_id = :site_id FOR SHARE
        """), params).scalar_one_or_none()
        if role not in SITE_ROLES or contracts.MANAGE_PERMISSION not in site_permissions(role):
            raise _not_found("site")
        return role

    def _reauthorize(self, connection: Any, actor_role: str) -> None:
        """Recheck the actor after waiting for a lock, refusing alike unless the recorded role still holds.

        The locks from ``_authorize`` stay held, so only the session's idle or absolute expiry can have changed.
        """

        if self._authorize(connection) != actor_role:
            raise _not_found("site")

    @staticmethod
    def _lock_set(connection: Any, site_id: str, asset_id: str) -> int:
        connection.execute(text(f"""
            INSERT INTO asset_owner_sets (site_id, asset_id, revision, base_revision, updated_at)
            SELECT :site_id, :asset_id, prior.revision, prior.revision, clock_timestamp()
            FROM ({_PRIOR}) AS prior(revision)
            ON CONFLICT DO NOTHING
        """), {"site_id": site_id, "asset_id": asset_id})
        return int(connection.execute(text("""
            SELECT revision FROM asset_owner_sets WHERE site_id = :site_id AND asset_id = :asset_id FOR UPDATE
        """), {"site_id": site_id, "asset_id": asset_id}).scalar_one())

    def _bump_set(self, connection: Any, site_id: str, asset_id: str, revision: int, at: Any) -> None:
        connection.execute(text("""
            UPDATE asset_owner_sets SET revision = :revision, updated_at = :at
            WHERE site_id = :site_id AND asset_id = :asset_id
        """), {"site_id": site_id, "asset_id": asset_id, "revision": revision, "at": at})

    @staticmethod
    def _owner_eligible(connection: Any, site_id: str, owner_id: str) -> bool:
        """Active account with a grant on the site, share-locked so neither can change before commit."""

        return connection.execute(text("""
            SELECT a.operator_id FROM operator_accounts a
            JOIN operator_site_grants g ON g.operator_id = a.operator_id AND g.site_id = :site_id
            WHERE a.operator_id = :owner_id AND a.status = 'active'
            FOR SHARE OF a, g
        """), {"site_id": site_id, "owner_id": owner_id}).first() is not None

    @staticmethod
    def _accountable_taken(connection: Any, site_id: str, asset_id: str, except_link: str | None = None) -> bool:
        return connection.execute(text("""
            SELECT 1 FROM asset_owner_links WHERE site_id = :site_id AND asset_id = :asset_id
              AND state = 'active' AND role = 'accountable' AND link_id <> :except_link
        """), {"site_id": site_id, "asset_id": asset_id, "except_link": except_link or ""}).first() is not None

    def _write(self, action: str, fields: dict[str, Any], key: str, *, asset_id: str | None, link_id: str | None,
               change: Callable[[Any, str, str, Any], dict[str, Any]]) -> dict[str, Any]:
        with self._engine().begin() as connection:
            actor_role = self._authorize(connection)
            site_id, actor_id = self._operator["site_id"], self._operator["operator_id"]
            if link_id is not None:
                asset_id = connection.execute(text(
                    "SELECT asset_id FROM asset_owner_links WHERE link_id = :link_id AND site_id = :site_id"),
                    {"link_id": link_id, "site_id": site_id}).scalar_one_or_none()
                if asset_id is None:
                    raise _not_found("owner link")
            if not self._asset_exists(connection, site_id, asset_id, lock=True):
                raise _not_found("asset")
            revision = self._lock_set(connection, site_id, asset_id)
            # The wait for the set lock can outlast the session; recheck before any receipt or change.
            self._reauthorize(connection, actor_role)
            receipt =contracts.idempotency_digest(site_id, actor_id, key)
            request = contracts.payload_digest(action, {**fields, "link_id": link_id})
            prior = connection.execute(text(_EVENTS + " AND e.actor_id = :actor_id AND e.idempotency_digest = :d"),
                                       {"site_id": site_id, "actor_id": actor_id, "d": receipt}).mappings().first()
            if prior is not None:
                stored = connection.execute(text("SELECT payload_digest FROM asset_owner_events WHERE event_id = :e"),
                                            {"e": prior["event_id"]}).scalar_one()
                if stored != request:
                    raise _conflict("idempotency_key_reused", "this idempotency key was used for a different request")
                # The retained event journal survives deletion but cannot be exposed on a later asset incarnation.
                _, base_revision = self._revision(connection, site_id, asset_id)
                if int(prior["revision"]) <= base_revision:
                    raise _conflict("idempotency_key_reused", "this idempotency key belongs to an earlier asset")
                return {"replayed": True, "event": project_event(dict(prior)),
                        "asset": self._detail(connection, site_id, prior["asset_id"])}
            if revision != fields["expected_revision"]:
                raise _conflict("revision_conflict", "the owners changed; reload them and try again")
            at = connection.execute(text("SELECT clock_timestamp()")).scalar_one()
            event = change(connection, site_id, asset_id, at)
            event_id = connection.execute(text("""
                INSERT INTO asset_owner_events (site_id, asset_id, link_id, revision, action, owner_id, role,
                    previous_role, reason, actor_id, actor_role, occurred_at, idempotency_digest, payload_digest)
                VALUES (:site_id, :asset_id, :link_id, :revision, :action, :owner_id, :role, :previous_role, :reason,
                    :actor_id, :actor_role, :at, :receipt, :request)
                RETURNING event_id
            """), {**event, "site_id": site_id, "asset_id": asset_id, "revision": revision + 1, "reason":
                   fields["reason"], "actor_id": actor_id, "actor_role": actor_role, "at": at, "receipt": receipt,
                   "request": request}).scalar_one()
            self._bump_set(connection, site_id, asset_id, revision + 1, at)
            # The change may have waited on the owner's or the link's row lock: recheck before commit, so an actor
            # whose session expired meanwhile leaves nothing behind.
            self._reauthorize(connection, actor_role)
            stored_event =connection.execute(text(_EVENTS + " AND e.event_id = :event_id"),
                                              {"site_id": site_id, "event_id": event_id}).mappings().one()
            return {"replayed": False, "event": project_event(dict(stored_event)),
                    "asset": self._detail(connection, site_id, asset_id)}

    def assign(self, *, asset_id: str, owner_id: str, role: str, reason: str, expected_revision: int,
               idempotency_key: str) -> dict[str, Any]:
        fields = {"asset_id": asset_id, "owner_id": owner_id, "role": role, "reason": reason,
                  "expected_revision": expected_revision}

        def change(connection: Any, site_id: str, asset_id: str, at: Any) -> dict[str, Any]:
            if not self._owner_eligible(connection, site_id, owner_id):
                raise _conflict("owner_ineligible", "this operator cannot be an owner on this site")
            active = connection.execute(text("""
                SELECT owner_id FROM asset_owner_links
                WHERE site_id = :site_id AND asset_id = :asset_id AND state = 'active'
            """), {"site_id": site_id, "asset_id": asset_id}).scalars().all()
            if owner_id in active:
                raise _conflict("owner_already_assigned", "this operator already owns the asset; change the role")
            if role == "accountable" and self._accountable_taken(connection, site_id, asset_id):
                raise _conflict("accountable_taken", "the asset already has an accountable owner")
            if len(active) >= MAX_ACTIVE_OWNERS:
                raise _conflict("owner_limit", "the asset has the maximum number of owners")
            link_id = "aol_" + secrets.token_hex(16)
            connection.execute(text("""
                INSERT INTO asset_owner_links (link_id, site_id, asset_id, owner_id, role, state, source, reason,
                    assigned_by, assigned_at)
                VALUES (:link_id, :site_id, :asset_id, :owner_id, :role, 'active', 'operator', :reason, :actor, :at)
            """), {"link_id": link_id, "site_id": site_id, "asset_id": asset_id, "owner_id": owner_id, "role": role,
                   "reason": reason, "actor": self._operator["operator_id"], "at": at})
            return {"link_id": link_id, "action": "assigned", "owner_id": owner_id, "role": role,
                    "previous_role": None}

        return self._write("assign", fields, idempotency_key, asset_id=asset_id, link_id=None, change=change)

    def _locked_link(self, connection: Any, site_id: str, link_id: str) -> dict[str, Any]:
        link = connection.execute(text("""
            SELECT * FROM asset_owner_links WHERE link_id = :link_id AND site_id = :site_id FOR UPDATE
        """), {"link_id": link_id, "site_id": site_id}).mappings().one()
        if link["state"] != "active":
            raise _conflict("link_not_active", "this owner was already removed")
        return dict(link)

    def change_role(self, *, link_id: str, role: str, reason: str, expected_revision: int,
                    idempotency_key: str) -> dict[str, Any]:
        fields = {"role": role, "reason": reason, "expected_revision": expected_revision}

        def change(connection: Any, site_id: str, asset_id: str, at: Any) -> dict[str, Any]:
            link = self._locked_link(connection, site_id, link_id)
            if not self._owner_eligible(connection, site_id, link["owner_id"]):
                raise _conflict("owner_ineligible", "this operator cannot be an owner on this site")
            if link["role"] == role:
                raise _conflict("no_change", "the owner already has this role")
            if role == "accountable" and self._accountable_taken(connection, site_id, asset_id, link_id):
                raise _conflict("accountable_taken", "the asset already has an accountable owner")
            connection.execute(text("UPDATE asset_owner_links SET role = :role WHERE link_id = :link_id"),
                               {"role": role, "link_id": link_id})
            return {"link_id": link_id, "action": "role_changed", "owner_id": link["owner_id"], "role": role,
                    "previous_role": link["role"]}

        return self._write("role", fields, idempotency_key, asset_id=None, link_id=link_id, change=change)

    def remove(self, *, link_id: str, reason: str, expected_revision: int, idempotency_key: str) -> dict[str, Any]:
        fields = {"reason": reason, "expected_revision": expected_revision}

        def change(connection: Any, site_id: str, asset_id: str, at: Any) -> dict[str, Any]:
            link = self._locked_link(connection, site_id, link_id)
            connection.execute(text("""
                UPDATE asset_owner_links SET state = 'removed', removed_by = :actor, removed_at = :at
                WHERE link_id = :link_id
            """), {"actor": self._operator["operator_id"], "at": at, "link_id": link_id})
            return {"link_id": link_id, "action": "removed", "owner_id": link["owner_id"], "role": link["role"],
                    "previous_role": link["role"]}

        return self._write("remove", fields, idempotency_key, asset_id=None, link_id=link_id, change=change)
