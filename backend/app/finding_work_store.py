"""Persistence for manual finding work tracking.

Work items are coordination metadata attached to a deterministic finding.
This store never writes to ``findings``, ``finding_evidence``, or any risk
table: finding status and risk remain owned exclusively by the evidence-based
reconciliation path in ``finding_store``. The work item's site is always
derived from the referenced finding row (and enforced by a composite foreign
key), never taken from a request.

Creating a work item, changing its status and changing its owner each record
one remediation notification event (EXPERIMENTAL) in the same transaction as
the change, so the event exists if and only if the change commits. The event
is identified by the work item and its new revision and carries only facts
read back from the stored row: never a note, reference, actor label or
request payload. Refused, stale and no-op requests commit nothing and record
nothing. Notes and references record no event. These transactions lock the
site row first, before the finding and work item, matching the site-first
order of other site-scoped writers.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Mapping, Sequence
from uuid import uuid4

from sqlalchemy import text

from .finding_work_contracts import (
    MAX_ACTIVE_WORK_REFERENCES,
    WORK_ACTOR_PRINCIPAL,
    WORK_STATUS_TRANSITIONS,
)
from .remediation_notification_contracts import RemediationEventInput
from .remediation_notification_store import SqlRemediationNotificationStore
from .verification_store import capture_baseline


MAX_WORK_PAGE = 200
MAX_WORK_OFFSET = 10_000
WORK_STATUSES = frozenset(WORK_STATUS_TRANSITIONS)

FindingWorkErrorKind = Literal["finding_not_found", "not_found", "conflict"]


class FindingWorkError(Exception):
    """Bounded, caller-safe work-tracking failure."""

    def __init__(self, kind: FindingWorkErrorKind, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


def validate_status_transition(current: str, target: str) -> None:
    if target not in WORK_STATUSES:
        raise FindingWorkError("conflict", "unknown work status")
    if current == target:
        raise FindingWorkError("conflict", "work item already has this status")
    if target not in WORK_STATUS_TRANSITIONS.get(current, frozenset()):
        raise FindingWorkError(
            "conflict",
            f"work status cannot change from {current} to {target}",
        )


def _bounded_page(limit: int, offset: int) -> tuple[int, int]:
    return max(1, min(limit, MAX_WORK_PAGE)), max(0, min(offset, MAX_WORK_OFFSET))


def _owner_of(row: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """The owner of a stored row (``owner_kind``/``owner_label``) or a loaded item (``owner``)."""

    if "owner" in row:
        owner = row["owner"] or {}
        return owner.get("kind"), owner.get("label")
    return row.get("owner_kind"), row.get("owner_label")


def remediation_event(
    event_type: str,
    *,
    before: Mapping[str, Any] | None,
    after: Mapping[str, Any],
    at: datetime,
) -> RemediationEventInput:
    """The notification for one committed work change, built only from stored work-item rows.

    ``before`` is the row as locked before the change (None on creation) and
    ``after`` the item read back after it. The identity is the work item and
    its new revision. A change that did not change what the event reports is
    refused, so it can never be notified.
    """

    base = {"finding_id": after["finding_id"], "work_item_id": after["work_item_id"]}
    if event_type == "work_item_created":
        facts = {**base, "work_status": after["work_status"]}
    elif event_type == "work_status_changed":
        if before is None or before["work_status"] == after["work_status"]:
            raise ValueError("a status event needs a changed work status")
        facts = {**base, "from_status": before["work_status"], "to_status": after["work_status"]}
    elif event_type == "work_owner_changed":
        if before is None or _owner_of(before) == _owner_of(after):
            raise ValueError("an owner event needs a changed owner")
        owner_kind, owner_label = _owner_of(after)
        facts = {**base, "owner_kind": owner_kind, "owner_label": owner_label}
    else:
        raise ValueError("work changes produce only work notification events")
    if before is not None and int(after["revision"]) <= int(before["revision"]):
        raise ValueError("a work notification needs a new work item revision")
    return RemediationEventInput(
        site_id=after["site_id"],
        event_type=event_type,
        source_id=after["work_item_id"],
        source_revision=int(after["revision"]),
        occurred_at=at,
        facts=facts,
    )


class SqlFindingWorkStore:
    def __init__(self, *, operator_context: dict[str, Any] | None = None):
        self._operator = None if operator_context is None else {
            key: operator_context[key] for key in ("operator_id", "session_id", "site_id", "administrator")
        }

    def _principal(self) -> str:
        return WORK_ACTOR_PRINCIPAL if self._operator is None else self._operator["operator_id"]

    def _authorize_work(self, connection: Any) -> None:
        if self._operator is None:
            return
        from .operator_access import SITE_ROLES, site_permissions

        # Recheck and hold the account, session and grant until the write and event commit.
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
            raise FindingWorkError("finding_not_found", "finding not found")
        if not params["administrator"]:
            role = connection.execute(text("""
                SELECT role FROM operator_site_grants
                WHERE operator_id = :operator_id AND site_id = :site_id FOR SHARE
            """), params).scalar_one_or_none()
            if role not in SITE_ROLES or "work.update" not in site_permissions(role):
                raise FindingWorkError("finding_not_found", "finding not found")

    def _engine(self):
        from .database import get_engine

        return get_engine()

    def ensure_schema(self) -> None:
        from .database import ensure_database_schema

        ensure_database_schema()

    # ------------------------------------------------------------------ reads

    @staticmethod
    def _project_item(row: dict[str, Any]) -> dict[str, Any]:
        owner = None
        if row.get("owner_kind") is not None:
            owner = {
                "kind": row["owner_kind"],
                "label": row["owner_label"],
                "verification": row["owner_verification"],
            }
        return {
            "work_item_id": row["work_item_id"],
            "finding_id": row["finding_id"],
            "site_id": row["site_id"],
            "work_status": row["work_status"],
            "owner": owner,
            "revision": int(row["revision"]),
            "finding_status": row["finding_status"],
            "created_principal": row["created_principal"],
            "created_actor_label": row["created_actor_label"],
            "actor_verification": row["actor_verification"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "references": [],
        }

    @staticmethod
    def _attach_references(connection: Any, items: list[dict[str, Any]]) -> None:
        if not items:
            return
        by_item = {item["work_item_id"]: item for item in items}
        rows = connection.execute(
            text(
                """
                SELECT reference_id, work_item_id, reference_type,
                       reference_system, reference_label,
                       reference_verification, added_actor_label, added_at
                FROM finding_work_references
                WHERE work_item_id = ANY(:work_item_ids)
                  AND removed_at IS NULL
                ORDER BY work_item_id, added_at, reference_id
                """
            ),
            {"work_item_ids": list(by_item)},
        ).mappings().all()
        for row in rows:
            by_item[row["work_item_id"]]["references"].append(
                {
                    "reference_id": row["reference_id"],
                    "reference_type": row["reference_type"],
                    "reference_system": row["reference_system"],
                    "reference_label": row["reference_label"],
                    "verification": row["reference_verification"],
                    "added_actor_label": row["added_actor_label"],
                    "added_at": row["added_at"],
                }
            )

    _ITEM_SELECT = """
        SELECT work.*, findings.status AS finding_status
        FROM finding_work_items AS work
        JOIN findings
          ON findings.finding_id = work.finding_id
         AND findings.site_id = work.site_id
    """

    def _load_item(self, connection: Any, finding_id: str) -> dict[str, Any] | None:
        row = connection.execute(
            text(self._ITEM_SELECT + " WHERE work.finding_id = :finding_id"),
            {"finding_id": finding_id},
        ).mappings().first()
        if row is None:
            return None
        item = self._project_item(dict(row))
        self._attach_references(connection, [item])
        return item

    def get_work_item(self, finding_id: str) -> dict[str, Any] | None:
        self.ensure_schema()
        with self._engine().begin() as connection:
            return self._load_item(connection, finding_id)

    def list_work_items(
        self,
        *,
        site_id: str | None = None,
        work_status: str | None = None,
        limit: int = 50,
        offset: int = 0,
        authorized_sites: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self.ensure_schema()
        if work_status is not None and work_status not in WORK_STATUSES:
            raise ValueError("invalid work status")
        bounded_limit, bounded_offset = _bounded_page(limit, offset)
        clauses: list[str] = []
        params: dict[str, Any] = {}
        if site_id is not None:
            clauses.append("work.site_id = :site_id")
            params["site_id"] = site_id
        if work_status is not None:
            clauses.append("work.work_status = :work_status")
            params["work_status"] = work_status
        if authorized_sites is not None:
            # Operator grants: applied before the count, ordering and page.
            clauses.append("work.site_id = ANY(CAST(:authorized_sites AS text[]))")
            params["authorized_sites"] = list(authorized_sites)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._engine().begin() as connection:
            total = int(
                connection.execute(
                    text("SELECT COUNT(*) FROM finding_work_items AS work" + where),
                    params,
                ).scalar_one()
            )
            rows = connection.execute(
                text(
                    self._ITEM_SELECT
                    + where
                    + " ORDER BY work.updated_at DESC, work.work_item_id"
                    " LIMIT :limit OFFSET :offset"
                ),
                {**params, "limit": bounded_limit, "offset": bounded_offset},
            ).mappings().all()
            items = [self._project_item(dict(row)) for row in rows]
            self._attach_references(connection, items)
        return {
            "items": items,
            "total": total,
            "limit": bounded_limit,
            "offset": bounded_offset,
            "truncated": bounded_offset + len(items) < total,
        }

    def list_events(
        self,
        finding_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any] | None:
        self.ensure_schema()
        bounded_limit, bounded_offset = _bounded_page(limit, offset)
        with self._engine().begin() as connection:
            work_item_id = connection.execute(
                text(
                    "SELECT work_item_id FROM finding_work_items "
                    "WHERE finding_id = :finding_id"
                ),
                {"finding_id": finding_id},
            ).scalar_one_or_none()
            if work_item_id is None:
                return None
            total = int(
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM finding_work_events "
                        "WHERE work_item_id = :work_item_id"
                    ),
                    {"work_item_id": work_item_id},
                ).scalar_one()
            )
            rows = connection.execute(
                text(
                    """
                    SELECT event_id, work_item_id, finding_id, site_id, revision,
                           event_type, from_status, to_status, owner_kind,
                           owner_label, reference_id, note, finding_status,
                           principal, actor_label, actor_verification, occurred_at
                    FROM finding_work_events
                    WHERE work_item_id = :work_item_id
                    ORDER BY revision, event_id
                    LIMIT :limit OFFSET :offset
                    """
                ),
                {
                    "work_item_id": work_item_id,
                    "limit": bounded_limit,
                    "offset": bounded_offset,
                },
            ).mappings().all()
        items = [dict(row) for row in rows]
        return {
            "items": items,
            "total": total,
            "limit": bounded_limit,
            "offset": bounded_offset,
            "truncated": bounded_offset + len(items) < total,
        }

    # --------------------------------------------------------------- mutations

    @staticmethod
    def _lock_site(connection: Any, site_id: str | None) -> None:
        """Share-lock the site row before any finding or work-item lock.

        Site-scoped writers lock the site row first; recording the notification
        event needs that row too, so taking it here keeps one lock order.
        """

        if site_id is None or connection.execute(
            text("SELECT 1 FROM sites WHERE site_id = :site_id FOR SHARE"), {"site_id": site_id}
        ).scalar_one_or_none() is None:
            raise FindingWorkError("finding_not_found", "finding not found")

    def _notify(
        self,
        connection: Any,
        event_type: str,
        *,
        before: Mapping[str, Any] | None,
        after: Mapping[str, Any],
        at: datetime,
    ) -> None:
        """Record the committed change's notification event inside the writing transaction."""

        SqlRemediationNotificationStore().record_event(
            remediation_event(event_type, before=before, after=after, at=at), connection=connection)

    def _finding_for_work(self, connection: Any, finding_id: str, *, lock_site: bool = False) -> dict[str, Any]:
        if self._operator is not None:
            self._authorize_work(connection)
            if lock_site:
                self._lock_site(connection, self._operator["site_id"])
            row = connection.execute(text("""
                SELECT finding_id, site_id, status FROM findings
                WHERE finding_id = :finding_id AND site_id = :site_id FOR SHARE
            """), {"finding_id": finding_id, "site_id": self._operator["site_id"]}).mappings().first()
            if row is None:
                raise FindingWorkError("finding_not_found", "finding not found")
            return dict(row)

        site_filter = ""
        params: dict[str, Any] = {"finding_id": finding_id}
        if lock_site:
            # The site is read unlocked only to choose the site lock; the
            # locked read below then requires the same site.
            params["site_id"] = connection.execute(
                text("SELECT site_id FROM findings WHERE finding_id = :finding_id"), params
            ).scalar_one_or_none()
            self._lock_site(connection, params["site_id"])
            site_filter = " AND site_id = :site_id"
        # FOR KEY SHARE keeps the finding's identity stable for this
        # transaction without blocking evidence reconciliation's
        # non-key updates of finding status.
        row = connection.execute(
            text(
                """
                SELECT finding_id, site_id, status
                FROM findings
                WHERE finding_id = :finding_id"""
                + site_filter
                + """
                FOR KEY SHARE
                """
            ),
            params,
        ).mappings().first()
        if row is None:
            raise FindingWorkError("finding_not_found", "finding not found")
        return dict(row)

    def _lock_item(
        self,
        connection: Any,
        finding_id: str,
        expected_revision: int,
    ) -> dict[str, Any]:
        row = connection.execute(
            text(
                """
                SELECT *
                FROM finding_work_items
                WHERE finding_id = :finding_id
                FOR UPDATE
                """
            ),
            {"finding_id": finding_id},
        ).mappings().first()
        if row is None:
            raise FindingWorkError("not_found", "work item not found")
        item = dict(row)
        if self._operator is not None and item["site_id"] != self._operator["site_id"]:
            raise FindingWorkError("finding_not_found", "finding not found")
        if int(item["revision"]) != expected_revision:
            raise FindingWorkError(
                "conflict",
                "work item revision does not match expected_revision",
            )
        return item

    def _append_event(
        self,
        connection: Any,
        *,
        item: dict[str, Any],
        revision: int,
        event_type: str,
        finding_status: str,
        actor: str,
        at: datetime,
        from_status: str | None = None,
        to_status: str | None = None,
        owner_kind: str | None = None,
        owner_label: str | None = None,
        reference_id: str | None = None,
        note: str | None = None,
    ) -> None:
        connection.execute(
            text(
                """
                INSERT INTO finding_work_events (
                    work_item_id, finding_id, site_id, revision, event_type,
                    from_status, to_status, owner_kind, owner_label,
                    reference_id, note, finding_status, principal,
                    actor_label, actor_verification, occurred_at
                ) VALUES (
                    :work_item_id, :finding_id, :site_id, :revision, :event_type,
                    :from_status, :to_status, :owner_kind, :owner_label,
                    :reference_id, :note, :finding_status, :principal,
                    :actor_label, 'unverified', :occurred_at
                )
                """
            ),
            {
                "work_item_id": item["work_item_id"],
                "finding_id": item["finding_id"],
                "site_id": item["site_id"],
                "revision": revision,
                "event_type": event_type,
                "from_status": from_status,
                "to_status": to_status,
                "owner_kind": owner_kind,
                "owner_label": owner_label,
                "reference_id": reference_id,
                "note": note,
                "finding_status": finding_status,
                "principal": self._principal(),
                "actor_label": actor,
                "occurred_at": at,
            },
        )

    @staticmethod
    def _bump(
        connection: Any,
        item: dict[str, Any],
        *,
        at: datetime,
        work_status: str | None = None,
        owner: tuple[str | None, str | None] | None = None,
    ) -> int:
        revision = int(item["revision"]) + 1
        assignments = ["revision = :revision", "updated_at = GREATEST(updated_at, :at)"]
        params: dict[str, Any] = {
            "work_item_id": item["work_item_id"],
            "revision": revision,
            "previous_revision": int(item["revision"]),
            "at": at,
        }
        if work_status is not None:
            assignments.append("work_status = :work_status")
            params["work_status"] = work_status
        if owner is not None:
            assignments.append("owner_kind = :owner_kind")
            assignments.append("owner_label = :owner_label")
            params["owner_kind"], params["owner_label"] = owner
        result = connection.execute(
            text(
                "UPDATE finding_work_items SET "
                + ", ".join(assignments)
                + " WHERE work_item_id = :work_item_id"
                " AND revision = :previous_revision"
            ),
            params,
        )
        if result.rowcount != 1:
            raise FindingWorkError(
                "conflict",
                "work item revision does not match expected_revision",
            )
        return revision

    def create_work_item(
        self,
        finding_id: str,
        *,
        actor: str,
        owner_kind: str | None,
        owner_label: str | None,
        note: str | None,
        at: datetime,
    ) -> dict[str, Any]:
        self.ensure_schema()
        if (owner_kind is None) != (owner_label is None):
            raise ValueError("owner_kind and owner_label must be supplied together")
        with self._engine().begin() as connection:
            finding = self._finding_for_work(connection, finding_id, lock_site=True)
            if finding["status"] == "resolved":
                raise FindingWorkError(
                    "conflict",
                    "work tracking cannot be started for a resolved finding",
                )
            work_item_id = "fwi_" + uuid4().hex
            created = connection.execute(
                text(
                    """
                    INSERT INTO finding_work_items (
                        work_item_id, finding_id, site_id, work_status,
                        owner_kind, owner_label, owner_verification, revision,
                        created_principal, created_actor_label,
                        actor_verification, created_at, updated_at
                    ) VALUES (
                        :work_item_id, :finding_id, :site_id, 'open',
                        :owner_kind, :owner_label, 'unverified', 1,
                        :principal, :actor, 'unverified', :at, :at
                    )
                    ON CONFLICT (finding_id) DO NOTHING
                    RETURNING *
                    """
                ),
                {
                    "work_item_id": work_item_id,
                    "finding_id": finding["finding_id"],
                    # Site comes from the finding row, never from the request.
                    "site_id": finding["site_id"],
                    "owner_kind": owner_kind,
                    "owner_label": owner_label,
                    "principal": self._principal(),
                    "actor": actor,
                    "at": at,
                },
            ).mappings().first()
            if created is None:
                raise FindingWorkError("conflict", "work item already exists for this finding")
            item = dict(created)
            self._append_event(
                connection,
                item=item,
                revision=1,
                event_type="created",
                finding_status=finding["status"],
                actor=actor,
                at=at,
                to_status="open",
                owner_kind=owner_kind,
                owner_label=owner_label,
                note=note,
            )
            loaded = self._load_item(connection, finding_id)
            self._notify(connection, "work_item_created", before=None, after=loaded, at=at)
        assert loaded is not None
        return loaded

    def change_status(
        self,
        finding_id: str,
        *,
        actor: str,
        status: str,
        expected_revision: int,
        note: str | None,
        at: datetime,
    ) -> dict[str, Any]:
        self.ensure_schema()
        with self._engine().begin() as connection:
            finding = self._finding_for_work(connection, finding_id, lock_site=True)
            item = self._lock_item(connection, finding_id, expected_revision)
            validate_status_transition(str(item["work_status"]), status)
            revision = self._bump(connection, item, at=at, work_status=status)
            self._append_event(
                connection,
                item=item,
                revision=revision,
                event_type="status_changed",
                finding_status=finding["status"],
                actor=actor,
                at=at,
                from_status=item["work_status"],
                to_status=status,
                note=note,
            )
            if status == "done":
                # Marking work done is a remediation report, not proof. Copy
                # the evidence present now so later evidence can be compared;
                # the finding itself is unchanged and stays unresolved until
                # deterministic evaluation proves otherwise.
                capture_baseline(
                    connection,
                    work_item_id=item["work_item_id"],
                    finding_id=finding["finding_id"],
                    site_id=finding["site_id"],
                    report_revision=revision,
                    reported_at=at,
                )
            loaded = self._load_item(connection, finding_id)
            self._notify(connection, "work_status_changed", before=item, after=loaded, at=at)
        assert loaded is not None
        return loaded

    def change_owner(
        self,
        finding_id: str,
        *,
        actor: str,
        owner_kind: str | None,
        owner_label: str | None,
        expected_revision: int,
        at: datetime,
    ) -> dict[str, Any]:
        self.ensure_schema()
        if (owner_kind is None) != (owner_label is None):
            raise ValueError("owner_kind and owner_label must be supplied together")
        with self._engine().begin() as connection:
            finding = self._finding_for_work(connection, finding_id, lock_site=True)
            item = self._lock_item(connection, finding_id, expected_revision)
            if (item["owner_kind"], item["owner_label"]) == (owner_kind, owner_label):
                raise FindingWorkError("conflict", "work item already has this owner")
            revision = self._bump(
                connection,
                item,
                at=at,
                owner=(owner_kind, owner_label),
            )
            self._append_event(
                connection,
                item=item,
                revision=revision,
                event_type="owner_changed",
                finding_status=finding["status"],
                actor=actor,
                at=at,
                owner_kind=owner_kind,
                owner_label=owner_label,
            )
            loaded = self._load_item(connection, finding_id)
            self._notify(connection, "work_owner_changed", before=item, after=loaded, at=at)
        assert loaded is not None
        return loaded

    def add_reference(
        self,
        finding_id: str,
        *,
        actor: str,
        reference_type: str,
        reference_system: str,
        reference_label: str,
        expected_revision: int,
        at: datetime,
    ) -> dict[str, Any]:
        self.ensure_schema()
        with self._engine().begin() as connection:
            finding = self._finding_for_work(connection, finding_id)
            item = self._lock_item(connection, finding_id, expected_revision)
            active = connection.execute(
                text(
                    """
                    SELECT reference_type, reference_system, reference_label
                    FROM finding_work_references
                    WHERE work_item_id = :work_item_id AND removed_at IS NULL
                    """
                ),
                {"work_item_id": item["work_item_id"]},
            ).all()
            if (reference_type, reference_system, reference_label) in {
                tuple(row) for row in active
            }:
                raise FindingWorkError("conflict", "reference is already attached")
            if len(active) >= MAX_ACTIVE_WORK_REFERENCES:
                raise FindingWorkError("conflict", "work item reference limit reached")
            revision = self._bump(connection, item, at=at)
            reference_id = "fwr_" + uuid4().hex
            connection.execute(
                text(
                    """
                    INSERT INTO finding_work_references (
                        reference_id, work_item_id, site_id, reference_type,
                        reference_system, reference_label,
                        reference_verification, added_actor_label, added_at
                    ) VALUES (
                        :reference_id, :work_item_id, :site_id, :reference_type,
                        :reference_system, :reference_label,
                        'unverified', :actor, :at
                    )
                    """
                ),
                {
                    "reference_id": reference_id,
                    "work_item_id": item["work_item_id"],
                    "site_id": item["site_id"],
                    "reference_type": reference_type,
                    "reference_system": reference_system,
                    "reference_label": reference_label,
                    "actor": actor,
                    "at": at,
                },
            )
            self._append_event(
                connection,
                item=item,
                revision=revision,
                event_type="reference_added",
                finding_status=finding["status"],
                actor=actor,
                at=at,
                reference_id=reference_id,
            )
            loaded = self._load_item(connection, finding_id)
        assert loaded is not None
        return loaded

    def remove_reference(
        self,
        finding_id: str,
        reference_id: str,
        *,
        actor: str,
        expected_revision: int,
        at: datetime,
    ) -> dict[str, Any]:
        self.ensure_schema()
        with self._engine().begin() as connection:
            finding = self._finding_for_work(connection, finding_id)
            item = self._lock_item(connection, finding_id, expected_revision)
            removed = connection.execute(
                text(
                    """
                    UPDATE finding_work_references
                    SET removed_at = GREATEST(added_at, :at),
                        removed_actor_label = :actor
                    WHERE reference_id = :reference_id
                      AND work_item_id = :work_item_id
                      AND removed_at IS NULL
                    """
                ),
                {
                    "reference_id": reference_id,
                    "work_item_id": item["work_item_id"],
                    "actor": actor,
                    "at": at,
                },
            )
            if removed.rowcount != 1:
                raise FindingWorkError("not_found", "active reference not found")
            revision = self._bump(connection, item, at=at)
            self._append_event(
                connection,
                item=item,
                revision=revision,
                event_type="reference_removed",
                finding_status=finding["status"],
                actor=actor,
                at=at,
                reference_id=reference_id,
            )
            loaded = self._load_item(connection, finding_id)
        assert loaded is not None
        return loaded

    def add_note(
        self,
        finding_id: str,
        *,
        actor: str,
        note: str,
        expected_revision: int,
        at: datetime,
    ) -> dict[str, Any]:
        self.ensure_schema()
        with self._engine().begin() as connection:
            finding = self._finding_for_work(connection, finding_id)
            item = self._lock_item(connection, finding_id, expected_revision)
            revision = self._bump(connection, item, at=at)
            self._append_event(
                connection,
                item=item,
                revision=revision,
                event_type="note_added",
                finding_status=finding["status"],
                actor=actor,
                at=at,
                note=note,
            )
            loaded = self._load_item(connection, finding_id)
        assert loaded is not None
        return loaded
