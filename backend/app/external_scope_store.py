"""Persistence for the verified external scope registry (CTEM-GAP-03).

This store writes only ``external_scopes`` and the append-only
``external_scope_events``. The site always comes from the request path and is
enforced by a foreign key; one canonical scope value is a separate record at
each site. Every change takes a row lock, checks ``expected_revision``, refuses
a record that disagrees with its history, and appends exactly one event in the
same transaction. Nothing here performs an external call.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime
from typing import Any, Literal, Sequence

from sqlalchemy import text

from .external_scope import (
    EFFECTIVE_STATUSES,
    MAX_RETENTION_DAYS,
    RAW_PAYLOAD_RETENTION,
    VERIFICATION_METHODS,
    RECORD_FIELDS,
    SCOPE_PRINCIPAL,
    SCOPE_TYPES,
    ScopeValueError,
    effective_status,
    evaluate_guard,
    normalize_capabilities,
    normalize_evidence_covers,
    normalize_providers,
    normalize_scope,
    record_agrees,
    validate_expiry,
)

MAX_SCOPE_PAGE = 200
MAX_SCOPE_OFFSET = 10_000
_JSON_FIELDS = ("allowed_capabilities", "blocked_providers", "evidence_covers")

ExternalScopeErrorKind = Literal["site_not_found", "not_found", "conflict"]


class ExternalScopeError(Exception):
    """Bounded, caller-safe registry failure."""

    def __init__(self, kind: ExternalScopeErrorKind, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


def _bounded_page(limit: int, offset: int) -> tuple[int, int]:
    return max(1, min(limit, MAX_SCOPE_PAGE)), max(0, min(offset, MAX_SCOPE_OFFSET))


def project_scope(row: dict[str, Any], latest_event: dict[str, Any] | None, *, now: datetime) -> dict[str, Any]:
    """The API view of one record. An inconsistent record is reported, never trusted."""

    consistent = record_agrees(row, latest_event)
    return {
        "scope_id": row["scope_id"],
        "site_id": row["site_id"],
        "scope_type": row["scope_type"],
        "scope_value": row["scope_value"],
        "status": row["status"],
        "effective_status": effective_status(row, now),
        "integrity_state": "consistent" if consistent else "inconsistent",
        "allowed_capabilities": list(row["allowed_capabilities"]),
        "blocked_providers": list(row["blocked_providers"]),
        "retention_days": int(row["retention_days"]),
        "raw_payload_retention": row["raw_payload_retention"],
        "requester_label": row["requester_label"],
        "approver_label": row["approver_label"],
        "verification_method": row["verification_method"],
        "evidence_reference": row["evidence_reference"],
        "evidence_covers": list(row["evidence_covers"]) if row["evidence_covers"] is not None else None,
        "approved_at": row["approved_at"],
        "expires_at": row["expires_at"],
        "reason": row["reason"],
        "revision": int(row["revision"]),
        "principal": row["principal"],
        "actor_verification": row["actor_verification"],
        "independent_review": "recommended-not-enforced",
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def project_event(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_id": int(row["event_id"]),
        "scope_id": row["scope_id"],
        "site_id": row["site_id"],
        "revision": int(row["revision"]),
        "event_type": row["event_type"],
        "previous_status": row["previous_status"],
        "status": row["status"],
        "scope_type": row["scope_type"],
        "scope_value": row["scope_value"],
        "allowed_capabilities": list(row["allowed_capabilities"]),
        "blocked_providers": list(row["blocked_providers"]),
        "retention_days": int(row["retention_days"]),
        "raw_payload_retention": row["raw_payload_retention"],
        "verification_method": row["verification_method"],
        "evidence_reference": row["evidence_reference"],
        "evidence_covers": list(row["evidence_covers"]) if row["evidence_covers"] is not None else None,
        "approved_at": row["approved_at"],
        "expires_at": row["expires_at"],
        "reason": row["reason"],
        "principal": row["principal"],
        "requester_label": row["requester_label"],
        "approver_label": row["approver_label"],
        "actor_label": row["actor_label"],
        "actor_verification": row["actor_verification"],
        "occurred_at": row["occurred_at"],
    }


_EVENT_COLUMNS = (
    "event_id, scope_id, site_id, revision, event_type, previous_status, status, scope_type, scope_value,"
    " allowed_capabilities, blocked_providers, retention_days, raw_payload_retention, verification_method,"
    " evidence_reference, evidence_covers, approved_at, expires_at, reason, principal, requester_label,"
    " approver_label, actor_label, actor_verification, occurred_at"
)


class SqlExternalScopeStore:
    def _engine(self):
        from .database import get_engine

        return get_engine()

    def ensure_schema(self) -> None:
        from .database import ensure_database_schema

        ensure_database_schema()

    # ------------------------------------------------------------------ reads

    @staticmethod
    def _site_exists(connection: Any, site_id: str, *, lock: bool = False) -> bool:
        return connection.execute(
            text("SELECT 1 FROM sites WHERE site_id = :site_id" + (" FOR KEY SHARE" if lock else "")),
            {"site_id": site_id},
        ).first() is not None

    @staticmethod
    def _latest_event(connection: Any, scope_id: str) -> dict[str, Any] | None:
        row = connection.execute(
            text(f"SELECT {_EVENT_COLUMNS} FROM external_scope_events WHERE scope_id = :scope_id"
                 " ORDER BY revision DESC LIMIT 1"),
            {"scope_id": scope_id},
        ).mappings().first()
        return dict(row) if row is not None else None

    @staticmethod
    def _by_value(connection: Any, site_id: str, scope_type: str, scope_value: str, *, lock: bool = False):
        row = connection.execute(
            text("SELECT * FROM external_scopes WHERE site_id = :site_id AND scope_type = :scope_type"
                 " AND scope_value = :scope_value" + (" FOR UPDATE" if lock else "")),
            {"site_id": site_id, "scope_type": scope_type, "scope_value": scope_value},
        ).mappings().first()
        return dict(row) if row is not None else None

    @staticmethod
    def _by_id(connection: Any, site_id: str, scope_id: str, *, lock: bool = False):
        row = connection.execute(
            text("SELECT * FROM external_scopes WHERE site_id = :site_id AND scope_id = :scope_id"
                 + (" FOR UPDATE" if lock else "")),
            {"site_id": site_id, "scope_id": scope_id},
        ).mappings().first()
        return dict(row) if row is not None else None

    def list_scopes(
        self,
        *,
        site_id: str,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
        now: datetime,
        authorized_sites: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Scope records of one site, optionally for one effective status.

        A site is always required: one site's records are never listed with
        another's.
        """

        if not isinstance(site_id, str) or not site_id:
            raise ValueError("site_id is required")
        self.ensure_schema()
        if status is not None and status not in EFFECTIVE_STATUSES:
            raise ValueError("invalid status")
        bounded_limit, bounded_offset = _bounded_page(limit, offset)
        clauses: list[str] = ["s.site_id = :site_id"]
        params: dict[str, Any] = {"now": now, "site_id": site_id}
        if status == "expired":
            clauses.append("s.status = 'verified' AND s.expires_at <= :now")
        elif status == "verified":
            clauses.append("s.status = 'verified' AND s.expires_at > :now")
        elif status is not None:
            clauses.append("s.status = :status")
            params["status"] = status
        if authorized_sites is not None:
            # Operator grants: a site outside them lists like a site with no records.
            clauses.append("s.site_id = ANY(CAST(:authorized_sites AS text[]))")
            params["authorized_sites"] = list(authorized_sites)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._engine().begin() as connection:
            total = int(connection.execute(text("SELECT COUNT(*) FROM external_scopes AS s" + where),
                                           params).scalar_one())
            rows = connection.execute(
                text("SELECT s.* FROM external_scopes AS s" + where
                     + " ORDER BY s.site_id, s.scope_type, s.scope_value LIMIT :limit OFFSET :offset"),
                {**params, "limit": bounded_limit, "offset": bounded_offset},
            ).mappings().all()
            items = [project_scope(dict(row), self._latest_event(connection, row["scope_id"]), now=now)
                     for row in rows]
        return {"items": items, "total": total, "limit": bounded_limit, "offset": bounded_offset,
                "truncated": bounded_offset + len(items) < total}

    def list_history(self, site_id: str, scope_id: str, *, limit: int = 50, offset: int = 0) -> dict[str, Any] | None:
        self.ensure_schema()
        bounded_limit, bounded_offset = _bounded_page(limit, offset)
        with self._engine().begin() as connection:
            if self._by_id(connection, site_id, scope_id) is None:
                return None
            params = {"scope_id": scope_id, "site_id": site_id}
            total = int(connection.execute(
                text("SELECT COUNT(*) FROM external_scope_events WHERE scope_id = :scope_id AND site_id = :site_id"),
                params).scalar_one())
            rows = connection.execute(
                text(f"SELECT {_EVENT_COLUMNS} FROM external_scope_events"
                     " WHERE scope_id = :scope_id AND site_id = :site_id ORDER BY revision LIMIT :limit OFFSET :offset"),
                {**params, "limit": bounded_limit, "offset": bounded_offset},
            ).mappings().all()
        items = [project_event(dict(row)) for row in rows]
        return {"items": items, "total": total, "limit": bounded_limit, "offset": bounded_offset,
                "truncated": bounded_offset + len(items) < total}

    def authorize(
        self, site_id: str, *, scope_type: str, scope_value: str, capability: str, provider: str, at: datetime
    ) -> dict[str, Any]:
        """The guard for future provider operations. Denies unless every check passes.

        Site, canonical scope, capability, provider, and evaluation time are
        checked together against the one record for that exact site and value.
        """

        self.ensure_schema()
        try:
            canonical = normalize_scope(scope_type, scope_value)
        except ScopeValueError:
            return {"allowed": False, "reason_code": "SCOPE_INVALID", "scope_id": None, "revision": None}
        with self._engine().begin() as connection:
            row = self._by_value(connection, site_id, scope_type, canonical)
            latest = self._latest_event(connection, row["scope_id"]) if row is not None else None
        return evaluate_guard(row, latest, capability=capability, provider=provider, at=at)

    # --------------------------------------------------------------- mutations

    @staticmethod
    def _write(connection: Any, values: dict[str, Any], *, insert: bool) -> dict[str, Any]:
        params = {key: (json.dumps(value) if key in _JSON_FIELDS and value is not None else value)
                  for key, value in values.items()}
        columns = (
            "scope_id", "site_id", "scope_type", "scope_value", "status", "allowed_capabilities",
            "blocked_providers", "retention_days", "raw_payload_retention", "requester_label", "approver_label",
            "verification_method", "evidence_reference", "evidence_covers", "approved_at", "expires_at", "reason",
            "revision", "principal", "created_at", "updated_at",
        )
        casts = {field: f"CAST(:{field} AS JSONB)" for field in _JSON_FIELDS}
        if insert:
            sql = (f"INSERT INTO external_scopes ({', '.join(columns)}) VALUES ("
                   + ", ".join(casts.get(column, f":{column}") for column in columns) + ") RETURNING *")
        else:
            assignments = ", ".join(f"{column} = {casts.get(column, ':' + column)}" for column in columns
                                    if column not in {"scope_id", "site_id", "created_at"})
            sql = (f"UPDATE external_scopes SET {assignments}"
                   " WHERE scope_id = :scope_id AND site_id = :site_id AND revision = :previous_revision RETURNING *")
        row = connection.execute(text(sql), params).mappings().first()
        if row is None:
            raise ExternalScopeError("conflict", "scope revision changed concurrently")
        return dict(row)

    @staticmethod
    def _append_event(connection: Any, row: dict[str, Any], *, event_type: str, previous_status: str | None,
                      actor: str) -> dict[str, Any]:
        snapshot = {field: row[field] for field in RECORD_FIELDS if field not in {"actor_verification"}}
        params = {key: (json.dumps(value) if key in _JSON_FIELDS and value is not None else value)
                  for key, value in snapshot.items()}
        params.update(event_type=event_type, previous_status=previous_status, actor=actor, at=row["updated_at"])
        event = connection.execute(
            text(
                """
                INSERT INTO external_scope_events (
                    scope_id, site_id, revision, event_type, previous_status, status, scope_type, scope_value,
                    allowed_capabilities, blocked_providers, retention_days, raw_payload_retention,
                    verification_method, evidence_reference, evidence_covers, approved_at, expires_at, reason,
                    principal, requester_label, approver_label, actor_label, actor_verification, occurred_at
                ) VALUES (
                    :scope_id, :site_id, :revision, :event_type, :previous_status, :status, :scope_type,
                    :scope_value, CAST(:allowed_capabilities AS JSONB), CAST(:blocked_providers AS JSONB),
                    :retention_days, :raw_payload_retention, :verification_method, :evidence_reference,
                    CAST(:evidence_covers AS JSONB), :approved_at, :expires_at, :reason, :principal,
                    :requester_label, :approver_label, :actor,
                    'unverified', :at
                )
                RETURNING """ + _EVENT_COLUMNS
            ),
            params,
        ).mappings().one()
        return dict(event)

    def _locked(self, connection: Any, site_id: str, row: dict[str, Any] | None, expected_revision: int | None):
        if row is None:
            raise ExternalScopeError("not_found", "scope not found in this site")
        if expected_revision is None or int(row["revision"]) != expected_revision:
            raise ExternalScopeError("conflict", "scope revision does not match expected_revision")
        if not record_agrees(row, self._latest_event(connection, row["scope_id"])):
            raise ExternalScopeError("conflict", "scope record disagrees with its history; changes are refused")
        return row

    def propose(
        self,
        site_id: str,
        *,
        scope_type: str,
        scope_value: str,
        allowed_capabilities: list[str],
        blocked_providers: list[str],
        retention_days: int,
        raw_payload_retention: str,
        actor: str,
        reason: str,
        expected_revision: int | None,
        at: datetime,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Propose a scope, or re-propose a rejected one. Never authorizes anything."""

        if scope_type not in SCOPE_TYPES:
            raise ValueError("unsupported scope type")
        if raw_payload_retention not in RAW_PAYLOAD_RETENTION:
            raise ValueError("unsupported raw payload retention")
        if not 1 <= int(retention_days) <= MAX_RETENTION_DAYS:
            raise ValueError("retention_days is out of range")
        values = {
            "scope_type": scope_type,
            "scope_value": normalize_scope(scope_type, scope_value),
            "status": "proposed",
            "allowed_capabilities": normalize_capabilities(allowed_capabilities),
            "blocked_providers": normalize_providers(blocked_providers),
            "retention_days": retention_days,
            "raw_payload_retention": raw_payload_retention,
            "requester_label": actor,
            "approver_label": None,
            "verification_method": None,
            "evidence_reference": None,
            "evidence_covers": None,
            "approved_at": None,
            "expires_at": None,
            "reason": reason,
            "principal": SCOPE_PRINCIPAL,
            "updated_at": at,
        }
        self.ensure_schema()
        with self._engine().begin() as connection:
            if not self._site_exists(connection, site_id, lock=True):
                raise ExternalScopeError("site_not_found", "site not found")
            existing = self._by_value(connection, site_id, scope_type, values["scope_value"], lock=True)
            if existing is None:
                if expected_revision is not None:
                    raise ExternalScopeError("conflict", "scope has no record at this site; omit expected_revision")
                row = self._write(connection, {**values, "scope_id": "scp_" + secrets.token_hex(16),
                                               "site_id": site_id, "revision": 1, "created_at": at}, insert=True)
                event = self._append_event(connection, row, event_type="proposed", previous_status=None, actor=actor)
                return project_scope(row, event, now=at), project_event(event)
            current = self._locked(connection, site_id, existing, expected_revision)
            if current["status"] != "rejected":
                raise ExternalScopeError("conflict", "only a rejected scope can be proposed again")
            row = self._write(connection, {**values, "scope_id": current["scope_id"], "site_id": site_id,
                                           "revision": int(current["revision"]) + 1,
                                           "previous_revision": int(current["revision"])}, insert=False)
            event = self._append_event(connection, row, event_type="proposed", previous_status="rejected", actor=actor)
            return project_scope(row, event, now=at), project_event(event)

    def verify(
        self,
        site_id: str,
        scope_id: str,
        *,
        actor: str,
        verification_method: str,
        evidence_reference: str,
        evidence_covers: list[str],
        expires_at: datetime,
        reason: str,
        expected_revision: int,
        at: datetime,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Verify a proposed scope, or renew a verified one, on documented evidence."""

        if verification_method not in VERIFICATION_METHODS:
            raise ValueError("unsupported verification method")

        self.ensure_schema()
        with self._engine().begin() as connection:
            if not self._site_exists(connection, site_id, lock=True):
                raise ExternalScopeError("site_not_found", "site not found")
            current = self._locked(connection, site_id, self._by_id(connection, site_id, scope_id, lock=True),
                                   expected_revision)
            if current["status"] == "rejected":
                raise ExternalScopeError("conflict", "a rejected scope must be proposed again before verification")
            covers = normalize_evidence_covers(current["scope_type"], current["scope_value"], evidence_covers)
            expiry = validate_expiry(expires_at, approved_at=at)
            row = self._write(connection, {
                **{field: current[field] for field in (
                    "scope_id", "site_id", "scope_type", "scope_value", "allowed_capabilities", "blocked_providers",
                    "retention_days", "raw_payload_retention", "requester_label", "created_at")},
                "status": "verified",
                "approver_label": actor,
                "verification_method": verification_method,
                "evidence_reference": evidence_reference,
                "evidence_covers": covers,
                "approved_at": at,
                "expires_at": expiry,
                "reason": reason,
                "principal": SCOPE_PRINCIPAL,
                "revision": int(current["revision"]) + 1,
                "previous_revision": int(current["revision"]),
                "updated_at": at,
            }, insert=False)
            event_type = "renewed" if current["status"] == "verified" else "verified"
            event = self._append_event(connection, row, event_type=event_type, previous_status=current["status"],
                                       actor=actor)
            return project_scope(row, event, now=at), project_event(event)

    def reject(
        self, site_id: str, scope_id: str, *, actor: str, reason: str, expected_revision: int, at: datetime
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Reject a proposal or revoke a verified scope. The guard denies it from then on."""

        self.ensure_schema()
        with self._engine().begin() as connection:
            if not self._site_exists(connection, site_id, lock=True):
                raise ExternalScopeError("site_not_found", "site not found")
            current = self._locked(connection, site_id, self._by_id(connection, site_id, scope_id, lock=True),
                                   expected_revision)
            if current["status"] == "rejected":
                raise ExternalScopeError("conflict", "scope is already rejected")
            row = self._write(connection, {
                **{field: current[field] for field in (
                    "scope_id", "site_id", "scope_type", "scope_value", "allowed_capabilities", "blocked_providers",
                    "retention_days", "raw_payload_retention", "requester_label", "approver_label",
                    "verification_method", "evidence_reference", "evidence_covers", "approved_at", "expires_at",
                    "created_at")},
                "status": "rejected",
                "reason": reason,
                "principal": SCOPE_PRINCIPAL,
                "revision": int(current["revision"]) + 1,
                "previous_revision": int(current["revision"]),
                "updated_at": at,
            }, insert=False)
            event = self._append_event(connection, row, event_type="rejected", previous_status=current["status"],
                                       actor=actor)
            return project_scope(row, event, now=at), project_event(event)
