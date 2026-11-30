"""Persistence for service exposure evidence (CTEM-GAP-03).

Writes go to ``exposure_evidence_subjects``, the immutable
``exposure_evidence``, and the append-only ``exposure_evidence_events``. The
site comes from the request path; the asset must belong to that site. Every
change locks the service's subject row, checks ``expected_revision``, refuses
a service whose records disagree with their audit history, and appends exactly
one event in the same transaction. Nothing here performs an external call or
reads listeners, hostnames, addresses, or scope records.
"""

from __future__ import annotations

import secrets
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import text

from .exposure_evidence import (
    ASSERTIONS,
    BOUNDARIES,
    EVIDENCE_KINDS,
    EXPOSURE_PRINCIPAL,
    MAX_RECORDS_PER_SERVICE,
    ExposureValueError,
    _aware,
    derive_service_exposure,
    evidence_digest,
    normalize_service,
    validate_choice,
    validate_evidence_window,
)

ExposureEvidenceErrorKind = Literal["site_not_found", "asset_not_found", "not_found", "conflict"]

_EVIDENCE_FIELDS = (
    "evidence_id", "site_id", "asset_id", "service_key", "boundary", "assertion", "evidence_kind",
    "evidence_reference", "reviewer_label", "observed_at", "valid_until", "recorded_at", "reason",
    "supersedes_evidence_id", "principal", "actor_verification",
)
_EVENT_FIELDS = (
    "event_id", "site_id", "asset_id", "service_key", "revision", "event_type", "evidence_id", "record_digest",
    "actor_label", "reason", "principal", "actor_verification", "occurred_at",
)


class ExposureEvidenceError(Exception):
    """Bounded, caller-safe failure."""

    def __init__(self, kind: ExposureEvidenceErrorKind, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


def project_evidence(row: dict[str, Any]) -> dict[str, Any]:
    return {field: row[field] for field in _EVIDENCE_FIELDS}


def project_event(row: dict[str, Any]) -> dict[str, Any]:
    return {field: (int(row[field]) if field in {"event_id", "revision"} else row[field]) for field in _EVENT_FIELDS}


def check_integrity(subject: dict[str, Any] | None, records: list[dict[str, Any]],
                    events: list[dict[str, Any]]) -> tuple[bool, list[dict[str, Any]]]:
    """Mark each record consistent only when its audit history agrees with it.

    A record agrees when exactly one ``recorded`` event wrote it, by its
    reviewer, at its recording time, with its reason. The service agrees when
    its events are numbered 1..revision without gaps and every event carries
    the digest of every field of the record it names, as stored now. Any
    disagreement marks every record inconsistent. The check is made against
    the store as it is now, so a damaged record makes every cutoff unknown.
    """

    digests = {record["evidence_id"]: evidence_digest(record) for record in records}
    revisions = sorted(int(event["revision"]) for event in events)
    service_ok = (
        (subject is None and not records and not events)
        or (subject is not None and revisions == list(range(1, int(subject["revision"]) + 1))
            and all(digests.get(event["evidence_id"]) == event["record_digest"] for event in events))
    )
    recorded = {}
    for event in events:
        if event["event_type"] == "recorded":
            recorded.setdefault(event["evidence_id"], []).append(event)
    marked = []
    for record in records:
        written = recorded.get(record["evidence_id"], [])
        agrees = (
            service_ok
            and len(written) == 1
            and written[0]["actor_label"] == record["reviewer_label"]
            and written[0]["occurred_at"] == record["recorded_at"]
            and written[0]["reason"] == record["reason"]
        )
        marked.append({**project_evidence(record), "integrity_state": "consistent" if agrees else "inconsistent"})
    return service_ok and all(item["integrity_state"] == "consistent" for item in marked), marked


class SqlExposureEvidenceStore:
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
    def _asset_exists(connection: Any, site_id: str, asset_id: str, *, lock: bool = False) -> bool:
        return connection.execute(
            text("SELECT 1 FROM control_tower_assets WHERE site_id = :site_id AND asset_id = :asset_id"
                 + (" FOR KEY SHARE" if lock else "")),
            {"site_id": site_id, "asset_id": asset_id},
        ).first() is not None

    @staticmethod
    def _load(connection: Any, site_id: str, asset_id: str, service_key: str, *, lock: bool = False):
        params = {"site_id": site_id, "asset_id": asset_id, "service_key": service_key}
        where = " WHERE site_id = :site_id AND asset_id = :asset_id AND service_key = :service_key"
        subject = connection.execute(
            text("SELECT * FROM exposure_evidence_subjects" + where + (" FOR UPDATE" if lock else "")), params
        ).mappings().first()
        records = [dict(row) for row in connection.execute(
            text("SELECT * FROM exposure_evidence" + where + " ORDER BY recorded_at, evidence_id"), params
        ).mappings()]
        events = [dict(row) for row in connection.execute(
            text("SELECT * FROM exposure_evidence_events" + where + " ORDER BY revision"), params
        ).mappings()]
        return (dict(subject) if subject is not None else None), records, events

    def service_exposure(
        self, site_id: str, *, asset_id: str, protocol: str, port: int, as_of: datetime
    ) -> dict[str, Any] | None:
        """The exposure of one service as known before ``as_of``; None when the asset is not in the site."""

        service_key = normalize_service(protocol, port)
        as_of = _aware(as_of, "as_of")
        self.ensure_schema()
        # One snapshot for every query, so a write committed during the read
        # cannot make a consistent service look inconsistent.
        with self._engine().connect() as raw:
            connection = raw.execution_options(isolation_level="REPEATABLE READ")
            with connection.begin():
                if not self._asset_exists(connection, site_id, asset_id):
                    return None
                subject, records, events = self._load(connection, site_id, asset_id, service_key)
        _, marked = check_integrity(subject, records, events)
        withdrawals = [event for event in events if event["event_type"] == "withdrawn"]
        result = derive_service_exposure(marked, withdrawals, as_of=as_of)
        return {
            "site_id": site_id,
            "asset_id": asset_id,
            "service_key": service_key,
            "current_revision": int(subject["revision"]) if subject is not None else None,
            **result,
            "decision_input": "not-used",
        }

    # --------------------------------------------------------------- mutations

    def _locked_subject(self, connection: Any, site_id: str, asset_id: str, service_key: str,
                        expected_revision: int | None):
        subject, records, events = self._load(connection, site_id, asset_id, service_key, lock=True)
        current = int(subject["revision"]) if subject is not None else None
        if current != expected_revision:
            if current is None:
                raise ExposureEvidenceError("conflict", "service has no evidence; omit expected_revision")
            raise ExposureEvidenceError("conflict", "service evidence revision does not match expected_revision")
        consistent, _ = check_integrity(subject, records, events)
        if not consistent:
            raise ExposureEvidenceError("conflict", "service evidence disagrees with its history; changes are refused")
        return subject, records, events

    @staticmethod
    def _append_event(connection: Any, *, record: dict[str, Any], revision: int, event_type: str, actor: str,
                      reason: str, at: datetime) -> dict[str, Any]:
        row = connection.execute(
            text(
                "INSERT INTO exposure_evidence_events (site_id, asset_id, service_key, revision, event_type,"
                " evidence_id, record_digest, actor_label, reason, principal, actor_verification, occurred_at)"
                " VALUES (:site_id, :asset_id, :service_key, :revision, :event_type, :evidence_id, :digest,"
                " :actor, :reason, :principal, 'unverified', :at) RETURNING *"
            ),
            {"site_id": record["site_id"], "asset_id": record["asset_id"], "service_key": record["service_key"],
             "revision": revision, "event_type": event_type, "evidence_id": record["evidence_id"],
             "digest": evidence_digest(record), "actor": actor, "reason": reason,
             "principal": EXPOSURE_PRINCIPAL, "at": at},
        ).mappings().one()
        return dict(row)

    @staticmethod
    def _advance(connection: Any, subject: dict[str, Any] | None, *, site_id: str, asset_id: str,
                 service_key: str, at: datetime) -> int:
        params = {"site_id": site_id, "asset_id": asset_id, "service_key": service_key, "at": at}
        if subject is None:
            connection.execute(text(
                "INSERT INTO exposure_evidence_subjects (site_id, asset_id, service_key, revision, created_at,"
                " updated_at) VALUES (:site_id, :asset_id, :service_key, 1, :at, :at)"), params)
            return 1
        revision = int(subject["revision"]) + 1
        updated = connection.execute(text(
            "UPDATE exposure_evidence_subjects SET revision = :revision, updated_at = GREATEST(updated_at, :at)"
            " WHERE site_id = :site_id AND asset_id = :asset_id AND service_key = :service_key"
            " AND revision = :previous"), {**params, "revision": revision, "previous": revision - 1})
        if updated.rowcount != 1:
            raise ExposureEvidenceError("conflict", "service evidence changed concurrently")
        return revision

    @staticmethod
    def _retired(events: list[dict[str, Any]], records: list[dict[str, Any]], evidence_id: str) -> bool:
        return (any(event["event_type"] == "withdrawn" and event["evidence_id"] == evidence_id for event in events)
                or any(record["supersedes_evidence_id"] == evidence_id for record in records))

    def record(
        self,
        site_id: str,
        *,
        asset_id: str,
        protocol: str,
        port: int,
        boundary: str,
        assertion: str,
        evidence_kind: str,
        evidence_reference: str,
        observed_at: datetime,
        valid_until: datetime,
        reason: str,
        actor: str,
        supersedes_evidence_id: str | None,
        expected_revision: int | None,
        at: datetime,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Record one reviewed evidence record, optionally superseding an earlier record of the same boundary."""

        service_key = normalize_service(protocol, port)
        validate_choice(boundary, BOUNDARIES, "boundary")
        validate_choice(assertion, ASSERTIONS, "assertion")
        validate_choice(evidence_kind, EVIDENCE_KINDS, "evidence kind")
        validate_evidence_window(observed_at=observed_at, valid_until=valid_until, recorded_at=at)
        self.ensure_schema()
        with self._engine().begin() as connection:
            if not self._site_exists(connection, site_id, lock=True):
                raise ExposureEvidenceError("site_not_found", "site not found")
            if not self._asset_exists(connection, site_id, asset_id, lock=True):
                raise ExposureEvidenceError("asset_not_found", "asset not found in this site")
            subject, records, events = self._locked_subject(connection, site_id, asset_id, service_key,
                                                            expected_revision)
            if len(records) >= MAX_RECORDS_PER_SERVICE:
                raise ExposureEvidenceError("conflict", "this service has the maximum number of evidence records")
            if supersedes_evidence_id is not None:
                earlier = next((item for item in records if item["evidence_id"] == supersedes_evidence_id), None)
                if earlier is None:
                    raise ExposureEvidenceError("not_found", "superseded evidence not found for this service")
                if earlier["boundary"] != boundary:
                    raise ExposureEvidenceError("conflict", "a review supersedes only evidence of the same boundary")
                if self._retired(events, records, supersedes_evidence_id):
                    raise ExposureEvidenceError("conflict", "superseded evidence is already superseded or withdrawn")
            revision = self._advance(connection, subject, site_id=site_id, asset_id=asset_id,
                                     service_key=service_key, at=at)
            evidence_id = "exv_" + secrets.token_hex(16)
            row = connection.execute(
                text(
                    "INSERT INTO exposure_evidence (evidence_id, site_id, asset_id, service_key, boundary, assertion,"
                    " evidence_kind, evidence_reference, reviewer_label, observed_at, valid_until, recorded_at,"
                    " reason, supersedes_evidence_id, principal, actor_verification) VALUES (:evidence_id,"
                    " :site_id, :asset_id, :service_key, :boundary, :assertion, :evidence_kind,"
                    " :evidence_reference, :actor, :observed_at, :valid_until, :at, :reason, :supersedes,"
                    " :principal, 'unverified') RETURNING *"
                ),
                {"evidence_id": evidence_id, "site_id": site_id, "asset_id": asset_id, "service_key": service_key,
                 "boundary": boundary, "assertion": assertion, "evidence_kind": evidence_kind,
                 "evidence_reference": evidence_reference, "actor": actor, "observed_at": observed_at,
                 "valid_until": valid_until, "at": at, "reason": reason, "supersedes": supersedes_evidence_id,
                 "principal": EXPOSURE_PRINCIPAL},
            ).mappings().one()
            record = dict(row)
            event = self._append_event(connection, record=record, revision=revision, event_type="recorded",
                                       actor=actor, reason=reason, at=at)
            return project_evidence(record), project_event(event)

    def withdraw(
        self, site_id: str, evidence_id: str, *, actor: str, reason: str, expected_revision: int, at: datetime
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Withdraw a mistaken record from ``at`` onward. Earlier cutoffs still include it."""

        _aware(at, "at")
        self.ensure_schema()
        with self._engine().begin() as connection:
            if not self._site_exists(connection, site_id, lock=True):
                raise ExposureEvidenceError("site_not_found", "site not found")
            located = connection.execute(
                text("SELECT asset_id, service_key FROM exposure_evidence"
                     " WHERE site_id = :site_id AND evidence_id = :evidence_id"),
                {"site_id": site_id, "evidence_id": evidence_id},
            ).mappings().first()
            if located is None:
                raise ExposureEvidenceError("not_found", "evidence not found in this site")
            asset_id, service_key = located["asset_id"], located["service_key"]
            subject, records, events = self._locked_subject(connection, site_id, asset_id, service_key,
                                                            expected_revision)
            if self._retired(events, records, evidence_id):
                raise ExposureEvidenceError("conflict", "evidence is already superseded or withdrawn")
            record = next(item for item in records if item["evidence_id"] == evidence_id)
            if at < record["recorded_at"]:
                raise ExposureValueError("a withdrawal cannot precede the evidence it withdraws")
            revision = self._advance(connection, subject, site_id=site_id, asset_id=asset_id,
                                     service_key=service_key, at=at)
            event = self._append_event(connection, record=record, revision=revision, event_type="withdrawn",
                                       actor=actor, reason=reason, at=at)
            return project_evidence(record), project_event(event)
