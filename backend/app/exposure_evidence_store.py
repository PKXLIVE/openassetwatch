"""Persistence for service exposure evidence (CTEM-GAP-03).

Writes go to ``exposure_evidence_subjects``, the immutable
``exposure_evidence``, and the append-only ``exposure_evidence_events``. The
site comes from the request path; the asset must belong to that site. Every
change locks the service's subject row, checks ``expected_revision``, refuses
a service whose records disagree with their audit history, and appends exactly
one event in the same transaction. Nothing here performs an external call or
reads listeners, hostnames, addresses, or scope records.

Reproducible cutoffs. Each service has a transaction-scoped advisory lock: a
change holds it exclusively and a read holds it shared. A change takes its
recording time from the database clock only after it holds the lock, and a
read refuses a cutoff later than the database clock read under the lock. So a
change that is in flight when a read runs either commits before the read sees
the service (the read waits for it) or is recorded after the read's cutoff.
Either way, the same cutoff gives the same answer before and after it commits.

Every transaction here runs at READ COMMITTED, whatever the server's default.
Each statement then reads the rows committed when it starts, so the rows read
after the service's lock is granted include every change that held the lock
before. A transaction-wide snapshot (REPEATABLE READ or SERIALIZABLE) can be
taken by the statement that waits for the lock, and would hide a change that
committed during the wait.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime
from typing import Any, Callable, Literal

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
# First key of the two-key advisory lock for exposure evidence services; the
# second is a hash of the service. Two-key locks do not share a key space with
# the single-key locks used elsewhere.
_SERVICE_LOCK_NAMESPACE = 0x4F415745
Clock = Callable[[Any], datetime]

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


_EVENT_TYPES = ("recorded", "withdrawn")


def _service(row: dict[str, Any]) -> tuple[Any, Any, Any]:
    return row["site_id"], row["asset_id"], row["service_key"]


def _history_agrees(subject: dict[str, Any] | None, records: list[dict[str, Any]],
                    events: list[dict[str, Any]]) -> bool:
    """Whether the service's records and events form a history the store could have written."""

    if subject is None:
        return not records and not events
    # The stored revision is data under check. A present subject has at least
    # one change, so a revision of zero or below is damaged even with no events.
    # Compare it with the events present before anything is built from it, so
    # a corrupt counter costs no more memory than the events themselves; then
    # the sorted events must be numbered 1, 2, 3, ... without gaps or repeats.
    revision = int(subject["revision"])
    if revision < 1 or revision != len(events):
        return False
    ordered = sorted(events, key=lambda item: int(item["revision"]))
    if any(int(item["revision"]) != position for position, item in enumerate(ordered, start=1)):
        return False
    # One service: every row names the subject's site, asset, and service.
    if any(_service(row) != _service(subject) for row in [*records, *events]):
        return False
    digests = {record["evidence_id"]: evidence_digest(record) for record in records}
    if any(item["event_type"] not in _EVENT_TYPES or digests.get(item["evidence_id"]) != item["record_digest"]
           for item in ordered):
        return False
    # Event times never go backwards as revisions advance.
    if any(later["occurred_at"] < earlier["occurred_at"] for earlier, later in zip(ordered, ordered[1:])):
        return False
    by_id = {record["evidence_id"]: record for record in records}
    written: dict[str, dict[str, Any]] = {}
    withdrawn: dict[str, dict[str, Any]] = {}
    for item in ordered:
        seen = written if item["event_type"] == "recorded" else withdrawn
        if item["evidence_id"] in seen:
            return False
        seen[item["evidence_id"]] = item
    if set(written) != set(by_id):
        return False
    # A withdrawal follows the recording it withdraws, in revision and in time.
    for evidence_id, item in withdrawn.items():
        recording = written[evidence_id]
        if int(item["revision"]) <= int(recording["revision"]) or item["occurred_at"] < by_id[evidence_id][
                "recorded_at"]:
            return False
    # A record supersedes one earlier record of the same boundary, which no other
    # record supersedes and which was not withdrawn.
    superseded: set[str] = set()
    for record in records:
        earlier_id = record["supersedes_evidence_id"]
        if earlier_id is None:
            continue
        earlier = by_id.get(earlier_id)
        if (earlier is None or earlier_id in superseded or earlier_id in withdrawn
                or earlier["boundary"] != record["boundary"]
                or int(written[earlier_id]["revision"]) >= int(written[record["evidence_id"]]["revision"])):
            return False
        superseded.add(earlier_id)
    return True


def check_integrity(subject: dict[str, Any] | None, records: list[dict[str, Any]],
                    events: list[dict[str, Any]]) -> tuple[bool, list[dict[str, Any]]]:
    """Mark each record consistent only when its audit history agrees with it.

    A record agrees when exactly one ``recorded`` event wrote it, by its
    reviewer, at its recording time, with its reason. The service agrees when
    its history is one the store could have written: events numbered
    1..revision without gaps, all for the subject's site, asset, and service,
    each of a known type and carrying the digest of every field of the record
    it names, as stored now; event times that never go backwards; one
    recording per record and at most one withdrawal, after that recording in
    revision and time; and each supersession naming an earlier record of the
    same boundary that no other record supersedes and that was not withdrawn.
    Any disagreement, by any record, marks every record of the service
    inconsistent. The check is made against the store as it is now, so a
    damaged record, even one recorded after a cutoff, makes every cutoff unknown.
    """

    service_ok = _history_agrees(subject, records, events)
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
    consistent = service_ok and all(item["integrity_state"] == "consistent" for item in marked)
    if not consistent:
        marked = [{**item, "integrity_state": "inconsistent"} for item in marked]
    return consistent, marked


def database_clock(connection: Any) -> datetime:
    """The database server's current time, read on the given connection."""

    return connection.execute(text("SELECT clock_timestamp()")).scalar_one()


class SqlExposureEvidenceStore:
    def __init__(self, *, clock: Clock = database_clock) -> None:
        # Recording times and the latest readable cutoff come from one clock,
        # read only while the service's lock is held.
        self._clock = clock

    def _engine(self):
        from .database import get_engine

        return get_engine()

    def _transaction(self):
        """One READ COMMITTED transaction, independent of the server's default isolation level."""

        return self._engine().execution_options(isolation_level="READ COMMITTED").begin()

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
    def _lock_service(connection: Any, site_id: str, asset_id: str, service_key: str, *, shared: bool) -> None:
        function = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
        connection.execute(
            text(f"SELECT {function}(:namespace, hashtext(:service))"),
            {"namespace": _SERVICE_LOCK_NAMESPACE, "service": json.dumps([site_id, asset_id, service_key])},
        )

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

    def asset_service_keys(self, site_id: str, *, asset_id: str, limit: int = 64) -> list[str]:
        """Service keys of one asset that have exposure evidence, in key order."""

        self.ensure_schema()
        with self._engine().connect() as connection:
            return [
                str(value)
                for value in connection.execute(
                    text(
                        "SELECT service_key FROM exposure_evidence_subjects "
                        "WHERE site_id = :site_id AND asset_id = :asset_id ORDER BY service_key LIMIT :limit"
                    ),
                    {"site_id": site_id, "asset_id": asset_id, "limit": max(1, min(limit, 256))},
                ).scalars()
            ]

    def service_exposure(
        self, site_id: str, *, asset_id: str, protocol: str, port: int, as_of: datetime | None = None
    ) -> dict[str, Any] | None:
        """The exposure of one service as known before ``as_of``; None when the asset is not in the site.

        ``as_of`` defaults to the database clock and cannot be later than it.
        """

        service_key = normalize_service(protocol, port)
        if as_of is not None:
            as_of = _aware(as_of, "as_of")
        self.ensure_schema()
        with self._transaction() as connection:
            # The shared lock waits for a change in flight and keeps new ones
            # out until the read ends, so every query below sees the same
            # service. The asset row lock keeps the asset, and with it the
            # service's rows, from being deleted during the read.
            self._lock_service(connection, site_id, asset_id, service_key, shared=True)
            if not self._asset_exists(connection, site_id, asset_id, lock=True):
                return None
            now = self._clock(connection)
            if as_of is None:
                as_of = now
            elif as_of > now:
                raise ExposureValueError("as_of cannot be in the future")
            subject, records, events = self._load(connection, site_id, asset_id, service_key)
        consistent, marked = check_integrity(subject, records, events)
        withdrawals = [event for event in events if event["event_type"] == "withdrawn"]
        result = derive_service_exposure(marked, withdrawals, as_of=as_of, history_consistent=consistent)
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
                        expected_revision: int | None, *, at: datetime):
        subject, records, events = self._load(connection, site_id, asset_id, service_key, lock=True)
        current = int(subject["revision"]) if subject is not None else None
        if current != expected_revision:
            if current is None:
                raise ExposureEvidenceError("conflict", "service has no evidence; omit expected_revision")
            raise ExposureEvidenceError("conflict", "service evidence revision does not match expected_revision")
        consistent, _ = check_integrity(subject, records, events)
        if not consistent:
            raise ExposureEvidenceError("conflict", "service evidence disagrees with its history; changes are refused")
        # Event times never go backwards. If the database clock has stepped back
        # behind the service's latest change, refuse (and let the caller retry)
        # rather than write a history the integrity check would reject.
        if events and at < max(event["occurred_at"] for event in events):
            raise ExposureEvidenceError(
                "conflict", "the database clock is earlier than this service's latest change; retry later")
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
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Record one reviewed evidence record, optionally superseding an earlier record of the same boundary.

        The recording time is the database clock, read once the service's lock is held.
        """

        service_key = normalize_service(protocol, port)
        validate_choice(boundary, BOUNDARIES, "boundary")
        validate_choice(assertion, ASSERTIONS, "assertion")
        validate_choice(evidence_kind, EVIDENCE_KINDS, "evidence kind")
        _aware(observed_at, "observed_at")
        _aware(valid_until, "valid_until")
        self.ensure_schema()
        with self._transaction() as connection:
            if not self._site_exists(connection, site_id, lock=True):
                raise ExposureEvidenceError("site_not_found", "site not found")
            if not self._asset_exists(connection, site_id, asset_id, lock=True):
                raise ExposureEvidenceError("asset_not_found", "asset not found in this site")
            self._lock_service(connection, site_id, asset_id, service_key, shared=False)
            at = self._clock(connection)
            validate_evidence_window(observed_at=observed_at, valid_until=valid_until, recorded_at=at)
            subject, records, events = self._locked_subject(connection, site_id, asset_id, service_key,
                                                            expected_revision, at=at)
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
        self, site_id: str, evidence_id: str, *, actor: str, reason: str, expected_revision: int
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Withdraw a mistaken record from now on. Earlier cutoffs still include it.

        The withdrawal time is the database clock, read once the service's lock is held.
        """

        self.ensure_schema()
        with self._transaction() as connection:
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
            self._lock_service(connection, site_id, asset_id, service_key, shared=False)
            at = _aware(self._clock(connection), "at")
            subject, records, events = self._locked_subject(connection, site_id, asset_id, service_key,
                                                            expected_revision, at=at)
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
