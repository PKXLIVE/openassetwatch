"""Durable finding obligations: the finding evaluation a vulnerability run owes.

A completed vulnerability run owes one work unit per site on which it decided
pairs, recorded with those exact pairs in the transaction that applied them
(``record_obligations``). A unit is settled only by proof: a complete finding
evaluation (findings, risk and decisions committed) whose snapshot saw the
unit and whose scope covers its pairs (``cover``). Its own attempt and any
ordinary evaluation use the same rule; the first is recorded as
``completed``, the second as ``superseded``. Nothing is inferred from a run
identifier, an empty query or the absence of a failure.

Attempts are claimed in a short transaction (a unique attempt ID, a fence that
only increases, a lease on the database clock with a hard deadline), started
by a separate fenced update that charges the attempt exactly once, and every
stage write checks the fence inside its own transaction (``guard``). A worker
whose lease was taken over can neither write nor charge. Failures back off
exponentially and exhaust after ``MAX_AUTOMATIC_ATTEMPTS`` starts. An
exhausted unit stays outstanding and visible; an authorized manual request
starts it once more without resetting the automatic budget.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Sequence

from sqlalchemy import text

LOGGER = logging.getLogger(__name__)

MAX_AUTOMATIC_ATTEMPTS = 5
LEASE_SECONDS = 900
DEADLINE_SECONDS = 3600
# A started attempt renews its lease this often while it works (never past its deadline).
HEARTBEAT_SECONDS = LEASE_SECONDS / 3
RETRY_BASE_SECONDS = 60
RETRY_CAP_SECONDS = 900
RETRY_JITTER_FRACTION = 0.2
MAX_RUNNING_PER_SITE = 1
MAX_RUNNING_TOTAL = 2
MAX_CLAIMS_PER_PASS = 8
MAX_VISIBLE_UNITS = 50_000
HISTORY_WINDOW = timedelta(days=7)
MANUAL_REQUESTS_PER_HOUR = 10

OUTSTANDING_STATES = ("pending", "running", "failed", "stopped", "exhausted")
SETTLED_STATES = ("completed", "superseded")
STATES = OUTSTANDING_STATES + SETTLED_STATES
_OBLIGATION_ID = re.compile(r"^obl_[0-9a-f]{32}$")
_FAILURE_CLASS = re.compile(r"[^A-Za-z0-9_.-]")


class StaleAttempt(Exception):
    """The attempt no longer owns its unit: another claim, a settlement or an expired lease."""


class InputsChanged(Exception):
    """A pair this attempt evaluated was decided again after its snapshot."""


class PermanentObligationError(Exception):
    """A failure that retrying cannot fix; the unit is stopped for review."""


@dataclass(frozen=True)
class Attempt:
    obligation_id: str
    run_id: str
    site_id: str
    scope_kind: str
    fence: int
    attempt_id: str
    attempt_kind: str
    claimed_from: str
    findings_receipt: str | None
    manual_requested_by: str | None = None


def current_time(connection: Any) -> datetime:
    """The database clock. Tests replace this function to move time."""

    return connection.execute(text("SELECT clock_timestamp()")).scalar_one()


def new_obligation_id() -> str:
    return "obl_" + secrets.token_hex(16)


def valid_obligation_id(value: object) -> bool:
    return isinstance(value, str) and bool(_OBLIGATION_ID.fullmatch(value))


def failure_class(exc: BaseException) -> str:
    """A sanitized, bounded failure class: the exception type name only, never its text."""

    return _FAILURE_CLASS.sub("", type(exc).__name__)[:80] or "Error"


def retry_delay(obligation_id: str, failures: int) -> timedelta:
    """Exponential backoff from ``RETRY_BASE_SECONDS`` with stable bounded jitter, capped.

    The jitter is derived from the unit and the failure count, so a restart
    computes the same due time and concurrent units spread out.
    """

    if RETRY_BASE_SECONDS <= 0:
        return timedelta(0)
    exponent = max(0, int(failures) - 1)
    base = min(float(RETRY_CAP_SECONDS), float(RETRY_BASE_SECONDS) * (2 ** min(exponent, 20)))
    digest = hashlib.sha256(f"{obligation_id}:{failures}".encode("ascii")).digest()
    fraction = int.from_bytes(digest[:4], "big") / 2**32
    return timedelta(seconds=min(float(RETRY_CAP_SECONDS), base * (1.0 + RETRY_JITTER_FRACTION * fraction)))


def residual_digest(states: Mapping[str, Any]) -> str:
    """Digest of the residual pairs as a snapshot read them: match ID to decision time, or absent."""

    canonical = json.dumps(
        sorted((match_id, None if value is None else str(value)) for match_id, value in states.items()),
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _event(connection: Any, *, obligation_id: str, at: datetime, event: str, attempt: Attempt | None = None,
           failure: str | None = None, operator_id: str | None = None, finding_run_id: str | None = None) -> None:
    connection.execute(
        text(
            """
            INSERT INTO finding_obligation_events (
                obligation_id, occurred_at, event, attempt_id, fence, attempt_kind,
                failure_class, operator_id, finding_run_id
            ) VALUES (:id, :at, :event, :attempt_id, :fence, :kind, :failure, :operator_id, :finding_run_id)
            """
        ),
        {"id": obligation_id, "at": at, "event": event,
         "attempt_id": attempt.attempt_id if attempt else None, "fence": attempt.fence if attempt else None,
         "kind": attempt.attempt_kind if attempt else None, "failure": failure,
         "operator_id": operator_id, "finding_run_id": finding_run_id},
    )


def record_obligations(connection: Any, *, run_id: str, trigger_type: str, match_ids: Iterable[str],
                       owner_settles: bool) -> list[str]:
    """Record the units a run owes, inside the transaction that applied its pairs.

    The pairs are read from the rows this transaction holds locked, so they
    are exactly what the run decided: the match, its component and advisory,
    the activation decided against and the decision time. A unit an owner
    settles inline is due only after the lease, so recovery never races the
    owner; a unit nobody settles inline is due at once.
    """

    values = sorted({str(value) for value in match_ids if value})
    if not values:
        return []
    now = current_time(connection)
    due = now + (timedelta(seconds=LEASE_SECONDS) if owner_settles else timedelta(0))
    sites = connection.execute(
        text("SELECT DISTINCT site_id FROM vulnerability_matches WHERE match_id = ANY(CAST(:ids AS text[])) "
             "ORDER BY site_id"),
        {"ids": values},
    ).scalars().all()
    created: list[str] = []
    for site_id in sites:
        obligation_id = new_obligation_id()
        connection.execute(
            text(
                """
                INSERT INTO finding_obligations (
                    obligation_id, run_id, site_id, trigger_type, scope_kind, state,
                    next_due_at, created_at
                ) VALUES (:id, :run_id, :site_id, :trigger_type, 'pairs', 'pending', :due, :now)
                """
            ),
            {"id": obligation_id, "run_id": run_id, "site_id": site_id,
             "trigger_type": str(trigger_type)[:64], "due": due, "now": now},
        )
        connection.execute(
            text(
                """
                INSERT INTO finding_obligation_pairs (
                    obligation_id, match_id, asset_id, component_id, advisory_id,
                    advisory_activation, decided_at
                )
                SELECT :id, vm.match_id, vm.asset_id, vm.component_id, vm.advisory_id,
                       a.activation, vm.evaluated_at
                FROM vulnerability_matches vm
                JOIN advisories a ON a.advisory_id = vm.advisory_id
                WHERE vm.match_id = ANY(CAST(:ids AS text[])) AND vm.site_id = :site_id
                """
            ),
            {"id": obligation_id, "ids": values, "site_id": site_id},
        )
        _event(connection, obligation_id=obligation_id, at=now, event="created")
        created.append(obligation_id)
    return created


def visible_outstanding(connection: Any, site_id: str | None) -> list[str]:
    """The outstanding units this transaction's snapshot sees (call inside the evaluation snapshot)."""

    return [
        str(value)
        for value in connection.execute(
            text(
                """
                SELECT obligation_id FROM finding_obligations
                WHERE state = ANY(CAST(:states AS text[]))
                  AND (CAST(:site_id AS text) IS NULL OR site_id = :site_id)
                ORDER BY obligation_id
                LIMIT :limit
                """
            ),
            {"states": list(OUTSTANDING_STATES), "site_id": site_id, "limit": MAX_VISIBLE_UNITS},
        ).scalars()
    ]


@dataclass(frozen=True)
class CoverageScope:
    """What one complete finding evaluation covered.

    ``match_ids`` for a match-scoped evaluation, ``asset_id`` for an asset
    evaluation, neither for a whole-site (or global) evaluation of every
    vulnerability rule. Only a whole-site evaluation covers a legacy unit.
    """

    visible_unit_ids: tuple[str, ...]
    finding_run_id: str
    observed_match_ids: frozenset[str] = frozenset()
    match_ids: frozenset[str] | None = None
    asset_id: str | None = None

    @property
    def whole_site(self) -> bool:
        return self.match_ids is None and self.asset_id is None


def guard(connection: Any, attempt: Attempt, stage: str, *, receipt: str | None = None,
          expected: Mapping[str, Any] | None = None) -> None:
    """Inside a stage's write transaction: the attempt still owns its unit and its inputs are unchanged.

    Locks the unit row until the stage commits, so no claim, takeover or
    settlement can interleave, and records the stage receipt. ``expected``
    maps each residual pair to the decision time the evaluation's snapshot
    read (None when absent); a pair decided again since raises
    ``InputsChanged`` and the stage writes nothing.
    """

    now = current_time(connection)
    owned = connection.execute(
        text(
            """
            SELECT obligation_id FROM finding_obligations
            WHERE obligation_id = :id AND fence = :fence AND attempt_id = :attempt_id
              AND state = 'running' AND attempt_started AND lease_expires_at > :now
            FOR UPDATE
            """
        ),
        {"id": attempt.obligation_id, "fence": attempt.fence, "attempt_id": attempt.attempt_id, "now": now},
    ).scalar_one_or_none()
    if owned is None:
        raise StaleAttempt(attempt.obligation_id)
    if expected:
        current = {
            str(row["match_id"]): row["evaluated_at"]
            for row in connection.execute(
                text("SELECT match_id, evaluated_at FROM vulnerability_matches "
                     "WHERE match_id = ANY(CAST(:ids AS text[])) ORDER BY match_id FOR SHARE"),
                {"ids": sorted(expected)},
            ).mappings()
        }
        for match_id, decided in expected.items():
            if current.get(match_id) != decided:
                raise InputsChanged(match_id)
    column = {"findings": "findings_stage_at", "risk": "risk_stage_at", "decisions": "decisions_stage_at"}[stage]
    connection.execute(
        text(
            f"""
            UPDATE finding_obligations
            SET {column} = :now,
                findings_receipt = CASE WHEN :stage = 'findings' THEN :receipt ELSE findings_receipt END
            WHERE obligation_id = :id
            """
        ),
        {"now": now, "stage": stage, "receipt": receipt, "id": attempt.obligation_id},
    )


def require_visible_pairs(connection: Any, scope: CoverageScope) -> None:
    """Refuse to reconcile an incomplete asset or site snapshot with outstanding pair work."""
    if not scope.visible_unit_ids or scope.match_ids is not None:
        return
    missing = connection.execute(
        text(
            "SELECT 1 FROM finding_obligation_pairs WHERE obligation_id = ANY(CAST(:units AS text[])) "
            "AND covered_at IS NULL AND (CAST(:asset AS text) IS NULL OR asset_id = :asset) "
            "AND NOT (match_id = ANY(CAST(:observed AS text[]))) LIMIT 1"
        ),
        {"units": sorted(scope.visible_unit_ids), "asset": scope.asset_id,
         "observed": sorted(scope.observed_match_ids)},
    ).scalar_one_or_none()
    if missing is not None:
        raise InputsChanged("outstanding pair missing from finding inputs")


def cover(connection: Any, scope: CoverageScope, *, attempt: Attempt | None = None) -> list[str]:
    """Record what a complete evaluation covered and settle every unit it fully covers.

    Call inside the final stage's write transaction. Only units the
    evaluation's snapshot saw are considered, so work committed after it read
    the matches is never credited. A unit with uncovered pairs left keeps them
    outstanding under its current state. Returns the units settled.
    """

    if not scope.visible_unit_ids:
        return []
    now = current_time(connection)
    units = connection.execute(
        text(
            """
            SELECT obligation_id, scope_kind, state, attempts, last_failure_at, exhausted_at
            FROM finding_obligations
            WHERE obligation_id = ANY(CAST(:ids AS text[]))
              AND state = ANY(CAST(:states AS text[]))
            ORDER BY obligation_id
            FOR UPDATE
            """
        ),
        {"ids": sorted(scope.visible_unit_ids), "states": list(OUTSTANDING_STATES)},
    ).mappings().all()
    if not units:
        return []
    pair_units = [str(row["obligation_id"]) for row in units if row["scope_kind"] == "pairs"]
    if pair_units:
        covered = connection.execute(
            text(
                """
                UPDATE finding_obligation_pairs
                SET covered_at = :now, covered_by_run_id = :run_id
                WHERE obligation_id = ANY(CAST(:units AS text[]))
                  AND covered_at IS NULL
                  AND match_id = ANY(CAST(:observed_ids AS text[]))
                  AND (CAST(:match_ids AS text[]) IS NULL OR match_id = ANY(CAST(:match_ids AS text[])))
                  AND (CAST(:asset_id AS text) IS NULL OR asset_id = :asset_id)
                RETURNING obligation_id
                """
            ),
            {"now": now, "run_id": scope.finding_run_id, "units": pair_units,
             "observed_ids": sorted(scope.observed_match_ids),
             "match_ids": sorted(scope.match_ids) if scope.match_ids is not None else None,
             "asset_id": scope.asset_id},
        ).scalars().all()
        for obligation_id in sorted(set(covered)):
            _event(connection, obligation_id=str(obligation_id), at=now, event="pairs-covered",
                   finding_run_id=scope.finding_run_id)
    remaining = {
        str(row["obligation_id"])
        for row in connection.execute(
            text("SELECT unit AS obligation_id FROM unnest(CAST(:units AS text[])) AS ids(unit) "
                 "WHERE NOT EXISTS (SELECT 1 FROM finding_obligation_pairs p WHERE p.obligation_id = unit) "
                 "OR EXISTS (SELECT 1 FROM finding_obligation_pairs p WHERE p.obligation_id = unit "
                 "AND p.covered_at IS NULL)"),
            {"units": pair_units},
        ).mappings()
    } if pair_units else set()
    settled: list[str] = []
    for row in units:
        obligation_id = str(row["obligation_id"])
        if row["scope_kind"] == "pairs":
            if obligation_id in remaining:
                continue
        elif not scope.whole_site:
            continue
        own = attempt is not None and attempt.obligation_id == obligation_id
        recovered = bool(row["attempts"]) or row["last_failure_at"] is not None or row["exhausted_at"] is not None
        connection.execute(
            text(
                """
                UPDATE finding_obligations
                SET state = :state, settled_at = :now, settled_by = :settled_by,
                    last_success_at = :now,
                    recovered_at = CASE WHEN :recovered THEN :now ELSE recovered_at END,
                    lease_expires_at = NULL, manual_requested_by = NULL, manual_requested_at = NULL,
                    fence = fence + 1, version = version + 1
                WHERE obligation_id = :id
                """
            ),
            {"state": "completed" if own else "superseded", "now": now,
             "settled_by": "own-attempt" if own else "superseding", "recovered": recovered, "id": obligation_id},
        )
        _event(connection, obligation_id=obligation_id, at=now, event="completed" if own else "superseded",
               attempt=attempt if own else None, finding_run_id=scope.finding_run_id)
        settled.append(obligation_id)
    return settled


class SqlFindingObligationStore:
    """Claims, starts, outcomes and reads of finding obligation units."""

    def _engine(self):
        from .database import get_engine

        return get_engine()

    def _transaction(self):
        return self._engine().execution_options(isolation_level="READ COMMITTED").begin()

    # ----- attempts ---------------------------------------------------------

    @staticmethod
    def _claim(connection: Any, obligation_id: str, *, now: datetime, kind: str, claimed_from: str) -> Attempt:
        attempt_id = "att_" + secrets.token_hex(16)
        row = connection.execute(
            text(
                """
                UPDATE finding_obligations
                SET state = 'running', fence = fence + 1, attempt_id = :attempt_id, attempt_kind = :kind,
                    attempt_started = FALSE, claimed_from = :claimed_from,
                    lease_expires_at = :lease, deadline_at = :deadline, version = version + 1
                WHERE obligation_id = :id
                RETURNING obligation_id, run_id, site_id, scope_kind, fence, findings_receipt, manual_requested_by
                """
            ),
            {"attempt_id": attempt_id, "kind": kind, "claimed_from": claimed_from,
             "lease": now + timedelta(seconds=LEASE_SECONDS), "deadline": now + timedelta(seconds=DEADLINE_SECONDS),
             "id": obligation_id},
        ).mappings().one()
        attempt = Attempt(
            obligation_id=str(row["obligation_id"]), run_id=str(row["run_id"]), site_id=str(row["site_id"]),
            scope_kind=str(row["scope_kind"]), fence=int(row["fence"]), attempt_id=attempt_id, attempt_kind=kind,
            claimed_from=claimed_from, findings_receipt=row["findings_receipt"],
            manual_requested_by=row["manual_requested_by"],
        )
        _event(connection, obligation_id=attempt.obligation_id, at=now, event="claimed", attempt=attempt)
        return attempt

    @staticmethod
    def _bounded(connection: Any) -> None:
        connection.execute(text("SET LOCAL lock_timeout = '2s'"))
        connection.execute(text("SET LOCAL statement_timeout = '30s'"))

    def claim_owned(self, run_id: str) -> Attempt | None:
        """Claim the run's next unit its own process settles inline, just before starting it.

        One unit at a time, so a slow earlier unit never lets a later unit's
        claim lapse unstarted. None when the run owes nothing more here.
        """

        with self._transaction() as connection:
            self._bounded(connection)
            connection.execute(
                text("SELECT pg_advisory_xact_lock(hashtext('openassetwatch-finding-obligation-claims')::bigint)")
            )
            now = current_time(connection)
            value = connection.execute(
                text(
                    """
                    SELECT candidate.obligation_id FROM finding_obligations AS candidate
                    WHERE candidate.run_id = :run_id AND candidate.state = 'pending' AND candidate.fence = 0
                      AND (SELECT count(*) FROM finding_obligations WHERE state = 'running') < :total
                      AND (SELECT count(*) FROM finding_obligations AS busy WHERE busy.state = 'running'
                           AND busy.site_id = candidate.site_id) < :per_site
                    ORDER BY candidate.site_id, candidate.obligation_id
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED
                    """
                ),
                {"run_id": run_id, "total": MAX_RUNNING_TOTAL, "per_site": MAX_RUNNING_PER_SITE},
            ).scalar_one_or_none()
            if value is None:
                return None
            return self._claim(connection, str(value), now=now, kind="automatic", claimed_from="pending")

    def _reap(self, connection: Any, now: datetime) -> None:
        """Expired leases: release unstarted work without charge, record started work as interrupted once."""

        rows = connection.execute(
            text(
                """
                SELECT obligation_id, run_id, site_id, scope_kind, fence, attempt_id, attempt_kind,
                       attempt_started, claimed_from, attempts, findings_receipt, manual_requested_by
                FROM finding_obligations
                WHERE state = 'running' AND (lease_expires_at <= :now OR deadline_at <= :now)
                ORDER BY obligation_id
                FOR UPDATE SKIP LOCKED
                """
            ),
            {"now": now},
        ).mappings().all()
        for row in rows:
            attempt = Attempt(
                obligation_id=str(row["obligation_id"]), run_id=str(row["run_id"]), site_id=str(row["site_id"]),
                scope_kind=str(row["scope_kind"]), fence=int(row["fence"]), attempt_id=str(row["attempt_id"]),
                attempt_kind=str(row["attempt_kind"] or "automatic"),
                claimed_from=str(row["claimed_from"] or "pending"),
                findings_receipt=row["findings_receipt"], manual_requested_by=row["manual_requested_by"],
            )
            if row["attempt_started"]:
                self._record_failure(connection, attempt, now=now, failure="interrupted", permanent=False,
                                     event="interrupted")
            else:
                connection.execute(
                    text(
                        """
                        UPDATE finding_obligations
                        SET state = :state, lease_expires_at = NULL, deadline_at = NULL,
                            fence = fence + 1, version = version + 1
                        WHERE obligation_id = :id
                        """
                    ),
                    {"state": attempt.claimed_from, "id": attempt.obligation_id},
                )
                _event(connection, obligation_id=attempt.obligation_id, at=now, event="released", attempt=attempt)

    def claim_due(self, limit: int = MAX_CLAIMS_PER_PASS) -> list[Attempt]:
        """Claim due units fairly within the database-enforced concurrency bounds.

        Serialized by a transaction-scoped advisory lock so concurrent drains
        see each other's claims. At most one unit per site per pass, the
        oldest due first, never a site already running one, and never more
        than ``MAX_RUNNING_TOTAL`` running deployment-wide.
        """

        with self._transaction() as connection:
            self._bounded(connection)
            connection.execute(
                text("SELECT pg_advisory_xact_lock(hashtext('openassetwatch-finding-obligation-claims')::bigint)")
            )
            now = current_time(connection)
            self._reap(connection, now)
            running = connection.execute(
                # After reaping: a running unit the reaper could not lock is still being worked on.
                text("SELECT site_id FROM finding_obligations WHERE state = 'running'"),
            ).scalars().all()
            capacity = min(max(0, int(limit)), MAX_CLAIMS_PER_PASS, MAX_RUNNING_TOTAL - len(running))
            if capacity <= 0:
                return []
            busy = {str(site) for site in running}
            candidates = connection.execute(
                text(
                    """
                    SELECT obligation_id, site_id, state FROM (
                        SELECT DISTINCT ON (site_id) obligation_id, site_id, state, next_due_at
                        FROM finding_obligations
                        WHERE next_due_at <= :now
                          AND ((state IN ('pending', 'failed') AND attempts < :max_attempts)
                               OR (state IN ('exhausted', 'stopped') AND manual_requested_by IS NOT NULL))
                        ORDER BY site_id, next_due_at, obligation_id
                    ) due
                    ORDER BY next_due_at, site_id
                    """
                ),
                {"now": now, "max_attempts": MAX_AUTOMATIC_ATTEMPTS},
            ).mappings().all()
            claimed: list[Attempt] = []
            for candidate in candidates:
                if len(claimed) >= capacity:
                    break
                if str(candidate["site_id"]) in busy:
                    continue
                locked = connection.execute(
                    text(
                        """
                        SELECT obligation_id, state FROM finding_obligations
                        WHERE obligation_id = :id AND next_due_at <= :now
                          AND ((state IN ('pending', 'failed') AND attempts < :max_attempts)
                               OR (state IN ('exhausted', 'stopped') AND manual_requested_by IS NOT NULL))
                        FOR UPDATE SKIP LOCKED
                        """
                    ),
                    {"id": candidate["obligation_id"], "now": now, "max_attempts": MAX_AUTOMATIC_ATTEMPTS},
                ).mappings().one_or_none()
                if locked is None:
                    continue
                kind = "manual" if locked["state"] in ("exhausted", "stopped") else "automatic"
                claimed.append(self._claim(connection, str(locked["obligation_id"]), now=now, kind=kind,
                                           claimed_from=str(locked["state"])))
                busy.add(str(candidate["site_id"]))
            return claimed

    def manual_authority_current(self, attempt: Attempt) -> bool:
        """Whether the operator who requested a manual attempt is still an active administrator.

        Otherwise the request is withdrawn (recorded), the unit stays exhausted and nothing starts.
        """

        with self._transaction() as connection:
            active = connection.execute(
                text("SELECT 1 FROM operator_accounts WHERE operator_id = :operator_id "
                     "AND status = 'active' AND administrator"),
                {"operator_id": attempt.manual_requested_by},
            ).scalar_one_or_none() is not None
            if active:
                return True
            now = current_time(connection)
            withdrawn = connection.execute(
                text(
                    """
                    UPDATE finding_obligations
                    SET state = :state, manual_requested_by = NULL, manual_requested_at = NULL,
                        lease_expires_at = NULL, deadline_at = NULL, fence = fence + 1, version = version + 1
                    WHERE obligation_id = :id AND fence = :fence AND attempt_id = :attempt_id
                      AND state = 'running' AND NOT attempt_started
                    RETURNING obligation_id
                    """
                ),
                {"id": attempt.obligation_id, "fence": attempt.fence, "attempt_id": attempt.attempt_id,
                 # Back to where the approval found it: exhausted or stopped.
                 "state": attempt.claimed_from},
            ).scalar_one_or_none()
            if withdrawn is not None:
                _event(connection, obligation_id=attempt.obligation_id, at=now, event="manual-revoked",
                       attempt=attempt, operator_id=attempt.manual_requested_by)
            return False

    def start(self, attempt: Attempt) -> bool:
        """Start a claimed attempt: the single charge. False when the claim was lost."""

        with self._transaction() as connection:
            now = current_time(connection)
            started = connection.execute(
                text(
                    """
                    UPDATE finding_obligations
                    SET attempt_started = TRUE, last_attempt_at = :now, version = version + 1,
                        attempts = attempts + CASE WHEN attempt_kind = 'automatic' THEN 1 ELSE 0 END,
                        manual_attempts = manual_attempts + CASE WHEN attempt_kind = 'manual' THEN 1 ELSE 0 END,
                        manual_requested_by = CASE WHEN attempt_kind = 'manual' THEN NULL ELSE manual_requested_by END,
                        manual_requested_at = CASE WHEN attempt_kind = 'manual' THEN NULL ELSE manual_requested_at END
                    WHERE obligation_id = :id AND fence = :fence AND attempt_id = :attempt_id
                      AND state = 'running' AND NOT attempt_started AND lease_expires_at > :now
                    RETURNING obligation_id
                    """
                ),
                {"id": attempt.obligation_id, "fence": attempt.fence, "attempt_id": attempt.attempt_id, "now": now},
            ).scalar_one_or_none()
            if started is None:
                return False
            _event(connection, obligation_id=attempt.obligation_id, at=now, event="started", attempt=attempt,
                   operator_id=attempt.manual_requested_by if attempt.attempt_kind == "manual" else None)
            return True

    def renew(self, attempt: Attempt) -> bool:
        """Extend a live lease, never past the attempt's hard deadline."""

        with self._transaction() as connection:
            now = current_time(connection)
            return connection.execute(
                text(
                    """
                    UPDATE finding_obligations
                    SET lease_expires_at = LEAST(deadline_at, :lease)
                    WHERE obligation_id = :id AND fence = :fence AND attempt_id = :attempt_id
                      AND state = 'running' AND lease_expires_at > :now
                    RETURNING obligation_id
                    """
                ),
                {"lease": now + timedelta(seconds=LEASE_SECONDS), "id": attempt.obligation_id,
                 "fence": attempt.fence, "attempt_id": attempt.attempt_id, "now": now},
            ).scalar_one_or_none() is not None

    @staticmethod
    def _record_failure(connection: Any, attempt: Attempt, *, now: datetime, failure: str, permanent: bool,
                        event: str = "failed") -> str | None:
        row = connection.execute(
            text("SELECT attempts, attempt_kind FROM finding_obligations WHERE obligation_id = :id "
                 "AND fence = :fence AND attempt_id = :attempt_id AND state = 'running' AND attempt_started"),
            {"id": attempt.obligation_id, "fence": attempt.fence, "attempt_id": attempt.attempt_id},
        ).mappings().one_or_none()
        if row is None:
            return None
        attempts = int(row["attempts"])
        if permanent:
            state = "stopped"
        elif attempts >= MAX_AUTOMATIC_ATTEMPTS:
            # Also a failed manual attempt of an exhausted unit: back to exhausted.
            state = "exhausted"
        else:
            # Including a stopped unit whose approved attempt failed for an ordinary
            # reason: it keeps its remaining automatic budget.
            state = "failed"
        connection.execute(
            text(
                """
                UPDATE finding_obligations
                SET state = :state, failure_class = :failure, last_failure_at = :now,
                    next_due_at = :due, lease_expires_at = NULL, deadline_at = NULL,
                    exhausted_at = CASE WHEN :state = 'exhausted' THEN COALESCE(exhausted_at, :now)
                                        ELSE exhausted_at END,
                    fence = fence + 1, version = version + 1
                WHERE obligation_id = :id
                """
            ),
            {"state": state, "failure": failure[:80], "now": now,
             "due": now + retry_delay(attempt.obligation_id, attempts), "id": attempt.obligation_id},
        )
        _event(connection, obligation_id=attempt.obligation_id, at=now, event=event, attempt=attempt,
               failure=failure[:80])
        if state in {"exhausted", "stopped"}:
            _event(connection, obligation_id=attempt.obligation_id, at=now, event=state, attempt=attempt,
                   failure=failure[:80])
            LOGGER.error(
                "finding obligation %s on site %s %s after %d automatic attempts (%s); "
                "it stays outstanding until an authorized retry or a covering evaluation settles it",
                attempt.obligation_id, attempt.site_id, state, attempts, failure[:80],
            )
        return state

    def fail(self, attempt: Attempt, failure: str, *, permanent: bool = False) -> str | None:
        """Record a started attempt's failure once: no further charge. None when the attempt was stale."""

        with self._transaction() as connection:
            return self._record_failure(connection, attempt, now=current_time(connection), failure=failure,
                                        permanent=permanent)

    def settled(self, attempt: Attempt) -> bool:
        """Whether the unit is settled (by this attempt or a covering evaluation)."""

        with self._transaction() as connection:
            return connection.execute(
                text("SELECT state FROM finding_obligations WHERE obligation_id = :id"),
                {"id": attempt.obligation_id},
            ).scalar_one_or_none() in SETTLED_STATES

    def residual(self, attempt: Attempt) -> list[str]:
        """The uncovered pairs of a unit (empty for a legacy unit, which is covered only as a whole site)."""

        with self._transaction() as connection:
            return [str(value) for value in connection.execute(
                text("SELECT match_id FROM finding_obligation_pairs WHERE obligation_id = :id "
                     "AND covered_at IS NULL ORDER BY match_id"),
                {"id": attempt.obligation_id},
            ).scalars()]

    def settle_if_covered(self, attempt: Attempt) -> bool:
        """A pairs unit whose every pair other evaluations already covered is superseded."""

        with self._transaction() as connection:
            return bool(cover(connection, CoverageScope(visible_unit_ids=(attempt.obligation_id,),
                                                        finding_run_id="", match_ids=frozenset())))

    def release(self, run_ids: Sequence[str], failure: str) -> int:
        """An owner that could not evaluate its runs' units makes them due now, without a charge."""

        values = sorted({str(value) for value in run_ids if value})
        if not values:
            return 0
        with self._transaction() as connection:
            now = current_time(connection)
            rows = connection.execute(
                text(
                    """
                    UPDATE finding_obligations
                    SET next_due_at = LEAST(next_due_at, :now), failure_class = :failure, version = version + 1
                    WHERE run_id = ANY(CAST(:runs AS text[])) AND state = 'pending' AND fence = 0
                    RETURNING obligation_id
                    """
                ),
                {"now": now, "failure": failure[:80], "runs": values},
            ).scalars().all()
            for obligation_id in rows:
                _event(connection, obligation_id=str(obligation_id), at=now, event="released", failure=failure[:80])
            return len(rows)

    # ----- reads ------------------------------------------------------------

    def counts_by_state(self) -> dict[str, int]:
        """Deployment-wide units per state (for the held catalog status read only)."""

        with self._transaction() as connection:
            counted = {
                str(row["state"]): int(row["units"])
                for row in connection.execute(
                    text("SELECT state, COUNT(*) AS units FROM finding_obligations GROUP BY state")
                ).mappings()
            }
        return {state: counted.get(state, 0) for state in STATES}

    @staticmethod
    def _cursor(site_id: str, created_at: datetime, obligation_id: str) -> str:
        payload = json.dumps([hashlib.sha256(site_id.encode("utf-8")).hexdigest()[:16],
                              created_at.isoformat(), obligation_id], separators=(",", ":"))
        return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii").rstrip("=")

    @staticmethod
    def _decode_cursor(site_id: str, cursor: str) -> tuple[datetime, str]:
        try:
            padded = cursor + "=" * (-len(cursor) % 4)
            site_tag, created_at, obligation_id = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
            if site_tag != hashlib.sha256(site_id.encode("utf-8")).hexdigest()[:16] \
                    or not valid_obligation_id(obligation_id):
                raise ValueError("cursor is not for this site")
            return datetime.fromisoformat(created_at), obligation_id
        except Exception as exc:  # noqa: BLE001 - every malformed or foreign cursor is the same refusal.
            raise ValueError("invalid cursor") from exc

    def site_view(self, *, site_id: str, state: str | None = None, cursor: str | None = None,
                  limit: int = 50) -> dict[str, Any]:
        """One site's outstanding work, counts, coverage and a page of redacted units, from one snapshot."""

        if state is not None and state not in STATES:
            raise ValueError("invalid state")
        if not 1 <= int(limit) <= 100:
            raise ValueError("invalid limit")
        after = self._decode_cursor(site_id, cursor) if cursor else None
        with self._engine().execution_options(isolation_level="REPEATABLE READ").begin() as connection:
            now = current_time(connection)
            counted = {
                str(row["state"]): int(row["units"])
                for row in connection.execute(
                    text("SELECT state, COUNT(*) AS units FROM finding_obligations "
                         "WHERE site_id = :site_id AND state = ANY(CAST(:states AS text[])) GROUP BY state"),
                    {"site_id": site_id, "states": list(OUTSTANDING_STATES)},
                ).mappings()
            }
            oldest = connection.execute(
                text("SELECT MIN(created_at) FROM finding_obligations "
                     "WHERE site_id = :site_id AND state = ANY(CAST(:states AS text[]))"),
                {"site_id": site_id, "states": list(OUTSTANDING_STATES)},
            ).scalar_one_or_none()
            legacy = connection.execute(
                text("SELECT COUNT(*) FROM finding_obligations WHERE site_id = :site_id "
                     "AND scope_kind = 'legacy-site' AND state = ANY(CAST(:states AS text[]))"),
                {"site_id": site_id, "states": list(OUTSTANDING_STATES)},
            ).scalar_one()
            newest = connection.execute(
                text("SELECT state FROM finding_obligations WHERE site_id = :site_id "
                     "ORDER BY created_at DESC, obligation_id DESC LIMIT 1"),
                {"site_id": site_id},
            ).scalar_one_or_none()
            failures = connection.execute(
                text(
                    """
                    SELECT COUNT(*) FROM finding_obligation_events e
                    JOIN finding_obligations o ON o.obligation_id = e.obligation_id
                    WHERE o.site_id = :site_id AND e.event IN ('failed', 'interrupted')
                      AND e.occurred_at > :since
                    """
                ),
                {"site_id": site_id, "since": now - HISTORY_WINDOW},
            ).scalar_one()
            rows = connection.execute(
                text(
                    """
                    SELECT o.obligation_id, o.version, o.state, o.attempts, o.manual_attempts,
                           o.manual_requested_by IS NOT NULL AS manual_queued, o.created_at,
                           o.last_attempt_at, o.last_success_at, o.last_failure_at, o.failure_class,
                           o.lease_expires_at, o.next_due_at, o.exhausted_at, o.recovered_at, o.settled_at,
                           o.settled_by, o.scope_kind,
                           (SELECT COUNT(*) FROM finding_obligation_pairs p
                            WHERE p.obligation_id = o.obligation_id) AS pair_count,
                           (SELECT COUNT(*) FROM finding_obligation_pairs p
                            WHERE p.obligation_id = o.obligation_id AND p.covered_at IS NULL) AS outstanding_pair_count
                    FROM finding_obligations o
                    WHERE o.site_id = :site_id
                      AND (CAST(:state AS text) IS NULL AND o.state = ANY(CAST(:outstanding AS text[]))
                           OR o.state = :state)
                      AND (CAST(:after_created AS timestamptz) IS NULL
                           OR (o.created_at, o.obligation_id) > (CAST(:after_created AS timestamptz), :after_id))
                    ORDER BY o.created_at, o.obligation_id
                    LIMIT :limit
                    """
                ),
                {"site_id": site_id, "state": state, "outstanding": list(OUTSTANDING_STATES),
                 "after_created": after[0] if after else None, "after_id": after[1] if after else None,
                 "limit": int(limit) + 1},
            ).mappings().all()
        outstanding = sum(counted.values())
        if outstanding and not legacy:
            coverage = {"state": "incomplete", "reason": "outstanding-finding-obligations"}
        elif outstanding:
            coverage = {"state": "incomplete", "reason": "outstanding-obligations-without-exact-scope"}
        elif newest in SETTLED_STATES:
            coverage = {"state": "complete", "reason": "newest-obligation-settled"}
        else:
            coverage = {"state": "unknown", "reason": "no-settled-obligation"}
        page = rows[: int(limit)]
        items = []
        for row in page:
            item_state = str(row["state"])
            items.append({
                "obligation_id": row["obligation_id"],
                "version": int(row["version"]),
                "state": item_state,
                "scope": "exact-pairs" if row["scope_kind"] == "pairs" else "whole-site",
                "pair_count": int(row["pair_count"]),
                "outstanding_pair_count": int(row["outstanding_pair_count"]),
                "automatic_attempts": int(row["attempts"]),
                "automatic_attempt_limit": MAX_AUTOMATIC_ATTEMPTS,
                "manual_attempts": int(row["manual_attempts"]),
                "manual_retry_queued": bool(row["manual_queued"]),
                "created_at": row["created_at"],
                "age_seconds": max(0, int((now - row["created_at"]).total_seconds())),
                "last_attempt_at": row["last_attempt_at"],
                "last_success_at": row["last_success_at"],
                "last_failure_at": row["last_failure_at"],
                "failure_class": row["failure_class"],
                "lease_expires_at": row["lease_expires_at"] if item_state == "running" else None,
                "next_attempt_at": row["next_due_at"] if item_state in {"pending", "failed"} else None,
                "exhausted_at": row["exhausted_at"],
                "recovered_at": row["recovered_at"],
                "settled_at": row["settled_at"],
                "settled_by": row["settled_by"],
                "retry_available": item_state in ("exhausted", "stopped") and not row["manual_queued"],
            })
        return {
            "site_id": site_id,
            "as_of": now,
            "coverage": coverage,
            "outstanding": {name: counted.get(name, 0) for name in OUTSTANDING_STATES},
            "outstanding_total": outstanding,
            "oldest_outstanding_age_seconds": max(0, int((now - oldest).total_seconds())) if oldest else None,
            "failures_in_window": {"window_hours": int(HISTORY_WINDOW.total_seconds() // 3600),
                                   "count": int(failures)},
            "items": items,
            "next_cursor": (self._cursor(site_id, page[-1]["created_at"], str(page[-1]["obligation_id"]))
                            if len(rows) > int(limit) else None),
        }

    # ----- authorized manual retry -------------------------------------------

    def record_refusal(self, audit: Any, detail: str) -> None:
        """Audit a refused retry request on its own, after its request transaction rolled back."""

        with self._transaction() as connection:
            audit(connection, "refused", detail)

    def request_manual_retry(self, *, obligation_id: str, site_id: str, operator_id: str, key_digest: str,
                             payload_digest: str, expected_version: int, reason: str,
                             audit: Any) -> dict[str, Any]:
        """Queue one approved manual attempt, atomically with its idempotency record and audit event.

        ``audit(connection, outcome, detail)`` writes the audit event in this
        transaction; if it fails, nothing is recorded or queued. Returns
        ``{"status": ..., ...}`` where status is ``accepted``, ``replayed`` or
        a refusal code; the caller maps refusals to responses.
        """

        with self._transaction() as connection:
            self._bounded(connection)
            now = current_time(connection)
            connection.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key)::bigint)"),
                               {"key": f"finding-obligation-retry:{operator_id}"})
            prior = connection.execute(
                text("SELECT request_id, obligation_id, site_id, payload_digest, requested_at "
                     "FROM finding_obligation_retry_requests WHERE operator_id = :operator_id "
                     "AND key_digest = :key_digest"),
                {"operator_id": operator_id, "key_digest": key_digest},
            ).mappings().one_or_none()
            if prior is not None:
                if prior["payload_digest"] != payload_digest:
                    audit(connection, "refused", "idempotency-key-reused")
                    return {"status": "idempotency_conflict"}
                audit(connection, "succeeded", f"replayed {prior['request_id']}")
                return {"status": "replayed", "receipt_id": prior["request_id"],
                        "obligation_id": prior["obligation_id"], "requested_at": prior["requested_at"]}
            recent = connection.execute(
                text("SELECT COUNT(*) FROM finding_obligation_retry_requests WHERE operator_id = :operator_id "
                     "AND requested_at > :since"),
                {"operator_id": operator_id, "since": now - timedelta(hours=1)},
            ).scalar_one()
            if recent >= MANUAL_REQUESTS_PER_HOUR:
                audit(connection, "refused", "rate-limited")
                return {"status": "rate_limited", "retry_after": 3600}
            unit = connection.execute(
                text("SELECT obligation_id, state, version, manual_requested_by, attempt_kind "
                     "FROM finding_obligations WHERE obligation_id = :id AND site_id = :site_id FOR UPDATE"),
                {"id": obligation_id, "site_id": site_id},
            ).mappings().one_or_none()
            if unit is None:
                audit(connection, "refused", "not-found")
                return {"status": "not_found"}
            if int(unit["version"]) != int(expected_version):
                audit(connection, "refused", "version-conflict")
                return {"status": "version_conflict", "version": int(unit["version"])}
            refusal = (
                "already_settled" if unit["state"] in SETTLED_STATES
                else "retry_already_queued" if unit["manual_requested_by"] is not None
                or (unit["state"] == "running" and unit["attempt_kind"] == "manual")
                else "automatic_retry_pending" if unit["state"] not in ("exhausted", "stopped")
                else None
            )
            if refusal is not None:
                audit(connection, "refused", refusal.replace("_", "-"))
                return {"status": refusal, "version": int(unit["version"])}
            request_id = "rtr_" + secrets.token_hex(16)
            version = connection.execute(
                text(
                    """
                    UPDATE finding_obligations
                    SET manual_requested_by = :operator_id, manual_requested_at = :now,
                        next_due_at = :now, version = version + 1
                    WHERE obligation_id = :id
                    RETURNING version
                    """
                ),
                {"operator_id": operator_id, "now": now, "id": obligation_id},
            ).scalar_one()
            connection.execute(
                text(
                    """
                    INSERT INTO finding_obligation_retry_requests (
                        request_id, obligation_id, site_id, operator_id, key_digest, payload_digest,
                        expected_version, requested_at
                    ) VALUES (:request_id, :id, :site_id, :operator_id, :key_digest, :payload_digest,
                              :expected_version, :now)
                    """
                ),
                {"request_id": request_id, "id": obligation_id, "site_id": site_id, "operator_id": operator_id,
                 "key_digest": key_digest, "payload_digest": payload_digest,
                 "expected_version": int(expected_version), "now": now},
            )
            _event(connection, obligation_id=obligation_id, at=now, event="manual-requested",
                   operator_id=operator_id)
            audit(connection, "succeeded", f"queued {request_id}: {reason}")
            return {"status": "accepted", "receipt_id": request_id, "obligation_id": obligation_id,
                    "requested_at": now, "version": int(version)}
