"""Deterministic evaluation of authoritative exclusions.

EXPERIMENTAL. No route, table or migration uses this module yet; operational
validation is pending.

An exclusion is a reviewed human decision about one exact subject at one
site. Three kinds are kept distinct:

* ``out-of-scope``: an exact installation is outside the assessment scope.
  It removes every target on that installation from the in-scope total.
* ``risk-acceptance``: an exception inside scope. The exposure remains and is
  accepted for a bounded time. It claims no mitigation.
* ``tested-control``: an exception inside scope backed by an effective,
  reviewed and current control test of the same exact subject.

Each record is an append-only history of full snapshots; the current record
must equal the latest snapshot. Evaluation at ``as_of`` uses only the history
prefix and snapshot visible at ``as_of``: a later approval, renewal,
revocation or corruption never changes an earlier view. Control tests count
only once recorded, and only when recorded strictly before the review that
cites them. Records originating at another site are withheld by identifier
and reported only as a count. Authority comes from the existing operator roles
in ``operator_access``; no permission is added.

The result is a projection. It never suppresses, closes or resolves a
finding, and no exclusion counts as remediation. Anything unproven fails
closed: the target stays in the adjusted total and the rejected record is
reported with its reason. Gross, in-scope and adjusted totals reconcile.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass, fields
from datetime import datetime, timedelta
from typing import Any

from .operator_access import SITE_ROLES, global_permissions, site_permissions


SCHEMA_VERSION = "oaw.authoritative-exclusions.v1"
EXCLUSION_KINDS = ("out-of-scope", "risk-acceptance", "tested-control")
EVENT_TYPES = ("requested", "approved", "renewed", "revoked")
CONTROL_TEST_OUTCOMES = ("effective", "ineffective", "inconclusive")
ADMINISTRATOR_ROLE = "administrator"

# Existing permissions only. Scope decisions use the scope permission;
# accepting a risk uses the reviewer's suppression authority; a tested
# control is exposure evidence.
REQUIRED_PERMISSION = {
    "out-of-scope": "scope.manage",
    "risk-acceptance": "findings.suppress",
    "tested-control": "exposure.manage",
}
REQUEST_PERMISSION = "findings.read"
CONTROL_TEST_PERMISSION = "exposure.manage"

# Longest approved interval, measured from when an approval takes effect.
MAX_DURATION = {
    "out-of-scope": timedelta(days=366),
    "risk-acceptance": timedelta(days=180),
    "tested-control": timedelta(days=90),
}
CONTROL_TEST_MAX_AGE = timedelta(days=90)

RECORD_STATUSES = (
    "effective",
    "pending-approval",
    "revoked",
    "expired",
    "not-yet-effective",
    "wrong-site",
    "integrity-mismatch",
    "invalid-history",
    "invalid-subject",
    "invalid-interval",
    "invalid-evidence",
    "unauthorized",
    "stale-installation",
    "stale-advisory-revision",
    "control-test-missing",
    "control-test-mismatch",
    "control-test-unauthorized",
    "control-test-not-effective",
    "control-test-not-reviewed",
    "control-contradicted",
    "control-test-stale",
)
TARGET_OUTCOMES = ("counted", "out-of-scope", "risk-accepted", "control-mitigated", "conflict")
CONFLICT_CODES = ("control-contradicted", "overlapping-authority", "scope-and-exception")

MAX_TARGETS = 100_000
MAX_EXCLUSIONS = 10_000
MAX_HISTORY = 500
MAX_CONTROL_TESTS = 10_000
MAX_GRANTS = 10_000
MAX_EVIDENCE_REFERENCES = 20
MAX_IDENTIFIER = 200
MAX_JUSTIFICATION = 2000
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

_OUTCOME_BY_KIND = {
    "out-of-scope": "out-of-scope",
    "tested-control": "control-mitigated",
    "risk-acceptance": "risk-accepted",
}
# Within scope, the stronger evidence is primary; both stay listed.
_EXCEPTION_PRECEDENCE = ("tested-control", "risk-acceptance")


class ExclusionInputError(ValueError):
    """Exclusion input is malformed, duplicated, foreign to the site or too large."""


def _text(value: Any, field: str, *, maximum: int = MAX_IDENTIFIER, optional: bool = False) -> None:
    if value is None and optional:
        return
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > maximum
        or any(unicodedata.category(char) == "Cc" for char in value)
    ):
        raise ExclusionInputError(f"{field} must be bounded printable text")


def _aware(value: Any, field: str, *, optional: bool = False) -> None:
    if value is None and optional:
        return
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ExclusionInputError(f"{field} must be a timezone-aware datetime")


def _digest(value: Any, field: str, *, optional: bool = False) -> None:
    if value is None and optional:
        return
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ExclusionInputError(f"{field} must be a sha256 digest")


@dataclass(frozen=True)
class ExclusionSubject:
    """The exact subject: one installation, optionally one advisory revision on it."""

    component_id: str
    installation_fingerprint: str
    source_id: str | None = None
    advisory_id: str | None = None
    advisory_revision: str | None = None

    def __post_init__(self) -> None:
        _text(self.component_id, "component_id")
        _digest(self.installation_fingerprint, "installation_fingerprint")
        advisory = (self.source_id, self.advisory_id, self.advisory_revision)
        if any(item is None for item in advisory) and any(item is not None for item in advisory):
            raise ExclusionInputError("an advisory subject needs source, advisory and revision together")
        _text(self.source_id, "source_id", optional=True)
        _text(self.advisory_id, "advisory_id", optional=True)
        _digest(self.advisory_revision, "advisory_revision", optional=True)

    @property
    def names_advisory(self) -> bool:
        return self.advisory_id is not None


@dataclass(frozen=True)
class ExclusionRevision:
    """One append-only event and the full record snapshot after it."""

    exclusion_id: str
    site_id: str
    revision: int
    event_type: str
    kind: str
    subject: ExclusionSubject
    justification: str
    evidence_references: tuple[str, ...]
    requester_id: str
    approver_id: str | None
    approved_at: datetime | None
    effective_from: datetime
    expires_at: datetime
    control_test_id: str | None
    actor_id: str
    occurred_at: datetime

    def __post_init__(self) -> None:
        for name in ("exclusion_id", "site_id", "requester_id", "actor_id"):
            _text(getattr(self, name), name)
        _text(self.approver_id, "approver_id", optional=True)
        _text(self.control_test_id, "control_test_id", optional=True)
        _text(self.justification, "justification", maximum=MAX_JUSTIFICATION)
        if isinstance(self.revision, bool) or not isinstance(self.revision, int) or self.revision < 1:
            raise ExclusionInputError("revision must be a positive integer")
        if self.event_type not in EVENT_TYPES:
            raise ExclusionInputError("event_type is not recognized")
        if self.kind not in EXCLUSION_KINDS:
            raise ExclusionInputError("kind is not recognized")
        if not isinstance(self.subject, ExclusionSubject):
            raise ExclusionInputError("subject must be an ExclusionSubject")
        if not isinstance(self.evidence_references, tuple) or len(self.evidence_references) > MAX_EVIDENCE_REFERENCES:
            raise ExclusionInputError("evidence_references must be a bounded tuple")
        for reference in self.evidence_references:
            _text(reference, "evidence_reference")
        for name in ("effective_from", "expires_at", "occurred_at"):
            _aware(getattr(self, name), name)
        _aware(self.approved_at, "approved_at", optional=True)


@dataclass(frozen=True)
class Exclusion:
    """The current record and its complete history, oldest first."""

    current: ExclusionRevision
    history: tuple[ExclusionRevision, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.current, ExclusionRevision):
            raise ExclusionInputError("current must be an ExclusionRevision")
        if not isinstance(self.history, tuple) or not 0 < len(self.history) <= MAX_HISTORY:
            raise ExclusionInputError("history must be a non-empty bounded tuple")
        for item in self.history:
            if not isinstance(item, ExclusionRevision) or item.exclusion_id != self.current.exclusion_id:
                raise ExclusionInputError("history must describe exactly one exclusion")


@dataclass(frozen=True)
class ControlTest:
    """A recorded test of one control against one exact subject."""

    test_id: str
    site_id: str
    control_id: str
    subject: ExclusionSubject
    outcome: str
    tested_at: datetime
    tested_by: str
    evidence_reference: str
    recorded_at: datetime

    def __post_init__(self) -> None:
        for name in ("test_id", "site_id", "control_id", "tested_by", "evidence_reference"):
            _text(getattr(self, name), name)
        if not isinstance(self.subject, ExclusionSubject):
            raise ExclusionInputError("subject must be an ExclusionSubject")
        if self.outcome not in CONTROL_TEST_OUTCOMES:
            raise ExclusionInputError("outcome is not recognized")
        _aware(self.tested_at, "tested_at")
        _aware(self.recorded_at, "recorded_at")
        if self.recorded_at < self.tested_at:
            raise ExclusionInputError("a control test cannot be recorded before it was performed")


@dataclass(frozen=True)
class AuthorityGrant:
    """A site role, or the global administrator role, over a half-open interval."""

    operator_id: str
    site_id: str | None
    role: str
    granted_at: datetime
    revoked_at: datetime | None

    def __post_init__(self) -> None:
        _text(self.operator_id, "operator_id")
        if self.role == ADMINISTRATOR_ROLE:
            if self.site_id is not None:
                raise ExclusionInputError("the administrator role is global")
        elif self.role in SITE_ROLES:
            _text(self.site_id, "site_id")
        else:
            raise ExclusionInputError("role is not recognized")
        _aware(self.granted_at, "granted_at")
        _aware(self.revoked_at, "revoked_at", optional=True)

    def holds(self, operator_id: str, site_id: str, permission: str, at: datetime) -> bool:
        if self.operator_id != operator_id or not self.granted_at <= at:
            return False
        if self.revoked_at is not None and at >= self.revoked_at:
            return False
        if self.role == ADMINISTRATOR_ROLE:
            return permission in global_permissions(True)
        return self.site_id == site_id and permission in site_permissions(self.role)


@dataclass(frozen=True)
class ExclusionTarget:
    """One gross item: an open finding on an exact installation and advisory revision."""

    target_id: str
    site_id: str
    component_id: str
    installation_fingerprint: str
    source_id: str
    advisory_id: str
    advisory_revision: str

    def __post_init__(self) -> None:
        for name in ("target_id", "site_id", "component_id", "source_id", "advisory_id"):
            _text(getattr(self, name), name)
        _digest(self.installation_fingerprint, "installation_fingerprint")
        _digest(self.advisory_revision, "advisory_revision")


class _Authority:
    def __init__(self, grants: Sequence[AuthorityGrant], site_id: str) -> None:
        self._by_operator: dict[str, list[AuthorityGrant]] = {}
        for grant in grants:
            self._by_operator.setdefault(grant.operator_id, []).append(grant)
        self._site_id = site_id

    def holds(self, operator_id: str, permission: str, at: datetime) -> bool:
        return any(grant.holds(operator_id, self._site_id, permission, at)
                   for grant in self._by_operator.get(operator_id, ()))


class _ControlTests:
    """This site's control tests. Another site's tests do not exist here, so
    citing one reads as missing and never reveals that the identifier is used."""

    def __init__(self, tests: dict[str, ControlTest], site_id: str) -> None:
        self.by_id = {test_id: test for test_id, test in tests.items() if test.site_id == site_id}
        self._series: dict[tuple[str, ExclusionSubject], list[ControlTest]] = {}
        for test in self.by_id.values():
            self._series.setdefault((test.control_id, test.subject), []).append(test)

    def series(self, test: ControlTest) -> list[ControlTest]:
        """Every test of the same control on the same subject at this site."""

        return self._series[(test.control_id, test.subject)]


_RENEWABLE = frozenset({"expires_at", "evidence_references", "control_test_id"})
_EVENT_FIELDS = frozenset({"revision", "event_type", "actor_id", "occurred_at"})
_APPROVAL_FIELDS = frozenset({"approver_id", "approved_at"})
_ALL_FIELDS = tuple(item.name for item in fields(ExclusionRevision))


def _unchanged(previous: ExclusionRevision, current: ExclusionRevision, may_change: frozenset[str]) -> bool:
    return all(getattr(previous, name) == getattr(current, name) for name in _ALL_FIELDS if name not in may_change)


def _history_valid(history: tuple[ExclusionRevision, ...]) -> bool:
    """Whether the history is one well-formed, gap-free sequence of allowed transitions."""

    first = history[0]
    if (
        first.event_type != "requested"
        or first.actor_id != first.requester_id
        or first.approver_id is not None
        or first.approved_at is not None
    ):
        return False
    for position, item in enumerate(history):
        if item.revision != position + 1:
            return False
        if item.event_type in {"approved", "renewed"} and (
            item.approver_id != item.actor_id or item.approved_at != item.occurred_at
        ):
            return False
    for previous, item in zip(history, history[1:]):
        if previous.event_type == "revoked" or item.occurred_at < previous.occurred_at:
            return False
        if item.event_type == "approved":
            allowed = previous.event_type == "requested" and _unchanged(
                previous, item, _EVENT_FIELDS | _APPROVAL_FIELDS)
        elif item.event_type == "renewed":
            allowed = previous.event_type in {"approved", "renewed"} and _unchanged(
                previous, item, _EVENT_FIELDS | _APPROVAL_FIELDS | _RENEWABLE)
        elif item.event_type == "revoked":
            allowed = _unchanged(previous, item, _EVENT_FIELDS)
        else:
            allowed = False
        if not allowed:
            return False
    return True


def _interval_valid(history: tuple[ExclusionRevision, ...]) -> bool:
    for item in history:
        if item.expires_at <= item.effective_from:
            return False
        if item.event_type in {"approved", "renewed"}:
            start = max(item.effective_from, item.approved_at)
            if item.expires_at - start > MAX_DURATION[item.kind]:
                return False
    return True


def _evidence_valid(record: ExclusionRevision) -> bool:
    if not record.evidence_references:
        return False
    return record.kind == "tested-control" or record.control_test_id is None


def _authorized(visible: Sequence[ExclusionRevision], authority: _Authority) -> bool:
    for item in visible:
        manage = REQUIRED_PERMISSION[item.kind]
        if item.event_type == "requested":
            allowed = authority.holds(item.actor_id, REQUEST_PERMISSION, item.occurred_at)
        elif item.event_type in {"approved", "renewed"}:
            allowed = item.actor_id != item.requester_id and authority.holds(item.actor_id, manage, item.occurred_at)
        else:
            allowed = authority.holds(item.actor_id, manage, item.occurred_at) or (
                item.actor_id == item.requester_id
                and authority.holds(item.actor_id, REQUEST_PERMISSION, item.occurred_at)
            )
        if not allowed:
            return False
    return True


def _control_status(
    snapshot: ExclusionRevision,
    tests: _ControlTests,
    authority: _Authority,
    as_of: datetime,
) -> str | None:
    test = tests.by_id.get(snapshot.control_test_id) if snapshot.control_test_id is not None else None
    if test is None or test.recorded_at > as_of:
        return "control-test-missing"
    if test.subject != snapshot.subject:
        return "control-test-mismatch"
    if not authority.holds(test.tested_by, CONTROL_TEST_PERMISSION, test.tested_at):
        return "control-test-unauthorized"
    if test.outcome != "effective":
        return "control-test-not-effective"
    # Proof of review: the test was on record strictly before the latest
    # approval or renewal that cites it. A claimed test time is not proof.
    if not test.recorded_at < snapshot.approved_at:
        return "control-test-not-reviewed"
    # A non-effective result at the same time or later, once on record, is
    # unresolved: it never counts as mitigation, whatever the input order.
    if any(other.outcome != "effective" and other.tested_at >= test.tested_at and other.recorded_at <= as_of
           for other in tests.series(test)):
        return "control-contradicted"
    if as_of - test.tested_at >= CONTROL_TEST_MAX_AGE:
        return "control-test-stale"
    return None


def _assess(
    record: Exclusion,
    visible: tuple[ExclusionRevision, ...],
    target: ExclusionTarget,
    *,
    site_id: str,
    as_of: datetime,
    tests: _ControlTests,
    authority: _Authority,
) -> tuple[str, ExclusionRevision]:
    """The record's status for one target at ``as_of``, from a non-empty visible prefix."""

    # Only the prefix visible at ``as_of`` is judged. The stored current record
    # is compared only once its latest event is visible, so nothing recorded
    # later can add, remove or corrupt what an earlier view relied on.
    snapshot = visible[-1]
    complete = len(visible) == len(record.history)
    if any(item.site_id != site_id for item in _known(record, visible)):
        return "wrong-site", snapshot
    if complete and record.current != snapshot:
        return "integrity-mismatch", snapshot
    if not _history_valid(visible):
        return "invalid-history", snapshot
    if snapshot.subject.names_advisory == (snapshot.kind == "out-of-scope"):
        return "invalid-subject", snapshot
    if not _interval_valid(visible):
        return "invalid-interval", snapshot
    if not all(_evidence_valid(item) for item in visible):
        return "invalid-evidence", snapshot
    if not _authorized(visible, authority):
        return "unauthorized", snapshot
    if snapshot.event_type == "requested":
        return "pending-approval", snapshot
    if snapshot.event_type == "revoked":
        return "revoked", snapshot
    # The approval is visible, so it is at or before ``as_of``; a backdated
    # start cannot reach behind it. The reported start is max(start, approval).
    if as_of < snapshot.effective_from:
        return "not-yet-effective", snapshot
    if as_of >= snapshot.expires_at:
        return "expired", snapshot
    if snapshot.subject.installation_fingerprint != target.installation_fingerprint:
        return "stale-installation", snapshot
    if snapshot.subject.names_advisory and snapshot.subject.advisory_revision != target.advisory_revision:
        return "stale-advisory-revision", snapshot
    if snapshot.kind == "tested-control":
        control = _control_status(snapshot, tests, authority, as_of)
        if control is not None:
            return control, snapshot
    return "effective", snapshot


def _subject_matches(subject: ExclusionSubject, target: ExclusionTarget) -> bool:
    if subject.component_id != target.component_id:
        return False
    return not subject.names_advisory or (subject.source_id, subject.advisory_id) == (
        target.source_id, target.advisory_id)


def _visible(record: Exclusion, as_of: datetime) -> tuple[ExclusionRevision, ...]:
    """Events at or before ``as_of``.

    For a well-formed history this is a prefix. A backdated event behind a
    later one leaves a revision gap, which fails closed as invalid history
    rather than being hidden.
    """

    return tuple(item for item in record.history if item.occurred_at <= as_of)


def _known(record: Exclusion, visible: Sequence[ExclusionRevision]) -> tuple[ExclusionRevision, ...]:
    """Visible revisions, plus the stored current record once the whole history is visible."""

    if len(visible) == len(record.history):
        return (*visible, record.current)
    return tuple(visible)


def _candidate(record: Exclusion, visible: Sequence[ExclusionRevision], target: ExclusionTarget) -> bool:
    """Any known revision naming the target makes it a candidate, so a rewritten subject is still audited."""

    return any(_subject_matches(item.subject, target) for item in _known(record, visible))


def _effective_start(snapshot: ExclusionRevision, record: Exclusion) -> datetime:
    first_approval = next(item.approved_at for item in record.history if item.event_type == "approved")
    return max(snapshot.effective_from, first_approval)


def _applied_view(snapshot: ExclusionRevision, record: Exclusion) -> dict[str, Any]:
    return {
        "exclusion_id": snapshot.exclusion_id,
        "kind": snapshot.kind,
        "revision": snapshot.revision,
        "requester_id": snapshot.requester_id,
        "approver_id": snapshot.approver_id,
        "approved_at": snapshot.approved_at.isoformat(),
        "effective_from": _effective_start(snapshot, record).isoformat(),
        "expires_at": snapshot.expires_at.isoformat(),
        "justification": snapshot.justification,
        "evidence_references": list(snapshot.evidence_references),
        "control_test_id": snapshot.control_test_id,
    }


def _unique(items: Sequence[Any], key: Any, label: str) -> dict[str, Any]:
    indexed: dict[str, Any] = {}
    for item in items:
        value = key(item)
        if value in indexed:
            raise ExclusionInputError(f"duplicate {label}")
        indexed[value] = item
    return indexed


def _bounded(items: Sequence[Any], limit: int, label: str) -> None:
    if len(items) > limit:
        raise ExclusionInputError(f"too many {label}")


def evaluate_site_exclusions(
    site_id: str,
    targets: Sequence[ExclusionTarget],
    exclusions: Sequence[Exclusion],
    control_tests: Sequence[ControlTest],
    grants: Sequence[AuthorityGrant],
    *,
    as_of: datetime,
) -> dict[str, Any]:
    """Resolve every target of one site at ``as_of``, independent of input order."""

    _text(site_id, "site_id")
    _aware(as_of, "as_of")
    _bounded(targets, MAX_TARGETS, "targets")
    _bounded(exclusions, MAX_EXCLUSIONS, "exclusions")
    _bounded(control_tests, MAX_CONTROL_TESTS, "control tests")
    _bounded(grants, MAX_GRANTS, "grants")
    for label, items, kind in (
        ("target", targets, ExclusionTarget),
        ("exclusion", exclusions, Exclusion),
        ("control test", control_tests, ControlTest),
        ("grant", grants, AuthorityGrant),
    ):
        if any(not isinstance(item, kind) for item in items):
            raise ExclusionInputError(f"every {label} must be a {kind.__name__}")
    if any(item.site_id != site_id for item in targets):
        raise ExclusionInputError("target belongs to another site")
    by_target = _unique(targets, lambda item: item.target_id, "target")
    by_exclusion = _unique(exclusions, lambda item: item.current.exclusion_id, "exclusion")
    tests = _ControlTests(_unique(control_tests, lambda item: item.test_id, "control test"), site_id)
    authority = _Authority(tuple(grants), site_id)

    # A record that originated at another site belongs to that site. Its
    # identifier, kind and status are withheld from this site's results; only
    # a count of those visible at ``as_of`` is reported.
    visible_by_id: dict[str, tuple[ExclusionRevision, ...]] = {}
    foreign_withheld = 0
    by_component: dict[str, list[Exclusion]] = {}
    for exclusion_id, record in by_exclusion.items():
        visible = _visible(record, as_of)
        if record.history[0].site_id != site_id:
            foreign_withheld += int(bool(visible))
            continue
        visible_by_id[exclusion_id] = visible
        for component_id in sorted({item.subject.component_id for item in _known(record, visible)}):
            by_component.setdefault(component_id, []).append(record)

    totals = {"gross": 0, "out_of_scope": 0, "in_scope": 0, "risk_accepted": 0,
              "control_mitigated": 0, "adjusted": 0, "conflicted": 0}
    total_key = {"out-of-scope": "out_of_scope", "risk-accepted": "risk_accepted",
                 "control-mitigated": "control_mitigated"}
    rejected_by_status: dict[str, int] = {}
    matched: set[str] = set()
    results = []
    for target_id in sorted(by_target):
        target = by_target[target_id]
        effective: list[tuple[ExclusionRevision, Exclusion]] = []
        rejected = []
        for record in by_component.get(target.component_id, ()):
            visible = visible_by_id[record.current.exclusion_id]
            if not _candidate(record, visible, target):
                continue
            # A candidate has a visible revision naming the target, so it exists at ``as_of``.
            status, snapshot = _assess(record, visible, target, site_id=site_id, as_of=as_of, tests=tests,
                                       authority=authority)
            matched.add(record.current.exclusion_id)
            if status == "effective":
                effective.append((snapshot, record))
            else:
                rejected.append({"exclusion_id": snapshot.exclusion_id, "kind": snapshot.kind,
                                 "revision": snapshot.revision, "status": status})
                rejected_by_status[status] = rejected_by_status.get(status, 0) + 1

        conflicts = set()
        if any(item["status"] == "control-contradicted" for item in rejected):
            conflicts.add("control-contradicted")
        kinds = {snapshot.kind for snapshot, _ in effective}
        # A scope decision and an exception on the same target disagree about
        # whether it is in scope at all; a person must resolve that.
        if "out-of-scope" in kinds and len(kinds) > 1:
            conflicts.add("scope-and-exception")
            chosen = None
            outcome = "conflict"
        else:
            chosen = "out-of-scope" if "out-of-scope" in kinds else next(
                (kind for kind in _EXCEPTION_PRECEDENCE if kind in kinds), None)
            outcome = _OUTCOME_BY_KIND[chosen] if chosen is not None else "counted"
        primary = None
        if chosen is not None:
            same_kind = sorted(
                (item for item in effective if item[0].kind == chosen),
                key=lambda item: (_effective_start(*item), item[0].exclusion_id),
            )
            primary = same_kind[0][0].exclusion_id
            if len(same_kind) > 1:
                conflicts.add("overlapping-authority")

        totals["gross"] += 1
        if outcome in total_key:
            totals[total_key[outcome]] += 1
        else:
            totals["adjusted"] += 1
            totals["conflicted"] += int(outcome == "conflict")
        results.append({
            "target_id": target_id,
            "outcome": outcome,
            "primary_exclusion_id": primary,
            "applied": sorted((_applied_view(*item) for item in effective), key=lambda view: view["exclusion_id"]),
            "rejected": sorted(rejected, key=lambda item: item["exclusion_id"]),
            "conflicts": sorted(conflicts),
            "counts_as_remediated": False,
        })

    totals["in_scope"] = totals["gross"] - totals["out_of_scope"]
    reconciled = (
        totals["gross"] == totals["out_of_scope"] + totals["in_scope"]
        and totals["in_scope"] == totals["risk_accepted"] + totals["control_mitigated"] + totals["adjusted"]
    )
    unmatched = sorted(
        exclusion_id
        for exclusion_id, visible in visible_by_id.items()
        if exclusion_id not in matched and visible
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "status_label": "EXPERIMENTAL",
        "site_id": site_id,
        "as_of": as_of.isoformat(),
        "lifecycle_effect": "none",
        "totals": totals,
        "reconciled": reconciled,
        "rejected_by_status": dict(sorted(rejected_by_status.items())),
        "unmatched_exclusions": unmatched,
        "foreign_site_records_withheld": foreign_withheld,
        "targets": results,
    }
