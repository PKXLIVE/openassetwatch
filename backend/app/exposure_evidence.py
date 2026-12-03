"""Explainable service exposure from operator-reviewed evidence (CTEM-GAP-03).

An exposure evidence record states that a reviewer examined configuration (for
example firewall, listener, load balancer, or segmentation settings) and
concluded whether one service on one asset is reachable from one network
boundary. Records are immutable and dated. A later review supersedes an
earlier record explicitly, and a mistaken record is withdrawn; neither erases
it, so a result for a past cutoff can be derived again exactly.

Rules that keep the result honest:

- Only operator-reviewed configuration evidence is accepted. A listening
  port, hostname, address, or verified ownership record is never read here,
  so none of them can establish reachability on its own.
- A record counts at a cutoff only when it was recorded before the cutoff,
  has not expired (it is expired at and after ``valid_until``), and was not
  superseded or withdrawn before the cutoff.
- ``not-reachable`` needs fresh ``not-reachable`` evidence for every boundary.
  Missing, expired, contradictory, or inconsistent evidence gives ``unknown``
  with the reason. The derivation never returns ``not-applicable``: that state
  belongs to findings whose applicability does not depend on reachability.
- The result is explanation only. Decisions do not read it in
  ``oaw.decision.rules.v1``.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

DERIVATION_VERSION = "oaw.exposure.derivation.v1"
EXPOSURE_PRINCIPAL = "api-admin-token"

# Most exposed first. `external` is an untrusted or partner boundary that is
# not the public Internet.
BOUNDARIES: tuple[str, ...] = ("internet", "external", "internal")
ASSERTIONS: tuple[str, ...] = ("reachable", "segmented", "not-reachable")
EVIDENCE_KINDS: tuple[str, ...] = ("configuration-review",)
PROTOCOLS: tuple[str, ...] = ("tcp", "udp", "sctp")
# Configuration changes; a review is fresh for at most this long after the
# configuration was observed.
MAX_VALIDITY = timedelta(days=180)
MAX_RECORDS_PER_SERVICE = 500

BOUNDARY_STATUSES: tuple[str, ...] = (
    "reachable", "segmented", "not-reachable", "conflicting", "expired", "no-evidence", "unknown",
)
EVIDENCE_STATES: tuple[str, ...] = ("active", "expired", "superseded", "withdrawn")
REACHABLE_STATE = {
    "internet": "internet-reachable",
    "external": "externally-reachable",
    "internal": "internally-reachable",
}
REASON_CODES: tuple[str, ...] = (
    "EXPOSURE_INTERNET_REACHABLE",
    "EXPOSURE_EXTERNALLY_REACHABLE",
    "EXPOSURE_INTERNALLY_REACHABLE",
    "EXPOSURE_SEGMENTED",
    "EXPOSURE_NOT_REACHABLE",
    "EXPOSURE_EVIDENCE_CONFLICT",
    "EXPOSURE_EVIDENCE_EXPIRED",
    "EXPOSURE_EVIDENCE_MISSING",
    "EXPOSURE_EVIDENCE_INCONSISTENT",
)
LIMITATION_CODES: tuple[str, ...] = tuple(f"{name.upper()}_BOUNDARY_NOT_ESTABLISHED" for name in BOUNDARIES)

_EXPLANATIONS = {
    "EXPOSURE_INTERNET_REACHABLE":
        "Current reviewed configuration evidence shows the service is reachable from the Internet.",
    "EXPOSURE_EXTERNALLY_REACHABLE":
        "Current reviewed configuration evidence shows the service is reachable from an untrusted or partner "
        "boundary; public Internet reachability is not shown.",
    "EXPOSURE_INTERNALLY_REACHABLE":
        "Current reviewed configuration evidence shows the service is reachable from internal segments.",
    "EXPOSURE_SEGMENTED":
        "Current reviewed evidence shows a control limits reachability; alternate paths are not ruled out.",
    "EXPOSURE_NOT_REACHABLE":
        "Current reviewed configuration evidence shows the service is not reachable from any evaluated boundary.",
    "EXPOSURE_EVIDENCE_CONFLICT":
        "Current reviewed evidence for one boundary disagrees, so reachability cannot be established.",
    "EXPOSURE_EVIDENCE_EXPIRED":
        "Reviewed evidence for at least one boundary has expired, so it no longer establishes reachability.",
    "EXPOSURE_EVIDENCE_MISSING":
        "No current reviewed evidence exists for at least one boundary, so reachability cannot be established.",
    "EXPOSURE_EVIDENCE_INCONSISTENT":
        "A stored evidence record disagrees with its audit history, so no result is derived from it.",
}


class ExposureValueError(ValueError):
    """A caller-safe validation failure."""


# Every stored field of an evidence record. The audit event that wrote a record
# carries a digest of all of them, so a change to any field that decides
# exposure is detected.
DIGEST_FIELDS: tuple[str, ...] = (
    "evidence_id", "site_id", "asset_id", "service_key", "boundary", "assertion", "evidence_kind",
    "evidence_reference", "reviewer_label", "observed_at", "valid_until", "recorded_at", "reason",
    "supersedes_evidence_id", "principal", "actor_verification",
)


def evidence_digest(record: Mapping[str, Any]) -> str:
    """SHA-256 of a record's canonical field values; times are compared as UTC instants."""

    def canonical(value: Any) -> Any:
        if isinstance(value, datetime):
            return _aware(value, "timestamp").astimezone(timezone.utc).isoformat(timespec="microseconds")
        return value

    payload = json.dumps({field: canonical(record[field]) for field in DIGEST_FIELDS},
                         sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def _aware(value: Any, name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ExposureValueError(f"{name} must include a timezone")
    return value


def normalize_service(protocol: Any, port: Any) -> str:
    """The canonical service identifier on an asset, such as ``tcp/443``."""

    text = protocol.strip().lower() if isinstance(protocol, str) else ""
    if text not in PROTOCOLS:
        raise ExposureValueError("unsupported transport protocol")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ExposureValueError("port must be an integer from 1 to 65535")
    return f"{text}/{port}"


def validate_choice(value: Any, choices: tuple[str, ...], name: str) -> str:
    if value not in choices:
        raise ExposureValueError(f"unsupported {name}")
    return str(value)


def validate_evidence_window(*, observed_at: Any, valid_until: Any, recorded_at: Any) -> None:
    observed_at = _aware(observed_at, "observed_at")
    valid_until = _aware(valid_until, "valid_until")
    recorded_at = _aware(recorded_at, "recorded_at")
    if observed_at > recorded_at:
        raise ExposureValueError("observed_at cannot be later than the time the evidence is recorded")
    if valid_until <= recorded_at:
        raise ExposureValueError("valid_until must be after the time the evidence is recorded")
    if valid_until - observed_at > MAX_VALIDITY:
        raise ExposureValueError(f"evidence cannot be valid for more than {MAX_VALIDITY.days} days after observation")


def _known(records: Iterable[Mapping[str, Any]], as_of: datetime) -> list[Mapping[str, Any]]:
    return sorted((record for record in records if record["recorded_at"] < as_of),
                  key=lambda record: (record["recorded_at"], record["evidence_id"]))


def derive_service_exposure(
    records: list[Mapping[str, Any]],
    withdrawals: list[Mapping[str, Any]],
    *,
    as_of: datetime,
    history_consistent: bool,
) -> dict[str, Any]:
    """The exposure of one service as known before ``as_of``, with its evidence.

    ``records`` are every evidence record of one service on one asset;
    ``withdrawals`` are their withdrawal events. Anything recorded at or after
    the cutoff is not known at it and is left out entirely.
    ``history_consistent`` is the service-wide integrity check of the store as
    it is now. When it failed, every cutoff is ``unknown``, including one that
    knows none of the records that failed it.
    """

    as_of = _aware(as_of, "as_of")
    if len({(record["site_id"], record["asset_id"], record["service_key"]) for record in records}) > 1:
        raise ValueError("records must belong to one service")
    known = _known(records, as_of)
    known_ids = {record["evidence_id"] for record in known}
    superseded = {record["supersedes_evidence_id"]: record for record in known
                  if record.get("supersedes_evidence_id") in known_ids}
    withdrawn = {item["evidence_id"]: item for item in withdrawals
                 if item["occurred_at"] < as_of and item["evidence_id"] in known_ids}

    evidence: list[dict[str, Any]] = []
    for record in known:
        later = superseded.get(record["evidence_id"])
        pulled = withdrawn.get(record["evidence_id"])
        if pulled is not None:
            state = "withdrawn"
        elif later is not None:
            state = "superseded"
        elif as_of >= record["valid_until"]:
            state = "expired"
        else:
            state = "active"
        evidence.append({
            **dict(record),
            "state_at_cutoff": state,
            "superseded_by": later["evidence_id"] if later is not None else None,
            "superseded_at": later["recorded_at"] if later is not None else None,
            "withdrawn_at": pulled["occurred_at"] if pulled is not None else None,
            "withdrawn_by": pulled["actor_label"] if pulled is not None else None,
            "withdrawal_reason": pulled["reason"] if pulled is not None else None,
        })

    boundaries: list[dict[str, Any]] = []
    for name in BOUNDARIES:
        own = [item for item in evidence if item["boundary"] == name]
        active = [item for item in own if item["state_at_cutoff"] == "active"]
        expired = [item for item in own if item["state_at_cutoff"] == "expired"]
        assertions = {item["assertion"] for item in active}
        if len(assertions) > 1:
            status, used = "conflicting", active
        elif assertions:
            status, used = assertions.pop(), active
        elif expired:
            status, used = "expired", expired
        else:
            status, used = "no-evidence", []
        boundaries.append({"boundary": name, "status": status,
                           "evidence_ids": [item["evidence_id"] for item in used]})

    trusted = history_consistent and all(item.get("integrity_state") == "consistent" for item in evidence)
    if not trusted:
        # Fail closed: no boundary is concluded from evidence that disagrees with
        # its history. The records stay in ``evidence`` for audit, marked
        # inconsistent, and support nothing.
        boundaries = [{"boundary": name, "status": "unknown", "evidence_ids": []} for name in BOUNDARIES]
        state, reasons, limitations = "unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"], list(LIMITATION_CODES)
    else:
        state, reasons, limitations = _combine(boundaries)
    return {
        "derivation_version": DERIVATION_VERSION,
        "as_of": as_of,
        "exposure_state": state,
        "reason_codes": reasons,
        "explanation": " ".join(_EXPLANATIONS[code] for code in reasons),
        "limitations": limitations,
        "boundaries": boundaries,
        "evidence": evidence,
    }


def _combine(boundaries: list[dict[str, Any]]):
    unresolved: list[str] = []
    for item in boundaries:  # most exposed first
        if item["status"] == "conflicting":
            earlier = {entry["status"] for entry in boundaries if entry["boundary"] in unresolved}
            return "unknown", ["EXPOSURE_EVIDENCE_CONFLICT"] + _gap_reasons(earlier), []
        if item["status"] == "reachable":
            state = REACHABLE_STATE[item["boundary"]]
            limitations = [f"{name.upper()}_BOUNDARY_NOT_ESTABLISHED" for name in unresolved]
            return state, ["EXPOSURE_" + state.upper().replace("-", "_")], limitations
        if item["status"] in {"expired", "no-evidence"}:
            unresolved.append(item["boundary"])
    statuses = {item["status"] for item in boundaries}
    if unresolved:
        return "unknown", _gap_reasons(statuses), []
    if "segmented" in statuses:
        return "segmented", ["EXPOSURE_SEGMENTED"], []
    return "not-reachable", ["EXPOSURE_NOT_REACHABLE"], []


def _gap_reasons(statuses: set[str]) -> list[str]:
    reasons = []
    if "expired" in statuses:
        reasons.append("EXPOSURE_EVIDENCE_EXPIRED")
    if "no-evidence" in statuses:
        reasons.append("EXPOSURE_EVIDENCE_MISSING")
    return reasons
