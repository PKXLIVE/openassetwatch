"""Contracts for the remediation retest queue (``oaw.remediation_retest.v1``, EXPERIMENTAL).

A retest request asks for fresh evidence about one finding after remediation
work. The queue only coordinates people (or a later reviewed worker) who
obtain that evidence by non-invasive means: a manual check, or review of a
later authorized collection. OpenAssetWatch itself runs no check, contacts no
target and starts no collection from this queue.

Submitted results are evidence for a human reviewer. A reviewed outcome is a
recorded opinion with ``finding_effect = "none"``: finding status stays owned
by deterministic evaluation, and work status stays owned by work tracking.
Every label, note and reference here is untrusted operator text.
"""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

from .finding_contracts import FINDING_ID_PATTERN
from .finding_work_contracts import NOTE_PATTERN, REFERENCE_LABEL_PATTERN


CONTRACT_VERSION = "oaw.remediation_retest.v1"
REQUEST_ID_PATTERN = r"^rrt_[0-9a-f]{32}$"
OPERATOR_ID_PATTERN = r"^opr_[0-9a-f]{32}$"
IDEMPOTENCY_KEY_PATTERN = r"^[A-Za-z0-9._-]{8,64}$"
# Lease tokens are worker-chosen secrets; only their SHA-256 is stored.
CLAIM_ID_PATTERN = r"^[0-9a-f]{32,64}$"
ERROR_CODE_PATTERN = r"^[a-z][a-z0-9-]{0,39}$"
SUMMARY_PATTERN = r"^[^\x00-\x08\x0b-\x1f\x7f]{1,500}$"

DEFAULT_MAX_ATTEMPTS = 3
MAX_ATTEMPTS_LIMIT = 10
MIN_LEASE_SECONDS = 30
MAX_LEASE_SECONDS = 900
# A lease can be extended, but one attempt never outlives this, measured from its claim.
MAX_ATTEMPT_SECONDS = 3600
RETRY_BASE_SECONDS = 60
RETRY_CAP_SECONDS = 3600
MAX_EVIDENCE_REFERENCES = 10
MAX_PAGE = 200
MAX_OFFSET = 10_000

RetestMethod = Literal["manual-check", "collection-review"]
RetestState = Literal["queued", "claimed", "submitted", "reviewed", "exhausted", "cancelled", "superseded"]
Observation = Literal["condition-absent", "condition-present", "inconclusive"]
ReviewOutcome = Literal["confirmed-remediated", "not-remediated", "unknown"]
FindingStatus = Literal["active", "acknowledged", "resolved", "suppressed"]
EventType = Literal["requested", "assigned", "claimed", "lease-extended", "lease-expired", "failed",
                    "exhausted", "submitted", "reviewed", "cancelled", "superseded"]

RETEST_METHODS: tuple[str, ...] = ("manual-check", "collection-review")
RETEST_STATES: tuple[str, ...] = ("queued", "claimed", "submitted", "reviewed", "exhausted", "cancelled", "superseded")
ACTIVE_STATES: tuple[str, ...] = ("queued", "claimed", "submitted")
TERMINAL_STATES: tuple[str, ...] = ("reviewed", "exhausted", "cancelled", "superseded")
OBSERVATIONS: tuple[str, ...] = ("condition-absent", "condition-present", "inconclusive")
REVIEW_OUTCOMES: tuple[str, ...] = ("confirmed-remediated", "not-remediated", "unknown")
# A retest is meaningful only while the finding is open.
RETESTABLE_FINDING_STATUSES = frozenset({"active", "acknowledged"})

STATE_TRANSITIONS: dict[str, frozenset[str]] = {
    "queued": frozenset({"claimed", "cancelled", "superseded"}),
    "claimed": frozenset({"queued", "submitted", "exhausted", "cancelled", "superseded"}),
    # A submitted result with no available reviewer may be cancelled; its evidence is kept.
    "submitted": frozenset({"reviewed", "cancelled"}),
    "reviewed": frozenset(),
    "exhausted": frozenset(),
    "cancelled": frozenset(),
    "superseded": frozenset(),
}

_SUPPORTED = {
    "condition-absent": frozenset({"confirmed-remediated", "unknown"}),
    "condition-present": frozenset({"not-remediated", "unknown"}),
    "inconclusive": frozenset({"unknown"}),
}


def outcome_supported(observation: str, outcome: str, *, finding_seen_after_evidence: bool = False) -> bool:
    """Whether a reviewer may record ``outcome`` for ``observation``.

    A finding the deterministic engine observed again after the evidence was
    collected cannot be confirmed remediated from that evidence.
    """

    if outcome not in _SUPPORTED.get(observation, frozenset()):
        return False
    return not (finding_seen_after_evidence and outcome == "confirmed-remediated")


def retry_delay(attempt: int) -> timedelta:
    """Exponential backoff after a failed or expired attempt, bounded both ways."""

    exponent = max(0, min(int(attempt) - 1, 16))
    return timedelta(seconds=min(RETRY_BASE_SECONDS * (2 ** exponent), RETRY_CAP_SECONDS))


def request_fingerprint(body: dict) -> str:
    """Canonical digest of a create body; one idempotency key binds one body."""

    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def claim_digest(claim_id: str) -> str:
    return hashlib.sha256(claim_id.encode("ascii")).hexdigest()


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RetestCreate(Strict):
    finding_id: str = Field(..., pattern=FINDING_ID_PATTERN)
    idempotency_key: str = Field(..., pattern=IDEMPOTENCY_KEY_PATTERN)
    method: RetestMethod
    expected_finding_status: FindingStatus
    expected_finding_updated_at: AwareDatetime
    max_attempts: int = Field(default=DEFAULT_MAX_ATTEMPTS, strict=True, ge=1, le=MAX_ATTEMPTS_LIMIT)
    note: str | None = Field(default=None, pattern=NOTE_PATTERN)


class RetestAssign(Strict):
    expected_revision: int = Field(..., strict=True, ge=1, le=2_000_000_000)
    assignee_operator_id: str | None = Field(default=None, pattern=OPERATOR_ID_PATTERN)


class RetestCancel(Strict):
    expected_revision: int = Field(..., strict=True, ge=1, le=2_000_000_000)
    note: str = Field(..., pattern=NOTE_PATTERN)


class RetestClaim(Strict):
    claim_id: str = Field(..., pattern=CLAIM_ID_PATTERN)
    lease_seconds: int = Field(default=300, strict=True, ge=MIN_LEASE_SECONDS, le=MAX_LEASE_SECONDS)


class RetestHeartbeat(RetestClaim):
    pass


class RetestEvidence(Strict):
    method: RetestMethod
    observed_at: AwareDatetime
    summary: str = Field(..., pattern=SUMMARY_PATTERN)
    references: list[Annotated[str, StringConstraints(pattern=REFERENCE_LABEL_PATTERN)]] = Field(
        default_factory=list, max_length=MAX_EVIDENCE_REFERENCES)


class RetestResult(Strict):
    claim_id: str = Field(..., pattern=CLAIM_ID_PATTERN)
    observation: Observation
    evidence: RetestEvidence


class RetestFailure(Strict):
    claim_id: str = Field(..., pattern=CLAIM_ID_PATTERN)
    error_code: str = Field(..., pattern=ERROR_CODE_PATTERN)
    retryable: bool = Field(..., strict=True)


class RetestReview(Strict):
    expected_revision: int = Field(..., strict=True, ge=1, le=2_000_000_000)
    outcome: ReviewOutcome
    note: str = Field(..., pattern=NOTE_PATTERN)


class RetestReconcile(Strict):
    pass


class RetestQuery(Strict):
    state: RetestState | None = None
    limit: int = Field(default=50, strict=True, ge=1, le=MAX_PAGE)
    offset: int = Field(default=0, strict=True, ge=0, le=MAX_OFFSET)


class RetestView(Strict):
    pass
