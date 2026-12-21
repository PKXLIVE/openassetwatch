"""Contracts for reviewed false-positive suppression of one finding.

A suppression review records a human decision that one finding on one site is a false positive. It is a separate
disposition: it never changes the finding, its evidence, the deterministic decision, technical verification, risk
scores or remediation work, and it never matches any other record. Whether a record applies is derived at read
time (``derive_status``) from the stored state, the database clock and the finding's current subject and evidence.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from datetime import datetime, timedelta
from typing import Annotated, Any, Mapping

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictInt, field_validator

from .operator_access import OperatorAccessError

READ_PERMISSION = "findings.read"
WRITE_PERMISSION = "findings.suppress"
DECISION_PERMISSION = "decisions.read"
VERIFICATION_PERMISSION = "verification.read"

DISPOSITION = "false_positive"
STORED_STATES = ("proposed", "approved", "rejected", "revoked", "superseded")
CLOSED_STATES = ("rejected", "revoked", "superseded")
STATUSES = ("proposed", "effective", "expired", "invalidated", "rejected", "revoked", "superseded")
INVALIDATION_REASONS = ("finding_missing", "subject_changed", "citation_missing", "citation_changed")
ACTIONS = ("amend", "approve", "reject", "revoke", "review")

MAX_LIFETIME = timedelta(days=365)
MAX_REVISION = 200
# Non-closing changes stop one revision short, so reject, revoke and supersede always fit.
MAX_OPEN_REVISION = MAX_REVISION - 1
MAX_CITATIONS = 8
MAX_PREVIEW_EVIDENCE = 50
MAX_FINDING_RECORDS = 20
MAX_PAGE = 100
MAX_OFFSET = 10000

FINDING_ID = r"^fnd_[0-9a-f]{32}$"
REVIEW_ID = r"^srv_[0-9a-f]{32}$"
OPERATOR_ID = r"^opr_[0-9a-f]{32}$"
DIGEST = r"^sha256:[0-9a-f]{64}$"
# At least one character that is not a dot, so "." and ".." can never become path segments.
SITE_ID = r"^[A-Za-z0-9._-]*[A-Za-z0-9_-][A-Za-z0-9._-]*$"
MAX_SITE_ID = 128
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9_-]{16,128}$")

# Every route of this feature, matched on the decoded request path before routing.
ROUTE_PATH = re.compile(r"/api/v1/sites/[^/]+/suppression-reviews(?:/.*)?", re.DOTALL)
# The two writes that carry a disposition body. The largest valid one (2000-character rationale, 8 citations of
# 512 characters, every character four UTF-8 bytes, compact JSON) is just under 25 KiB; every other action fits the
# unchanged 16 KiB site default. The bridge uses the same value (frontend maxWriteBodyBytes).
DISPOSITION_WRITE_PATH = re.compile(r"/api/v1/sites/[^/]+/suppression-reviews(?:/srv_[0-9a-f]{32}/amend)?")
MAX_DISPOSITION_BODY_BYTES = 25 << 10

# Severity is bound so a finding that escalates needs a fresh review.
SUBJECT_FIELDS = ("site_id", "finding_id", "dedupe_key", "rule_id", "rule_version", "subject_type", "asset_id",
                  "sensor_id", "reopen_count", "severity")

EFFECTS = ("Records a reviewed false-positive disposition for this one finding only.",
           "Does not change the finding's state, evidence, risk decision, technical verification or remediation "
           "work, and does not close the finding.",
           "Applies only while approved, unexpired and bound to the same finding subject (including severity) and "
           "the same content of each cited evidence record.")


class SuppressionReviewError(OperatorAccessError):
    """A refusal returned as ``{detail, code}``; 404s carry no code so unknown and foreign look alike."""


def not_found(what: str) -> SuppressionReviewError:
    return SuppressionReviewError(404, None, f"{what} not found")


def conflict(code: str, detail: str) -> SuppressionReviewError:
    return SuppressionReviewError(409, code, detail)


# ----------------------------------------------------------------------- text


def _clean(value: str, *, minimum: int, maximum: int, multiline: bool) -> str:
    """Trimmed operator text with no control or format characters (line breaks and tabs only if multiline)."""

    if not isinstance(value, str):
        raise ValueError("text expected")
    stripped = value.strip()
    allowed = {"\n", "\t"} if multiline else set()
    for char in stripped:
        if char not in allowed and unicodedata.category(char) in ("Cc", "Cf", "Cs", "Co", "Cn"):
            raise ValueError("control or format characters are not allowed")
    if not minimum <= len(stripped) <= maximum:
        raise ValueError(f"must be {minimum} to {maximum} characters")
    return stripped


def _label(value: str) -> str:
    return _clean(value, minimum=1, maximum=128, multiline=False)


Note = Annotated[str, Field(max_length=2000)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_max_length=4000)


class CitationRef(_Strict):
    evidence_ref: str = Field(max_length=256)
    evidence_type: str = Field(max_length=128)
    source: str = Field(max_length=128)

    @field_validator("evidence_ref")
    @classmethod
    def _ref(cls, value: str) -> str:
        return _clean(value, minimum=1, maximum=256, multiline=False)

    @field_validator("evidence_type", "source")
    @classmethod
    def _labels(cls, value: str) -> str:
        return _label(value)

    def key(self) -> tuple[str, str, str]:
        return (self.evidence_ref, self.evidence_type, self.source)


class _Disposition(_Strict):
    expected_subject_digest: str = Field(pattern=DIGEST)
    expected_revision: StrictInt = Field(ge=0, le=2_000_000_000)
    rationale: Note
    owner_id: str = Field(pattern=OPERATOR_ID)
    review_by: AwareDatetime
    expires_at: AwareDatetime
    citations: list[CitationRef] = Field(min_length=1, max_length=MAX_CITATIONS)

    @field_validator("rationale")
    @classmethod
    def _rationale(cls, value: str) -> str:
        return _clean(value, minimum=20, maximum=2000, multiline=True)

    @field_validator("citations")
    @classmethod
    def _distinct(cls, value: list[CitationRef]) -> list[CitationRef]:
        if len({citation.key() for citation in value}) != len(value):
            raise ValueError("each citation may appear once")
        return value


class ProposeRequest(_Disposition):
    finding_id: str = Field(pattern=FINDING_ID)


class AmendRequest(_Disposition):
    pass


class ApproveRequest(_Strict):
    expected_revision: StrictInt = Field(ge=1, le=MAX_REVISION)


class CloseRequest(_Strict):
    expected_revision: StrictInt = Field(ge=1, le=MAX_REVISION)
    reason: str = Field(max_length=2000)

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        return _clean(value, minimum=1, maximum=500, multiline=True)


class ReviewRequest(_Strict):
    expected_revision: StrictInt = Field(ge=1, le=MAX_REVISION)
    review_by: AwareDatetime
    note: str = Field(max_length=2000)

    @field_validator("note")
    @classmethod
    def _note(cls, value: str) -> str:
        return _clean(value, minimum=1, maximum=500, multiline=True)


ACTION_MODELS: dict[str, type[_Strict]] = {"amend": AmendRequest, "approve": ApproveRequest, "reject": CloseRequest,
                                            "revoke": CloseRequest, "review": ReviewRequest}


# ------------------------------------------------------------------- checks


def check_window(now: datetime, review_by: datetime, expires_at: datetime) -> None:
    """A review date after now and no later than expiry; expiry within the maximum lifetime."""

    if not now < review_by <= expires_at or expires_at > now + MAX_LIFETIME:
        raise SuppressionReviewError(400, "invalid_window",
                                     "the review date must be after now and no later than the expiry, "
                                     "which is at most 365 days away")


def check_idempotency_key(key: object) -> str:
    if not isinstance(key, str) or not _IDEMPOTENCY_KEY.fullmatch(key):
        raise SuppressionReviewError(400, "idempotency_key_required",
                                     "send an Idempotency-Key header of 16 to 128 letters, digits, - or _")
    return key


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False,
                      default=lambda item: item.isoformat() if isinstance(item, datetime) else str(item))


def idempotency_digest(site_id: str, actor_id: str, key: str) -> str:
    return hashlib.sha256(_canonical(["oaw.suppression-review.key.v1", site_id, actor_id, key]).encode()).hexdigest()


def payload_digest(action: str, fields: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical(["oaw.suppression-review.request.v1", action, dict(fields)]).encode()).hexdigest()


def site_id_valid(value: object) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= MAX_SITE_ID and re.fullmatch(SITE_ID, value) is not None


def content_digest(summary: str) -> str:
    """The cited content of one evidence record. Observation time and confidence refresh on every evaluation and
    are deliberately excluded; a changed summary means a changed observation."""

    return hashlib.sha256(summary.encode("utf-8")).hexdigest()


def subject_digest(finding: Mapping[str, Any]) -> str:
    """Binds a review to the finding's identity, rule and reopen count; volatile fields are excluded."""

    subject = {field: finding.get(field) for field in SUBJECT_FIELDS}
    return "sha256:" + hashlib.sha256(_canonical(["oaw.suppression-review.subject.v1", subject]).encode()).hexdigest()


def subject_snapshot(finding: Mapping[str, Any]) -> dict[str, Any]:
    return {field: finding.get(field) for field in SUBJECT_FIELDS}


def derive_status(stored_state: str, *, expires_at: datetime, review_by: datetime, now: datetime,
                  record_digest: str, current_digest: str | None, citations_present: bool,
                  citations_current: bool) -> dict[str, Any]:
    """The visible status of one record, recomputed from surviving facts on every read."""

    if stored_state not in STORED_STATES:
        raise ValueError("unknown stored state")
    if stored_state in CLOSED_STATES:
        return {"status": stored_state, "reason": None, "review_overdue": False}
    reason = None
    if current_digest is None:
        reason = "finding_missing"
    elif current_digest != record_digest:
        reason = "subject_changed"
    elif not citations_present:
        reason = "citation_missing"
    elif not citations_current:
        reason = "citation_changed"
    if reason is not None:
        return {"status": "invalidated", "reason": reason, "review_overdue": False}
    if now >= expires_at:
        return {"status": "expired", "reason": None, "review_overdue": False}
    if stored_state == "proposed":
        return {"status": "proposed", "reason": None, "review_overdue": False}
    return {"status": "effective", "reason": None, "review_overdue": now >= review_by}
