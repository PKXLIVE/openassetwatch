"""Strict API contracts for service exposure evidence (CTEM-GAP-03).

Reviewers are unverified labels under the shared administrative token, not
authenticated identities. Unknown fields are rejected. Integer fields are
strict: a JSON boolean, string, or fractional number is refused, not coerced.
The only accepted evidence kind is an operator configuration review: listener
observations, hostnames, addresses, and ownership records are not exposure
evidence.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .asset_importance_contracts import ACTOR_LABEL_PATTERN, ASSET_ID_PATH_PATTERN, IMPORTANCE_REASON_PATTERN
from .external_scope_contracts import EVIDENCE_REFERENCE_PATTERN
from .hub_contracts import SITE_ID_PATTERN

EVIDENCE_ID_PATTERN = r"^exv_[0-9a-f]{32}$"
SERVICE_KEY_PATTERN = r"^(tcp|udp|sctp)/[1-9][0-9]{0,4}$"

Protocol = Literal["tcp", "udp", "sctp"]
Boundary = Literal["internet", "external", "internal"]
Assertion = Literal["reachable", "segmented", "not-reachable"]
EvidenceKind = Literal["configuration-review"]
BoundaryStatus = Literal[
    "reachable", "segmented", "not-reachable", "conflicting", "expired", "no-evidence", "unknown",
]
EvidenceState = Literal["active", "expired", "superseded", "withdrawn"]
ServiceExposureState = Literal[
    "internet-reachable",
    "externally-reachable",
    "internally-reachable",
    "segmented",
    "not-reachable",
    "unknown",
]
ExposureReasonCode = Literal[
    "EXPOSURE_INTERNET_REACHABLE",
    "EXPOSURE_EXTERNALLY_REACHABLE",
    "EXPOSURE_INTERNALLY_REACHABLE",
    "EXPOSURE_SEGMENTED",
    "EXPOSURE_NOT_REACHABLE",
    "EXPOSURE_EVIDENCE_CONFLICT",
    "EXPOSURE_EVIDENCE_EXPIRED",
    "EXPOSURE_EVIDENCE_MISSING",
    "EXPOSURE_EVIDENCE_INCONSISTENT",
]
ExposureLimitationCode = Literal[
    "INTERNET_BOUNDARY_NOT_ESTABLISHED",
    "EXTERNAL_BOUNDARY_NOT_ESTABLISHED",
    "INTERNAL_BOUNDARY_NOT_ESTABLISHED",
]


class StrictExposureContract(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ExposureEvidenceRecordRequest(StrictExposureContract):
    actor: str = Field(..., pattern=ACTOR_LABEL_PATTERN, description="The reviewer, as an unverified label.")
    asset_id: str = Field(..., pattern=ASSET_ID_PATH_PATTERN)
    protocol: Protocol
    port: int = Field(..., ge=1, le=65535, strict=True)
    boundary: Boundary = Field(..., description="The network boundary the review evaluated.")
    assertion: Assertion
    evidence_kind: EvidenceKind = "configuration-review"
    evidence_reference: str = Field(..., pattern=EVIDENCE_REFERENCE_PATTERN,
                                    description="Opaque reference to the reviewed configuration; never fetched.")
    observed_at: datetime = Field(..., description="When the reviewed configuration was observed.")
    valid_until: datetime = Field(..., description="The evidence is expired at and after this time.")
    reason: str = Field(..., pattern=IMPORTANCE_REASON_PATTERN)
    supersedes_evidence_id: str | None = Field(default=None, pattern=EVIDENCE_ID_PATTERN)
    # Omit for the first record of a service; otherwise the service's current revision.
    expected_revision: int | None = Field(default=None, ge=1, le=2_000_000_000, strict=True)


class ExposureEvidenceWithdrawRequest(StrictExposureContract):
    actor: str = Field(..., pattern=ACTOR_LABEL_PATTERN)
    reason: str = Field(..., pattern=IMPORTANCE_REASON_PATTERN)
    expected_revision: int = Field(..., ge=1, le=2_000_000_000, strict=True)


class ExposureEvidenceResponse(StrictExposureContract):
    evidence_id: str = Field(..., pattern=EVIDENCE_ID_PATTERN)
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    asset_id: str
    service_key: str = Field(..., pattern=SERVICE_KEY_PATTERN)
    boundary: Boundary
    assertion: Assertion
    evidence_kind: EvidenceKind
    evidence_reference: str
    reviewer_label: str
    observed_at: datetime
    valid_until: datetime
    recorded_at: datetime
    reason: str
    supersedes_evidence_id: str | None = None
    principal: Literal["api-admin-token"]
    actor_verification: Literal["unverified"]


class ExposureEvidenceAtCutoffResponse(ExposureEvidenceResponse):
    integrity_state: Literal["consistent", "inconsistent"]
    state_at_cutoff: EvidenceState
    superseded_by: str | None = None
    superseded_at: datetime | None = None
    withdrawn_at: datetime | None = None
    withdrawn_by: str | None = None
    withdrawal_reason: str | None = None


class ExposureEvidenceEventResponse(StrictExposureContract):
    event_id: int = Field(..., ge=1)
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    asset_id: str
    service_key: str = Field(..., pattern=SERVICE_KEY_PATTERN)
    revision: int = Field(..., ge=1)
    event_type: Literal["recorded", "withdrawn"]
    evidence_id: str = Field(..., pattern=EVIDENCE_ID_PATTERN)
    record_digest: str = Field(..., pattern=r"^[0-9a-f]{64}$",
                               description="SHA-256 of every field of the record this event refers to.")
    actor_label: str
    reason: str
    principal: Literal["api-admin-token"]
    actor_verification: Literal["unverified"]
    occurred_at: datetime


class ExposureEvidenceMutationResponse(StrictExposureContract):
    evidence: ExposureEvidenceResponse
    event: ExposureEvidenceEventResponse


class ExposureBoundaryResponse(StrictExposureContract):
    boundary: Boundary
    status: BoundaryStatus
    evidence_ids: list[str] = Field(..., description="Records that determine this status at the cutoff.")


class ServiceExposureResponse(StrictExposureContract):
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    asset_id: str
    service_key: str = Field(..., pattern=SERVICE_KEY_PATTERN)
    current_revision: int | None = Field(
        default=None, description="The service's evidence revision now, for expected_revision; not part of the "
        "result as of the cutoff.")
    derivation_version: Literal["oaw.exposure.derivation.v1"]
    as_of: datetime = Field(..., description="Evidence recorded at or after this time is not known to the result.")
    exposure_state: ServiceExposureState
    reason_codes: list[ExposureReasonCode]
    explanation: str
    limitations: list[ExposureLimitationCode]
    boundaries: list[ExposureBoundaryResponse] = Field(..., min_length=3, max_length=3)
    evidence: list[ExposureEvidenceAtCutoffResponse] = Field(..., max_length=500)
    decision_input: Literal["not-used"] = Field(
        ..., description="Decisions under oaw.decision.rules.v1 do not read this result.")
