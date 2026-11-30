"""Strict API contracts for the verified external scope registry (CTEM-GAP-03).

Requester and approver are unverified labels under the shared administrative
token, not authenticated identities; independent approval is recommended but
cannot be enforced yet. Unknown fields are rejected.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .asset_importance_contracts import ACTOR_LABEL_PATTERN, IMPORTANCE_REASON_PATTERN
from .hub_contracts import SITE_ID_PATTERN

SCOPE_ID_PATTERN = r"^scp_[0-9a-f]{32}$"
# An opaque reference to the attestation or record that was reviewed (for
# example a document number). It is never fetched.
EVIDENCE_REFERENCE_PATTERN = r"^[^\x00-\x1f\x7f]{1,200}$"
SCOPE_VALUE_PATTERN = r"^[^\x00-\x1f\x7f]{1,300}$"

ScopeType = Literal["root-domain", "fqdn", "public-ip", "cidr", "asn"]
ScopeStatus = Literal["proposed", "verified", "rejected"]
EffectiveScopeStatus = Literal["proposed", "verified", "expired", "rejected"]
Capability = Literal[
    "certificate-transparency-lookup",
    "passive-dns-lookup",
    "provider-observation-lookup",
    "certificate-lookup",
    "registration-lookup",
    "relationship-lookup",
]
VerificationMethod = Literal[
    "owner-attestation",
    "customer-attestation",
    "administrator-ownership-record-review",
    "administrator-authorization-record-review",
]
RawPayloadRetention = Literal["discard", "retain"]
ScopeEventType = Literal["proposed", "verified", "renewed", "rejected"]


class StrictScopeContract(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ExternalScopeProposeRequest(StrictScopeContract):
    actor: str = Field(..., pattern=ACTOR_LABEL_PATTERN)
    scope_type: ScopeType
    scope_value: str = Field(..., pattern=SCOPE_VALUE_PATTERN)
    allowed_capabilities: list[Capability] = Field(..., min_length=1, max_length=6)
    blocked_providers: list[str] = Field(default_factory=list, max_length=32)
    retention_days: int = Field(..., ge=1, le=3650)
    raw_payload_retention: RawPayloadRetention = "discard"
    reason: str = Field(..., pattern=IMPORTANCE_REASON_PATTERN)
    # Omit for a new scope; the current revision to re-propose a rejected one.
    expected_revision: int | None = Field(default=None, ge=1, le=2_000_000_000)


class ExternalScopeVerifyRequest(StrictScopeContract):
    actor: str = Field(..., pattern=ACTOR_LABEL_PATTERN)
    verification_method: VerificationMethod
    evidence_reference: str = Field(..., pattern=EVIDENCE_REFERENCE_PATTERN)
    evidence_covers: list[str] = Field(
        ...,
        min_length=1,
        max_length=50,
        description="Scope values the reviewed evidence states it covers. It must include this exact scope.",
    )
    expires_at: datetime
    reason: str = Field(..., pattern=IMPORTANCE_REASON_PATTERN)
    expected_revision: int = Field(..., ge=1, le=2_000_000_000)


class ExternalScopeRejectRequest(StrictScopeContract):
    actor: str = Field(..., pattern=ACTOR_LABEL_PATTERN)
    reason: str = Field(..., pattern=IMPORTANCE_REASON_PATTERN)
    expected_revision: int = Field(..., ge=1, le=2_000_000_000)


class ExternalScopeResponse(StrictScopeContract):
    scope_id: str = Field(..., pattern=SCOPE_ID_PATTERN)
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    scope_type: ScopeType
    scope_value: str = Field(..., max_length=300)
    status: ScopeStatus
    effective_status: EffectiveScopeStatus = Field(
        ..., description="`expired` for a verified record at or after its expiry time."
    )
    integrity_state: Literal["consistent", "inconsistent"] = Field(
        ..., description="`inconsistent` when the record disagrees with its history; the guard then denies it."
    )
    allowed_capabilities: list[Capability]
    blocked_providers: list[str]
    retention_days: int
    raw_payload_retention: RawPayloadRetention
    requester_label: str
    approver_label: str | None = None
    verification_method: VerificationMethod | None = None
    evidence_reference: str | None = None
    evidence_covers: list[str] | None = None
    approved_at: datetime | None = None
    expires_at: datetime | None = None
    reason: str
    revision: int = Field(..., ge=1)
    principal: Literal["api-admin-token"]
    actor_verification: Literal["unverified"]
    independent_review: Literal["recommended-not-enforced"]
    created_at: datetime
    updated_at: datetime


class ExternalScopeEventResponse(StrictScopeContract):
    event_id: int = Field(..., ge=1)
    scope_id: str = Field(..., pattern=SCOPE_ID_PATTERN)
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    revision: int = Field(..., ge=1)
    event_type: ScopeEventType
    previous_status: ScopeStatus | None = None
    status: ScopeStatus
    scope_type: ScopeType
    scope_value: str
    allowed_capabilities: list[Capability]
    blocked_providers: list[str]
    retention_days: int
    raw_payload_retention: RawPayloadRetention
    verification_method: VerificationMethod | None = None
    evidence_reference: str | None = None
    evidence_covers: list[str] | None = None
    approved_at: datetime | None = None
    expires_at: datetime | None = None
    reason: str
    principal: Literal["api-admin-token"]
    requester_label: str
    approver_label: str | None = None
    actor_label: str = Field(..., description="Who wrote this event: the requester of a proposal, the approver "
                             "of a verification or renewal, or whoever rejected.")
    actor_verification: Literal["unverified"]
    occurred_at: datetime


class ExternalScopeListResponse(StrictScopeContract):
    items: list[ExternalScopeResponse] = Field(max_length=200)
    total: int = Field(..., ge=0)
    limit: int = Field(..., ge=1, le=200)
    offset: int = Field(..., ge=0, le=10_000)
    truncated: bool


class ExternalScopeHistoryResponse(StrictScopeContract):
    items: list[ExternalScopeEventResponse] = Field(max_length=200)
    total: int = Field(..., ge=0)
    limit: int = Field(..., ge=1, le=200)
    offset: int = Field(..., ge=0, le=10_000)
    truncated: bool


class ExternalScopeMutationResponse(StrictScopeContract):
    scope: ExternalScopeResponse
    event: ExternalScopeEventResponse
