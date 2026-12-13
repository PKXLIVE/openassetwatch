"""Strict API contracts for critical exposure decisions (`oaw.critical-exposure.v1`)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .finding_contracts import FINDING_ID_PATTERN
from .hub_contracts import SITE_ID_PATTERN


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CriticalExposureResponse(_Strict):
    schema_version: Literal["oaw.critical-exposure.v1"]
    finding_id: str = Field(..., pattern=FINDING_ID_PATTERN)
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    asset_id: str | None = Field(default=None, max_length=160)
    as_of: datetime
    decision_evaluated_at: datetime | None = None
    priority_rank: int | None = Field(default=None, ge=1)
    priority_basis: list[str] = Field(..., max_length=8)
    ranking: dict[str, Any]
    temporal: dict[str, Any]
    decision: dict[str, Any]
    software: dict[str, Any]
    applicability: dict[str, Any]
    severity: dict[str, Any]
    exploitation: dict[str, Any]
    exposure: dict[str, Any]
    controls: dict[str, Any]
    impact: dict[str, Any]
    remediation: dict[str, Any]
    evidence_freshness: str = Field(..., max_length=16)
    unknowns: list[str] = Field(..., max_length=40)


class CriticalExposureListResponse(_Strict):
    schema_version: Literal["oaw.critical-exposure.v1"]
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    as_of: datetime
    items: list[CriticalExposureResponse] = Field(max_length=200)
    total: int = Field(..., ge=0)
    offset: int = Field(..., ge=0)
    truncated: bool
    ordering_complete: bool
    processing_cap: int = Field(..., ge=1)


class ExposureEvaluationPacketResponse(_Strict):
    schema_version: Literal["oaw.exposure-evaluation-packet.v1"]
    blinded: bool
    as_of: str | None
    policy: dict[str, Any]
    question: str = Field(..., max_length=300)
    subject: dict[str, Any]
    software: dict[str, Any]
    applicability: dict[str, Any]
    severity: dict[str, Any]
    exploitation: dict[str, Any]
    exposure: dict[str, Any]
    controls: dict[str, Any]
    impact: dict[str, Any]
    evidence_freshness: str = Field(..., max_length=16)
    unknowns: list[str] = Field(..., max_length=40)
    withheld: list[str] = Field(..., max_length=40)
    rubric: list[str] = Field(..., max_length=8)
    decision: dict[str, Any] | None = None
    content_digest: str = Field(..., pattern=r"^[0-9a-f]{64}$")
