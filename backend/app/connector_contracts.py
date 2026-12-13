"""Bounded receipts only. A receipt is a claim, never an inventory or vulnerability decision."""
from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .component_intelligence import parse_purl
from .hub_contracts import SITE_ID_PATTERN

Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Tool = Literal["syft", "grype", "dependency-track", "zap", "nuclei", "zeek", "opentelemetry"]


class ConnectorScope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    site_id: str = Field(pattern=SITE_ID_PATTERN, max_length=128)
    connector_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,95}$")
    tool: Tool


class ConnectorReceipt(ConnectorScope):
    receipt_id: Digest
    subject_sha256: Digest
    artifact_sha256: Digest
    observed_at: datetime
    purl: str | None = Field(default=None, min_length=1, max_length=600)
    rule: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    matched: bool | None = Field(default=None, strict=True)
    database_sha256: Digest | None = None
    count: int | None = Field(default=None, strict=True, ge=0, le=10000000)

    @model_validator(mode="after")
    def validate_evidence(self):
        required = {
            "syft": {"purl"},
            "grype": {"purl", "rule", "matched", "database_sha256"},
            "dependency-track": {"purl", "count"},
            "zap": {"rule"},
            "nuclei": {"rule", "count"},
            "zeek": {"count"},
            "opentelemetry": {"count"},
        }
        actual = {k for k in ("purl", "rule", "matched", "database_sha256", "count")
                  if getattr(self, k) is not None}
        if actual != required[self.tool]:
            raise ValueError("Unexpected evidence fields")
        if self.observed_at.utcoffset() is None or self.observed_at > datetime.now(timezone.utc):
            raise ValueError("Invalid evidence timestamp")
        if self.purl:
            parsed = parse_purl(self.purl)
            if not parsed or not parsed.version or parsed.canonical != self.purl:
                raise ValueError("Expected a canonical versioned package")
        return self
