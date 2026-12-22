"""Strict API contracts for web page monitoring (EXPERIMENTAL lane).

Unknown fields are rejected and integers are strict. No request carries an
actor: the actor is always the signed-in operator. A capture carries metadata
and digests only; a page body, screenshot image, or query value has no field
to arrive in.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .asset_importance_contracts import ASSET_ID_PATH_PATTERN, IMPORTANCE_REASON_PATTERN
from .external_scope_contracts import SCOPE_ID_PATTERN
from .hub_contracts import SITE_ID_PATTERN

WATCH_ID_PATTERN = r"^wmw_[0-9a-f]{32}$"
CAPTURE_ID_PATTERN = r"^wmc_[0-9a-f]{32}$"
OPERATOR_ID_PATTERN = r"^opr_[0-9a-f]{32}$"
SHA256_PATTERN = r"^[0-9a-f]{64}$"
SOURCE_PATTERN = r"^[a-z0-9][a-z0-9-]{0,63}$"
RECORD_ID_PATTERN = r"^[A-Za-z0-9._:-]{1,128}$"
URL_PATTERN = r"^[\x21-\x7e]{1,2048}$"

Outcome = Literal["captured", "no-content", "fetch-failed", "redirected-off-subject"]
Kind = Literal["html", "script", "other"]
Severity = Literal["info", "low", "medium", "high"]
WatchState = Literal["no-captures", "baseline", "unchanged", "changed", "no-content", "fetch-failed",
                     "redirected-off-subject", "unknown"]
EventType = Literal["created", "paused", "resumed", "capture-recorded", "capture-withdrawn"]
ReasonCode = Literal[
    "WEB_NO_CAPTURES", "WEB_BASELINE_RECORDED", "WEB_CONTENT_UNCHANGED", "WEB_CONTENT_CHANGED", "WEB_NO_CONTENT",
    "WEB_FETCH_FAILED",
    "WEB_REDIRECTED_OFF_SUBJECT", "WEB_CHANGES_MUTED_DYNAMIC", "WEB_HISTORY_INCONSISTENT", "WEB_SCOPE_NOT_CURRENT",
]
LimitationCode = Literal["REACHABILITY_NOT_INFERRED", "SCRIPT_HOST_OWNERSHIP_NOT_INFERRED"]


class StrictWebContract(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ------------------------------------------------------------------ requests


class WebMonitoringWatchCreateRequest(StrictWebContract):
    url: str = Field(..., pattern=URL_PATTERN, description="http or https page URL without a query.")
    source: str = Field(..., pattern=SOURCE_PATTERN, description="The only source whose captures this watch takes.")
    asset_id: str | None = Field(default=None, pattern=ASSET_ID_PATH_PATTERN)
    reason: str = Field(..., pattern=IMPORTANCE_REASON_PATTERN)


class WebMonitoringRevisionRequest(StrictWebContract):
    expected_revision: int = Field(..., ge=1, le=2_000_000_000, strict=True)
    reason: str = Field(..., pattern=IMPORTANCE_REASON_PATTERN)


class WebMonitoringScriptRequest(StrictWebContract):
    src: str | None = Field(default=None, pattern=URL_PATTERN)
    sha256: str | None = Field(default=None, pattern=SHA256_PATTERN)
    inline_sha256: str | None = Field(default=None, pattern=SHA256_PATTERN)


class WebMonitoringCaptureRequest(StrictWebContract):
    source: str = Field(..., pattern=SOURCE_PATTERN)
    source_record_id: str = Field(..., pattern=RECORD_ID_PATTERN)
    captured_at: datetime
    status_code: int = Field(..., ge=0, le=599, strict=True)
    content_type: str | None = Field(default=None, max_length=200)
    final_url: str | None = Field(default=None, pattern=URL_PATTERN)
    body_sha256: str | None = Field(default=None, pattern=SHA256_PATTERN)
    body_bytes: int | None = Field(default=None, ge=0, le=10_000_000_000, strict=True)
    truncated: bool = Field(default=False, strict=True)
    scripts: list[WebMonitoringScriptRequest] = Field(default_factory=list, max_length=200)
    screenshot_sha256: str | None = Field(default=None, pattern=SHA256_PATTERN,
                                          description="Digest of a screenshot kept elsewhere; never the image.")

    def as_raw(self) -> dict:
        """The request as the rules module reads it, with absent script fields left out."""

        raw = self.model_dump(exclude={"scripts"})
        raw["scripts"] = [item.model_dump(exclude_none=True) for item in self.scripts]
        return raw


# ----------------------------------------------------------------- responses


class WebMonitoringWatchResponse(StrictWebContract):
    watch_id: str = Field(..., pattern=WATCH_ID_PATTERN)
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    url: str
    scheme: Literal["http", "https"]
    host: str
    port: int
    service_key: str
    source: str
    asset_id: str | None = None
    enabled: bool
    revision: int = Field(..., ge=1)
    created_by: str = Field(..., pattern=OPERATOR_ID_PATTERN)
    created_at: datetime
    updated_at: datetime


class WebMonitoringScriptResponse(StrictWebContract):
    identity: str
    src: str | None = None
    host: str | None = None
    inline: bool
    sha256: str | None = None
    host_class: Literal["same-host", "unattributed"] | None = None
    query_removed: bool


class _CaptureFields(StrictWebContract):
    capture_id: str = Field(..., pattern=CAPTURE_ID_PATTERN)
    watch_id: str = Field(..., pattern=WATCH_ID_PATTERN)
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    source: str
    source_record_id: str
    request_sha256: str = Field(..., pattern=SHA256_PATTERN)
    captured_at: datetime
    recorded_at: datetime
    recorded_by: str = Field(..., pattern=OPERATOR_ID_PATTERN)
    outcome: Outcome
    kind: Kind | None = None
    status_code: int
    content_type: str | None = None
    final_url: str | None = None
    body_sha256: str | None = None
    body_bytes: int | None = None
    truncated: bool
    screenshot_sha256: str | None = None
    content_hash: str | None = None
    scope_id: str = Field(..., pattern=SCOPE_ID_PATTERN)
    scope_revision: int


class WebMonitoringCaptureResponse(_CaptureFields):
    scripts: list[WebMonitoringScriptResponse]


class WebMonitoringHistoryCapture(_CaptureFields):
    """A capture in a watch view: its script list is summarized by count."""

    script_count: int = Field(..., ge=0)
    integrity_state: Literal["consistent", "inconsistent"]
    state_at_cutoff: Literal["active", "withdrawn", "unknown"]
    comparison: Literal["baseline", "unchanged", "changed", "not-compared"]
    withdrawn_at: datetime | None = None


class WebMonitoringEventResponse(StrictWebContract):
    event_id: int = Field(..., ge=1)
    watch_id: str = Field(..., pattern=WATCH_ID_PATTERN)
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    revision: int = Field(..., ge=1)
    event_type: EventType
    capture_id: str | None = None
    subject_digest: str = Field(..., pattern=SHA256_PATTERN)
    actor_id: str = Field(..., pattern=OPERATOR_ID_PATTERN)
    reason: str
    occurred_at: datetime
    previous_digest: str = Field(..., pattern=SHA256_PATTERN)
    event_digest: str = Field(..., pattern=SHA256_PATTERN)


class WebMonitoringDiff(StrictWebContract):
    scripts_added: list[str]
    scripts_removed: list[str]
    scripts_changed: list[str]
    new_unattributed_hosts: list[str]
    gone_unattributed_hosts: list[str]
    status_from: int
    status_to: int
    bytes_from: int | None = None
    bytes_to: int | None = None
    body_sha256_from: str | None = None
    body_sha256_to: str | None = None
    screenshot_changed: bool
    truncated: bool


class WebMonitoringChange(StrictWebContract):
    capture_id: str = Field(..., pattern=CAPTURE_ID_PATTERN)
    from_capture_id: str = Field(..., pattern=CAPTURE_ID_PATTERN)
    detected_at: datetime
    severity: Severity
    muted: bool
    diff: WebMonitoringDiff


class WebMonitoringResult(StrictWebContract):
    derivation_version: Literal["oaw.web-monitoring.derivation.v1"]
    as_of: datetime
    watch_state: WatchState
    reason_codes: list[ReasonCode]
    limitations: list[LimitationCode]
    latest_capture_id: str | None = None
    baseline_capture_id: str | None = None
    content_hash: str | None = None
    unattributed_script_hosts: list[str]
    latest_scripts: list[WebMonitoringScriptResponse]
    dynamic: bool
    captures: list[WebMonitoringHistoryCapture] = Field(max_length=100)
    changes: list[WebMonitoringChange] = Field(max_length=50)
    capture_count: int = Field(..., ge=0)
    change_count: int = Field(..., ge=0)
    history_truncated: bool
    withheld_captures: int = Field(..., ge=0)
    exposure_inference: Literal["none"]
    ownership_inference: Literal["none"]
    decision_input: Literal["not-used"]


class WebMonitoringScopeState(StrictWebContract):
    scope_id: str | None = Field(default=None, pattern=SCOPE_ID_PATTERN)
    reason_code: str
    current: bool


class WebMonitoringExposureContext(StrictWebContract):
    """The separately reviewed exposure evidence of the watch's linked service; never derived from captures."""

    source: Literal["exposure-evidence"]
    asset_id: str
    service_key: str
    available: bool
    exposure_state: str | None = None
    reason_codes: list[str]
    derivation_version: str | None = None


class WebMonitoringWatchView(StrictWebContract):
    site_id: str = Field(..., pattern=SITE_ID_PATTERN)
    watch: WebMonitoringWatchResponse
    integrity_state: Literal["consistent", "inconsistent"]
    scope: WebMonitoringScopeState
    captures_total: int = Field(..., ge=0)
    result: WebMonitoringResult
    exposure_context: WebMonitoringExposureContext | None = None


class WebMonitoringWatchList(StrictWebContract):
    items: list[WebMonitoringWatchResponse] = Field(max_length=200)
    total: int = Field(..., ge=0)
    limit: int = Field(..., ge=1, le=200)
    offset: int = Field(..., ge=0, le=10_000)
    truncated: bool


class WebMonitoringMutationResponse(StrictWebContract):
    watch: WebMonitoringWatchResponse
    event: WebMonitoringEventResponse
    capture: WebMonitoringCaptureResponse | None = None
    replayed: bool
