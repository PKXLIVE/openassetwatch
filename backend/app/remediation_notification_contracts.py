"""Strict contracts for remediation notifications (EXPERIMENTAL).

A remediation notification event describes a change OpenAssetWatch already
recorded: a remediation work item was opened, changed status or owner, or a
verification state was recorded for a finding. Events carry only typed,
allowlisted facts. Operator notes are never accepted, and the single free-text
fact (an owner label) is untrusted, unverified text that is redacted before
storage and rendered only as escaped text.

Recipients are OpenAssetWatch operator accounts on the ``in_app`` channel. No
contract here accepts an address, URL, credential or external channel.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta
from typing import Any, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    field_validator,
    model_validator,
)

from .finding_contracts import FINDING_ID_PATTERN
from .finding_work_contracts import LABEL_PATTERN, WORK_ITEM_ID_PATTERN
from .hub_contracts import SITE_ID_PATTERN

EVENT_TYPES = ("work_item_created", "work_status_changed", "work_owner_changed", "verification_recorded")
EventType = Literal["work_item_created", "work_status_changed", "work_owner_changed", "verification_recorded"]
Channel = Literal["in_app"]
DeliveryStatus = Literal["pending", "delivering", "delivered", "dead", "cancelled"]
Disposition = Literal["queued", "suppressed_disabled", "suppressed_unsubscribed", "suppressed_no_recipients"]
WorkStatus = Literal["open", "in_progress", "blocked", "done", "cancelled"]
OwnerKind = Literal["person", "team"]
VerificationState = Literal[
    "awaiting-evidence", "insufficient-evidence", "evidence-stale", "still-present", "conflicting-evidence",
    "manual-review-required", "verified", "resolved-before-report", "resolved-by-advisory-change",
    "report-withdrawn",
]

OPERATOR_ID_PATTERN = r"^opr_[0-9a-f]{32}$"
EVENT_ID_PATTERN = r"^rne_[0-9a-f]{32}$"
RECIPIENT_ID_PATTERN = r"^rnr_[0-9a-f]{32}$"
DELIVERY_ID_PATTERN = r"^rnd_[0-9a-f]{32}$"
SOURCE_ID_PATTERN = r"^(fwi|fnd)_[0-9a-f]{32}$"
MAX_SITE_ID_LENGTH = 128

# A delivery gets MAX_ATTEMPTS attempts: the first, then one after each wait.
RETRY_BACKOFF_SECONDS = (60, 300, 1800, 7200)
MAX_ATTEMPTS = len(RETRY_BACKOFF_SECONDS) + 1
LEASE_SECONDS = 120
MAX_MANUAL_RETRIES = 3
MAX_DISPATCH_BATCH = 50
TRANSPORT_ERROR_CODES = ("timeout", "rejected", "transport_unavailable", "transport_error", "lease_expired")
OUTCOME_REASONS = ("retries_exhausted", "recipient_removed", "recipient_unauthorized")


def backoff_after(attempts: int) -> timedelta:
    """The wait before the next attempt once ``attempts`` attempts have failed."""

    index = max(1, attempts) - 1
    return timedelta(seconds=RETRY_BACKOFF_SECONDS[min(index, len(RETRY_BACKOFF_SECONDS) - 1)])


class StrictNotificationContract(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class WorkItemCreatedFacts(StrictNotificationContract):
    finding_id: str = Field(..., pattern=FINDING_ID_PATTERN)
    work_item_id: str = Field(..., pattern=WORK_ITEM_ID_PATTERN)
    work_status: WorkStatus


class WorkStatusChangedFacts(StrictNotificationContract):
    finding_id: str = Field(..., pattern=FINDING_ID_PATTERN)
    work_item_id: str = Field(..., pattern=WORK_ITEM_ID_PATTERN)
    from_status: WorkStatus
    to_status: WorkStatus


class WorkOwnerChangedFacts(StrictNotificationContract):
    finding_id: str = Field(..., pattern=FINDING_ID_PATTERN)
    work_item_id: str = Field(..., pattern=WORK_ITEM_ID_PATTERN)
    owner_kind: OwnerKind | None = None
    # Untrusted, unverified operator text; redacted before storage.
    owner_label: str | None = Field(default=None, pattern=LABEL_PATTERN)

    @model_validator(mode="after")
    def owner_pair(self) -> "WorkOwnerChangedFacts":
        if (self.owner_kind is None) != (self.owner_label is None):
            raise ValueError("owner_kind and owner_label must be supplied together")
        return self


class VerificationRecordedFacts(StrictNotificationContract):
    finding_id: str = Field(..., pattern=FINDING_ID_PATTERN)
    verification_state: VerificationState


FACT_MODELS: dict[str, type[StrictNotificationContract]] = {
    "work_item_created": WorkItemCreatedFacts,
    "work_status_changed": WorkStatusChangedFacts,
    "work_owner_changed": WorkOwnerChangedFacts,
    "verification_recorded": VerificationRecordedFacts,
}


class RemediationEventInput(StrictNotificationContract):
    """One remediation change to notify about, supplied by server-side wiring only.

    No HTTP route accepts this contract: the event source is a committed
    OpenAssetWatch change, identified by its source record and revision.
    """

    site_id: str = Field(..., min_length=1, max_length=MAX_SITE_ID_LENGTH, pattern=SITE_ID_PATTERN)
    event_type: EventType
    source_id: str = Field(..., pattern=SOURCE_ID_PATTERN)
    source_revision: StrictInt = Field(..., ge=1, le=2_000_000_000)
    occurred_at: AwareDatetime
    facts: dict[str, Any]

    @model_validator(mode="after")
    def typed_facts(self) -> "RemediationEventInput":
        parsed = FACT_MODELS[self.event_type].model_validate(self.facts)
        self.facts = parsed.model_dump()
        return self

    def dedup_key(self) -> str:
        """Stable identity of the change: site, type, source and source revision."""

        material = "\x1f".join(("oaw-remediation-notification-v1", self.site_id, self.event_type,
                                self.source_id, str(self.source_revision)))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()


class SettingsUpdateRequest(StrictNotificationContract):
    enabled: StrictBool
    event_types: list[EventType] = Field(..., max_length=len(EVENT_TYPES))
    # 0 names a site whose settings were never saved.
    expected_revision: StrictInt = Field(..., ge=0, le=2_000_000_000)

    @field_validator("event_types")
    @classmethod
    def unique(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("event types must be unique")
        return sorted(value)


class RecipientAddRequest(StrictNotificationContract):
    operator_id: str = Field(..., pattern=OPERATOR_ID_PATTERN)
    channel: Channel = "in_app"
    expected_revision: StrictInt = Field(..., ge=0, le=2_000_000_000)


class RecipientRemoveRequest(StrictNotificationContract):
    expected_revision: StrictInt = Field(..., ge=1, le=2_000_000_000)


class PreviewRequest(StrictNotificationContract):
    event_id: str | None = Field(default=None, pattern=EVENT_ID_PATTERN)
    event_type: EventType | None = None

    @model_validator(mode="after")
    def exactly_one(self) -> "PreviewRequest":
        if (self.event_id is None) == (self.event_type is None):
            raise ValueError("name exactly one of event_id or event_type")
        return self


class RetryRequest(StrictNotificationContract):
    expected_attempts: StrictInt = Field(..., ge=0, le=100)


class DispatchRequest(StrictNotificationContract):
    limit: StrictInt = Field(default=20, ge=1, le=MAX_DISPATCH_BATCH)
