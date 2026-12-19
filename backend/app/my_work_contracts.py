"""Contracts for My Work: an operator's assigned finding work, and explicit (re)assignment of that work.

An assignment names one authenticated operator account (``opr_...``) as holding one existing finding work item.
It is coordination only: it never changes the finding, its evidence, risk or status, nor the work item's status,
owner label or references, which stay owned by ``finding_work_store``. The actor is always the session's operator;
no request field can name an actor, and My Work reads are always the caller's own.

Which permission a change needs is decided from the current assignment held in the database, never from the
request: taking unassigned work for yourself, or releasing your own, needs ``work.update``; anything that names
or displaces another operator needs the proposed ``work.assign`` (see ``ASSIGN_PERMISSION``).
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .finding_work_contracts import WORK_ITEM_ID_PATTERN, WORK_STATUS_TRANSITIONS
from .operator_access import SITE_ROLES, site_permissions

SITE_ID_PATTERN = r"^[A-Za-z0-9._-]{1,128}$"
OPERATOR_ID_PATTERN = r"^opr_[0-9a-f]{32}$"
ASSIGNMENT_ID_PATTERN = r"^mwa_[0-9a-f]{32}$"

READ_PERMISSIONS = ("work.read", "findings.read")
TAKE_PERMISSION = "work.update"
# Proposed for WORK registration (reviewer role and administrator). Until it is registered no session holds it,
# so assigning another operator is denied by default.
ASSIGN_PERMISSION = "work.assign"

MAX_PAGE = 100
MAX_OFFSET = 10_000
MAX_REASON = 500
MAX_CANDIDATES = 200
MAX_SUMMARY_SITES = 200
TITLE_LIMIT = 300

WORK_STATUSES: tuple[str, ...] = ("open", "in_progress", "blocked", "done", "cancelled")
ASSIGNABLE_STATUSES: tuple[str, ...] = ("open", "in_progress", "blocked")
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "informational")
if set(WORK_STATUSES) != set(WORK_STATUS_TRANSITIONS):  # pragma: no cover - import-time guard
    raise RuntimeError("work statuses differ from the finding work store")

State = Literal["active", "all", "open", "in_progress", "blocked", "done", "cancelled"]
Severity = Literal["critical", "high", "medium", "low", "informational"]
AssignmentFilter = Literal["any", "unassigned", "assigned", "ineligible"]
Authority = Literal["self", "manager"]

_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


def statuses_for(state: str) -> tuple[str, ...]:
    if state == "active":
        return ASSIGNABLE_STATUSES
    if state == "all":
        return WORK_STATUSES
    if state in WORK_STATUSES:
        return (state,)
    raise ValueError("unknown work state")


def roles_with(*permissions: str) -> tuple[str, ...]:
    """Site roles that currently hold every named permission (read at call time, so a registered grant applies)."""

    return tuple(role for role in SITE_ROLES if set(permissions) <= set(site_permissions(role)))


def required_authority(*, actor: str, current: str | None, target: str | None) -> Authority:
    """``self`` when the change only takes unassigned work for the actor or releases the actor's own work."""

    if target == actor and current is None:
        return "self"
    if target is None and current == actor:
        return "self"
    return "manager"


def permission_for(authority: Authority) -> str:
    return TAKE_PERMISSION if authority == "self" else ASSIGN_PERMISSION


def valid_idempotency_key(value: object) -> bool:
    return isinstance(value, str) and bool(_IDEMPOTENCY_KEY.fullmatch(value))


def request_digest(*, action: str, site_id: str, work_item_id: str, assignee: str | None, expected_revision: int,
                   reason: str) -> str:
    """SHA-256 of the canonical request, so a replayed key must carry exactly the same change."""

    canonical = json.dumps({"action": action, "site_id": site_id, "work_item_id": work_item_id,
                            "assignee": assignee, "expected_revision": expected_revision, "reason": reason},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def work_lock_key(work_item_id: str) -> int:
    """Transaction advisory lock serializing every assignment change of one work item."""

    return int.from_bytes(hashlib.sha256(f"openassetwatch:my-work:v1|{work_item_id}".encode("ascii")).digest()[:8],
                          byteorder="big", signed=True)


# Control, format (including U+FEFF and bidirectional overrides), surrogate, private-use and line or paragraph
# separator characters are refused anywhere in a reason. The frontend applies the same rule, so a stored reason is
# always one the history reader accepts, and audit text cannot be visually reordered.
_FORBIDDEN_REASON_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})


def _reason(value: object) -> str:
    if isinstance(value, str) and not any(unicodedata.category(ch) in _FORBIDDEN_REASON_CATEGORIES for ch in value):
        candidate = value.strip()
        if 0 < len(candidate) <= MAX_REASON:
            return candidate
    raise ValueError(f"reason must be 1 to {MAX_REASON} printable characters")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


_Revision = Field(ge=0, le=2_000_000_000)


class AssignRequest(_Strict):
    assignee_operator_id: str = Field(pattern=OPERATOR_ID_PATTERN)
    expected_revision: int = _Revision
    reason: str = Field(max_length=4 * MAX_REASON)

    @field_validator("reason")
    @classmethod
    def _clean_reason(cls, value: str) -> str:
        return _reason(value)


class ReleaseRequest(_Strict):
    expected_revision: int = Field(ge=1, le=2_000_000_000)
    reason: str = Field(max_length=4 * MAX_REASON)

    @field_validator("reason")
    @classmethod
    def _clean_reason(cls, value: str) -> str:
        return _reason(value)
