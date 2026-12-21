"""Site-scoped asset ownership: request shapes and the rules that need no database.

An owner link names one operator account as carrying one responsibility for one canonical inventory asset on
one site. Ownership is an operator assertion. It grants no access (access stays with site grants), never
changes asset identity, findings, decisions, scores or remediation, and is never derived automatically.

Identity disclosure: an operator is named (``display_name``) only while that operator is an active account with
a grant on the asset's site. Anyone else appears by opaque ``operator_id`` alone, so ownership reads never reveal
who holds access elsewhere. Usernames are never returned.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

OWNER_ROLES = ("accountable", "responsible", "stakeholder", "informed")
OwnerRole = Literal["accountable", "responsible", "stakeholder", "informed"]

# Reads need inventory access on the site. Writes require ownership.manage (site reviewers and administrators);
# ownership itself never grants access.
READ_PERMISSION = "inventory.read"
MANAGE_PERMISSION = "ownership.manage"

OPERATOR_ID_PATTERN = r"^opr_[0-9a-f]{32}$"
LINK_ID_PATTERN = r"^aol_[0-9a-f]{32}$"
SITE_ID_PATTERN = r"^[A-Za-z0-9._-]{1,128}$"
ASSET_ID_PATTERN = r"^[^\x00-\x1f\x7f]{1,160}$"
MAX_REASON = 500
MAX_PAGE = 100
MAX_OFFSET = 10_000
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9_-]{16,128}$")

_STRICT = ConfigDict(extra="forbid", strict=True)
_Revision = Field(ge=0, le=2_000_000_000)
_Reason = Field(min_length=1, max_length=MAX_REASON)


class AssignRequest(BaseModel):
    model_config = _STRICT
    asset_id: str = Field(min_length=1, max_length=160, pattern=ASSET_ID_PATTERN)
    owner_id: str = Field(pattern=OPERATOR_ID_PATTERN)
    role: OwnerRole
    reason: str = _Reason
    expected_revision: int = _Revision


class RoleRequest(BaseModel):
    model_config = _STRICT
    role: OwnerRole
    reason: str = _Reason
    expected_revision: int = _Revision


class RemoveRequest(BaseModel):
    model_config = _STRICT
    reason: str = _Reason
    expected_revision: int = _Revision


def clean_reason(value: str) -> str:
    """Whitespace-collapsed reason of 1 to 500 printable characters, or ``ValueError``."""

    candidate = " ".join(value.split())
    if not 0 < len(candidate) <= MAX_REASON or any(unicodedata.category(c) in ("Cc", "Cf") for c in candidate):
        raise ValueError("reason must be 1 to 500 printable characters")
    return candidate


def valid_idempotency_key(value: object) -> bool:
    return isinstance(value, str) and _IDEMPOTENCY_KEY.fullmatch(value) is not None


def idempotency_digest(site_id: str, actor_id: str, key: str) -> str:
    """Receipt key, scoped to one site and one actor so keys never collide across operators."""

    return hashlib.sha256(f"oaw-asset-owner-v1|{site_id}|{actor_id}|{key}".encode("utf-8")).hexdigest()


def payload_digest(action: str, fields: dict[str, Any]) -> str:
    canonical = json.dumps([action, fields], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _identity(operator_id: str | None, named: bool, name: str | None) -> dict[str, Any] | None:
    if operator_id is None:
        return None
    return {"operator_id": operator_id, "display_name": name if named else None}


def _iso(value: datetime | None) -> str | None:
    return None if value is None else value.isoformat()


def project_link(row: dict[str, Any]) -> dict[str, Any]:
    """Public view of one link row joined with current account and grant facts for its operators."""

    eligible = bool(row["owner_granted"]) and bool(row["owner_active"])
    return {
        "link_id": row["link_id"],
        "site_id": row["site_id"],
        "asset_id": row["asset_id"],
        "role": row["role"],
        "state": row["state"],
        "eligibility": "eligible" if eligible else "ineligible",
        "source": "operator",
        "reason": row["reason"],
        "owner": _identity(row["owner_id"], eligible, row["owner_name"]),
        "assigned_by": _identity(row["assigned_by"], bool(row["actor_granted"]), row["actor_name"]),
        "assigned_at": _iso(row["assigned_at"]),
        "removed_by": _identity(row["removed_by"], bool(row["remover_granted"]), row["remover_name"]),
        "removed_at": _iso(row["removed_at"]),
    }


def responsibility(links: list[dict[str, Any]]) -> str:
    """Deterministic responsibility status of an asset from its projected links.

    ``accountable``: an eligible active accountable owner exists. ``accountable_ineligible``: the accountable
    owner can no longer act on the site. ``no_accountable``: other active owners, none accountable. ``unowned``:
    no active links.
    """

    active = [link for link in links if link["state"] == "active"]
    if not active:
        return "unowned"
    accountable = [link for link in active if link["role"] == "accountable"]
    if not accountable:
        return "no_accountable"
    return "accountable" if accountable[0]["eligibility"] == "eligible" else "accountable_ineligible"
