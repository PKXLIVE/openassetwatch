"""Typed rules for the OpenAssetWatch asset GUID, its site-bound aliases and its merge lineage.

The GUID is issued by the Control Tower database (``migration_sql/0031_asset_guid.sql``): a random version 4
UUID in canonical lowercase form. Nothing here derives, accepts or reissues one from client input; a GUID is only
validated before it is used to look an asset up in one authorized site.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Iterable, Mapping

GUID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
NAMESPACE_PATTERN = re.compile(r"^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9._:-]{1,127}$")
ALIAS_KINDS = ("source-asset-id", "hostname", "ip-address", "mac-address")
MAX_ALIAS_VALUE = 255
MAX_ASSET_ID = 160
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# Normalized asset fields, in alias kind order. The source's own key is case-sensitive; names and hardware
# addresses are compared case-insensitively.
_ALIAS_FIELDS = (("source-asset-id", "asset_id", False), ("hostname", "hostname", True),
                 ("ip-address", "primary_ip", False), ("mac-address", "mac", True))


class AssetIdentityError(Exception):
    """A refusal with an HTTP status and a stable code. The detail never echoes request input."""

    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


def is_asset_guid(value: object) -> bool:
    return isinstance(value, str) and GUID_PATTERN.fullmatch(value) is not None


def valid_asset_id(value: object) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= MAX_ASSET_ID and not _CONTROL.search(value)


def source_namespace(adapter_type: object, source_id: object) -> str:
    """The alias namespace of one authenticated or recorded source: its adapter type and server-issued ID."""

    namespace = f"{adapter_type}:{source_id}" if isinstance(adapter_type, str) and isinstance(source_id, str) else ""
    if not NAMESPACE_PATTERN.fullmatch(namespace) or ":" in adapter_type:
        raise ValueError("invalid alias namespace")
    return namespace


def _alias_value(value: object, *, fold: bool) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or len(cleaned) > MAX_ALIAS_VALUE or _CONTROL.search(cleaned):
        return None
    return cleaned.lower() if fold else cleaned


def observation_aliases(asset: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    """The typed aliases one normalized asset observation carries. An asset without a usable key carries none."""

    if _alias_value(asset.get("asset_id"), fold=False) is None:
        return ()
    aliases = []
    for kind, field, fold in _ALIAS_FIELDS:
        value = _alias_value(asset.get(field), fold=fold)
        if value is not None:
            aliases.append((kind, value))
    return tuple(aliases)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def lineage_view(asset_id: str, asset_guid: str, merges: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Resolve one asset through its reviewed merge records.

    A retired asset keeps its own GUID and resolves to the survivor of its active merge. A reverted merge is history
    only. The duplicate review refuses to retire an asset that is already retired or that has identities merged
    into it, so an active merge never chains.
    """

    survivor = None
    retired: list[dict[str, Any]] = []
    history: list[dict[str, Any]] = []
    for merge in merges:
        is_retired = merge["retired_asset_id"] == asset_id
        counterpart_id = merge["survivor_asset_id"] if is_retired else merge["retired_asset_id"]
        counterpart_guid = merge["survivor_asset_guid"] if is_retired else merge["retired_asset_guid"]
        history.append({"merge_id": merge["merge_id"], "role": "retired" if is_retired else "survivor",
                        "state": merge["state"], "counterpart_asset_id": counterpart_id,
                        "counterpart_asset_guid": counterpart_guid, "merged_at": _iso(merge["merged_at"]),
                        "reverted_at": _iso(merge["reverted_at"])})
        if merge["state"] != "merged":
            continue
        link = {"asset_id": counterpart_id, "asset_guid": counterpart_guid, "merge_id": merge["merge_id"],
                "merged_at": _iso(merge["merged_at"])}
        if is_retired:
            survivor = link
        else:
            retired.append(link)
    resolved = ({"asset_id": survivor["asset_id"], "asset_guid": survivor["asset_guid"]} if survivor
                else {"asset_id": asset_id, "asset_guid": asset_guid})
    return {"asset_id": asset_id, "asset_guid": asset_guid, "identity_state": "retired" if survivor else "active",
            "resolved": resolved, "survivor": survivor, "retired_identities": retired, "merge_history": history}
