"""Site-scoped persistence for asset GUID resolution and source alias provenance.

Every read is bound to one site the caller is authorized for: a GUID or asset ID from another site is not found,
exactly like one that does not exist. Alias recording runs inside the canonical ingestion transaction, after the
asset projection is written and while the site row is locked; it never creates, merges, re-keys or retires an
asset. See ``migration_sql/0031_asset_guid.sql``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable, Mapping

from sqlalchemy import text

from .asset_identity_contracts import (
    MAX_ALIAS_VALUE,
    AssetIdentityError,
    is_asset_guid,
    lineage_view,
    observation_aliases,
    source_namespace,
    valid_asset_id,
)

MAX_HISTORY = 200
MAX_ALIASES = 500
_NOT_FOUND = ("asset_identity_not_found", "asset identity not found")
# Source authorities, most trusted first: the canonical envelope binds them to trust ranks 90, 75, 70, 25 and 10, and
# each source keeps one authority for life. The router connector reports provider data, so it ranks below direct
# passive observation and above legacy input. A read lists every alias of a more trusted source before any alias of a
# less trusted one, so lower-trust input can never push authenticated provenance past the cap. An authority outside
# this list ranks last.
ALIAS_AUTHORITY_ORDER = (
    "authenticated-endpoint",
    "authenticated-passive-sensor",
    "authenticated-router-connector",
    "legacy-collector",
    "untrusted-transitional",
)
_AUTHORITY_RANK = (
    "CASE a.source_authority "
    + " ".join(f"WHEN '{authority}' THEN {rank}" for rank, authority in enumerate(ALIAS_AUTHORITY_ORDER))
    + f" ELSE {len(ALIAS_AUTHORITY_ORDER)} END"
)

_RECORD_ALIAS = text(
    """
    INSERT INTO asset_identity_aliases (
        site_id, asset_id, alias_namespace, alias_kind, alias_value, source_id, adapter_type,
        source_authority, first_observed_at, last_observed_at, first_collection_id, last_collection_id,
        observation_count
    )
    SELECT a.site_id, a.asset_id, :namespace, :kind, :value, :source, :adapter, :authority,
           :observed_at, :observed_at, :collection, :collection, 1
    FROM control_tower_assets a
    WHERE a.site_id = :site AND a.asset_id = :asset
    ON CONFLICT (site_id, alias_namespace, alias_kind, alias_value, asset_id) DO UPDATE SET
        first_observed_at = LEAST(asset_identity_aliases.first_observed_at, EXCLUDED.first_observed_at),
        first_collection_id = CASE
            WHEN EXCLUDED.first_observed_at < asset_identity_aliases.first_observed_at
            THEN EXCLUDED.first_collection_id
            ELSE asset_identity_aliases.first_collection_id
        END,
        last_observed_at = GREATEST(asset_identity_aliases.last_observed_at, EXCLUDED.last_observed_at),
        last_collection_id = CASE
            WHEN EXCLUDED.last_observed_at >= asset_identity_aliases.last_observed_at
            THEN EXCLUDED.last_collection_id
            ELSE asset_identity_aliases.last_collection_id
        END,
        observation_count = CASE
            WHEN asset_identity_aliases.observation_count < 2147483647
            THEN asset_identity_aliases.observation_count + 1
            ELSE asset_identity_aliases.observation_count
        END
    WHERE asset_identity_aliases.last_collection_id <> EXCLUDED.last_collection_id
    """
)


def record_observation_aliases(connection: Any, *, envelope: Any, assets: Iterable[Mapping[str, Any]]) -> None:
    """Record the typed aliases of one accepted collection, with the collection's source provenance.

    Lower-trust observations are recorded too: they are provenance, not authority. A replayed collection never
    reaches this call, and the same collection never counts twice for one alias.
    """

    namespace = source_namespace(envelope.adapter_type, envelope.source_id)
    seen: set[tuple[str, str, str]] = set()
    rows = []
    for asset in assets:
        for kind, value in observation_aliases(asset):
            # Case folding can lengthen a value (U+0130 lowercases to two code points), so the column bound is checked
            # on the normalized value. An overlong alias is skipped, never truncated: a truncated value could equal
            # another asset's real alias, and a failed insert would roll back the whole accepted collection.
            if len(value) > MAX_ALIAS_VALUE:
                continue
            key = (asset["asset_id"], kind, value)
            if key in seen:
                continue
            seen.add(key)
            rows.append({"site": envelope.site_id, "asset": asset["asset_id"], "namespace": namespace,
                         "kind": kind, "value": value, "source": envelope.source_id,
                         "adapter": envelope.adapter_type, "authority": envelope.source_authority,
                         "observed_at": envelope.observed_at, "collection": envelope.canonical_collection_id})
    if rows:
        connection.execute(_RECORD_ALIAS, rows)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _asset(connection: Any, site_id: str, column: str, value: str) -> Mapping[str, Any]:
    row = connection.execute(text(
        "SELECT site_id, asset_id, asset_key, asset_guid, first_seen_at, last_seen_at FROM control_tower_assets "
        f"WHERE site_id = :site AND {column} = :value"), {"site": site_id, "value": value}).mappings().one_or_none()
    if row is None:
        raise AssetIdentityError(404, *_NOT_FOUND)
    return row


def _merges(connection: Any, site_id: str, asset_id: str) -> tuple[list[dict[str, Any]], bool]:
    select = (
        "SELECT m.merge_id, m.survivor_asset_id, m.retired_asset_id, m.state, m.merged_at, m.reverted_at, "
        "s.asset_guid AS survivor_asset_guid, r.asset_guid AS retired_asset_guid "
        "FROM asset_identity_merges m "
        "LEFT JOIN control_tower_assets s ON s.site_id = m.site_id AND s.asset_id = m.survivor_asset_id "
        "LEFT JOIN control_tower_assets r ON r.site_id = m.site_id AND r.asset_id = m.retired_asset_id "
        "WHERE m.site_id = :site AND ")
    params = {"site": site_id, "asset": asset_id}
    # At most one active merge retires an asset (uq_asset_identity_merges_active_retired); always read it.
    active = [dict(row) for row in connection.execute(text(
        select + "m.retired_asset_id = :asset AND m.state = 'merged'"), params).mappings()]
    history = [dict(row) for row in connection.execute(text(
        select + "(m.survivor_asset_id = :asset OR m.retired_asset_id = :asset) "
        f"ORDER BY m.merged_at DESC, m.merge_id LIMIT {MAX_HISTORY + 1}"), params).mappings()]
    truncated = len(history) > MAX_HISTORY
    history = history[:MAX_HISTORY]
    listed = {row["merge_id"] for row in history}
    return [*history, *(row for row in active if row["merge_id"] not in listed)], truncated


def _aliases(connection: Any, site_id: str, asset_id: str) -> tuple[list[dict[str, Any]], bool]:
    rows = connection.execute(text(
        "SELECT a.alias_namespace, a.alias_kind, a.alias_value, a.source_id, a.adapter_type, a.source_authority, "
        "a.first_observed_at, a.last_observed_at, a.observation_count, "
        "(SELECT COUNT(DISTINCT o.asset_id) FROM asset_identity_aliases o WHERE o.site_id = a.site_id "
        "AND o.alias_kind = a.alias_kind AND o.alias_value = a.alias_value AND o.asset_id <> a.asset_id) "
        "AS other_asset_count "
        "FROM asset_identity_aliases a WHERE a.site_id = :site AND a.asset_id = :asset "
        # More trusted sources first; within one authority, each source's own key for the asset comes before observed
        # names and addresses. The primary key makes the order total, so the cap always truncates the same rows.
        f"ORDER BY {_AUTHORITY_RANK}, (a.alias_kind <> 'source-asset-id'), a.alias_kind, a.alias_value, "
        "a.alias_namespace "
        f"LIMIT {MAX_ALIASES + 1}"),
        {"site": site_id, "asset": asset_id}).mappings().all()
    aliases = [{"namespace": row["alias_namespace"], "kind": row["alias_kind"], "value": row["alias_value"],
                "source_id": row["source_id"], "adapter_type": row["adapter_type"],
                "source_authority": row["source_authority"], "first_observed_at": _iso(row["first_observed_at"]),
                "last_observed_at": _iso(row["last_observed_at"]), "observation_count": row["observation_count"],
                "other_asset_count": row["other_asset_count"]} for row in rows[:MAX_ALIASES]]
    return aliases, len(rows) > MAX_ALIASES


def _identity(connection: Any, asset: Mapping[str, Any]) -> dict[str, Any]:
    site_id, asset_id, guid = asset["site_id"], asset["asset_id"], asset["asset_guid"]
    issuance = connection.execute(text(
        "SELECT issuance, issued_at FROM asset_guid_issuances WHERE asset_guid = :guid AND site_id = :site"),
        {"guid": guid, "site": site_id}).mappings().one_or_none()
    merges, history_truncated = _merges(connection, site_id, asset_id)
    aliases, aliases_truncated = _aliases(connection, site_id, asset_id)
    return {
        "site_id": site_id, "asset_key": asset["asset_key"],
        **lineage_view(asset_id, guid, merges),
        "merge_history_truncated": history_truncated,
        "issuance": ({"kind": issuance["issuance"], "issued_at": _iso(issuance["issued_at"])}
                     if issuance is not None else None),
        "first_seen_at": _iso(asset["first_seen_at"]), "last_seen_at": _iso(asset["last_seen_at"]),
        "aliases": aliases, "aliases_truncated": aliases_truncated,
    }


def identity_by_guid(connection: Any, site_id: str, asset_guid: str) -> dict[str, Any]:
    if not is_asset_guid(asset_guid):
        raise AssetIdentityError(404, *_NOT_FOUND)
    return _identity(connection, _asset(connection, site_id, "asset_guid", asset_guid))


def identity_by_asset(connection: Any, site_id: str, asset_id: str) -> dict[str, Any]:
    if not valid_asset_id(asset_id):
        raise AssetIdentityError(404, *_NOT_FOUND)
    return _identity(connection, _asset(connection, site_id, "asset_id", asset_id))
