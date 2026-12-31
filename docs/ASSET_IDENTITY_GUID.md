# Asset GUID and Site-Scoped Identity Resolution

Status: **PROPOSED**. The capability is implemented and tested on the G1 task
branch, where its migration was `0030_asset_guid`. Recomposed on `main` after
the applied router connector migration `0030_router_connectors`, it becomes
migration `0031_asset_guid` with the same bytes; version 31 is allocated to
this change. The first PostgreSQL run of the recomposed candidate found two
test defects and no product defect: a fixed fixture date that aged out of the
accepted observation window, and a row image that compared binary columns by
object identity. Both are corrected, and the corrected suites have not run
yet. It is not on `main` until the owner reviews and merges it. Status labels
follow [docs/ctem/README.md](ctem/README.md).

Every canonical asset gets one opaque OpenAssetWatch GUID. The server issues
it, and it never changes. Existing identifiers stay authoritative and
unchanged: `asset_key`, `site_id` and `asset_id`. Findings, components, SBOM
declarations, merges, ownership and audit history keep resolving through
those keys. The GUID is an additional, stable handle. It never replaces a key
and never re-keys a record.

```text
authenticated or recorded observation
  -> canonical ingestion (existing trust and authority rules)
  -> control_tower_assets row (GUID issued by the database on insert)
  -> namespaced alias provenance (same transaction)
  -> reviewed, reversible duplicate merge (existing workflow)
  -> site-scoped identity read: GUID, aliases, survivor/retired lineage
```

## GUID issuance

| Property | Behavior |
| --- | --- |
| Format | A canonical random UUID version 4 in lowercase text. A database CHECK enforces it. |
| Source | `gen_random_uuid()` in PostgreSQL, the column default. It is never derived from a name, address, hardware ID, source, site or location. |
| Coverage | Every insert path is covered: endpoint, passive sensor, router connector, transitional, legacy collector, demo and test writers. The value comes from the database, not from each writer. |
| Uniqueness | A unique index across all sites. The same `asset_id` in two sites is two assets with two GUIDs. |
| Immutability | A `BEFORE UPDATE` trigger refuses any change to `asset_guid`, `asset_key`, `site_id` or `asset_id` (SQLSTATE 23514). Observed attributes such as hostname or address still update. |
| Issuance ledger | `asset_guid_issuances` records each GUID once, as `backfill` or `creation`. It is append-only: UPDATE, DELETE and TRUNCATE are refused. A row leaves only in the cascade that removes its whole site after the site row is gone. |
| No reissue | Deleting an asset keeps its ledger row. A later asset with the same key gets a new GUID, and while the site exists the ledger primary key prevents a GUID from being issued twice. Deleting a whole site removes its ledger rows with it; GUIDs are random version 4 values, so reuse after that relies on randomness, not on the ledger. |

### Backward-compatible backfill

Migration `0031_asset_guid` is additive. It adds `asset_guid` with a volatile
default, which gives each existing row its own value inside the migration
transaction. It then records one `backfill` row per asset. It rewrites,
re-keys and deletes nothing. An interrupted apply rolls back as a whole: no
column, table, function, ledger row or changed asset remains. A rerun applies
nothing and does not change any GUID. Migrations `0029_license_policy` and
the applied `0030_router_connectors` keep their versions, names and checksums.

## Site-bound, namespaced aliases

`asset_identity_aliases` records what each source observed for an asset.
Rows are written inside the canonical ingestion transaction, after the asset
projection is persisted.

- **Namespace.** `{adapter_type}:{source_id}`. Examples are
  `endpoint-agent:src_…` and `passive-sensor:src_…`. The source ID is the
  server-derived canonical source ID, never a payload claim.
- **Kinds.** `source-asset-id`, `hostname`, `ip-address` and `mac-address`.
  Hostnames and hardware addresses are case-folded. Values that are empty,
  longer than 255 characters or contain control characters are skipped.
  The length is checked again after case folding, because folding can
  lengthen a value (U+0130 becomes two code points). A value that folds past
  255 characters is skipped, never truncated. A truncated value could equal
  another asset's real alias. The collection, the asset row with its hostname
  as observed, and the source's other aliases are still recorded.
- **Provenance.** Each row records the source ID, adapter type, source
  authority, first and last observation time, the collections that made the
  first and last observation, and an observation count that saturates instead
  of overflowing. Lower-trust sources are recorded as
  provenance; that never makes them authoritative.
- **Replay safety.** A replayed collection is acknowledged as a duplicate and
  never reaches alias recording. The same collection never counts twice for
  one alias.
- **Site-bound.** Rows carry `site_id` and cascade with their asset. Reads
  never cross sites.
- **No merge by alias.** One source's own asset key maps to one asset per site
  (a partial unique index). Names and addresses may be shared, may change and
  may conflict. A shared name or address is reported as `other_asset_count`
  for review. It never merges, re-keys or retires an asset.

## Merge lineage

Merging stays in the existing reviewed duplicate workflow, and it is
record-only. Both assets keep their rows and their own GUIDs. Resolution reads
the reversible `asset_identity_merges` records:

- A retired asset reports `identity_state: retired`. Its `resolved` handle and
  `survivor` both point to the survivor's asset ID and GUID.
- A survivor lists its `retired_identities`.
- A revert restores independent resolution. The merge stays in
  `merge_history` with state `reverted`.
- Duplicate review already refuses chained merges, so resolution never
  follows more than one active link.

## API

Both routes are read-only, flat-mounted and marked protected. They need the
existing `inventory.read` site permission; no new role or permission exists.
Every response, refusals included, is `no-store`.

| Route | Purpose |
| --- | --- |
| `GET /api/v1/sites/{site_id}/asset-identities?asset_id=…` | Identity by the existing asset ID (1–160 characters). |
| `GET /api/v1/sites/{site_id}/asset-identities/{asset_guid}` | Identity by GUID. |

The reply holds:

- `asset_id`, `asset_guid`, `asset_key`, `site_id`;
- `identity_state`, `resolved`, `survivor`, `retired_identities`;
- `merge_history`, with up to 200 entries and `merge_history_truncated`;
- `issuance`;
- first and last seen times;
- `aliases`, with up to 500 entries, each with `other_asset_count`, and
  `aliases_truncated`. Aliases are ordered by the server-recorded source
  authority, most trusted first, following the trust ranks the canonical
  envelope binds: `authenticated-endpoint` (90),
  `authenticated-passive-sensor` (75), `authenticated-router-connector`
  (70), `legacy-collector` (25), then `untrusted-transitional` (10). The
  router connector reports provider data, so its aliases follow direct
  passive observation and precede legacy input. An unknown authority sorts
  last.
  - Within one authority, each source's own key for the asset comes first,
    then kind, value and namespace. The order is total, so the same rows are
    always returned.
  - Lower-trust input therefore cannot push an authenticated alias past the
    cap. When `aliases_truncated` is true, every authority before the last
    one listed is complete.
  - The authority comes from the source's persisted trust domain, never from
    the payload. Truncated lower-trust aliases stay recorded; they are only
    left out of the read.

Several cases all return the same `404 asset_identity_not_found` or
`404 site_not_found`, so a caller cannot probe another site:

- a malformed GUID, which is refused before any query;
- an unknown GUID;
- another site's GUID;
- an unknown asset, or an empty, oversized or missing asset ID (never echoed);
- a site the operator cannot read.

## Validation

- `backend/tests/test_asset_guid.py`, offline:
  - migration chain and contracts, with 0029 and the applied router connector
    0030 unchanged;
  - GUID, namespace and alias rules, including the bound after case folding
    and the authority order of alias reads, checked against an independent
    table of all five trust ranks;
  - lineage resolution;
  - route shape, and refusal of malformed input before any query;
  - ingestion ordering inside `persist_canonical_inventory`: asset
    projection, alias recording, the authoritative-only evaluation queue
    decision, then the compatibility mappings. The check is scoped to that
    function and is itself tested against reordered sources.
- `backend/tests/test_asset_guid_postgres.py`, gated by
  `OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1` and
  `OPENASSETWATCH_ASSET_GUID_POSTGRES_TEST=1` on a disposable server:
  - fixture times follow the wall clock (three hours back, on the hour) so
    they stay inside the endpoint contract's observation window; an ungated
    check proves every gated test's offsets stay within a fixed span and
    validates the earliest and latest fixture times through the contract;
  - populated upgrade from version 30 (the router connector head), with every
    predecessor field compared
    and GUIDs that are valid, unique and stable;
  - interrupted-apply rollback and replay;
  - immutability, the append-only ledger and no reissue;
  - authenticated ingestion, replay, attribute change, multi-source enrichment
    and conflicting aliases without a merge;
  - a case-folded hostname past the column bound: the alias is skipped, the
    collection is accepted, and ASCII and exact-boundary names are kept;
  - unauthenticated floods of names and source keys that never crowd
    authenticated aliases out of the capped read, with site isolation;
  - a router connector collection: its aliases rank between the passive
    sensor's and legacy input under the cap with all five authorities
    present, a replay counts nothing twice, the passive sensor keeps the
    asset's field authority, and a collection for another site, a previous
    session or a previous network is refused with nothing recorded;
  - a real synchronization through the router connector store (sign-in,
    network selection and "synchronize now" against the offline synthetic
    provider with a sealed session): the collection is accepted, each
    reported asset gets one GUID, its aliases are recorded under the router
    namespace and authority, a synchronization inside the spacing records
    nothing, and the next one counts each alias once more without changing a
    GUID;
  - component and SBOM resolution through legacy keys;
  - authenticated, site-isolated, `no-store` reads;
  - reviewed merge and revert lineage.
- `backend/tests/test_asset_guid_migration_chain.py`, gated by the same two
  variables: the combined chain through the applied router connector migration
  0030 and the asset GUID migration 0031. It covers a fresh install, an upgrade
  from a populated router-backed version 30 whose 30 ledger rows stay
  byte-identical, a no-op replay, refusal of a database that applied the
  retired `0030_asset_guid`, a bounded lock budget, the backfill and
  immutability. The populated version 30 holds router connectors with sealed
  session bytes, their events and a snapshot, and those rows are compared by
  content before and after the upgrade. The lock budget seeds
  `OPENASSETWATCH_ASSET_GUID_LOCK_BUDGET_ROWS` assets (default 10,000, never
  above 1,000,000). The owner has not yet declared the maximum asset count to
  qualify against, so no lock-budget claim beyond the rows actually run is
  made.

## Limitations

- Aliases are recorded only by canonical ingestion
  (`canonical_ingestion_store.persist_canonical_inventory`). The legacy
  writers in `database.py`, used for tests and the demo, still receive GUIDs
  from the column default but record no aliases.
- Alias recording adds up to four upserts per asset to each accepted
  collection. They run as one driver batch, but each is a separate statement
  while the site row is locked. No load test at production scale has been
  run.
- Observed name and address aliases are kept without an age limit. Reads cap
  them at 500, in authority order. Within the least trusted authority that is
  listed, unauthenticated input can still crowd out other aliases of the same
  authority, including another lower-trust source's key.
- A hostname that folds past 255 characters has no hostname alias. The
  skip is not counted or reported in the identity read.
- When a source sends no asset ID, the canonical key the server derives
  (from the hostname, address or list position) is recorded as that
  source's key.
- `retired_identities` is built from the capped merge history. A survivor
  with more than 200 merges is marked `merge_history_truncated`, and some
  retired identities may then be missing from the list.
- The GUID is not yet shown in the Control Tower interface, exports, findings
  payloads or the AI Advisor context. Those consumers keep using the existing
  keys.
- Identity reads are site-scoped. No cross-site or tenant-wide lookup exists.
- Router connector collections (EXPERIMENTAL on `main`) also pass through alias
  recording, ranked as described above. Their PostgreSQL tests, including a
  real synchronization through the connector store, have not run yet, so
  alias recording for router connector collections is not yet validated on
  the combined migration chain.
