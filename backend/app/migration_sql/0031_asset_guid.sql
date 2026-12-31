-- OpenAssetWatch asset GUID (G1): one opaque, server-issued random identifier per canonical asset.
--
-- Adding the column backfills every existing asset exactly once, in this transaction; the volatile default gives
-- each row its own value. Every later insert, on any creation path, is issued a GUID by the same default. The GUID is
-- never derived from an address, name, hardware, source or location attribute, and it never changes once issued.
-- asset_key, site_id and asset_id are kept unchanged, so findings, components, SBOM declarations, merges, ownership
-- and audit history keep resolving through the existing keys. Nothing here rewrites, re-keys or deletes a row.
--
-- A merge stays record-only: both assets keep their own GUIDs, and resolution follows the reversible
-- asset_identity_merges lineage. Aliases are site-bound, namespaced provenance; they never merge assets.
-- Comments stay outside table bodies, which the migration contract parser reads item by item.

ALTER TABLE control_tower_assets
    ADD COLUMN IF NOT EXISTS asset_guid TEXT NOT NULL DEFAULT gen_random_uuid()::text;

ALTER TABLE control_tower_assets
    ADD CONSTRAINT control_tower_assets_asset_guid_format
    CHECK (asset_guid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$');

CREATE UNIQUE INDEX IF NOT EXISTS uq_control_tower_assets_asset_guid
    ON control_tower_assets (asset_guid);

-- The issued identity of an asset is immutable: its GUID, key, site and asset ID.
CREATE OR REPLACE FUNCTION public.oaw_asset_identity_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.asset_guid IS DISTINCT FROM OLD.asset_guid OR NEW.asset_key IS DISTINCT FROM OLD.asset_key
       OR NEW.site_id IS DISTINCT FROM OLD.site_id OR NEW.asset_id IS DISTINCT FROM OLD.asset_id THEN
        RAISE EXCEPTION 'canonical asset identity is immutable' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_control_tower_assets_identity_immutable ON control_tower_assets;
CREATE TRIGGER trg_control_tower_assets_identity_immutable
    BEFORE UPDATE ON control_tower_assets
    FOR EACH ROW EXECUTE FUNCTION public.oaw_asset_identity_immutable();

-- Every issued GUID is recorded once. A GUID is never issued twice, even after its asset is removed.
CREATE TABLE IF NOT EXISTS asset_guid_issuances (
    asset_guid TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(site_id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL,
    issuance VARCHAR(12) NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    CHECK (asset_guid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
    CHECK (issuance IN ('backfill', 'creation'))
);

CREATE INDEX IF NOT EXISTS idx_asset_guid_issuances_site_asset
    ON asset_guid_issuances (site_id, asset_id);

INSERT INTO asset_guid_issuances (asset_guid, site_id, asset_id, issuance, issued_at)
SELECT asset_guid, site_id, asset_id, 'backfill', clock_timestamp()
FROM control_tower_assets
ORDER BY asset_key;

CREATE OR REPLACE FUNCTION public.oaw_asset_guid_issue() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO public.asset_guid_issuances (asset_guid, site_id, asset_id, issuance, issued_at)
    VALUES (NEW.asset_guid, NEW.site_id, NEW.asset_id, 'creation', clock_timestamp());
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_control_tower_assets_guid_issue ON control_tower_assets;
CREATE TRIGGER trg_control_tower_assets_guid_issue
    AFTER INSERT ON control_tower_assets
    FOR EACH ROW EXECUTE FUNCTION public.oaw_asset_guid_issue();

-- The ledger is append-only. A row leaves only in the cascade that removes its whole, already absent, site.
CREATE OR REPLACE FUNCTION public.oaw_asset_guid_issuances_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        IF NOT EXISTS (SELECT 1 FROM public.sites WHERE site_id = OLD.site_id) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'asset GUID issuances are append-only' USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_asset_guid_issuances_append_only ON asset_guid_issuances;
CREATE TRIGGER trg_asset_guid_issuances_append_only
    BEFORE UPDATE OR DELETE ON asset_guid_issuances
    FOR EACH ROW EXECUTE FUNCTION public.oaw_asset_guid_issuances_append_only();

DROP TRIGGER IF EXISTS trg_asset_guid_issuances_no_truncate ON asset_guid_issuances;
CREATE TRIGGER trg_asset_guid_issuances_no_truncate
    BEFORE TRUNCATE ON asset_guid_issuances
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_asset_guid_issuances_append_only();

-- Site-bound, namespaced aliases with provenance. The namespace is the adapter type and the server-issued source ID.
-- A source's own asset key identifies one canonical asset in its site; names and addresses are observations that
-- may be shared, change, or conflict, and are never used to merge.
CREATE TABLE IF NOT EXISTS asset_identity_aliases (
    site_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    alias_namespace VARCHAR(160) NOT NULL,
    alias_kind VARCHAR(24) NOT NULL,
    alias_value VARCHAR(255) NOT NULL,
    source_id TEXT NOT NULL,
    adapter_type VARCHAR(32) NOT NULL,
    source_authority VARCHAR(64) NOT NULL,
    first_observed_at TIMESTAMPTZ NOT NULL,
    last_observed_at TIMESTAMPTZ NOT NULL,
    first_collection_id TEXT NOT NULL,
    last_collection_id TEXT NOT NULL,
    observation_count INTEGER NOT NULL,
    PRIMARY KEY (site_id, alias_namespace, alias_kind, alias_value, asset_id),
    FOREIGN KEY (site_id, asset_id) REFERENCES control_tower_assets(site_id, asset_id) ON DELETE CASCADE,
    CHECK (alias_kind IN ('source-asset-id', 'hostname', 'ip-address', 'mac-address')),
    CHECK (alias_namespace ~ '^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9._:-]{1,127}$'),
    CHECK (char_length(alias_value) >= 1),
    CHECK (observation_count >= 1),
    CHECK (first_observed_at <= last_observed_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_asset_identity_aliases_source_key
    ON asset_identity_aliases (site_id, alias_namespace, alias_value) WHERE alias_kind = 'source-asset-id';
CREATE INDEX IF NOT EXISTS idx_asset_identity_aliases_asset
    ON asset_identity_aliases (site_id, asset_id, alias_kind);
CREATE INDEX IF NOT EXISTS idx_asset_identity_aliases_value
    ON asset_identity_aliases (site_id, alias_kind, alias_value);
