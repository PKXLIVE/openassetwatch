-- Router connectors: provider-independent, read-only router and mesh-network inventory connectors.
-- Additive tables, plus one widening of the canonical ingestion vocabulary so router-reported inventory is
-- admitted under its own source authority (authenticated-router-connector, trust 70, below passive sensors).
-- Provider session material is stored only sealed (AES-256-GCM, key outside the database); verification codes
-- and account identifiers are never stored. Existing rows are not rewritten.

ALTER TABLE canonical_ingestion_sources
    DROP CONSTRAINT canonical_ingestion_sources_source_type_check,
    ADD CONSTRAINT canonical_ingestion_sources_source_type_check CHECK (
        source_type IN ('endpoint-agent', 'passive-sensor', 'router-connector', 'legacy-collector', 'transitional')
    );
ALTER TABLE canonical_ingestion_sources
    DROP CONSTRAINT canonical_ingestion_sources_adapter_type_check,
    ADD CONSTRAINT canonical_ingestion_sources_adapter_type_check CHECK (
        adapter_type IN ('endpoint-agent', 'passive-sensor', 'router-connector', 'python-collector', 'transitional-local')
    );
ALTER TABLE canonical_ingestion_sources
    DROP CONSTRAINT canonical_ingestion_sources_source_authority_check,
    ADD CONSTRAINT canonical_ingestion_sources_source_authority_check CHECK (
        source_authority IN ('authenticated-endpoint', 'authenticated-passive-sensor', 'authenticated-router-connector', 'legacy-collector', 'untrusted-transitional')
    );
ALTER TABLE canonical_inventory_collections
    DROP CONSTRAINT canonical_inventory_collections_adapter_type_check,
    ADD CONSTRAINT canonical_inventory_collections_adapter_type_check CHECK (
        adapter_type IN ('endpoint-agent', 'passive-sensor', 'router-connector', 'python-collector', 'transitional-local')
    );
ALTER TABLE canonical_asset_authority
    DROP CONSTRAINT canonical_asset_authority_adapter_type_check,
    ADD CONSTRAINT canonical_asset_authority_adapter_type_check CHECK (
        adapter_type IN ('endpoint-agent', 'passive-sensor', 'router-connector', 'python-collector', 'transitional-local')
    );
ALTER TABLE canonical_asset_authority
    DROP CONSTRAINT canonical_asset_authority_source_authority_check,
    ADD CONSTRAINT canonical_asset_authority_source_authority_check CHECK (
        source_authority IN ('authenticated-endpoint', 'authenticated-passive-sensor', 'authenticated-router-connector', 'legacy-collector', 'untrusted-transitional')
    );
ALTER TABLE ingestion_compatibility_events
    DROP CONSTRAINT ingestion_compatibility_events_adapter_type_check,
    ADD CONSTRAINT ingestion_compatibility_events_adapter_type_check CHECK (
        adapter_type IN ('endpoint-agent', 'passive-sensor', 'router-connector', 'python-collector', 'transitional-local')
    );

CREATE TABLE IF NOT EXISTS router_connectors (
    connector_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    provider TEXT NOT NULL,
    status TEXT NOT NULL,
    account_hint TEXT,
    network_ref TEXT,
    network_name TEXT,
    session_sealed BYTEA,
    session_generation TEXT,
    challenge_expires_at TIMESTAMPTZ,
    verification_attempts INTEGER NOT NULL DEFAULT 0,
    sync_interval_seconds INTEGER NOT NULL DEFAULT 900,
    next_sync_at TIMESTAMPTZ,
    last_attempt_at TIMESTAMPTZ,
    collecting_until TIMESTAMPTZ,
    last_success_at TIMESTAMPTZ,
    last_error_code TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    device_count INTEGER,
    node_count INTEGER,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (connector_id ~ '^rtc_[0-9a-f]{32}$'),
    CHECK (provider ~ '^[a-z][a-z0-9-]{1,31}$'),
    CHECK (status IN ('verification_pending', 'network_selection', 'active', 'reauthorization_required', 'disconnected')),
    CHECK (account_hint IS NULL OR char_length(account_hint) <= 80),
    CHECK (network_ref IS NULL OR network_ref ~ '^[A-Za-z0-9._:-]{1,64}$'),
    CHECK (network_name IS NULL OR char_length(network_name) <= 120),
    CHECK ((session_sealed IS NULL) = (session_generation IS NULL)),
    CHECK (session_generation IS NULL OR session_generation ~ '^rcs_[0-9a-f]{32}$'),
    CHECK ((status IN ('verification_pending', 'network_selection', 'active')) = (session_sealed IS NOT NULL)),
    CHECK (status <> 'active' OR network_ref IS NOT NULL),
    CHECK (session_sealed IS NULL OR octet_length(session_sealed) <= 8192),
    CHECK (verification_attempts >= 0 AND verification_attempts <= 100),
    CHECK (sync_interval_seconds >= 300 AND sync_interval_seconds <= 86400),
    CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z0-9_]{1,64}$'),
    CHECK (consecutive_failures >= 0),
    CHECK (device_count IS NULL OR device_count >= 0),
    CHECK (node_count IS NULL OR node_count >= 0),
    CHECK (char_length(created_by) >= 1 AND char_length(created_by) <= 160)
);
CREATE INDEX IF NOT EXISTS router_connectors_site ON router_connectors(site_id);
CREATE INDEX IF NOT EXISTS router_connectors_due ON router_connectors(next_sync_at) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS router_connector_events (
    event_id BIGSERIAL PRIMARY KEY,
    connector_id TEXT NOT NULL REFERENCES router_connectors(connector_id),
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    event TEXT NOT NULL,
    actor TEXT NOT NULL,
    detail_code TEXT,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (event ~ '^[a-z_]{1,48}$'),
    CHECK (char_length(actor) >= 1 AND char_length(actor) <= 160),
    CHECK (detail_code IS NULL OR detail_code ~ '^[a-z0-9_]{1,64}$')
);
CREATE INDEX IF NOT EXISTS router_connector_events_connector ON router_connector_events(connector_id, event_id);

CREATE TABLE IF NOT EXISTS router_connector_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    connector_id TEXT NOT NULL REFERENCES router_connectors(connector_id),
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    collected_at TIMESTAMPTZ NOT NULL,
    snapshot_sha256 TEXT NOT NULL,
    device_count INTEGER NOT NULL,
    node_count INTEGER NOT NULL,
    canonical_collection_id TEXT,
    snapshot JSONB NOT NULL,
    CHECK (snapshot_id ~ '^rsn_[0-9a-f]{32}$'),
    CHECK (snapshot_sha256 ~ '^[0-9a-f]{64}$'),
    CHECK (device_count >= 0 AND node_count >= 0),
    CHECK (canonical_collection_id IS NULL OR canonical_collection_id ~ '^col_[0-9a-f]{32}$')
);
CREATE INDEX IF NOT EXISTS router_connector_snapshots_connector ON router_connector_snapshots(connector_id, collected_at DESC);
