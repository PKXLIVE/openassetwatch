-- Site-scoped asset ownership: record operator accountability for canonical inventory assets.
-- Migration number 0025: allocated after canonical migrations 0001-0024, which it does not change.
--
-- Additive only. An owner link records that one operator account carries a named responsibility for one
-- canonical inventory asset on one site. Ownership is an operator assertion: it grants no access, changes no
-- asset identity, finding, decision, score or remediation, and nothing reads it automatically.

-- Per-asset ownership revision. Every change to an asset's owners takes this row's lock and advances it, so
-- expected_revision checks and concurrent writers serialize per asset. The row follows its asset; the event history
-- does not. When an asset with the same (site_id, asset_id) appears again, its new row starts at the highest
-- revision already recorded for that pair: base_revision marks where this incarnation's history begins, so
-- revisions never repeat and earlier history is never shown for the new asset. With no row, the revision and the
-- base are both that highest recorded revision (0 for a new asset).
CREATE TABLE IF NOT EXISTS asset_owner_sets (
    site_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    base_revision INTEGER NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (site_id, asset_id),
    FOREIGN KEY (site_id, asset_id) REFERENCES control_tower_assets(site_id, asset_id) ON DELETE CASCADE,
    CHECK (revision BETWEEN 0 AND 2000000000),
    CHECK (base_revision BETWEEN 0 AND revision)
);

-- Owner links. Removal keeps the row with its remover and time; re-adding an owner creates a new link.
-- Links follow their asset: when inventory deletes the asset, its links go with it. The event history below
-- has no foreign key and is kept.
CREATE TABLE IF NOT EXISTS asset_owner_links (
    link_id VARCHAR(36) PRIMARY KEY,
    site_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    owner_id VARCHAR(36) NOT NULL REFERENCES operator_accounts(operator_id),
    role VARCHAR(16) NOT NULL,
    state VARCHAR(16) NOT NULL,
    source VARCHAR(16) NOT NULL,
    reason VARCHAR(500) NOT NULL,
    assigned_by VARCHAR(36) NOT NULL REFERENCES operator_accounts(operator_id),
    assigned_at TIMESTAMPTZ NOT NULL,
    removed_by VARCHAR(36) REFERENCES operator_accounts(operator_id),
    removed_at TIMESTAMPTZ,
    FOREIGN KEY (site_id, asset_id) REFERENCES control_tower_assets(site_id, asset_id) ON DELETE CASCADE,
    CHECK (link_id ~ '^aol_[0-9a-f]{32}$'),
    CHECK (owner_id ~ '^opr_[0-9a-f]{32}$'),
    CHECK (assigned_by ~ '^opr_[0-9a-f]{32}$'),
    CHECK (removed_by ~ '^opr_[0-9a-f]{32}$'),
    CHECK (role IN ('accountable', 'responsible', 'stakeholder', 'informed')),
    CHECK (state IN ('active', 'removed')),
    CHECK (source = 'operator'),
    CHECK (length(btrim(reason)) >= 1),
    CHECK (length(btrim(reason)) <= 500),
    CHECK ((state = 'removed') = (removed_at IS NOT NULL)),
    CHECK ((removed_at IS NULL) = (removed_by IS NULL)),
    CHECK (removed_at IS NULL OR removed_at >= assigned_at)
);

-- One active link per operator per asset, and at most one active accountable owner per asset.
CREATE UNIQUE INDEX IF NOT EXISTS uq_asset_owner_links_active_owner
    ON asset_owner_links (site_id, asset_id, owner_id) WHERE state = 'active';

CREATE UNIQUE INDEX IF NOT EXISTS uq_asset_owner_links_accountable
    ON asset_owner_links (site_id, asset_id) WHERE state = 'active' AND role = 'accountable';

CREATE INDEX IF NOT EXISTS idx_asset_owner_links_owner
    ON asset_owner_links (site_id, owner_id, state);

-- Append-only audit of every ownership change with the actor taken from the session, the actor's authority at
-- write time, and the idempotency receipt. No foreign keys, so the history outlives its asset and site rows.
CREATE TABLE IF NOT EXISTS asset_owner_events (
    event_id BIGSERIAL PRIMARY KEY,
    site_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    link_id VARCHAR(36) NOT NULL,
    revision INTEGER NOT NULL,
    action VARCHAR(16) NOT NULL,
    owner_id VARCHAR(36) NOT NULL,
    role VARCHAR(16) NOT NULL,
    previous_role VARCHAR(16),
    reason VARCHAR(500) NOT NULL,
    actor_id VARCHAR(36) NOT NULL,
    actor_role VARCHAR(16) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    idempotency_digest VARCHAR(64) NOT NULL,
    payload_digest VARCHAR(64) NOT NULL,
    CONSTRAINT uq_asset_owner_events_revision UNIQUE (site_id, asset_id, revision),
    CONSTRAINT uq_asset_owner_events_receipt UNIQUE (site_id, actor_id, idempotency_digest),
    CHECK (revision BETWEEN 1 AND 2000000000),
    CHECK (action IN ('assigned', 'role_changed', 'removed')),
    CHECK (role IN ('accountable', 'responsible', 'stakeholder', 'informed')),
    CHECK (previous_role IN ('accountable', 'responsible', 'stakeholder', 'informed')),
    CHECK ((action = 'assigned') = (previous_role IS NULL)),
    CHECK (action <> 'role_changed' OR role <> previous_role),
    CHECK (action <> 'removed' OR role = previous_role),
    CHECK (actor_role IN ('viewer', 'responder', 'reviewer', 'administrator')),
    CHECK (actor_id ~ '^opr_[0-9a-f]{32}$'),
    CHECK (idempotency_digest ~ '^[0-9a-f]{64}$'),
    CHECK (payload_digest ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS idx_asset_owner_events_asset
    ON asset_owner_events (site_id, asset_id, revision DESC);

CREATE OR REPLACE FUNCTION public.oaw_asset_owner_events_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'asset owner events are append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_asset_owner_events_append_only ON asset_owner_events;
CREATE TRIGGER trg_asset_owner_events_append_only
    BEFORE UPDATE OR DELETE ON asset_owner_events
    FOR EACH ROW EXECUTE FUNCTION public.oaw_asset_owner_events_append_only();

DROP TRIGGER IF EXISTS trg_asset_owner_events_no_truncate ON asset_owner_events;
CREATE TRIGGER trg_asset_owner_events_no_truncate
    BEFORE TRUNCATE ON asset_owner_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_asset_owner_events_append_only();
