-- Asset duplicate identification and reviewed identity merge.
--
-- A merge never deletes or re-keys an asset, finding, component or evidence
-- row: finding dedupe keys and component identities are deterministic
-- functions of the asset identifier, and deleting an asset cascades into its
-- evidence. A merge records lineage (retired -> survivor) and an immutable
-- per-reference reconciliation ledger in one transaction.

CREATE TABLE IF NOT EXISTS asset_duplicate_candidates (
    candidate_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    asset_a TEXT NOT NULL,
    asset_b TEXT NOT NULL,
    detector_version VARCHAR(40) NOT NULL,
    confidence VARCHAR(8) NOT NULL,
    score INTEGER NOT NULL,
    evaluation_json JSONB NOT NULL,
    evidence_digest CHAR(64) NOT NULL,
    state VARCHAR(12) NOT NULL,
    revision INTEGER NOT NULL,
    dismissed_reason VARCHAR(500),
    first_detected_at TIMESTAMPTZ NOT NULL,
    last_refreshed_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, asset_a, asset_b),
    UNIQUE (site_id, candidate_id),
    CHECK (candidate_id ~ '^adc_[0-9a-f]{32}$'),
    CHECK (asset_a < asset_b),
    CHECK (confidence IN ('high', 'medium', 'low')),
    CHECK (score BETWEEN 1 AND 100),
    CHECK (jsonb_typeof(evaluation_json) = 'object'),
    CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
    CHECK (state IN ('open', 'dismissed', 'merged', 'superseded')),
    CHECK (revision BETWEEN 1 AND 1000000)
);

CREATE INDEX IF NOT EXISTS idx_asset_duplicate_candidates_site_state
    ON asset_duplicate_candidates (site_id, state, score DESC, candidate_id);

CREATE TABLE IF NOT EXISTS asset_identity_merges (
    merge_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    candidate_id TEXT NOT NULL,
    survivor_asset_id TEXT NOT NULL,
    retired_asset_id TEXT NOT NULL,
    state VARCHAR(10) NOT NULL,
    revision INTEGER NOT NULL,
    preview_digest CHAR(64) NOT NULL,
    idempotency_key VARCHAR(80) NOT NULL,
    request_digest CHAR(64) NOT NULL,
    conflicts_acknowledged BOOLEAN NOT NULL,
    reason VARCHAR(500) NOT NULL,
    actor_id VARCHAR(64) NOT NULL,
    retired_snapshot_json JSONB NOT NULL,
    survivor_snapshot_json JSONB NOT NULL,
    merged_at TIMESTAMPTZ NOT NULL,
    reverted_at TIMESTAMPTZ,
    reverted_by VARCHAR(64),
    revert_reason VARCHAR(500),
    UNIQUE (site_id, idempotency_key),
    FOREIGN KEY (site_id, candidate_id) REFERENCES asset_duplicate_candidates(site_id, candidate_id),
    CHECK (merge_id ~ '^adm_[0-9a-f]{32}$'),
    CHECK (survivor_asset_id <> retired_asset_id),
    CHECK (state IN ('merged', 'reverted')),
    CHECK (revision BETWEEN 1 AND 2),
    CHECK (preview_digest ~ '^[0-9a-f]{64}$'),
    CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    CHECK (idempotency_key ~ '^[A-Za-z0-9._:-]{16,80}$'),
    CHECK (jsonb_typeof(retired_snapshot_json) = 'object'),
    CHECK (jsonb_typeof(survivor_snapshot_json) = 'object'),
    CHECK ((state = 'merged' AND reverted_at IS NULL AND reverted_by IS NULL)
        OR (state = 'reverted' AND reverted_at IS NOT NULL AND reverted_by IS NOT NULL))
);

-- An identity is retired into at most one survivor at a time.
CREATE UNIQUE INDEX IF NOT EXISTS uq_asset_identity_merges_active_retired
    ON asset_identity_merges (site_id, retired_asset_id) WHERE state = 'merged';
CREATE INDEX IF NOT EXISTS idx_asset_identity_merges_site_survivor
    ON asset_identity_merges (site_id, survivor_asset_id, state);

CREATE TABLE IF NOT EXISTS asset_identity_merge_references (
    merge_id TEXT NOT NULL REFERENCES asset_identity_merges(merge_id),
    reference_kind VARCHAR(24) NOT NULL,
    reference_id TEXT NOT NULL,
    disposition VARCHAR(32) NOT NULL,
    counterpart_id TEXT,
    snapshot_json JSONB NOT NULL,
    PRIMARY KEY (merge_id, reference_kind, reference_id),
    CHECK (reference_kind IN ('finding', 'component', 'classification', 'vulnerability-match',
                              'exposure-subject', 'importance')),
    CHECK (disposition IN ('same-rule-on-survivor', 'unique-to-retired', 'equivalent-on-survivor',
                           'retained-distinct', 'survivor-authoritative', 'carried-for-review')),
    CHECK (jsonb_typeof(snapshot_json) = 'object')
);

CREATE TABLE IF NOT EXISTS asset_duplicate_events (
    event_id BIGSERIAL PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    candidate_id TEXT,
    merge_id TEXT,
    event_type VARCHAR(24) NOT NULL,
    revision INTEGER NOT NULL,
    actor_id VARCHAR(64) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    details_json JSONB NOT NULL,
    CHECK (event_type IN ('detected', 'evidence-changed', 'reopened', 'superseded', 'dismissed',
                          'restored', 'merged', 'reverted')),
    CHECK (candidate_id IS NOT NULL OR merge_id IS NOT NULL),
    CHECK (jsonb_typeof(details_json) = 'object')
);

CREATE INDEX IF NOT EXISTS idx_asset_duplicate_events_site
    ON asset_duplicate_events (site_id, event_id DESC);

CREATE OR REPLACE FUNCTION public.oaw_asset_duplicate_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'asset duplicate audit and reconciliation records are append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_asset_duplicate_events_append_only ON asset_duplicate_events;
CREATE TRIGGER trg_asset_duplicate_events_append_only
    BEFORE UPDATE OR DELETE ON asset_duplicate_events
    FOR EACH ROW EXECUTE FUNCTION public.oaw_asset_duplicate_append_only();
DROP TRIGGER IF EXISTS trg_asset_duplicate_events_no_truncate ON asset_duplicate_events;
CREATE TRIGGER trg_asset_duplicate_events_no_truncate
    BEFORE TRUNCATE ON asset_duplicate_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_asset_duplicate_append_only();

DROP TRIGGER IF EXISTS trg_asset_identity_merge_references_append_only ON asset_identity_merge_references;
CREATE TRIGGER trg_asset_identity_merge_references_append_only
    BEFORE UPDATE OR DELETE ON asset_identity_merge_references
    FOR EACH ROW EXECUTE FUNCTION public.oaw_asset_duplicate_append_only();
DROP TRIGGER IF EXISTS trg_asset_identity_merge_references_no_truncate ON asset_identity_merge_references;
CREATE TRIGGER trg_asset_identity_merge_references_no_truncate
    BEFORE TRUNCATE ON asset_identity_merge_references
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_asset_duplicate_append_only();

-- A merge row is never deleted; only its state may move merged -> reverted.
CREATE OR REPLACE FUNCTION public.oaw_asset_identity_merges_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'asset identity merges are never deleted' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state <> 'merged' OR NEW.state <> 'reverted' OR NEW.revision <> OLD.revision + 1
       OR NEW.merge_id <> OLD.merge_id OR NEW.site_id <> OLD.site_id OR NEW.candidate_id <> OLD.candidate_id
       OR NEW.survivor_asset_id <> OLD.survivor_asset_id OR NEW.retired_asset_id <> OLD.retired_asset_id
       OR NEW.preview_digest <> OLD.preview_digest OR NEW.idempotency_key <> OLD.idempotency_key
       OR NEW.request_digest <> OLD.request_digest OR NEW.actor_id <> OLD.actor_id
       OR NEW.merged_at <> OLD.merged_at OR NEW.reason <> OLD.reason
       OR NEW.conflicts_acknowledged <> OLD.conflicts_acknowledged
       OR NEW.retired_snapshot_json <> OLD.retired_snapshot_json
       OR NEW.survivor_snapshot_json <> OLD.survivor_snapshot_json THEN
        RAISE EXCEPTION 'asset identity merges change only by reversal' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_asset_identity_merges_guard ON asset_identity_merges;
CREATE TRIGGER trg_asset_identity_merges_guard
    BEFORE UPDATE OR DELETE ON asset_identity_merges
    FOR EACH ROW EXECUTE FUNCTION public.oaw_asset_identity_merges_guard();
DROP TRIGGER IF EXISTS trg_asset_identity_merges_no_truncate ON asset_identity_merges;
CREATE TRIGGER trg_asset_identity_merges_no_truncate
    BEFORE TRUNCATE ON asset_identity_merges
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_asset_duplicate_append_only();
