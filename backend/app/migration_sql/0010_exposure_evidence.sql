-- Service exposure evidence (CTEM-GAP-03).
-- Additive only. An evidence record states that an operator reviewed
-- configuration and concluded whether one service on one asset of one site is
-- reachable from one network boundary, as observed at a stated time and valid
-- until a stated time. Records are immutable: a later review supersedes an
-- earlier record and a mistaken record is withdrawn, so what was known at a
-- past cutoff can be derived again. Nothing here changes findings, evidence,
-- risk scores, decisions, or work tracking.

-- One row per service with evidence; its revision orders every change to that
-- service's evidence and backs expected_revision checks.
CREATE TABLE IF NOT EXISTS exposure_evidence_subjects (
    site_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    service_key VARCHAR(16) NOT NULL,
    revision INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (site_id, asset_id, service_key),
    FOREIGN KEY (site_id, asset_id)
        REFERENCES control_tower_assets(site_id, asset_id) ON DELETE CASCADE,
    CHECK (
        CASE WHEN service_key ~ '^(tcp|udp|sctp)/[1-9][0-9]{0,4}$'
            THEN split_part(service_key, '/', 2)::INTEGER <= 65535
            ELSE FALSE
        END
    ),
    CHECK (revision >= 1),
    CHECK (updated_at >= created_at)
);

-- Immutable evidence records. A record is superseded at most once, and only by
-- a record of the same site, asset, service, and boundary.
CREATE TABLE IF NOT EXISTS exposure_evidence (
    evidence_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    service_key VARCHAR(16) NOT NULL,
    boundary VARCHAR(16) NOT NULL,
    assertion VARCHAR(16) NOT NULL,
    evidence_kind VARCHAR(32) NOT NULL,
    evidence_reference VARCHAR(200) NOT NULL,
    reviewer_label VARCHAR(120) NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    reason VARCHAR(500) NOT NULL,
    supersedes_evidence_id TEXT,
    principal VARCHAR(64) NOT NULL,
    actor_verification VARCHAR(16) NOT NULL DEFAULT 'unverified',
    UNIQUE (evidence_id, site_id, asset_id, service_key),
    UNIQUE (evidence_id, site_id, asset_id, service_key, boundary),
    UNIQUE (supersedes_evidence_id),
    FOREIGN KEY (site_id, asset_id, service_key)
        REFERENCES exposure_evidence_subjects(site_id, asset_id, service_key) ON DELETE CASCADE,
    FOREIGN KEY (supersedes_evidence_id, site_id, asset_id, service_key, boundary)
        REFERENCES exposure_evidence(evidence_id, site_id, asset_id, service_key, boundary) ON DELETE CASCADE,
    CHECK (evidence_id ~ '^exv_[0-9a-f]{32}$'),
    CHECK (boundary IN ('internet', 'external', 'internal')),
    CHECK (assertion IN ('reachable', 'segmented', 'not-reachable')),
    CHECK (evidence_kind IN ('configuration-review')),
    CHECK (supersedes_evidence_id IS NULL OR supersedes_evidence_id <> evidence_id),
    CHECK (observed_at <= recorded_at),
    CHECK (valid_until > recorded_at),
    CHECK ((valid_until - observed_at) <= '180 days'::interval),
    CHECK (principal = 'api-admin-token'),
    CHECK (actor_verification = 'unverified')
);

-- Append-only audit of every recording and withdrawal, one per subject
-- revision. record_digest is the SHA-256 of every field of the record the
-- event refers to, as written, so a record that no longer matches its history
-- is detected.
CREATE TABLE IF NOT EXISTS exposure_evidence_events (
    event_id BIGSERIAL PRIMARY KEY,
    site_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    service_key VARCHAR(16) NOT NULL,
    revision INTEGER NOT NULL,
    event_type VARCHAR(16) NOT NULL,
    evidence_id TEXT NOT NULL,
    record_digest VARCHAR(64) NOT NULL,
    actor_label VARCHAR(120) NOT NULL,
    reason VARCHAR(500) NOT NULL,
    principal VARCHAR(64) NOT NULL,
    actor_verification VARCHAR(16) NOT NULL DEFAULT 'unverified',
    occurred_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, asset_id, service_key, revision),
    UNIQUE (evidence_id, event_type),
    FOREIGN KEY (evidence_id, site_id, asset_id, service_key)
        REFERENCES exposure_evidence(evidence_id, site_id, asset_id, service_key) ON DELETE CASCADE,
    CHECK (revision >= 1),
    CHECK (event_type IN ('recorded', 'withdrawn')),
    CHECK (record_digest ~ '^[0-9a-f]{64}$'),
    CHECK (principal = 'api-admin-token'),
    CHECK (actor_verification = 'unverified')
);

CREATE INDEX IF NOT EXISTS idx_exposure_evidence_service_recorded
    ON exposure_evidence (site_id, asset_id, service_key, recorded_at);

CREATE INDEX IF NOT EXISTS idx_exposure_evidence_events_site_occurred
    ON exposure_evidence_events (site_id, occurred_at DESC);

-- Evidence and events are append-only. Direct UPDATE, DELETE, and TRUNCATE
-- are rejected; only the referential cascade that removes a whole asset may
-- remove rows.
CREATE OR REPLACE FUNCTION public.oaw_exposure_evidence_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'exposure evidence is append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_exposure_evidence_append_only
    ON exposure_evidence;
CREATE TRIGGER trg_exposure_evidence_append_only
    BEFORE UPDATE OR DELETE ON exposure_evidence
    FOR EACH ROW EXECUTE FUNCTION public.oaw_exposure_evidence_append_only();

DROP TRIGGER IF EXISTS trg_exposure_evidence_no_truncate
    ON exposure_evidence;
CREATE TRIGGER trg_exposure_evidence_no_truncate
    BEFORE TRUNCATE ON exposure_evidence
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_exposure_evidence_append_only();

DROP TRIGGER IF EXISTS trg_exposure_evidence_events_append_only
    ON exposure_evidence_events;
CREATE TRIGGER trg_exposure_evidence_events_append_only
    BEFORE UPDATE OR DELETE ON exposure_evidence_events
    FOR EACH ROW EXECUTE FUNCTION public.oaw_exposure_evidence_append_only();

DROP TRIGGER IF EXISTS trg_exposure_evidence_events_no_truncate
    ON exposure_evidence_events;
CREATE TRIGGER trg_exposure_evidence_events_no_truncate
    BEFORE TRUNCATE ON exposure_evidence_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_exposure_evidence_append_only();

-- Deleting a subject would cascade to its evidence. A subject is removed only
-- by the cascade that removes its asset.
CREATE OR REPLACE FUNCTION public.oaw_exposure_evidence_subjects_cascade_only_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'exposure evidence subjects are removed only with their asset'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_exposure_evidence_subjects_cascade_only_delete
    ON exposure_evidence_subjects;
CREATE TRIGGER trg_exposure_evidence_subjects_cascade_only_delete
    BEFORE DELETE ON exposure_evidence_subjects
    FOR EACH ROW EXECUTE FUNCTION public.oaw_exposure_evidence_subjects_cascade_only_delete();
