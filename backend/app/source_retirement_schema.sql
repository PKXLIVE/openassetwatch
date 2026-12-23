-- Provisional lane-local migration 0026; the final number awaits central reconciliation.
-- Both tables are append-only journals except when their whole site is deleted.
-- Retirement never writes findings, evidence, credentials or sources.
-- In source_retirement_events, odd revisions retire and even revisions re-enable: the state alternates by
-- construction. Comments stay outside table bodies, which the migration contract parser reads item by item.
CREATE TABLE IF NOT EXISTS source_retirement_events (
    site_id TEXT NOT NULL REFERENCES sites(site_id) ON DELETE CASCADE,
    source_key TEXT NOT NULL,
    revision INTEGER NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    request_id TEXT NOT NULL,
    request_sha256 CHAR(64) NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (site_id, source_key, revision),
    UNIQUE (site_id, request_id),
    CHECK (source_key ~ '^(ingestion:src_[0-9a-f]{32}|connector:[a-z0-9][a-z0-9._-]{0,95}:[a-z-]{1,32})$'),
    CHECK (revision BETWEEN 1 AND 1000),
    CHECK (action IN ('retired', 'reenabled')),
    CHECK (actor_role = 'administrator'),
    CHECK (request_id ~ '^[A-Za-z0-9_-]{16,64}$'),
    CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    CHECK (char_length(reason) >= 10),
    CHECK (char_length(reason) <= 500),
    CHECK ((action = 'retired') = (mod(revision, 2) = 1))
);

CREATE TABLE IF NOT EXISTS source_retirement_refusals (
    refusal_id BIGSERIAL PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(site_id) ON DELETE CASCADE,
    source_key TEXT NOT NULL,
    retirement_revision INTEGER NOT NULL,
    route_name TEXT NOT NULL,
    submission_sha256 CHAR(64) NOT NULL,
    item_count INTEGER NOT NULL,
    refused_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (site_id, source_key, retirement_revision)
        REFERENCES source_retirement_events (site_id, source_key, revision),
    UNIQUE (site_id, source_key, retirement_revision, submission_sha256),
    CHECK (route_name ~ '^[a-z0-9][a-z0-9./_-]{0,95}$'),
    CHECK (submission_sha256 ~ '^[0-9a-f]{64}$'),
    CHECK (item_count BETWEEN 0 AND 10000000)
);

CREATE INDEX IF NOT EXISTS idx_source_retirement_refusals_source
    ON source_retirement_refusals (site_id, source_key, refusal_id DESC);

-- Trigger depth alone is not enough: the row's whole site must already be absent.
-- Keep all direct deletes, updates, truncation and other cascades refused.
CREATE OR REPLACE FUNCTION source_retirement_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        IF NOT EXISTS (SELECT 1 FROM public.sites WHERE site_id = OLD.site_id) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'source retirement journals are append-only' USING ERRCODE = '55000';
END;
$$;

DROP TRIGGER IF EXISTS source_retirement_events_append_only ON source_retirement_events;
CREATE TRIGGER source_retirement_events_append_only
    BEFORE UPDATE OR DELETE ON source_retirement_events
    FOR EACH ROW EXECUTE FUNCTION source_retirement_append_only();

DROP TRIGGER IF EXISTS source_retirement_refusals_append_only ON source_retirement_refusals;
CREATE TRIGGER source_retirement_refusals_append_only
    BEFORE UPDATE OR DELETE ON source_retirement_refusals
    FOR EACH ROW EXECUTE FUNCTION source_retirement_append_only();

-- Row triggers do not fire on TRUNCATE.
DROP TRIGGER IF EXISTS source_retirement_events_no_truncate ON source_retirement_events;
CREATE TRIGGER source_retirement_events_no_truncate
    BEFORE TRUNCATE ON source_retirement_events
    FOR EACH STATEMENT EXECUTE FUNCTION source_retirement_append_only();

DROP TRIGGER IF EXISTS source_retirement_refusals_no_truncate ON source_retirement_refusals;
CREATE TRIGGER source_retirement_refusals_no_truncate
    BEFORE TRUNCATE ON source_retirement_refusals
    FOR EACH STATEMENT EXECUTE FUNCTION source_retirement_append_only();
