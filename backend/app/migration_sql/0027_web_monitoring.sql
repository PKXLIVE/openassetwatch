-- Web page monitoring from recorded captures (EXPERIMENTAL).
-- Provisional serial version 0027, placed after 0026; the final version is fixed
-- when this lane is released. Idempotent and additive only: nothing here changes an
-- existing table. Watches name one canonical
-- page URL of one site; captures are immutable imported metadata (status,
-- content type, digests, script references without query values); events
-- are an append-only, digest-chained audit of every change. No page body,
-- text, query value, or image is stored.

-- One row per watched page. Only enabled, revision and updated_at change, and
-- revision advances by exactly one per change.
CREATE TABLE IF NOT EXISTS web_monitor_watches (
    watch_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(site_id) ON DELETE CASCADE,
    url VARCHAR(2048) NOT NULL,
    scheme VARCHAR(5) NOT NULL,
    host VARCHAR(253) NOT NULL,
    port INTEGER NOT NULL,
    source VARCHAR(64) NOT NULL,
    asset_id TEXT,
    enabled BOOLEAN NOT NULL,
    revision INTEGER NOT NULL,
    created_by VARCHAR(36) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, url),
    UNIQUE (watch_id, site_id),
    CHECK (watch_id ~ '^wmw_[0-9a-f]{32}$'),
    CHECK (scheme IN ('http', 'https')),
    CHECK (port BETWEEN 1 AND 65535),
    CHECK (source ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    CHECK (created_by ~ '^opr_[0-9a-f]{32}$'),
    CHECK (revision >= 1),
    CHECK (updated_at >= created_at)
);

CREATE INDEX IF NOT EXISTS idx_web_monitor_watches_site
    ON web_monitor_watches (site_id, url);

-- Immutable capture metadata. (site_id, source, source_record_id) identifies
-- one imported record, so an identical replay is recognized and a different
-- body under the same identity is refused.
-- Only a usable capture keeps content; failed fetches and off-subject
-- redirects keep none.
CREATE TABLE IF NOT EXISTS web_monitor_captures (
    capture_id TEXT PRIMARY KEY,
    watch_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    source VARCHAR(64) NOT NULL,
    source_record_id VARCHAR(128) NOT NULL,
    request_sha256 VARCHAR(64) NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    recorded_by VARCHAR(36) NOT NULL,
    outcome VARCHAR(32) NOT NULL,
    kind VARCHAR(8),
    status_code INTEGER NOT NULL,
    content_type VARCHAR(200),
    final_url VARCHAR(2048),
    body_sha256 VARCHAR(64),
    body_bytes BIGINT,
    truncated BOOLEAN NOT NULL,
    scripts JSONB NOT NULL,
    screenshot_sha256 VARCHAR(64),
    content_hash VARCHAR(64),
    scope_id TEXT NOT NULL,
    scope_revision INTEGER NOT NULL,
    UNIQUE (site_id, source, source_record_id),
    UNIQUE (capture_id, watch_id, site_id),
    FOREIGN KEY (watch_id, site_id) REFERENCES web_monitor_watches(watch_id, site_id) ON DELETE CASCADE,
    CHECK (capture_id ~ '^wmc_[0-9a-f]{32}$'),
    CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    CHECK (recorded_by ~ '^opr_[0-9a-f]{32}$'),
    CHECK (outcome IN ('captured', 'no-content', 'fetch-failed', 'redirected-off-subject')),
    CHECK (kind IS NULL OR (kind IN ('html', 'script', 'other'))),
    CHECK (status_code BETWEEN 0 AND 599),
    CHECK (body_sha256 IS NULL OR body_sha256 ~ '^[0-9a-f]{64}$'),
    CHECK (screenshot_sha256 IS NULL OR screenshot_sha256 ~ '^[0-9a-f]{64}$'),
    CHECK (content_hash IS NULL OR content_hash ~ '^[0-9a-f]{64}$'),
    CHECK (body_bytes IS NULL OR body_bytes >= 0),
    CHECK (jsonb_typeof(scripts) = 'array' AND jsonb_array_length(scripts) <= 200),
    CHECK ((outcome = 'captured') = (content_hash IS NOT NULL AND body_sha256 IS NOT NULL AND kind IS NOT NULL)),
    CHECK (outcome = 'captured' OR jsonb_array_length(scripts) = 0 AND screenshot_sha256 IS NULL),
    CHECK (captured_at <= recorded_at),
    CHECK (scope_revision >= 1)
);

CREATE INDEX IF NOT EXISTS idx_web_monitor_captures_watch
    ON web_monitor_captures (watch_id, captured_at);

-- Append-only audit, one event per watch revision. subject_digest is the
-- digest of the watch state or capture the event wrote; event_digest chains
-- each event to the previous one from a genesis digest of zeros.
CREATE TABLE IF NOT EXISTS web_monitor_events (
    event_id BIGSERIAL PRIMARY KEY,
    watch_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    event_type VARCHAR(24) NOT NULL,
    capture_id TEXT,
    subject_digest VARCHAR(64) NOT NULL,
    actor_id VARCHAR(36) NOT NULL,
    reason VARCHAR(500) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    previous_digest VARCHAR(64) NOT NULL,
    event_digest VARCHAR(64) NOT NULL,
    UNIQUE (watch_id, revision),
    UNIQUE (capture_id, event_type),
    FOREIGN KEY (watch_id, site_id) REFERENCES web_monitor_watches(watch_id, site_id) ON DELETE CASCADE,
    FOREIGN KEY (capture_id, watch_id, site_id)
        REFERENCES web_monitor_captures(capture_id, watch_id, site_id) ON DELETE CASCADE,
    CHECK (revision >= 1),
    CHECK (event_type IN ('created', 'paused', 'resumed', 'capture-recorded', 'capture-withdrawn')),
    CHECK ((capture_id IS NULL) = (event_type IN ('created', 'paused', 'resumed'))),
    CHECK (actor_id ~ '^opr_[0-9a-f]{32}$'),
    CHECK (subject_digest ~ '^[0-9a-f]{64}$'),
    CHECK (previous_digest ~ '^[0-9a-f]{64}$'),
    CHECK (event_digest ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS idx_web_monitor_events_site_occurred
    ON web_monitor_events (site_id, occurred_at DESC);

-- Captures and events are append-only. Direct UPDATE, DELETE and TRUNCATE are
-- rejected; only the referential cascade that removes a whole site may remove
-- rows.
CREATE OR REPLACE FUNCTION public.oaw_web_monitor_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1
        AND NOT EXISTS (SELECT 1 FROM public.sites WHERE site_id = OLD.site_id) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'web monitoring history is append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_web_monitor_captures_append_only ON web_monitor_captures;
CREATE TRIGGER trg_web_monitor_captures_append_only
    BEFORE UPDATE OR DELETE ON web_monitor_captures
    FOR EACH ROW EXECUTE FUNCTION public.oaw_web_monitor_append_only();

DROP TRIGGER IF EXISTS trg_web_monitor_captures_no_truncate ON web_monitor_captures;
CREATE TRIGGER trg_web_monitor_captures_no_truncate
    BEFORE TRUNCATE ON web_monitor_captures
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_web_monitor_append_only();

DROP TRIGGER IF EXISTS trg_web_monitor_events_append_only ON web_monitor_events;
CREATE TRIGGER trg_web_monitor_events_append_only
    BEFORE UPDATE OR DELETE ON web_monitor_events
    FOR EACH ROW EXECUTE FUNCTION public.oaw_web_monitor_append_only();

DROP TRIGGER IF EXISTS trg_web_monitor_events_no_truncate ON web_monitor_events;
CREATE TRIGGER trg_web_monitor_events_no_truncate
    BEFORE TRUNCATE ON web_monitor_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_web_monitor_append_only();

DROP TRIGGER IF EXISTS trg_web_monitor_watches_no_truncate ON web_monitor_watches;
CREATE TRIGGER trg_web_monitor_watches_no_truncate
    BEFORE TRUNCATE ON web_monitor_watches
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_web_monitor_append_only();

-- A watch keeps its identity. Only enabled, revision (+1) and updated_at (not
-- backwards) may change; it is deleted only by the cascade from its site.
CREATE OR REPLACE FUNCTION public.oaw_web_monitor_watch_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF pg_trigger_depth() > 1
            AND NOT EXISTS (SELECT 1 FROM public.sites WHERE site_id = OLD.site_id) THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'web monitoring watches are removed only with their site'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.watch_id IS DISTINCT FROM OLD.watch_id OR NEW.site_id IS DISTINCT FROM OLD.site_id
        OR NEW.url IS DISTINCT FROM OLD.url OR NEW.scheme IS DISTINCT FROM OLD.scheme
        OR NEW.host IS DISTINCT FROM OLD.host OR NEW.port IS DISTINCT FROM OLD.port
        OR NEW.source IS DISTINCT FROM OLD.source OR NEW.asset_id IS DISTINCT FROM OLD.asset_id
        OR NEW.created_by IS DISTINCT FROM OLD.created_by OR NEW.created_at IS DISTINCT FROM OLD.created_at
        OR NEW.revision <> OLD.revision + 1 OR NEW.updated_at < OLD.updated_at THEN
        RAISE EXCEPTION 'a web monitoring watch keeps its identity and advances one revision at a time'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_web_monitor_watches_guard ON web_monitor_watches;
CREATE TRIGGER trg_web_monitor_watches_guard
    BEFORE UPDATE OR DELETE ON web_monitor_watches
    FOR EACH ROW EXECUTE FUNCTION public.oaw_web_monitor_watch_guard();
