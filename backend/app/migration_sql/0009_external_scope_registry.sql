-- Verified external scope registry (CTEM-GAP-03, ADR-0002 AD-02).
-- Additive only. A scope record states that an operator verified, for one
-- site, that an exact domain, hostname, public address, network, or
-- autonomous system may be the subject of future read-only external
-- enrichment. It is not discovered evidence and never changes findings,
-- evidence, risk scores, decisions, or work tracking. Nothing reads it yet
-- except the registry's own guard; no provider adapter exists.
--
-- Matching is exact: a record authorizes only its own canonical value.

CREATE TABLE IF NOT EXISTS external_scopes (
    scope_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(site_id) ON DELETE CASCADE,
    scope_type VARCHAR(16) NOT NULL,
    scope_value VARCHAR(300) NOT NULL,
    status VARCHAR(16) NOT NULL,
    allowed_capabilities JSONB NOT NULL,
    blocked_providers JSONB NOT NULL,
    retention_days INTEGER NOT NULL,
    raw_payload_retention VARCHAR(16) NOT NULL,
    requester_label VARCHAR(120) NOT NULL,
    approver_label VARCHAR(120),
    verification_method VARCHAR(48),
    evidence_reference VARCHAR(200),
    evidence_covers JSONB,
    approved_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    reason VARCHAR(500) NOT NULL,
    revision INTEGER NOT NULL,
    principal VARCHAR(64) NOT NULL,
    actor_verification VARCHAR(16) NOT NULL DEFAULT 'unverified',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, scope_type, scope_value),
    UNIQUE (scope_id, site_id),
    CHECK (scope_id ~ '^scp_[0-9a-f]{32}$'),
    CHECK (scope_type IN ('root-domain', 'fqdn', 'public-ip', 'cidr', 'asn')),
    CHECK (status IN ('proposed', 'verified', 'rejected')),
    CHECK (jsonb_typeof(allowed_capabilities) = 'array' AND jsonb_array_length(allowed_capabilities) >= 1),
    CHECK (jsonb_typeof(blocked_providers) = 'array'),
    CHECK (evidence_covers IS NULL OR jsonb_typeof(evidence_covers) = 'array'),
    CHECK (retention_days BETWEEN 1 AND 3650),
    CHECK (raw_payload_retention IN ('discard', 'retain')),
    CHECK (
        verification_method IS NULL
        OR (verification_method IN (
            'owner-attestation',
            'customer-attestation',
            'administrator-ownership-record-review',
            'administrator-authorization-record-review'
        ))
    ),
    CHECK (
        status <> 'verified'
        OR approver_label IS NOT NULL
        AND verification_method IS NOT NULL
        AND evidence_reference IS NOT NULL
        AND evidence_covers IS NOT NULL
        AND evidence_covers @> jsonb_build_array(scope_value)
        AND approved_at IS NOT NULL
        AND expires_at IS NOT NULL
        AND expires_at > approved_at
    ),
    CHECK (
        status <> 'proposed'
        OR approver_label IS NULL
        AND verification_method IS NULL
        AND evidence_reference IS NULL
        AND evidence_covers IS NULL
        AND approved_at IS NULL
        AND expires_at IS NULL
    ),
    CHECK (revision >= 1),
    CHECK (principal = 'api-admin-token'),
    CHECK (actor_verification = 'unverified'),
    CHECK (updated_at >= created_at)
);

-- Append-only history: every proposal, verification, renewal, and rejection,
-- with a full snapshot of what the record became. Requester, approver, and
-- the event's own actor are kept separately.
-- A verification or renewal must name its approver, who is also its actor;
-- the check spells out NOT NULL because a comparison with NULL would pass.
CREATE TABLE IF NOT EXISTS external_scope_events (
    event_id BIGSERIAL PRIMARY KEY,
    scope_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    event_type VARCHAR(16) NOT NULL,
    previous_status VARCHAR(16),
    status VARCHAR(16) NOT NULL,
    scope_type VARCHAR(16) NOT NULL,
    scope_value VARCHAR(300) NOT NULL,
    allowed_capabilities JSONB NOT NULL,
    blocked_providers JSONB NOT NULL,
    retention_days INTEGER NOT NULL,
    raw_payload_retention VARCHAR(16) NOT NULL,
    verification_method VARCHAR(48),
    evidence_reference VARCHAR(200),
    evidence_covers JSONB,
    approved_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    reason VARCHAR(500) NOT NULL,
    principal VARCHAR(64) NOT NULL,
    requester_label VARCHAR(120) NOT NULL,
    approver_label VARCHAR(120),
    actor_label VARCHAR(120) NOT NULL,
    actor_verification VARCHAR(16) NOT NULL DEFAULT 'unverified',
    occurred_at TIMESTAMPTZ NOT NULL,
    UNIQUE (scope_id, revision),
    FOREIGN KEY (scope_id, site_id)
        REFERENCES external_scopes(scope_id, site_id) ON DELETE CASCADE,
    CHECK (revision >= 1),
    CHECK (event_type IN ('proposed', 'verified', 'renewed', 'rejected')),
    CHECK (status IN ('proposed', 'verified', 'rejected')),
    CHECK (previous_status IS NULL OR (previous_status IN ('proposed', 'verified', 'rejected'))),
    CHECK ((revision = 1) = (previous_status IS NULL)),
    CHECK (event_type <> 'proposed' OR status = 'proposed' AND (previous_status IS NULL OR previous_status = 'rejected')),
    CHECK (event_type <> 'verified' OR status = 'verified' AND previous_status = 'proposed'),
    CHECK (event_type <> 'renewed' OR status = 'verified' AND previous_status = 'verified'),
    CHECK (event_type <> 'rejected' OR status = 'rejected' AND (previous_status IN ('proposed', 'verified'))),
    CHECK (event_type <> 'proposed' OR approver_label IS NULL AND actor_label = requester_label),
    CHECK (event_type <> 'verified' OR approver_label IS NOT NULL AND approver_label = actor_label),
    CHECK (event_type <> 'renewed' OR approver_label IS NOT NULL AND approver_label = actor_label),
    CHECK (principal = 'api-admin-token'),
    CHECK (actor_verification = 'unverified')
);

CREATE INDEX IF NOT EXISTS idx_external_scopes_site_status
    ON external_scopes (site_id, status, scope_type, scope_value);

CREATE INDEX IF NOT EXISTS idx_external_scope_events_site_occurred
    ON external_scope_events (site_id, occurred_at DESC);

-- Scope events are append-only. Direct UPDATE, DELETE, and TRUNCATE are
-- rejected; only the referential cascade that removes a whole site may remove
-- event rows.
CREATE OR REPLACE FUNCTION public.oaw_external_scope_events_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'external scope events are append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_external_scope_events_append_only
    ON external_scope_events;
CREATE TRIGGER trg_external_scope_events_append_only
    BEFORE UPDATE OR DELETE ON external_scope_events
    FOR EACH ROW EXECUTE FUNCTION public.oaw_external_scope_events_append_only();

DROP TRIGGER IF EXISTS trg_external_scope_events_no_truncate
    ON external_scope_events;
CREATE TRIGGER trg_external_scope_events_no_truncate
    BEFORE TRUNCATE ON external_scope_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_external_scope_events_append_only();

-- Deleting a scope record would cascade to its events. Rejection is recorded
-- as an event instead; a record is removed only by the cascade that removes
-- its site.
CREATE OR REPLACE FUNCTION public.oaw_external_scopes_cascade_only_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'external scope records are removed only with their site'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_external_scopes_cascade_only_delete
    ON external_scopes;
CREATE TRIGGER trg_external_scopes_cascade_only_delete
    BEFORE DELETE ON external_scopes
    FOR EACH ROW EXECUTE FUNCTION public.oaw_external_scopes_cascade_only_delete();
