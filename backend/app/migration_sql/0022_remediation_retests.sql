-- Remediation retest queue (oaw.remediation_retest.v1, EXPERIMENTAL).
--
-- The queue coordinates requests for fresh, non-invasively obtained evidence. It
-- never writes findings or work items: the site comes from the finding row through
-- a composite foreign key, and a reviewed outcome has no finding effect.

CREATE TABLE IF NOT EXISTS remediation_retest_requests (
    request_id TEXT PRIMARY KEY CHECK (request_id ~ '^rrt_[0-9a-f]{32}$'),
    site_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9._-]{8,64}$'),
    request_fingerprint TEXT NOT NULL CHECK (request_fingerprint ~ '^[0-9a-f]{64}$'),
    method TEXT NOT NULL CHECK (method IN ('manual-check', 'collection-review')),
    state TEXT NOT NULL CHECK (state IN ('queued', 'claimed', 'submitted', 'reviewed',
                                         'exhausted', 'cancelled', 'superseded')),
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 2000000000),
    finding_status_at_request TEXT NOT NULL CHECK (finding_status_at_request IN ('active', 'acknowledged')),
    finding_updated_at_request TIMESTAMPTZ NOT NULL,
    finding_last_seen_at_request TIMESTAMPTZ NOT NULL,
    assignee_operator_id TEXT CHECK (assignee_operator_id ~ '^opr_[0-9a-f]{32}$'),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL CHECK (max_attempts BETWEEN 1 AND 10),
    available_at TIMESTAMPTZ NOT NULL,
    lease_owner TEXT CHECK (lease_owner ~ '^opr_[0-9a-f]{32}$'),
    lease_digest TEXT CHECK (lease_digest ~ '^[0-9a-f]{64}$'),
    lease_claimed_at TIMESTAMPTZ,
    lease_expires_at TIMESTAMPTZ,
    last_error_code TEXT CHECK (last_error_code ~ '^[a-z][a-z0-9-]{0,39}$'),
    observation TEXT CHECK (observation IN ('condition-absent', 'condition-present', 'inconclusive')),
    evidence JSONB,
    result_digest TEXT CHECK (result_digest ~ '^[0-9a-f]{64}$'),
    result_attempt INTEGER,
    submitted_by TEXT CHECK (submitted_by ~ '^opr_[0-9a-f]{32}$'),
    submitted_at TIMESTAMPTZ,
    review_outcome TEXT CHECK (review_outcome IN ('confirmed-remediated', 'not-remediated', 'unknown')),
    reviewed_by TEXT CHECK (reviewed_by ~ '^opr_[0-9a-f]{32}$'),
    reviewed_at TIMESTAMPTZ,
    created_by TEXT NOT NULL CHECK (created_by ~ '^opr_[0-9a-f]{32}$'),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (site_id, idempotency_key),
    UNIQUE (request_id, site_id),
    FOREIGN KEY (finding_id, site_id) REFERENCES findings(finding_id, site_id) ON DELETE CASCADE,
    CHECK (attempts <= max_attempts),
    CHECK ((state = 'claimed') = (lease_digest IS NOT NULL AND lease_owner IS NOT NULL
                                  AND lease_expires_at IS NOT NULL AND lease_claimed_at IS NOT NULL)),
    CHECK ((state <> ALL (ARRAY['submitted', 'reviewed'])) OR (observation IS NOT NULL AND evidence IS NOT NULL
                                                      AND result_digest IS NOT NULL AND submitted_by IS NOT NULL
                                                      AND submitted_at IS NOT NULL AND result_attempt IS NOT NULL)),
    CHECK ((state <> ALL (ARRAY['queued', 'claimed', 'exhausted'])) OR (observation IS NULL AND evidence IS NULL
                                                               AND submitted_by IS NULL)),
    CHECK ((observation IS NULL) = (evidence IS NULL) AND (observation IS NULL) = (result_digest IS NULL)),
    CHECK ((state = 'reviewed') = (review_outcome IS NOT NULL AND reviewed_by IS NOT NULL
                                   AND reviewed_at IS NOT NULL)),
    CHECK (reviewed_by IS NULL OR reviewed_by <> submitted_by),
    CHECK (review_outcome IS NULL OR (observation = 'condition-absent' AND review_outcome = 'confirmed-remediated')
        OR (observation = 'condition-absent' AND review_outcome = 'unknown')
        OR (observation = 'condition-present' AND review_outcome = 'not-remediated')
        OR (observation = 'condition-present' AND review_outcome = 'unknown')
        OR (observation = 'inconclusive' AND review_outcome = 'unknown'))
);

-- One active retest per finding; a duplicate request is refused, not queued twice.
CREATE UNIQUE INDEX IF NOT EXISTS uq_remediation_retest_active_finding
    ON remediation_retest_requests (finding_id)
    WHERE state IN ('queued', 'claimed', 'submitted');

-- A lease secret names at most one live lease.
CREATE UNIQUE INDEX IF NOT EXISTS uq_remediation_retest_live_lease
    ON remediation_retest_requests (site_id, lease_digest)
    WHERE lease_digest IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_remediation_retest_claimable
    ON remediation_retest_requests (site_id, available_at, created_at)
    WHERE state = 'queued';

CREATE INDEX IF NOT EXISTS idx_remediation_retest_leases
    ON remediation_retest_requests (lease_expires_at)
    WHERE state = 'claimed';

CREATE INDEX IF NOT EXISTS idx_remediation_retest_site_state
    ON remediation_retest_requests (site_id, state, created_at DESC);

CREATE TABLE IF NOT EXISTS remediation_retest_events (
    event_id BIGSERIAL PRIMARY KEY,
    request_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 2000000000),
    event_type TEXT NOT NULL CHECK (event_type IN ('requested', 'assigned', 'claimed', 'lease-extended',
        'lease-expired', 'failed', 'exhausted', 'submitted', 'reviewed', 'cancelled', 'superseded')),
    from_state TEXT,
    to_state TEXT NOT NULL,
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('operator', 'system')),
    actor_id TEXT CHECK (actor_id ~ '^opr_[0-9a-f]{32}$'),
    attempt INTEGER NOT NULL CHECK (attempt >= 0),
    detail JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (octet_length(detail::text) <= 8192),
    occurred_at TIMESTAMPTZ NOT NULL,
    UNIQUE (request_id, revision),
    FOREIGN KEY (request_id, site_id)
        REFERENCES remediation_retest_requests(request_id, site_id) ON DELETE CASCADE,
    CHECK ((actor_kind = 'operator') = (actor_id IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_remediation_retest_events_site
    ON remediation_retest_events (site_id, request_id, event_id);

-- Claim IDs are single-use: claimed events form the ledger of used lease secrets.
CREATE INDEX IF NOT EXISTS idx_remediation_retest_claim_ledger
    ON remediation_retest_events (site_id, (detail ->> 'lease'))
    WHERE event_type = 'claimed';

-- Audit events are immutable. A direct UPDATE or DELETE is refused. They are
-- removed only by cascade, and requests themselves can be deleted only by the
-- cascade from removing their finding (or its site), so history disappears
-- only together with the finding it describes.
CREATE OR REPLACE FUNCTION oaw_remediation_retest_events_immutable() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'remediation retest events are append-only' USING ERRCODE = '55000';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS remediation_retest_events_immutable ON remediation_retest_events;
CREATE TRIGGER remediation_retest_events_immutable
    BEFORE UPDATE OR DELETE ON remediation_retest_events
    FOR EACH ROW EXECUTE FUNCTION oaw_remediation_retest_events_immutable();

CREATE OR REPLACE FUNCTION oaw_remediation_retest_requests_cascade_only() RETURNS trigger AS $$
BEGIN
    IF pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'remediation retest requests are removed only with their finding' USING ERRCODE = '55000';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS remediation_retest_requests_cascade_only ON remediation_retest_requests;
CREATE TRIGGER remediation_retest_requests_cascade_only
    BEFORE DELETE ON remediation_retest_requests
    FOR EACH ROW EXECUTE FUNCTION oaw_remediation_retest_requests_cascade_only();
