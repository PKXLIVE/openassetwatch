-- Durable evaluation recovery (P0-B evaluation recovery).
-- Additive: three new tables and their indexes. Existing rows keep their meaning.
-- * finding_obligations holds the finding evaluation a completed vulnerability
--   run owes on one site: a work unit. A run that decided pairs on several
--   sites owes one unit per site, each settled independently. state is one of
--   pending, running (claimed by attempt_id under fence until
--   lease_expires_at), failed (retried at next_due_at), stopped (a permanent
--   failure, not retried), exhausted (attempts automatic starts failed; only an
--   authorized manual request starts it again), completed (settled by its own
--   attempt) or superseded (every pair covered by other evaluations). The first
--   five are outstanding. attempts counts automatic starts, manual_attempts
--   approved manual starts; neither is ever reset.
-- * finding_obligation_pairs holds the exact pairs a unit covers, as decided:
--   the match, its component and advisory, the activation decided against and
--   the decision time. covered_at marks a pair a complete evaluation covered.
--   A legacy-site unit has no pairs: only a whole-site evaluation covers it.
-- * finding_obligation_events is the append-only attempt ledger.
-- * finding_obligation_retry_requests records each authorized manual retry
--   request by its idempotency key digest, with the receipt it returned.
-- Obligations recorded by vulnerability_evaluation_runs.findings_status before
-- this migration (pending, deferred, failed, exhausted) carry no exact pair
-- scope: each becomes a legacy-site unit on the run's site, or on every site for
-- a run without a site scope, keeping its attempts and error code. Those run
-- columns are no longer maintained after this migration.

CREATE TABLE IF NOT EXISTS finding_obligations (
    obligation_id VARCHAR(36) PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES vulnerability_evaluation_runs(run_id),
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    trigger_type VARCHAR(64) NOT NULL,
    scope_kind VARCHAR(16) NOT NULL,
    state VARCHAR(16) NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    fence BIGINT NOT NULL DEFAULT 0,
    attempt_id VARCHAR(36),
    attempt_kind VARCHAR(16),
    attempt_started BOOLEAN NOT NULL DEFAULT FALSE,
    claimed_from VARCHAR(16),
    attempts INTEGER NOT NULL DEFAULT 0,
    manual_attempts INTEGER NOT NULL DEFAULT 0,
    manual_requested_by VARCHAR(36),
    manual_requested_at TIMESTAMPTZ,
    lease_expires_at TIMESTAMPTZ,
    deadline_at TIMESTAMPTZ,
    next_due_at TIMESTAMPTZ NOT NULL,
    failure_class VARCHAR(80),
    created_at TIMESTAMPTZ NOT NULL,
    last_attempt_at TIMESTAMPTZ,
    last_failure_at TIMESTAMPTZ,
    last_success_at TIMESTAMPTZ,
    exhausted_at TIMESTAMPTZ,
    recovered_at TIMESTAMPTZ,
    settled_at TIMESTAMPTZ,
    settled_by VARCHAR(16),
    findings_receipt VARCHAR(64),
    findings_stage_at TIMESTAMPTZ,
    risk_stage_at TIMESTAMPTZ,
    decisions_stage_at TIMESTAMPTZ,
    UNIQUE (run_id, site_id),
    FOREIGN KEY (manual_requested_by) REFERENCES operator_accounts(operator_id),
    CHECK (obligation_id ~ '^obl_[0-9a-f]{32}$'),
    CHECK (scope_kind IN ('pairs', 'legacy-site')),
    CHECK (state IN ('pending', 'running', 'failed', 'stopped', 'exhausted', 'completed', 'superseded')),
    CHECK (attempt_kind IN ('automatic', 'manual')),
    CHECK (settled_by IN ('own-attempt', 'superseding')),
    CHECK (attempts >= 0),
    CHECK (manual_attempts >= 0),
    CHECK (fence >= 0),
    CHECK (version >= 1)
);

CREATE TABLE IF NOT EXISTS finding_obligation_pairs (
    obligation_id VARCHAR(36) NOT NULL REFERENCES finding_obligations(obligation_id),
    match_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    component_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    advisory_activation BIGINT,
    decided_at TIMESTAMPTZ NOT NULL,
    covered_at TIMESTAMPTZ,
    covered_by_run_id TEXT,
    PRIMARY KEY (obligation_id, match_id)
);

CREATE TABLE IF NOT EXISTS finding_obligation_events (
    event_id BIGSERIAL PRIMARY KEY,
    obligation_id VARCHAR(36) NOT NULL REFERENCES finding_obligations(obligation_id),
    occurred_at TIMESTAMPTZ NOT NULL,
    event VARCHAR(24) NOT NULL,
    attempt_id VARCHAR(36),
    fence BIGINT,
    attempt_kind VARCHAR(16),
    failure_class VARCHAR(80),
    operator_id VARCHAR(36),
    finding_run_id TEXT,
    CHECK (event IN ('created', 'claimed', 'started', 'released', 'failed', 'interrupted', 'stopped',
                     'exhausted', 'manual-requested', 'manual-revoked', 'pairs-covered', 'completed',
                     'superseded', 'legacy-imported'))
);

CREATE TABLE IF NOT EXISTS finding_obligation_retry_requests (
    request_id VARCHAR(36) PRIMARY KEY,
    obligation_id VARCHAR(36) NOT NULL REFERENCES finding_obligations(obligation_id),
    site_id TEXT NOT NULL,
    operator_id VARCHAR(36) NOT NULL REFERENCES operator_accounts(operator_id),
    key_digest VARCHAR(64) NOT NULL,
    payload_digest VARCHAR(64) NOT NULL,
    expected_version BIGINT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL,
    UNIQUE (operator_id, key_digest),
    CHECK (request_id ~ '^rtr_[0-9a-f]{32}$'),
    CHECK (key_digest ~ '^[0-9a-f]{64}$'),
    CHECK (payload_digest ~ '^[0-9a-f]{64}$')
);

-- Due work in stable age order per site, and a site's outstanding units.
CREATE INDEX IF NOT EXISTS idx_finding_obligations_due
    ON finding_obligations (state, next_due_at, site_id);
CREATE INDEX IF NOT EXISTS idx_finding_obligations_site
    ON finding_obligations (site_id, state, created_at, obligation_id);
-- The uncovered pairs of a match, for coverage by later evaluations.
CREATE INDEX IF NOT EXISTS idx_finding_obligation_pairs_match
    ON finding_obligation_pairs (match_id, covered_at);
CREATE INDEX IF NOT EXISTS idx_finding_obligation_events_unit
    ON finding_obligation_events (obligation_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_finding_obligation_retry_requests_operator
    ON finding_obligation_retry_requests (operator_id, requested_at);

-- Legacy obligations without an exact pair scope.
INSERT INTO finding_obligations (
    obligation_id, run_id, site_id, trigger_type, scope_kind, state, attempts,
    failure_class, next_due_at, created_at, last_failure_at, exhausted_at
)
SELECT 'obl_' || md5(runs.run_id || ':' || sites.site_id), runs.run_id, sites.site_id,
       LEFT(runs.trigger_type, 64), 'legacy-site',
       CASE WHEN runs.findings_status = 'exhausted' THEN 'exhausted' ELSE 'pending' END,
       runs.findings_attempts, runs.findings_error_code, NOW(),
       COALESCE(runs.completed_at, runs.started_at),
       CASE WHEN runs.findings_attempts > 0 THEN runs.findings_attempted_at END,
       CASE WHEN runs.findings_status = 'exhausted' THEN runs.findings_attempted_at END
FROM vulnerability_evaluation_runs runs
JOIN sites ON runs.scope_site_id IS NULL OR sites.site_id = runs.scope_site_id
WHERE runs.status = 'completed'
  AND runs.findings_status IN ('pending', 'deferred', 'failed', 'exhausted')
ON CONFLICT (run_id, site_id) DO NOTHING;

INSERT INTO finding_obligation_events (obligation_id, occurred_at, event, failure_class)
SELECT obligation_id, NOW(), 'legacy-imported', failure_class
FROM finding_obligations
WHERE scope_kind = 'legacy-site';

-- The attempt ledger and the approval receipts are append-only. Direct
-- UPDATE, DELETE and TRUNCATE are rejected; only a referential cascade may
-- remove rows.
CREATE OR REPLACE FUNCTION public.oaw_finding_obligation_ledger_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'finding obligation ledger is append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_finding_obligation_events_append_only
    ON finding_obligation_events;
CREATE TRIGGER trg_finding_obligation_events_append_only
    BEFORE UPDATE OR DELETE ON finding_obligation_events
    FOR EACH ROW EXECUTE FUNCTION public.oaw_finding_obligation_ledger_append_only();

DROP TRIGGER IF EXISTS trg_finding_obligation_events_no_truncate
    ON finding_obligation_events;
CREATE TRIGGER trg_finding_obligation_events_no_truncate
    BEFORE TRUNCATE ON finding_obligation_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_finding_obligation_ledger_append_only();

DROP TRIGGER IF EXISTS trg_finding_obligation_retry_requests_append_only
    ON finding_obligation_retry_requests;
CREATE TRIGGER trg_finding_obligation_retry_requests_append_only
    BEFORE UPDATE OR DELETE ON finding_obligation_retry_requests
    FOR EACH ROW EXECUTE FUNCTION public.oaw_finding_obligation_ledger_append_only();

DROP TRIGGER IF EXISTS trg_finding_obligation_retry_requests_no_truncate
    ON finding_obligation_retry_requests;
CREATE TRIGGER trg_finding_obligation_retry_requests_no_truncate
    BEFORE TRUNCATE ON finding_obligation_retry_requests
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_finding_obligation_ledger_append_only();
