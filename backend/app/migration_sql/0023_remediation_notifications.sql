-- Remediation notifications (EXPERIMENTAL).
--
-- Site-scoped settings and recipients, a deduplicated event history whose
-- facts are stored only after redaction, a durable per-recipient delivery
-- outbox with bounded retries and leases, an append-only attempt log and an
-- append-only audit trail. No address, credential, URL or external channel
-- configuration is stored: recipients are operator accounts on the in_app
-- channel only.
--
-- Deletion: every table references its site directly with ON DELETE CASCADE,
-- so deleting a whole site removes its notification history, as it removes the
-- site's other data. That is the only cascade. The links between notification
-- tables (delivery to event and recipient, attempt to delivery) keep the
-- default NO ACTION, so a notification parent with children is still refused.
-- A non-deferrable NO ACTION check runs at the end of the deleting statement,
-- after every cascade from the site row, so a site delete removes children and
-- parents in one statement whatever order the cascades run in.

CREATE TABLE IF NOT EXISTS remediation_notification_settings (
    site_id TEXT PRIMARY KEY,
    enabled BOOLEAN NOT NULL,
    event_types JSONB NOT NULL,
    revision INTEGER NOT NULL,
    updated_principal VARCHAR(36) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (site_id) REFERENCES sites(site_id) ON DELETE CASCADE,
    CHECK (revision >= 1),
    CHECK (jsonb_typeof(event_types) = 'array'),
    CHECK (updated_principal ~ '^opr_[0-9a-f]{32}$')
);

CREATE TABLE IF NOT EXISTS remediation_notification_recipients (
    recipient_id VARCHAR(36) PRIMARY KEY,
    site_id TEXT NOT NULL,
    operator_id VARCHAR(36) NOT NULL,
    channel VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL,
    added_principal VARCHAR(36) NOT NULL,
    added_at TIMESTAMPTZ NOT NULL,
    removed_principal VARCHAR(36),
    removed_at TIMESTAMPTZ,
    UNIQUE (site_id, operator_id, channel),
    UNIQUE (site_id, recipient_id),
    FOREIGN KEY (site_id) REFERENCES sites(site_id) ON DELETE CASCADE,
    FOREIGN KEY (operator_id) REFERENCES operator_accounts(operator_id),
    CHECK (recipient_id ~ '^rnr_[0-9a-f]{32}$'),
    CHECK (channel IN ('in_app')),
    CHECK (status IN ('active', 'removed')),
    CHECK ((status = 'removed') = (removed_at IS NOT NULL)),
    CHECK ((removed_at IS NULL) = (removed_principal IS NULL))
);

CREATE TABLE IF NOT EXISTS remediation_notification_events (
    event_id VARCHAR(36) PRIMARY KEY,
    site_id TEXT NOT NULL,
    event_type VARCHAR(32) NOT NULL,
    source_id VARCHAR(36) NOT NULL,
    source_revision INTEGER NOT NULL,
    dedup_key CHAR(64) NOT NULL,
    facts JSONB NOT NULL,
    facts_sha256 CHAR(64) NOT NULL,
    redactions JSONB NOT NULL,
    template_version VARCHAR(64) NOT NULL,
    disposition VARCHAR(32) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    replay_count INTEGER NOT NULL,
    last_replayed_at TIMESTAMPTZ,
    UNIQUE (site_id, dedup_key),
    UNIQUE (site_id, event_id),
    FOREIGN KEY (site_id) REFERENCES sites(site_id) ON DELETE CASCADE,
    CHECK (event_id ~ '^rne_[0-9a-f]{32}$'),
    CHECK (event_type IN ('work_item_created', 'work_status_changed', 'work_owner_changed',
                          'verification_recorded')),
    CHECK (source_id ~ '^(fwi|fnd)_[0-9a-f]{32}$'),
    CHECK (source_revision >= 1),
    CHECK (dedup_key ~ '^[0-9a-f]{64}$'),
    CHECK (facts_sha256 ~ '^[0-9a-f]{64}$'),
    CHECK (jsonb_typeof(facts) = 'object'),
    CHECK (jsonb_typeof(redactions) = 'array'),
    CHECK (disposition IN ('queued', 'suppressed_disabled', 'suppressed_unsubscribed',
                           'suppressed_no_recipients')),
    CHECK (replay_count >= 0),
    CHECK ((replay_count = 0) = (last_replayed_at IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_remediation_notification_events_site_recorded
    ON remediation_notification_events (site_id, recorded_at);

CREATE TABLE IF NOT EXISTS remediation_notification_deliveries (
    delivery_id VARCHAR(36) PRIMARY KEY,
    site_id TEXT NOT NULL,
    event_id VARCHAR(36) NOT NULL,
    recipient_id VARCHAR(36) NOT NULL,
    operator_id VARCHAR(36) NOT NULL,
    channel VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL,
    attempts INTEGER NOT NULL,
    max_attempts INTEGER NOT NULL,
    manual_retries INTEGER NOT NULL,
    next_attempt_at TIMESTAMPTZ,
    lease_token VARCHAR(36),
    lease_expires_at TIMESTAMPTZ,
    last_error_code VARCHAR(32),
    outcome_reason VARCHAR(32),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    delivered_at TIMESTAMPTZ,
    UNIQUE (event_id, recipient_id),
    UNIQUE (site_id, delivery_id),
    FOREIGN KEY (site_id) REFERENCES sites(site_id) ON DELETE CASCADE,
    FOREIGN KEY (site_id, event_id) REFERENCES remediation_notification_events(site_id, event_id),
    FOREIGN KEY (site_id, recipient_id) REFERENCES remediation_notification_recipients(site_id, recipient_id),
    CHECK (delivery_id ~ '^rnd_[0-9a-f]{32}$'),
    CHECK (channel IN ('in_app')),
    CHECK (status IN ('pending', 'delivering', 'delivered', 'dead', 'cancelled')),
    CHECK (max_attempts >= 1 AND max_attempts <= 20),
    CHECK (attempts >= 0 AND attempts <= max_attempts),
    CHECK (manual_retries >= 0 AND manual_retries <= 3),
    CHECK ((status = 'pending') = (next_attempt_at IS NOT NULL)),
    CHECK ((status = 'delivering') = (lease_token IS NOT NULL)),
    CHECK ((lease_token IS NULL) = (lease_expires_at IS NULL)),
    CHECK ((status = 'delivered') = (delivered_at IS NOT NULL)),
    CHECK (last_error_code IS NULL OR (last_error_code IN ('timeout', 'rejected', 'transport_unavailable',
                                                           'transport_error', 'lease_expired'))),
    CHECK (outcome_reason IS NULL OR (outcome_reason IN ('retries_exhausted', 'recipient_removed',
                                                         'recipient_unauthorized'))),
    CHECK ((status IN ('dead', 'cancelled')) = (outcome_reason IS NOT NULL)),
    CHECK (updated_at >= created_at)
);

CREATE INDEX IF NOT EXISTS idx_remediation_notification_deliveries_due
    ON remediation_notification_deliveries (site_id, status, next_attempt_at);

CREATE TABLE IF NOT EXISTS remediation_notification_attempts (
    delivery_id VARCHAR(36) NOT NULL,
    attempt_number INTEGER NOT NULL,
    site_id TEXT NOT NULL,
    outcome VARCHAR(16) NOT NULL,
    error_code VARCHAR(32),
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (delivery_id, attempt_number),
    FOREIGN KEY (site_id) REFERENCES sites(site_id) ON DELETE CASCADE,
    FOREIGN KEY (site_id, delivery_id) REFERENCES remediation_notification_deliveries(site_id, delivery_id),
    CHECK (attempt_number >= 1),
    CHECK (outcome IN ('delivered', 'failed', 'lease_expired')),
    CHECK ((outcome = 'delivered') = (error_code IS NULL)),
    CHECK (error_code IS NULL OR (error_code IN ('timeout', 'rejected', 'transport_unavailable',
                                                 'transport_error', 'lease_expired'))),
    CHECK (finished_at >= started_at)
);

CREATE TABLE IF NOT EXISTS remediation_notification_audit (
    audit_id BIGSERIAL PRIMARY KEY,
    site_id TEXT NOT NULL,
    action VARCHAR(32) NOT NULL,
    principal VARCHAR(36) NOT NULL,
    settings_revision INTEGER NOT NULL,
    target_id VARCHAR(36),
    detail JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (site_id) REFERENCES sites(site_id) ON DELETE CASCADE,
    CHECK (action IN ('settings_changed', 'recipient_added', 'recipient_removed', 'delivery_retried',
                      'dispatch_run')),
    CHECK (principal ~ '^opr_[0-9a-f]{32}$'),
    CHECK (settings_revision >= 0),
    CHECK (jsonb_typeof(detail) = 'object')
);

CREATE INDEX IF NOT EXISTS idx_remediation_notification_audit_site
    ON remediation_notification_audit (site_id, audit_id);

-- Attempt and audit rows are evidence: UPDATE, DELETE and TRUNCATE are refused.
-- One DELETE is allowed: the referential cascade that deletes the row's whole
-- site. It needs both a trigger-induced DELETE and a site row that no longer
-- exists. Trigger depth alone is not enough, so no other cascade or trigger can
-- erase this history while its site remains.
CREATE OR REPLACE FUNCTION public.oaw_remediation_notification_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        IF NOT EXISTS (SELECT 1 FROM public.sites WHERE site_id = OLD.site_id) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'remediation notification history is append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_remediation_notification_attempts_append_only
    ON remediation_notification_attempts;
CREATE TRIGGER trg_remediation_notification_attempts_append_only
    BEFORE UPDATE OR DELETE ON remediation_notification_attempts
    FOR EACH ROW EXECUTE FUNCTION public.oaw_remediation_notification_append_only();

DROP TRIGGER IF EXISTS trg_remediation_notification_attempts_no_truncate
    ON remediation_notification_attempts;
CREATE TRIGGER trg_remediation_notification_attempts_no_truncate
    BEFORE TRUNCATE ON remediation_notification_attempts
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_remediation_notification_append_only();

DROP TRIGGER IF EXISTS trg_remediation_notification_audit_append_only
    ON remediation_notification_audit;
CREATE TRIGGER trg_remediation_notification_audit_append_only
    BEFORE UPDATE OR DELETE ON remediation_notification_audit
    FOR EACH ROW EXECUTE FUNCTION public.oaw_remediation_notification_append_only();

DROP TRIGGER IF EXISTS trg_remediation_notification_audit_no_truncate
    ON remediation_notification_audit;
CREATE TRIGGER trg_remediation_notification_audit_no_truncate
    BEFORE TRUNCATE ON remediation_notification_audit
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_remediation_notification_append_only();
