-- Operator access (operator-access-control, checkpoint 1).
-- Additive only. Named operator accounts with scrypt password hashes, per-site
-- role grants, server-side sessions and an append-only audit of every
-- authentication and access-administration event. Nothing here changes an
-- existing table, and no existing route reads these tables yet.

-- One row per operator account. Accounts are disabled, never deleted, so audit
-- events keep their operator. revision orders every administrative change and
-- backs expected_revision checks.
CREATE TABLE IF NOT EXISTS operator_accounts (
    operator_id VARCHAR(36) PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    display_name VARCHAR(120) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    status VARCHAR(16) NOT NULL,
    administrator BOOLEAN NOT NULL,
    must_change_password BOOLEAN NOT NULL,
    revision INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    password_changed_at TIMESTAMPTZ NOT NULL,
    last_login_at TIMESTAMPTZ,
    CHECK (operator_id ~ '^opr_[0-9a-f]{32}$'),
    CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,63}$'),
    CHECK (password_hash ~ '^scrypt\$v1\$'),
    CHECK (status IN ('active', 'disabled')),
    CHECK (revision >= 1),
    CHECK (updated_at >= created_at)
);

-- One role per operator per site.
CREATE TABLE IF NOT EXISTS operator_site_grants (
    operator_id VARCHAR(36) NOT NULL,
    site_id TEXT NOT NULL,
    role VARCHAR(16) NOT NULL,
    granted_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (operator_id, site_id),
    FOREIGN KEY (operator_id) REFERENCES operator_accounts(operator_id) ON DELETE CASCADE,
    FOREIGN KEY (site_id) REFERENCES sites(site_id) ON DELETE CASCADE,
    CHECK (role IN ('viewer', 'responder', 'reviewer'))
);

CREATE INDEX IF NOT EXISTS idx_operator_site_grants_site
    ON operator_site_grants (site_id);

-- Server-side sessions. Only the SHA-256 digest of the session cookie is
-- stored; the CSRF token is derived from the cookie and csrf_nonce, so it is
-- not stored either. A revoked session keeps its row with the reason.
CREATE TABLE IF NOT EXISTS operator_sessions (
    session_id VARCHAR(36) PRIMARY KEY,
    operator_id VARCHAR(36) NOT NULL,
    token_digest VARCHAR(64) NOT NULL UNIQUE,
    csrf_nonce VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    authenticated_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    idle_expires_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revocation_reason VARCHAR(32),
    client_address VARCHAR(64),
    user_agent VARCHAR(256),
    FOREIGN KEY (operator_id) REFERENCES operator_accounts(operator_id) ON DELETE CASCADE,
    CHECK (session_id ~ '^ses_[0-9a-f]{32}$'),
    CHECK (token_digest ~ '^[0-9a-f]{64}$'),
    CHECK (csrf_nonce ~ '^[0-9a-f]{64}$'),
    CHECK (expires_at > created_at),
    CHECK (idle_expires_at <= expires_at),
    CHECK (authenticated_at >= created_at),
    CHECK (revocation_reason IN ('logout', 'revoked', 'password-changed', 'password-reset',
                                 'operator-disabled', 'session-limit'))
);

CREATE INDEX IF NOT EXISTS idx_operator_sessions_operator
    ON operator_sessions (operator_id, created_at);

-- Append-only audit of authentication and access administration. attempt_key
-- is the SHA-256 of the username tried at login, so refused logins can be
-- counted per account without storing what was typed.
CREATE TABLE IF NOT EXISTS operator_auth_events (
    event_id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL,
    event_type VARCHAR(48) NOT NULL,
    operator_id VARCHAR(36),
    subject_operator_id VARCHAR(36),
    site_id TEXT,
    client_address VARCHAR(64),
    outcome VARCHAR(16) NOT NULL,
    attempt_key VARCHAR(64),
    reason VARCHAR(500),
    FOREIGN KEY (operator_id) REFERENCES operator_accounts(operator_id),
    FOREIGN KEY (subject_operator_id) REFERENCES operator_accounts(operator_id),
    CHECK (event_type ~ '^[a-z]+(-[a-z]+)*$'),
    CHECK (outcome IN ('succeeded', 'refused')),
    CHECK (attempt_key ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS idx_operator_auth_events_attempt
    ON operator_auth_events (attempt_key, occurred_at);

CREATE INDEX IF NOT EXISTS idx_operator_auth_events_client
    ON operator_auth_events (client_address, occurred_at);

CREATE INDEX IF NOT EXISTS idx_operator_auth_events_operator
    ON operator_auth_events (operator_id, occurred_at);

CREATE INDEX IF NOT EXISTS idx_operator_auth_events_subject
    ON operator_auth_events (subject_operator_id, occurred_at);

CREATE OR REPLACE FUNCTION public.oaw_operator_auth_events_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'operator audit events are append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_operator_auth_events_append_only
    ON operator_auth_events;
CREATE TRIGGER trg_operator_auth_events_append_only
    BEFORE UPDATE OR DELETE ON operator_auth_events
    FOR EACH ROW EXECUTE FUNCTION public.oaw_operator_auth_events_append_only();

DROP TRIGGER IF EXISTS trg_operator_auth_events_no_truncate
    ON operator_auth_events;
CREATE TRIGGER trg_operator_auth_events_no_truncate
    BEFORE TRUNCATE ON operator_auth_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_operator_auth_events_append_only();
