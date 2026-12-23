-- EXPERIMENTAL, PROVISIONAL: site-bound license policy findings. Additive only; existing tables are untouched.
-- Migration number 0027 is a local provisional placement after canonical migrations 0001-0026, which it does not
-- change. It is not an allocation: serial integration assigns the final number before release.
-- Rules, finding identity and history are immutable; only lifecycle state columns change, under triggers.
-- New revisions start proposed and new findings start open: approval and closure are separate reviewed updates.

CREATE TABLE IF NOT EXISTS license_policy_revisions (
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    revision BIGINT NOT NULL,
    state TEXT NOT NULL,
    rules TEXT NOT NULL,
    digest TEXT NOT NULL,
    proposed_by TEXT NOT NULL,
    proposed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_by TEXT,
    decided_at TIMESTAMPTZ,
    decision_reason TEXT,
    PRIMARY KEY (site_id, revision),
    CHECK (revision > 0),
    CHECK (state IN ('proposed', 'approved', 'rejected', 'superseded')),
    CHECK (digest ~ '^[a-f0-9]{64}$'),
    CHECK (octet_length(rules) >= 2),
    CHECK (octet_length(rules) <= 65536),
    CHECK ((state = 'proposed') = (decided_at IS NULL)),
    CHECK (decision_reason IS NULL OR char_length(decision_reason) <= 500)
);
CREATE UNIQUE INDEX IF NOT EXISTS license_policy_one_approved
    ON license_policy_revisions(site_id) WHERE state = 'approved';
CREATE UNIQUE INDEX IF NOT EXISTS license_policy_one_proposed
    ON license_policy_revisions(site_id) WHERE state = 'proposed';

CREATE OR REPLACE FUNCTION license_policy_revision_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'license policy revisions are retained';
    END IF;
    IF (NEW.site_id, NEW.revision, NEW.rules, NEW.digest, NEW.proposed_by, NEW.proposed_at)
       IS DISTINCT FROM (OLD.site_id, OLD.revision, OLD.rules, OLD.digest, OLD.proposed_by, OLD.proposed_at) THEN
        RAISE EXCEPTION 'license policy revisions are immutable';
    END IF;
    IF NOT ((OLD.state = 'proposed' AND NEW.state IN ('approved', 'rejected', 'superseded'))
            OR (OLD.state = 'approved' AND NEW.state = 'superseded')) THEN
        RAISE EXCEPTION 'invalid license policy state transition';
    END IF;
    IF OLD.decided_at IS NOT NULL AND (NEW.decided_by, NEW.decided_at, NEW.decision_reason)
       IS DISTINCT FROM (OLD.decided_by, OLD.decided_at, OLD.decision_reason) THEN
        RAISE EXCEPTION 'license policy decisions are immutable';
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;
CREATE OR REPLACE FUNCTION license_policy_revision_insert_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.state <> 'proposed' OR NEW.decided_by IS NOT NULL OR NEW.decided_at IS NOT NULL THEN
        RAISE EXCEPTION 'a new license policy revision must be proposed';
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS license_policy_revision_insert_guard ON license_policy_revisions;
CREATE TRIGGER license_policy_revision_insert_guard BEFORE INSERT ON license_policy_revisions
    FOR EACH ROW EXECUTE FUNCTION license_policy_revision_insert_guard();
DROP TRIGGER IF EXISTS license_policy_revision_guard ON license_policy_revisions;
CREATE TRIGGER license_policy_revision_guard BEFORE UPDATE OR DELETE ON license_policy_revisions
    FOR EACH ROW EXECUTE FUNCTION license_policy_revision_guard();

CREATE TABLE IF NOT EXISTS license_policy_evaluations (
    evaluation_id BIGSERIAL PRIMARY KEY,
    site_id TEXT NOT NULL,
    policy_revision BIGINT NOT NULL,
    evidence_fingerprint TEXT NOT NULL,
    declarations INTEGER NOT NULL,
    operator_id TEXT NOT NULL,
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (site_id, policy_revision) REFERENCES license_policy_revisions(site_id, revision),
    CHECK (evidence_fingerprint ~ '^[a-f0-9]{64}$'),
    CHECK (declarations >= 0)
);
CREATE INDEX IF NOT EXISTS license_policy_evaluations_site ON license_policy_evaluations(site_id, evaluation_id DESC);

CREATE TABLE IF NOT EXISTS license_policy_findings (
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    finding_key TEXT NOT NULL,
    asset_key TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    component TEXT NOT NULL,
    denied_licenses TEXT NOT NULL,
    status TEXT NOT NULL,
    evidence_state TEXT NOT NULL,
    evidence TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    first_policy_revision BIGINT NOT NULL,
    last_policy_revision BIGINT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_by TEXT,
    closed_at TIMESTAMPTZ,
    close_reason TEXT,
    PRIMARY KEY (site_id, finding_key),
    CHECK (finding_key ~ '^[a-f0-9]{64}$'),
    CHECK (status IN ('open', 'closed')),
    CHECK (evidence_state IN ('current', 'not_current')),
    CHECK ((status = 'closed') = (closed_at IS NOT NULL)),
    CHECK (status = 'open' OR evidence_state = 'not_current'),
    CHECK (revision > 0),
    CHECK (octet_length(evidence) <= 1048576),
    CHECK (close_reason IS NULL OR char_length(close_reason) >= 1 AND char_length(close_reason) <= 500)
);

CREATE OR REPLACE FUNCTION license_policy_finding_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'license policy findings are retained';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'open' OR NEW.evidence_state <> 'current' OR NEW.closed_by IS NOT NULL THEN
            RAISE EXCEPTION 'a new license policy finding must open from current evidence';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.site_id, NEW.finding_key, NEW.asset_key, NEW.component, NEW.denied_licenses,
        NEW.first_policy_revision, NEW.first_seen_at)
       IS DISTINCT FROM (OLD.site_id, OLD.finding_key, OLD.asset_key, OLD.component, OLD.denied_licenses,
                         OLD.first_policy_revision, OLD.first_seen_at) THEN
        RAISE EXCEPTION 'license policy finding identity is immutable';
    END IF;
    IF NEW.status = 'closed' AND OLD.status = 'open'
       AND (NEW.closed_by IS NULL OR OLD.evidence_state <> 'not_current' OR NEW.revision <> OLD.revision + 1) THEN
        RAISE EXCEPTION 'closure requires a reviewer, evidence no longer current and a new revision';
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS license_policy_finding_guard ON license_policy_findings;
CREATE TRIGGER license_policy_finding_guard BEFORE INSERT OR UPDATE OR DELETE ON license_policy_findings
    FOR EACH ROW EXECUTE FUNCTION license_policy_finding_guard();

CREATE TABLE IF NOT EXISTS license_policy_finding_events (
    event_id BIGSERIAL PRIMARY KEY,
    site_id TEXT NOT NULL,
    finding_key TEXT NOT NULL,
    action TEXT NOT NULL,
    policy_revision BIGINT,
    operator_id TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (site_id, finding_key) REFERENCES license_policy_findings(site_id, finding_key),
    FOREIGN KEY (site_id, policy_revision) REFERENCES license_policy_revisions(site_id, revision),
    CHECK (action IN ('opened', 'evidence_changed', 'not_current', 'current', 'closed', 'reopened'))
);

CREATE OR REPLACE FUNCTION license_policy_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'license policy history is append-only';
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS license_policy_events_append_only ON license_policy_finding_events;
CREATE TRIGGER license_policy_events_append_only BEFORE UPDATE OR DELETE ON license_policy_finding_events
    FOR EACH ROW EXECUTE FUNCTION license_policy_append_only();
DROP TRIGGER IF EXISTS license_policy_evaluations_append_only ON license_policy_evaluations;
CREATE TRIGGER license_policy_evaluations_append_only BEFORE UPDATE OR DELETE ON license_policy_evaluations
    FOR EACH ROW EXECUTE FUNCTION license_policy_append_only();
