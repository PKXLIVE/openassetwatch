-- Migration 0026: reviewed false-positive suppression, placed after migrations 0001-0025, which it
-- does not change. backend/app/suppression_review_schema.sql is the same bytes.
-- Additive only. A suppression review is a manual, reviewed disposition of exactly one finding on one site.
-- It never changes findings, evidence, decisions, verification, risk scores or remediation work.
-- Whether a record applies is derived at read time from the current finding and cited evidence.
-- Each CHECK is written in the form the migration verifier compares with PostgreSQL's rendering of it.

-- One row per (site, finding) that has ever had a review: the lock that serializes every write for the
-- finding, and the revision that detects stale proposals.
CREATE TABLE IF NOT EXISTS suppression_review_subjects (
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    finding_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (site_id, finding_id),
    CHECK (finding_id ~ '^fnd_[0-9a-f]{32}$'),
    CHECK (revision >= 0)
);

-- Current state of each review. Never deleted; no foreign key to findings, so a record and its history survive
-- the finding's removal (the record then reads as invalidated). Approved and revoked records always name an
-- approver who is not the issuer; exactly the closed states (rejected, revoked, superseded) name who closed them.
CREATE TABLE IF NOT EXISTS suppression_reviews (
    review_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    disposition TEXT NOT NULL,
    state TEXT NOT NULL,
    revision INTEGER NOT NULL,
    subject_digest TEXT NOT NULL,
    subject JSONB NOT NULL,
    citations JSONB NOT NULL,
    rationale TEXT NOT NULL,
    owner_id TEXT NOT NULL REFERENCES operator_accounts(operator_id),
    issuer_id TEXT NOT NULL REFERENCES operator_accounts(operator_id),
    issued_at TIMESTAMPTZ NOT NULL,
    review_by TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    approver_id TEXT REFERENCES operator_accounts(operator_id),
    approved_at TIMESTAMPTZ,
    last_reviewed_by TEXT REFERENCES operator_accounts(operator_id),
    last_reviewed_at TIMESTAMPTZ,
    last_review_note TEXT,
    closed_by TEXT REFERENCES operator_accounts(operator_id),
    closed_at TIMESTAMPTZ,
    close_reason TEXT,
    FOREIGN KEY (site_id, finding_id) REFERENCES suppression_review_subjects(site_id, finding_id),
    CHECK (review_id ~ '^srv_[0-9a-f]{32}$'),
    CHECK (disposition = 'false_positive'),
    CHECK (state IN ('proposed', 'approved', 'rejected', 'revoked', 'superseded')),
    CHECK (revision BETWEEN 1 AND 200),
    CHECK (subject_digest ~ '^sha256:[0-9a-f]{64}$'),
    CHECK (jsonb_typeof(subject) = 'object'),
    CHECK (jsonb_typeof(citations) = 'array'),
    CHECK (jsonb_array_length(citations) >= 1),
    CHECK (jsonb_array_length(citations) <= 8),
    CHECK (char_length(rationale) >= 20),
    CHECK (char_length(rationale) <= 2000),
    CHECK (issued_at < review_by AND review_by <= expires_at),
    CHECK ((expires_at - issued_at) <= '365 days'::interval),
    CHECK ((approver_id IS NULL) = (approved_at IS NULL)),
    CHECK (approver_id IS NULL OR approver_id <> issuer_id),
    CHECK (state <> 'proposed' OR approver_id IS NULL),
    CHECK ((state IN ('proposed', 'rejected', 'superseded')) OR approver_id IS NOT NULL),
    CHECK ((state IN ('proposed', 'approved')) OR closed_by IS NOT NULL),
    CHECK ((state IN ('rejected', 'revoked', 'superseded')) OR closed_by IS NULL),
    CHECK ((closed_by IS NULL) = (closed_at IS NULL)),
    CHECK ((closed_by IS NULL) = (close_reason IS NULL)),
    CHECK (char_length(close_reason) >= 1),
    CHECK (char_length(close_reason) <= 500),
    CHECK ((last_reviewed_by IS NULL) = (last_reviewed_at IS NULL)),
    CHECK ((last_reviewed_by IS NULL) = (last_review_note IS NULL)),
    CHECK (char_length(last_review_note) >= 1),
    CHECK (char_length(last_review_note) <= 500)
);

-- At most one live (proposed or approved) record per finding: overlapping dispositions are refused.
CREATE UNIQUE INDEX IF NOT EXISTS uq_suppression_reviews_live
    ON suppression_reviews (site_id, finding_id)
    WHERE state IN ('proposed', 'approved');

CREATE INDEX IF NOT EXISTS idx_suppression_reviews_site
    ON suppression_reviews (site_id, issued_at DESC, review_id);

-- Immutable history: one event per accepted change, carrying the complete record after it. Only the system's
-- supersession of a lapsed record carries no request receipt.
CREATE TABLE IF NOT EXISTS suppression_review_events (
    event_id BIGSERIAL PRIMARY KEY,
    site_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    review_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    action TEXT NOT NULL,
    actor_id TEXT NOT NULL REFERENCES operator_accounts(operator_id),
    actor_role TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    note TEXT,
    snapshot JSONB NOT NULL,
    idempotency_digest TEXT,
    payload_digest TEXT,
    UNIQUE (review_id, revision),
    CHECK (review_id ~ '^srv_[0-9a-f]{32}$'),
    CHECK (revision BETWEEN 1 AND 200),
    CHECK (action IN ('proposed', 'amended', 'approved', 'rejected', 'revoked', 'reviewed', 'superseded')),
    CHECK (actor_role IN ('reviewer', 'administrator')),
    CHECK (char_length(note) >= 1),
    CHECK (char_length(note) <= 500),
    CHECK (jsonb_typeof(snapshot) = 'object'),
    CHECK ((idempotency_digest IS NULL) = (payload_digest IS NULL)),
    CHECK (action = 'superseded' OR idempotency_digest IS NOT NULL),
    CHECK (action <> 'superseded' OR idempotency_digest IS NULL),
    CHECK (idempotency_digest IS NULL OR idempotency_digest ~ '^[0-9a-f]{64}$'),
    CHECK (payload_digest IS NULL OR payload_digest ~ '^[0-9a-f]{64}$')
);

-- One receipt per actor and key on a site; a replay returns the original receipt.
CREATE UNIQUE INDEX IF NOT EXISTS uq_suppression_review_events_receipt
    ON suppression_review_events (site_id, actor_id, idempotency_digest)
    WHERE idempotency_digest IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_suppression_review_events_review
    ON suppression_review_events (review_id, revision DESC);

CREATE OR REPLACE FUNCTION public.oaw_suppression_review_events_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'suppression review history is append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_suppression_review_events_append_only ON suppression_review_events;
CREATE TRIGGER trg_suppression_review_events_append_only
    BEFORE UPDATE OR DELETE ON suppression_review_events
    FOR EACH ROW EXECUTE FUNCTION public.oaw_suppression_review_events_append_only();

DROP TRIGGER IF EXISTS trg_suppression_review_events_no_truncate ON suppression_review_events;
CREATE TRIGGER trg_suppression_review_events_no_truncate
    BEFORE TRUNCATE ON suppression_review_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_suppression_review_events_append_only();

CREATE OR REPLACE FUNCTION public.oaw_suppression_reviews_no_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'suppression reviews are never deleted; revoke them instead'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_suppression_reviews_no_delete ON suppression_reviews;
CREATE TRIGGER trg_suppression_reviews_no_delete
    BEFORE DELETE ON suppression_reviews
    FOR EACH ROW EXECUTE FUNCTION public.oaw_suppression_reviews_no_delete();

DROP TRIGGER IF EXISTS trg_suppression_reviews_no_truncate ON suppression_reviews;
CREATE TRIGGER trg_suppression_reviews_no_truncate
    BEFORE TRUNCATE ON suppression_reviews
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_suppression_reviews_no_delete();
