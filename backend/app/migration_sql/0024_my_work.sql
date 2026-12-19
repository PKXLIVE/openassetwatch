-- My Work: assignment of existing finding work items to authenticated operators.
-- Migration number 0024: allocated after the canonical migrations 0021-0023, which it does not change.
-- Additive only: it creates two tables and their triggers, and never changes findings, finding work items,
-- references, events or operator tables.
--
-- An assignment row exists from a work item's first assignment. assignee_operator_id is NULL once released;
-- revision increases by one with every change and backs expected_revision checks. Each change appends exactly
-- one event, which is also the replay receipt for its (actor, idempotency key).
--
-- Comments stay outside table bodies: the canonical migration contract reads each body item as a column or
-- constraint. The site and finding of an assignment always come from its work item, which takes them from its
-- finding (the composite foreign key below).

CREATE TABLE IF NOT EXISTS my_work_assignments (
    assignment_id VARCHAR(36) PRIMARY KEY,
    work_item_id TEXT NOT NULL UNIQUE,
    finding_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    assignee_operator_id VARCHAR(36) REFERENCES operator_accounts(operator_id),
    revision INTEGER NOT NULL,
    updated_by VARCHAR(36) NOT NULL REFERENCES operator_accounts(operator_id),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (assignment_id, work_item_id, finding_id, site_id),
    FOREIGN KEY (work_item_id, finding_id, site_id)
        REFERENCES finding_work_items(work_item_id, finding_id, site_id) ON DELETE CASCADE,
    CHECK (assignment_id ~ '^mwa_[0-9a-f]{32}$'),
    CHECK (revision >= 1),
    CHECK (updated_at >= created_at)
);

CREATE INDEX IF NOT EXISTS idx_my_work_assignments_assignee
    ON my_work_assignments (assignee_operator_id, site_id)
    WHERE assignee_operator_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_my_work_assignments_site
    ON my_work_assignments (site_id, updated_at DESC);

-- work_status and finding_status are read-only context observed when the change was made; never written back.
CREATE TABLE IF NOT EXISTS my_work_assignment_events (
    event_id BIGSERIAL PRIMARY KEY,
    assignment_id VARCHAR(36) NOT NULL,
    work_item_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    action VARCHAR(16) NOT NULL,
    from_operator_id VARCHAR(36) REFERENCES operator_accounts(operator_id),
    to_operator_id VARCHAR(36) REFERENCES operator_accounts(operator_id),
    actor_operator_id VARCHAR(36) NOT NULL REFERENCES operator_accounts(operator_id),
    actor_authority VARCHAR(16) NOT NULL,
    reason VARCHAR(500) NOT NULL,
    work_status VARCHAR(16) NOT NULL,
    finding_status VARCHAR(16) NOT NULL,
    idempotency_key VARCHAR(128) NOT NULL,
    request_sha256 VARCHAR(64) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    UNIQUE (assignment_id, revision),
    CONSTRAINT uq_my_work_assignment_events_receipt UNIQUE (actor_operator_id, idempotency_key),
    FOREIGN KEY (assignment_id, work_item_id, finding_id, site_id)
        REFERENCES my_work_assignments(assignment_id, work_item_id, finding_id, site_id) ON DELETE CASCADE,
    CHECK (revision >= 1),
    CHECK (action IN ('assigned', 'reassigned', 'released')),
    CHECK (action <> 'assigned' OR (from_operator_id IS NULL AND to_operator_id IS NOT NULL)),
    CHECK (action <> 'reassigned' OR (from_operator_id IS NOT NULL AND to_operator_id IS NOT NULL
                                      AND from_operator_id <> to_operator_id)),
    CHECK (action <> 'released' OR (from_operator_id IS NOT NULL AND to_operator_id IS NULL)),
    CHECK (actor_authority IN ('self', 'manager', 'administrator')),
    CHECK (work_status IN ('open', 'in_progress', 'blocked', 'done', 'cancelled')),
    CHECK (finding_status IN ('active', 'acknowledged', 'resolved', 'suppressed')),
    CHECK (idempotency_key ~ '^[A-Za-z0-9_-]{16,128}$'),
    CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    CHECK (char_length(reason) >= 1),
    CHECK (char_length(reason) <= 500)
);

CREATE INDEX IF NOT EXISTS idx_my_work_assignment_events_work
    ON my_work_assignment_events (work_item_id, revision);

-- The history is append-only. Only the referential cascade that removes the whole finding (and so its work
-- item and assignment) may remove event rows.
CREATE OR REPLACE FUNCTION public.oaw_my_work_assignment_events_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'my work assignment events are append-only'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_my_work_assignment_events_append_only ON my_work_assignment_events;
CREATE TRIGGER trg_my_work_assignment_events_append_only
    BEFORE UPDATE OR DELETE ON my_work_assignment_events
    FOR EACH ROW EXECUTE FUNCTION public.oaw_my_work_assignment_events_append_only();

DROP TRIGGER IF EXISTS trg_my_work_assignment_events_no_truncate ON my_work_assignment_events;
CREATE TRIGGER trg_my_work_assignment_events_no_truncate
    BEFORE TRUNCATE ON my_work_assignment_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.oaw_my_work_assignment_events_append_only();

-- Deleting an assignment would cascade to its history, so assignments are removed only with their finding.
CREATE OR REPLACE FUNCTION public.oaw_my_work_assignments_cascade_only_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'my work assignments are removed only with their finding'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_my_work_assignments_cascade_only_delete ON my_work_assignments;
CREATE TRIGGER trg_my_work_assignments_cascade_only_delete
    BEFORE DELETE ON my_work_assignments
    FOR EACH ROW EXECUTE FUNCTION public.oaw_my_work_assignments_cascade_only_delete();
