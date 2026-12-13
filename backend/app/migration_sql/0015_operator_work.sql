-- Preserve historical token attribution. Named writes must identify the session owner.
ALTER TABLE finding_work_items
    DROP CONSTRAINT finding_work_items_created_principal_check,
    ADD CONSTRAINT finding_work_items_created_principal_check CHECK (
        created_principal = 'api-admin-token' OR
        (created_principal ~ '^opr_[0-9a-f]{32}$' AND created_actor_label = created_principal)
    );
ALTER TABLE finding_work_events
    DROP CONSTRAINT finding_work_events_principal_check,
    ADD CONSTRAINT finding_work_events_principal_check CHECK (
        principal = 'api-admin-token' OR
        (principal ~ '^opr_[0-9a-f]{32}$' AND actor_label = principal)
    );
