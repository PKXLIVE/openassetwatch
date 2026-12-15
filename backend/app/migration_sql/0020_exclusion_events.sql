-- Proposed only. Each event contains its complete decision and actor role at write time.
CREATE TABLE IF NOT EXISTS exclusion_events (
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    record_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 500),
    actor_id TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('requested','approved','renewed','revoked','tested')),
    snapshot JSONB NOT NULL,
    PRIMARY KEY (site_id, record_id, revision)
);
