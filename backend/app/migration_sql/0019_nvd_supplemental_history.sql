-- Historical evidence only. A row never replaces a vendor match or closes a finding.
CREATE TABLE IF NOT EXISTS nvd_supplemental_history (
    event_id BIGSERIAL PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    match_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    component_id TEXT NOT NULL,
    source_sequence TEXT NOT NULL,
    source_digest TEXT NOT NULL,
    source_as_of TIMESTAMPTZ NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    evidence_digest TEXT NOT NULL,
    configuration TEXT NOT NULL,
    evidence_json JSONB NOT NULL,
    CHECK (configuration IN ('match', 'unknown', 'conflict')),
    CHECK (source_as_of <= assessed_at),
    CHECK (source_digest ~ '^[0-9a-f]{64}$'),
    CHECK (evidence_digest ~ '^[0-9a-f]{64}$')
);
CREATE INDEX IF NOT EXISTS idx_nvd_history_match
    ON nvd_supplemental_history (site_id, match_id, event_id DESC);
