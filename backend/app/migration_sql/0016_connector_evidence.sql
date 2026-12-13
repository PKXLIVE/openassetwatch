-- An expiring evidence-only capability. No sensor, agent, or operator grants.
CREATE TABLE IF NOT EXISTS connector_credentials (
    lookup_id VARCHAR(32) PRIMARY KEY,
    token_digest VARCHAR(64) NOT NULL UNIQUE,
    site_id TEXT NOT NULL,
    connector_id VARCHAR(96) NOT NULL,
    tool VARCHAR(32) NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    FOREIGN KEY (site_id) REFERENCES sites(site_id),
    UNIQUE (lookup_id, site_id, connector_id, tool),
    CHECK (tool IN ('syft', 'grype', 'dependency-track', 'zap', 'nuclei', 'zeek', 'opentelemetry')),
    CHECK (expires_at > issued_at)
);
CREATE TABLE IF NOT EXISTS connector_evidence (
    site_id TEXT NOT NULL,
    connector_id VARCHAR(96) NOT NULL,
    tool VARCHAR(32) NOT NULL,
    receipt_id VARCHAR(64) NOT NULL,
    lookup_id VARCHAR(32) NOT NULL,
    subject_sha256 VARCHAR(64) NOT NULL,
    payload_sha256 VARCHAR(64) NOT NULL,
    evidence_json JSONB NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (site_id, connector_id, tool, receipt_id),
    FOREIGN KEY (lookup_id, site_id, connector_id, tool)
        REFERENCES connector_credentials(lookup_id, site_id, connector_id, tool)
);
