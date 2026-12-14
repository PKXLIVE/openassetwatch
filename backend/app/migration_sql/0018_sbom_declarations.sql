-- Independent declared software channel. Never replace observed inventory.
CREATE TABLE IF NOT EXISTS sbom_declarations (
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    asset_key TEXT NOT NULL,
    artifact TEXT NOT NULL,
    digest TEXT NOT NULL,
    format TEXT NOT NULL,
    document_key TEXT NOT NULL,
    revision BIGINT NOT NULL,
    payload BYTEA NOT NULL,
    imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (site_id, asset_key, artifact, digest),
    UNIQUE (site_id, asset_key, artifact, format, document_key, revision),
    CHECK (octet_length(payload) >= 1),
    CHECK (octet_length(payload) <= 2097152),
    CHECK (revision >= 0)
);

CREATE TABLE IF NOT EXISTS sbom_events (
    site_id TEXT NOT NULL REFERENCES sites(site_id),
    asset_key TEXT NOT NULL,
    artifact TEXT NOT NULL,
    generation BIGINT NOT NULL,
    digest TEXT NOT NULL,
    action TEXT NOT NULL,
    operator_id TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (site_id, asset_key, artifact, generation),
    FOREIGN KEY (site_id, asset_key, artifact, digest)
        REFERENCES sbom_declarations(site_id, asset_key, artifact, digest),
    CHECK (action IN ('import', 'rollback')),
    CHECK (generation > 0)
);
