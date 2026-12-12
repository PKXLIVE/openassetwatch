-- One deployment policy, with no credentials or client-supplied URLs.
CREATE TABLE IF NOT EXISTS advisor_configuration (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE,
    provider VARCHAR(32) NOT NULL,
    model VARCHAR(128),
    revision BIGINT NOT NULL,
    CHECK (singleton),
    CHECK (revision >= 1),
    CHECK (provider IN ('demo', 'openai-compatible')),
    CHECK (provider <> 'demo' OR model IS NULL),
    CHECK (provider = 'demo' OR model IS NOT NULL),
    CHECK (model IS NULL OR model <> '')
);
INSERT INTO advisor_configuration (provider, revision) VALUES ('demo', 1)
ON CONFLICT (singleton) DO NOTHING;
