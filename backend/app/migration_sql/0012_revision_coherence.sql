-- Revision-coherent vulnerability evidence (P0-B revision coherence).
-- Additive only, no data rewrite. Existing rows keep their meaning:
-- * advisories.activation counts the activation transitions of one advisory
--   (its first activation is 0). Every later transition (omission,
--   reactivation, or a change of content) increments it, so identical content
--   activated again is a different activation.
-- * vulnerability_match_history.current_advisory_activation names the
--   activation an evaluation decided against. NULL marks a record written
--   before this migration; it is read as activation 0 and so stops verifying
--   the match at the advisory's first transition after this migration.
-- * vulnerability_evaluation_runs.findings_status records the finding
--   evaluation a completed run owes for the pairs it decided (NULL before this
--   migration): not-required, pending (settled by the run itself), deferred
--   (settled by the caller that owns it), completed, failed (retried), or
--   exhausted (failed findings_attempts times; no longer retried).
--   findings_attempts counts failed settlements. findings_attempted_at
--   records when the obligation became owed (the run's completion commit) and
--   then each claim or attempt, so recovery honours the owner's lease, waits
--   between retries and retries the least recently tried first.
-- * findings.evidence_state states whether the evidence behind a finding is
--   current (verified) or retained from a revision that is no longer verified.
--   NULL marks a finding last written before this migration.

ALTER TABLE advisories
    ADD COLUMN IF NOT EXISTS activation BIGINT NOT NULL DEFAULT 0;

ALTER TABLE vulnerability_match_history
    ADD COLUMN IF NOT EXISTS current_advisory_activation BIGINT;

ALTER TABLE vulnerability_evaluation_runs
    ADD COLUMN IF NOT EXISTS findings_status VARCHAR(16);
ALTER TABLE vulnerability_evaluation_runs
    ADD COLUMN IF NOT EXISTS findings_error_code VARCHAR(80);
ALTER TABLE vulnerability_evaluation_runs
    ADD COLUMN IF NOT EXISTS findings_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vulnerability_evaluation_runs
    ADD COLUMN IF NOT EXISTS findings_attempted_at TIMESTAMPTZ;

ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS evidence_state VARCHAR(40);

-- Outstanding finding obligations are found without scanning run history.
CREATE INDEX IF NOT EXISTS idx_vulnerability_runs_findings_status
    ON vulnerability_evaluation_runs (findings_status, completed_at);

-- The pairs one run decided, for its finding obligation.
CREATE INDEX IF NOT EXISTS idx_vulnerability_matches_last_run
    ON vulnerability_matches (last_run_id);
