// Synthetic Advisor response for tests and review tooling only. All identifiers and text are fictional.
// The application never imports this file; `satisfies` keeps it aligned with the typed contract.
import type { AdvisorResponse } from "../lib/advisor.ts";

export const advisorFixture = {
  run_id: "fixture-run-0001",
  answer: "Fixture asset Alpha has one high-severity finding that remains open. The recorded evidence suggests the exposed management service is the most likely remediation priority.",
  evidence: [
    { evidence_id: "fixture-evidence-finding", evidence_type: "finding", summary: "High-severity finding Fixture finding Alpha is open on Fixture asset Alpha.",
      site_id: "site-a", asset_id: "fixture-asset-alpha", finding_id: "fixture-alpha", authority: "deterministic-engine",
      source: "deterministic findings engine", observed_at: "2026-11-27T10:15:00Z", freshness: "fresh", confidence: 1 },
    { evidence_id: "fixture-evidence-observation", evidence_type: "asset-observation", summary: "Endpoint collector reported the management service listening on Fixture asset Alpha.",
      site_id: "site-a", sensor_id: "fixture-sensor-1", asset_id: "fixture-asset-alpha", authority: "normalized-evidence", source_authority: "authenticated-endpoint",
      source: "endpoint collector", observed_at: "2026-11-27T09:40:00Z", freshness: "aging", confidence: 0.8 },
    { evidence_id: "fixture-evidence-freshness", evidence_type: "data-freshness", summary: "Site inventory was last refreshed within the selected window.",
      site_id: "site-a", authority: "normalized-evidence", source: "inventory freshness", observed_at: null, freshness: "unknown", confidence: 0.6 },
  ],
  affected_sites: ["site-a"],
  affected_sensors: ["fixture-sensor-1"],
  affected_assets: ["fixture-asset-alpha"],
  recommended_actions: [
    "Review Fixture finding Alpha and confirm the owner of Fixture asset Alpha.",
    "Plan remediation through the existing work item and approval process.",
  ],
  confidence: 0.72,
  data_as_of: "2026-11-27T12:00:00Z",
  provider: "demo",
  mode: "demo",
  data_state: "demonstration",
  tools_used: ["environment_summary", "data_freshness", "finding_summary"],
  warnings: ["One evidence item has unknown freshness."],
  limitations: ["The answer covers only evidence recorded for the selected site."],
  advisory_only: true,
  authoritative_source: "deterministic-findings-risk-engine",
  classification_authority: "deterministic-classification-engine",
  vulnerability_authority: "deterministic-vulnerability-matcher",
} satisfies AdvisorResponse;
