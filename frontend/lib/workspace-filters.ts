type WorkspaceFilter = {
  key: string;
  label: string;
  values: readonly string[];
};

const severity = { key: "severity", label: "Severity", values: ["critical", "high", "medium", "low", "informational"] };

const filters: Record<string, readonly WorkspaceFilter[]> = {
  software: [{
    key: "component_type", label: "Component type", values: [
      "application", "operating-system-package", "library", "runtime", "driver", "firmware",
      "operating-system", "security-tool", "unknown",
    ],
  }],
  "findings-list": [severity, { key: "status", label: "Status", values: ["active", "acknowledged", "resolved", "suppressed"] }],
  vulnerabilities: [
    severity,
    { key: "match_status", label: "Match", values: ["affected", "not-affected", "fixed", "version-unknown", "identity-uncertain",
      "unsupported-comparison", "insufficient-evidence", "advisory-withdrawn"] },
    { key: "known_exploited", label: "Known exploited", values: ["true", "false"] },
  ],
  decisions: [{ key: "action_band", label: "Action band", values: ["act-now", "prioritize", "plan", "monitor"] }],
  "external-scopes": [{ key: "status", label: "Status", values: ["proposed", "verified", "expired", "rejected"] }],
  "work-items": [{ key: "work_status", label: "Status", values: ["open", "in_progress", "blocked", "done", "cancelled"] }],
  unverified: [{
    key: "verification_state", label: "Verification", values: ["awaiting-evidence", "insufficient-evidence", "evidence-stale", "still-present",
      "conflicting-evidence", "manual-review-required"],
  }],
};

export function workspaceFilters(source?: string): readonly WorkspaceFilter[] {
  return source && Object.hasOwn(filters, source) ? filters[source] : [];
}
