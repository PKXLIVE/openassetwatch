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

const quickViews: Record<string, readonly { label: string; query: string }[]> = {
  "findings-list": [
    { label: "All findings", query: "" },
    { label: "Active", query: "status=active" },
    { label: "Acknowledged", query: "status=acknowledged" },
    { label: "Resolved", query: "status=resolved" },
  ],
  vulnerabilities: [
    { label: "All matches", query: "" },
    { label: "Known exploited", query: "known_exploited=true" },
    { label: "Affected", query: "match_status=affected" },
    { label: "Fixed", query: "match_status=fixed" },
  ],
  unverified: [
    { label: "All pending", query: "" },
    { label: "Awaiting evidence", query: "verification_state=awaiting-evidence" },
    { label: "Manual review", query: "verification_state=manual-review-required" },
  ],
};

export function workspaceQuickViews(source: string) {
  return Object.hasOwn(quickViews, source) ? quickViews[source] : [];
}

export function workspaceFilterQuery(source: string | undefined, params: Pick<URLSearchParams, "getAll">) {
  const query = new URLSearchParams();
  for (const { key, values } of workspaceFilters(source)) {
    const input = params.getAll(key);
    if (input.length === 1 && values.includes(input[0])) query.set(key, input[0]);
  }
  return query.toString();
}

export function workspaceViewHref(baseHref: string, filters: string) {
  if (!filters) return baseHref;
  return `${baseHref}${baseHref.includes("?") ? "&" : "?"}${filters}`;
}
