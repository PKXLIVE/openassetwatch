type WorkspaceFilter = {
  key: string;
  label: string;
  // A closed vocabulary. Empty for a free-text filter, which has no invented values.
  values: readonly string[];
  // Free text, matched exactly by the server: any stored value of 1 to maxTextFilter printable characters.
  text?: true;
};

// The server's filter bounds: at most 160 characters (code points), no control characters or lone surrogates.
export const maxTextFilter = 160;
const unprintable = /[\u0000-\u001f\u007f-\u009f]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

// Whether a value may be this filter's state: one of its values, or for free text an exact bounded printable string.
export function workspaceFilterAccepts(filter: WorkspaceFilter, value: string) {
  if (!filter.text) return filter.values.includes(value);
  return value.length > 0 && [...value].length <= maxTextFilter && !unprintable.test(value);
}

const severity = { key: "severity", label: "Severity", values: ["critical", "high", "medium", "low", "informational"] };

const filters: Record<string, readonly WorkspaceFilter[]> = {
  software: [{
    key: "component_type", label: "Component type", values: [
      "application", "operating-system-package", "library", "runtime", "driver", "firmware",
      "operating-system", "security-tool", "unknown",
    ],
  }],
  "findings-list": [severity, { key: "status", label: "Status", values: ["active", "acknowledged", "resolved", "suppressed"] }],
  // Platform, operating system and observation source are producer text, so only stored values offered by value
  // completion are chosen; every inventory writer stores delivery state as live or cached-retry.
  "workspace-assets": [
    { key: "platform", label: "Platform", values: [], text: true },
    { key: "os", label: "Operating system", values: [], text: true },
    { key: "observation_source", label: "Observation source", values: [], text: true },
    { key: "delivery_state", label: "Delivery state", values: ["live", "cached-retry"] },
  ],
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
  for (const filter of workspaceFilters(source)) {
    const input = params.getAll(filter.key);
    if (input.length === 1 && workspaceFilterAccepts(filter, input[0])) query.set(filter.key, input[0]);
  }
  return query.toString();
}

export function workspaceViewHref(baseHref: string, filters: string) {
  if (!filters) return baseHref;
  return `${baseHref}${baseHref.includes("?") ? "&" : "?"}${filters}`;
}
