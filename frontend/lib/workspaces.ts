import { assetIdPattern, siteIdPattern } from "./asset-owners.ts";
import { collectorState, dashboardUrl, timestamp, type Scope } from "./dashboard.ts";
import { myWorkEntry, myWorkPath } from "./my-work.ts";
import { suppressionReviewEntry } from "./suppression-review.ts";

import { aiMaskingEntry, aiMaskingPath } from "./ai-masking.ts";

type Cell = string | number | boolean | null;
export type WorkbenchField = { key: string; label: string; format?: "date" | "status"; detail?: true };
type ReadSource = { source: string; envelope: string; idKey: string; titleKey?: string; paged?: true; site?: "row" | "required" | "query" };
export type WorkspacePage = {
  id: string;
  label: string;
  description: string;
  read?: ReadSource;
  fields: WorkbenchField[];
  blocked?: { action: string; reason: string };
};
type ReviewEvidence = { reference: string; type: string | null; freshness: string | null; observedAt: string | null; summary: string | null };
export type WorkspaceReview = {
  reasons: { code: string; explanation: string }[];
  groups: { label: string; items: ReviewEvidence[] }[];
};
export type WorkspaceRow = { id: string; key: string; title: string; cells: Record<string, Cell>; review?: WorkspaceReview };

const siteField: WorkbenchField = { key: "site_id", label: "Site" };
const lastSeen: WorkbenchField = { key: "last_seen_at", label: "Last seen", format: "date" };
const statusField = (key: string, label: string): WorkbenchField => ({ key, label, format: "status" });
const operatorRequired = "This operation requires a signed-in operator with permission for the selected site.";
const scoped = { envelope: "items", paged: true, site: "row" } as const;

const healthFields: WorkbenchField[] = [
  statusField("reporting", "Check-in"), lastSeen,
  { key: "inventory_check", label: "Software sources" },
  { key: "oldest_complete", label: "Oldest last complete inventory", format: "date", detail: true },
  { key: "checked_at", label: "Health checked", format: "date", detail: true },
];
const healthDescription = "Reporting means seen within 15 minutes of refresh. Check-ins do not establish inventory freshness. Details show the oldest recorded success among up to 32 recent software sources.";

export const workspaceSections = [
  {
    id: "inventory", label: "Inventory", pages: [
      { id: "assets", label: "Assets", description: "Assets and their latest recorded observations.",
        read: { source: "workspace-assets", envelope: "assets", idKey: "asset_key", titleKey: "hostname", site: "row" },
        fields: [{ key: "asset_id", label: "Asset ID" }, siteField, { key: "primary_ip", label: "Address" }, { key: "platform", label: "Platform" }, lastSeen] },
      { id: "software", label: "Software", description: "Observed components and versions by asset.",
        read: { ...scoped, source: "software", idKey: "component_id", titleKey: "name" },
        fields: [{ key: "version", label: "Version" }, { key: "ecosystem", label: "Ecosystem" }, { key: "asset_id", label: "Asset" }, siteField, lastSeen,
          { key: "vendor", label: "Publisher", detail: true },
          { key: "component_type", label: "Type", detail: true },
          { key: "source_type", label: "Observation source", detail: true },
          { key: "package_manager", label: "Package manager", detail: true },
          { key: "canonical_identifier", label: "Canonical identifier", detail: true },
          { key: "cpe_hint", label: "CPE hint", detail: true },
          { key: "observed_at", label: "Observed", detail: true },
          { key: "freshness", label: "Observation freshness", detail: true }] },
      { id: "services", label: "Services", description: "Review service inventory when scoped service observations are available.",
        fields: [], blocked: { action: "Load services", reason: "A site-scoped service inventory API is required." } },
      { id: "collectors", label: "Collectors", description: healthDescription,
        read: { source: "workspace-collectors", envelope: "agents", idKey: "agent_id", titleKey: "display_name", site: "row" },
        fields: [{ key: "agent_type", label: "Type" }, siteField, ...healthFields, statusField("identity_status", "Identity")] },
      { id: "sensors", label: "Sensors", description: "Sensor health and reporting provenance.",
        read: { source: "sensors", envelope: "sensors", idKey: "sensor_id", titleKey: "sensor_name", site: "required" },
        fields: [siteField, statusField("sensor_status", "Status"), lastSeen] },
    ],
  },
  {
    id: "findings", label: "Findings", pages: [
      { id: "findings", label: "Findings", description: "Review stored findings, their evidence and recommended actions.",
        read: { ...scoped, source: "findings-list", idKey: "finding_id", titleKey: "title" },
        fields: [statusField("severity", "Severity"), statusField("status", "Status"), siteField, { key: "finding_id", label: "Finding ID", detail: true }, { key: "asset_id", label: "Asset" }, { key: "description", label: "Description", detail: true }, { key: "recommendation", label: "Recommendation", detail: true }],
        blocked: { action: "Update finding", reason: operatorRequired } },
      { id: "vulnerabilities", label: "Vulnerabilities", description: "Review vulnerability matches and affected components.",
        read: { ...scoped, source: "vulnerabilities", idKey: "match_id", titleKey: "advisory_id" },
        fields: [statusField("match_status", "Match"), { key: "asset_id", label: "Asset" }, { key: "component_id", label: "Component" }, siteField,
          { key: "component_name", label: "Product", detail: true },
          { key: "installed_version", label: "Installed version", detail: true },
          { key: "advisory_evidence_state", label: "Advisory evidence", detail: true },
          { key: "component_freshness", label: "Observation freshness", detail: true },
          { key: "evaluated_at", label: "Evaluated", detail: true },
          { key: "catalog_version", label: "Catalog", detail: true },
          { key: "fixed_version", label: "Reported fix", detail: true },
          { key: "source", label: "Source", detail: true },
          { key: "severity", label: "Severity", detail: true }] },
      { id: "approvals", label: "Approvals", description: "Review security decisions that require a human approver.",
        fields: [], blocked: { action: "Open approval queue", reason: "An operator-scoped approval queue is required." } },
    ],
  },
  {
    id: "exposure", label: "Scoping & prioritization", pages: [
      { id: "scope", label: "External scope", description: "Review scope records and their effective status for the selected site.",
        read: { envelope: "items", paged: true, site: "required", source: "external-scopes", idKey: "scope_id", titleKey: "scope_value" },
        fields: [{ key: "scope_type", label: "Type" }, statusField("effective_status", "Status"), statusField("integrity_state", "Integrity"), siteField,
          { key: "approved_at", label: "Approved at", format: "date", detail: true }, { key: "expires_at", label: "Expires at", format: "date", detail: true },
          { key: "evidence_reference", label: "Evidence reference", detail: true }, { key: "reason", label: "Recorded reason", detail: true }],
        blocked: { action: "Request or verify scope", reason: operatorRequired } },
      { id: "prioritization", label: "Prioritization", description: "Review deterministic action bands and evidence factors.",
        read: { ...scoped, source: "decisions", idKey: "finding_id", titleKey: "finding_rule_id" },
        fields: [statusField("action_band", "Action band"), statusField("urgency", "Urgency"), statusField("exposure_state", "Exposure"), siteField] },
      { id: "exposure", label: "Service exposure", description: "Review reachability evidence for individual services.",
        fields: [], blocked: { action: "Open service exposure", reason: "An approved service exposure API and site-scoped operator session are required." } },
    ],
  },
  {
    id: "work", label: "Remediation & validation", pages: [
      { id: "work-items", label: "Work items", description: "Review remediation ownership and progress by finding.",
        read: { ...scoped, source: "work-items", idKey: "work_item_id", titleKey: "finding_id" },
        fields: [statusField("work_status", "Status"), { key: "owner_label", label: "Owner" }, siteField, { key: "finding_id", label: "Finding ID", detail: true }] },
      { id: "verification", label: "Awaiting verification", description: "Review completed work that still needs verification evidence.",
        read: { ...scoped, source: "unverified", idKey: "finding_id" },
        fields: [statusField("verification_state", "Verification"), { key: "work_item_id", label: "Work item" }, siteField,
          { key: "collection_completeness", label: "Collection completeness", detail: true }, { key: "ruleset_version", label: "Ruleset", detail: true }],
        blocked: { action: "Record verification", reason: operatorRequired } },
    ],
  },
  {
    id: "insights", label: "Insights", pages: [
      { id: "metrics", label: "Outcome metrics", description: "Browse the versioned definitions used to measure program outcomes.",
        read: { source: "metric-catalog", envelope: "metrics", idKey: "metric_id", titleKey: "display_name", site: "query" },
        fields: [{ key: "version", label: "Version" }, { key: "unit", label: "Unit" }, { key: "counting_grain", label: "Counts" }, { key: "time_semantics", label: "Time scope", detail: true }, { key: "description", label: "Definition", detail: true }] },
      { id: "reports", label: "Reports", description: "Program reports and export history.",
        fields: [], blocked: { action: "Generate report", reason: "A scoped report generation API is required. Inventory views can export their visible records." } },
    ],
  },
  {
    id: "operations", label: "Operations", pages: [
      { id: "agents", label: "Agents", description: healthDescription,
        read: { source: "workspace-collectors", envelope: "agents", idKey: "agent_id", titleKey: "display_name", site: "row" },
        fields: [siteField, ...healthFields, statusField("identity_status", "Identity"), statusField("credential_status", "Credential")],
        blocked: { action: "Manage enrollment", reason: operatorRequired } },
      { id: "advisor", label: "Advisor", description: "Ask about evidence recorded for the selected site. The deterministic local Advisor cites that evidence and advises; it decides nothing.",
        fields: [] },
      { id: "tools", label: "Tools", description: "Review available tools and their approved capabilities.",
        fields: [], blocked: { action: "Open tool catalog", reason: "An operator-readable capability catalog is required." } },
      { id: "knowledge", label: "Knowledge", description: "Find governed knowledge and evidence sources.",
        fields: [], blocked: { action: "Browse knowledge", reason: "A scoped knowledge catalog API is required." } },
    ],
  },
  {
    id: "settings", label: "Settings", pages: [
      { id: "administration", label: "Administration", description: "Manage deployment-wide Advisor settings.", fields: [] },
      { id: "preferences", label: "Preferences", description: "Set this browser’s display preferences.", fields: [] },
      { id: "account", label: "Account", description: "Review operator identity and session status.", fields: [] },
      { id: "access", label: "Access", description: "Review site membership and effective permissions.", fields: [] },
    ],
  },
] satisfies { id: string; label: string; pages: WorkspacePage[] }[];

export function workspacePages(section: string): WorkspacePage[] | undefined {
  return workspaceSections.find(({ id }) => id === section)?.pages;
}

export function workspaceHref(scope: Scope, section: string, tab?: string) {
  const query = new URLSearchParams(dashboardUrl(scope, { view: "overview" }).split("?")[1]);
  if (tab) query.set("tab", tab);
  return `/workspaces/${encodeURIComponent(section)}${query.size ? "?" + query.toString() : ""}`;
}

// The asset ownership route: optionally one valid site, then optionally one asset on that site, in this exact
// order and encoding. `site` is the shared scope key, so the server entry gate refuses a site the session is not
// granted before the page renders. The backend still authorizes every ownership read and change.
export function assetOwnersHref(site?: string | null, asset?: string | null) {
  if (!site || !siteIdPattern.test(site)) return "/asset-owners";
  const query = new URLSearchParams({ site });
  if (asset && assetIdPattern.test(asset)) query.set("asset_id", asset);
  return `/asset-owners?${query}`;
}

function assetOwnersReturnPath(value: string) {
  const match = /^\/asset-owners(?:\?([^#]+))?$/.exec(value);
  if (!match) return;
  if (match[1] === undefined) return value;
  const site = new URLSearchParams(match[1]).get("site");
  // Only the canonical form is admitted: no other keys, no repeats, no order or encoding variants.
  if (site === null || assetOwnersHref(site, new URLSearchParams(match[1]).get("asset_id")) !== value) return;
  return value;
}

// Protected routes outside the workspace sections, listed under a section. Each keeps the selected site.
export function sectionRoutes(section: string, scope: Pick<Scope, "site">) {
  return section === "inventory" ? [{ id: "asset-owners", label: "Asset owners", href: assetOwnersHref(scope.site) }] : [];
}

// EXPERIMENTAL source retirement: one exact site per page, entered from the Operations navigation.
export const sourceRetirementPath = "/source-retirement";

export function sourceRetirementHref(site: string) {
  if (siteIdPattern.test(site)) return `${sourceRetirementPath}?${new URLSearchParams({ site })}`;
}

// The page's only parameter is exactly one valid site; anything else selects no site.
export function sourceRetirementSite(params: URLSearchParams) {
  const sites = params.getAll("site");
  if ([...params.keys()].every(key => key === "site") && sites.length === 1 && siteIdPattern.test(sites[0])) return sites[0];
}

export function operatorReturnPath(value: string) {
  // EXPERIMENTAL AI data masking preview: admitted only as its bare path or its one canonical site link.
  if (value.startsWith(aiMaskingPath)) return aiMaskingEntry(value);
  if (/[\\\u0000-\u0020\u007f]/.test(value)) return;
  // Suppression review is admitted only in its one canonical link form; its `site` is then checked against the
  // session's grants like every other protected route.
  if (value.startsWith("/suppression-review")) return suppressionReviewEntry(value);
  const path = value.split(/[?#]/, 1)[0];
  if (path === myWorkPath) return myWorkEntry(value);
  if (path === "/asset-owners") return assetOwnersReturnPath(value);
  const section = /^\/workspaces\/([a-z]+)$/.exec(path)?.[1];
  if (path === "/" || path === "/asset-duplicates" || path === "/remediation/retests"
    || path === "/remediation/notifications" || path === "/license-policy" || path === sourceRetirementPath
    || (section && section !== "settings" && workspacePages(section))) return value;
}

export function operatorSignInHref(accountHref: string, current: string, expired: boolean) {
  const destination = expired && operatorReturnPath(current);
  if (!destination) return accountHref;
  return `${accountHref}${accountHref.includes("?") ? "&" : "?"}${new URLSearchParams({ returnTo: destination })}`;
}

export function operatorReturnFromSearch(search: string) {
  const values = new URLSearchParams(search).getAll("returnTo");
  if (values.length === 1) return operatorReturnPath(values[0]);
}

export const workspaceLimit = 50;
export const maxWorkspaceOffset = 10_000;

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function scalar(value: unknown): Cell {
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean" ? value : null;
}

const reviewGroups = new Map<string, [key: string, label: string][]>([
  ["findings", [["evidence", "Finding evidence"]]],
  ["prioritization", [["evidence_references", "Decision evidence"]]],
  ["verification", [["before_evidence_references", "Before the report"], ["after_evidence_references", "After the report"],
    ["resolution_evidence", "Resolution evidence"]]],
]);

function recordReview(page: string, item: Record<string, unknown>): WorkspaceReview | undefined {
  const groups = reviewGroups.get(page);
  if (!groups) return undefined;
  const string = (value: unknown) => typeof value === "string" && value.trim() ? value : null;
  const records = (value: unknown, maximum: number) => Array.isArray(value) ? value.slice(0, maximum).filter(record) : [];
  return {
    reasons: records(item.reasons, 32).flatMap(({ code, explanation }) =>
      typeof code === "string" && typeof explanation === "string" ? [{ code, explanation }] : []),
    groups: groups.map(([key, label]) => ({ label, items: records(item[key], 8).flatMap(evidence => {
      const reference = string(evidence.evidence_ref);
      return reference ? [{ reference, type: string(evidence.evidence_type), freshness: string(evidence.freshness),
        observedAt: string(evidence.observed_at), summary: string(evidence.summary) }] : [];
    }) })),
  };
}

export function inventoryPage(body: unknown, page: WorkspacePage, site: string, now = Date.now()) {
  const def = page.read;
  if (!def || !record(body)) throw new Error("Invalid workspace response");
  const list = body[def.envelope];
  if (!Array.isArray(list)) throw new Error("Invalid workspace response");
  if (def.paged && (!Number.isSafeInteger(body.total) || Number(body.total) < list.length)) {
    throw new Error("Invalid workspace total");
  }
  const rows = new Map<string, WorkspaceRow>();
  for (const item of list) {
    if (!record(item)) throw new Error("Invalid workspace row");
    const key = item[def.idKey];
    const rowSite = item.site_id;
    const siteBound = def.site === "row" || def.site === "required";
    if (typeof key !== "string" || !key || (siteBound && typeof rowSite !== "string")) {
      throw new Error("Invalid row identity");
    }
    if ((siteBound && site && rowSite !== site) || (page.id === "agents" && item.agent_type !== "endpoint-agent")) continue;
    const id = JSON.stringify([rowSite ?? null, key]);
    if (rows.has(id)) continue;
    const title = item[def.titleKey ?? def.idKey];
    const cells = Object.fromEntries(page.fields.map(({ key }) => [
      key, scalar(key === "owner_label" && record(item.owner) ? item.owner.label : item[key]),
    ]));
    if (def.source === "workspace-collectors") {
      const seen = metricTime(item.last_seen_at);
      cells.reporting = collectorState({
        agent_id: key, site_id: String(rowSite), agent_type: String(item.agent_type),
        last_seen_at: seen === null ? null : new Date(seen).toISOString(),
      }, now);
      cells.checked_at = new Date(now).toISOString();
    }
    rows.set(id, { id, key, title: typeof title === "string" && title.trim() ? title : key, cells, review: recordReview(page.id, item) });
  }
  return { rows: [...rows.values()], total: def.paged ? Number(body.total) : rows.size };
}

function metricTime(value: unknown) {
  return typeof value === "string" && /(?:Z|[+-]\d{2}:\d{2})$/.test(value) ? timestamp(value) : null;
}

export function metricResult(value: unknown, metricId: string, site: string, window: { start: number; end: number } | null) {
  if (!record(value) || value.metric_id !== metricId || typeof value.unit !== "string"
    || typeof value.status !== "string" || !["measured", "partial", "not-measured", "unavailable"].includes(value.status)
    || !record(value.filters) || value.filters.site_id !== (site || null)
    || value.time_semantics !== (window ? "window" : "current") || !record(value.time_range)
    || !record(value.total) || !(value.total.value === null || (typeof value.total.value === "number" && Number.isFinite(value.total.value)))
    || !Array.isArray(value.status_reasons) || !value.status_reasons.every(reason => typeof reason === "string")) {
    throw new Error("Invalid outcome metric response");
  }
  const start = metricTime(value.time_range.start);
  const end = metricTime(value.time_range.end);
  const computedAt = metricTime(value.computed_at);
  if (end === null || computedAt === null || (window
    ? start !== window.start || end !== window.end
    : value.time_range.start !== null)) {
    throw new Error("Invalid outcome metric time range");
  }
  return { status: value.status, unit: value.unit, value: value.total.value, reasons: value.status_reasons as string[], start, end, computedAt };
}

export function browseRows(rows: WorkspaceRow[], query: string, field: string, direction: "asc" | "desc") {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const read = (row: WorkspaceRow) => field === "title" ? row.title : row.cells[field];
  return rows.filter(({ title, cells }) => {
    const text = [title, ...Object.values(cells)].join(" ").toLowerCase();
    return terms.every(term => text.includes(term));
  }).sort((a, b) => {
    const left = read(a);
    const right = read(b);
    const order = typeof left === "number" && typeof right === "number"
      ? left - right : String(left ?? "").localeCompare(String(right ?? ""), undefined, { numeric: true });
    return (direction === "asc" ? order : -order) || a.id.localeCompare(b.id);
  });
}

export function exportRows(rows: WorkspaceRow[], fields: WorkbenchField[]) {
  function quote(value: Cell) {
    const text = String(value ?? "");
    const prefix = typeof value === "string" && /^(?:\s*[=+\-@]|[\t\r\n])/.test(text) ? "'" : "";
    return `"${prefix}${text.replaceAll('"', '""')}"`;
  }
  return [["Record", ...fields.map(({ label }) => label)],
    ...rows.map(row => [row.title, ...fields.map(({ key }) => row.cells[key] ?? null)]),
  ].map(row => row.map(quote).join(",")).join("\r\n");
}
