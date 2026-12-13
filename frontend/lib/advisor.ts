// Typed mirror of the backend Advisor query and response contracts (backend/app/ai_advisor.py), a strict,
// scope-checked reader, and the pure rules the query view and its server operation share. Nothing here fetches.
import { dashboardUrl, type Scope } from "./dashboard.ts";
import type { OperatorSession } from "./operator-access.ts";
import { workspaceViewHref } from "./workspace-filters.ts";
import { workspaceHref } from "./workspaces.ts";

export type AdvisorProviderMode = "demo" | "local" | "external";
export type AdvisorDataState = "live" | "cached" | "demonstration";
export type AdvisorFreshness = "fresh" | "aging" | "stale" | "unknown";

export type AdvisorEvidenceItem = {
  evidence_id: string;
  evidence_type: string;
  summary: string;
  site_id?: string | null;
  sensor_id?: string | null;
  asset_id?: string | null;
  finding_id?: string | null;
  authority?: "deterministic-engine" | "normalized-evidence";
  source_authority?: "authenticated-endpoint" | "untrusted-legacy" | null;
  source: string;
  observed_at?: string | null;
  freshness: AdvisorFreshness;
  confidence: number;
};

export type AdvisorResponse = {
  run_id: string;
  answer: string;
  evidence: AdvisorEvidenceItem[];
  affected_sites: string[];
  affected_sensors: string[];
  affected_assets: string[];
  recommended_actions: string[];
  confidence: number;
  data_as_of: string | null;
  provider: string;
  mode: AdvisorProviderMode;
  data_state: AdvisorDataState;
  tools_used: string[];
  warnings: string[];
  limitations: string[];
  advisory_only: true;
  authoritative_source: "deterministic-findings-risk-engine";
  classification_authority: "deterministic-classification-engine";
  vulnerability_authority: "deterministic-vulnerability-matcher";
};

// An accepted reading is bound to the one site it was requested and validated for.
export type AdvisorReading =
  | { kind: "answer"; response: AdvisorResponse; site: string }
  | { kind: "rejected"; reason: "invalid" | "no-site" | "out-of-scope" | "unbound-evidence" };

type Shape = Record<string, (value: unknown) => boolean>;
const record = (value: unknown): value is Record<string, unknown> => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
};
const text = (max = 4000) => (value: unknown) => typeof value === "string" && value.trim().length > 0 && value.length <= max;
const optionalText = (value: unknown) => value === undefined || value === null || text(500)(value);
const oneOf = (...allowed: unknown[]) => (value: unknown) => allowed.includes(value);
const unit = (value: unknown) => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;
const instant = (value: unknown) => typeof value === "string" && Number.isFinite(Date.parse(value));
const optionalInstant = (value: unknown) => value === undefined || value === null || instant(value);
const texts = (maxItems: number) => (value: unknown) => Array.isArray(value) && value.length <= maxItems && value.every(text(500));

const evidenceShape: Shape = {
  evidence_id: text(500), evidence_type: text(200), summary: text(2000), site_id: optionalText, sensor_id: optionalText,
  asset_id: optionalText, finding_id: optionalText, authority: oneOf(undefined, "deterministic-engine", "normalized-evidence"),
  source_authority: oneOf(undefined, null, "authenticated-endpoint", "untrusted-legacy"), source: text(500),
  observed_at: optionalInstant, freshness: oneOf("fresh", "aging", "stale", "unknown"), confidence: unit,
};
const responseShape: Shape = {
  run_id: text(200), answer: text(4000), affected_sites: texts(500), affected_sensors: texts(500), affected_assets: texts(500),
  recommended_actions: texts(10), confidence: unit, data_as_of: (value) => value === null || instant(value), provider: text(128),
  mode: oneOf("demo", "local", "external"), data_state: oneOf("live", "cached", "demonstration"), tools_used: texts(50),
  warnings: texts(10), limitations: texts(10), advisory_only: oneOf(true),
  authoritative_source: oneOf("deterministic-findings-risk-engine"),
  classification_authority: oneOf("deterministic-classification-engine"),
  vulnerability_authority: oneOf("deterministic-vulnerability-matcher"),
  evidence: (value) => Array.isArray(value) && value.length <= 100 && value.every(item => matches(item, evidenceShape)),
};

// Unknown keys are rejected, as the backend's strict models forbid extra fields. Only own properties count, so
// built-in names such as `constructor` or `__proto__` are unknown keys and inherited values satisfy nothing.
function matches(value: unknown, shape: Shape) {
  return record(value) && Object.keys(value).every(key => Object.hasOwn(shape, key))
    && Object.entries(shape).every(([key, check]) => check(Object.hasOwn(value, key) ? value[key] : undefined));
}

// The Advisor answers for exactly one selected site; an all-sites, blank or padded selection is not one.
export function selectedAdvisorSite(scope: unknown): string | null {
  const site = typeof scope === "object" && scope !== null && Object.hasOwn(scope, "site") ? (scope as { site: unknown }).site : undefined;
  return typeof site === "string" && site.length > 0 && site.trim() === site ? site : null;
}

export function readAdvisorResponse(body: unknown, scope: Pick<Scope, "site">): AdvisorReading {
  const site = selectedAdvisorSite(scope);
  if (!site) return { kind: "rejected", reason: "no-site" };
  if (!matches(body, responseShape)) return { kind: "rejected", reason: "invalid" };
  const response = body as AdvisorResponse;
  if ([...response.affected_sites, ...response.evidence.flatMap(item => item.site_id ? [item.site_id] : [])].some(id => id !== site)) {
    return { kind: "rejected", reason: "out-of-scope" };
  }
  // Until evidence carries explicit public provenance, every item and affected entity must be bound to the site
  // through a site-recorded evidence item.
  const assets = new Set(response.evidence.flatMap(item => item.asset_id ? [item.asset_id] : []));
  const sensors = new Set(response.evidence.flatMap(item => item.sensor_id ? [item.sensor_id] : []));
  if (response.evidence.some(item => item.site_id !== site) || response.affected_assets.some(id => !assets.has(id))
    || response.affected_sensors.some(id => !sensors.has(id))) {
    return { kind: "rejected", reason: "unbound-evidence" };
  }
  return { kind: "answer", response, site };
}

// Re-checks a reading at the render boundary: it must have come from readAdvisorResponse for the site that is
// selected now, so a reading accepted for one site is never shown or linked after the scope changes.
export function confirmAdvisorReading(reading: AdvisorReading, scope: Pick<Scope, "site">): AdvisorReading {
  if (reading.kind !== "answer") return reading;
  const site = selectedAdvisorSite(scope);
  if (!site) return { kind: "rejected", reason: "no-site" };
  if (reading.site !== site) return { kind: "rejected", reason: "out-of-scope" };
  return readAdvisorResponse(reading.response, scope);
}

// Links open the existing record views within the selected site only; the scope is never rewritten.
export function advisorEvidenceHref(scope: Scope, item: AdvisorEvidenceItem) {
  const site = selectedAdvisorSite(scope);
  if (!site || item.site_id !== site) return undefined;
  if (item.finding_id) return dashboardUrl(scope, { view: "findings", finding: item.finding_id });
  if (item.asset_id) return workspaceViewHref(workspaceHref(scope, "inventory", "assets"), new URLSearchParams({ asset: `${site}:${item.asset_id}` }).toString());
  return undefined;
}

// Forward a question with at most one prior question, the selected site and optionally the
// finding the operator selected. Any other key (an asset, a provider, tools, credentials) refuses the request.
export type AdvisorQueryBody = { question: string; previous_question?: string; site_id: string; finding_id?: string };
export const advisorQuestionLimits = { minimum: 3, maximum: 500 } as const;
const siteIdPattern = /^[A-Za-z0-9._-]{1,128}$/;
const findingIdPattern = /^fnd_[0-9a-f]{32}$/;

export function readAdvisorQueryBody(value: unknown): AdvisorQueryBody | undefined {
  if (!record(value) || !Object.keys(value).every(key => ["question", "previous_question", "site_id", "finding_id"].includes(key))) return;
  const { question, site_id, finding_id } = value;
  if (typeof question !== "string" || typeof site_id !== "string" || !siteIdPattern.test(site_id)) return;
  const trimmed = question.trim();
  if (trimmed.length < advisorQuestionLimits.minimum || trimmed.length > advisorQuestionLimits.maximum) return;
  const prior = value.previous_question;
  if (prior !== undefined && (typeof prior !== "string" || prior.trim().length < 3 || prior.length > 500)) return;
  const query = { question: trimmed, site_id, ...(prior ? { previous_question: prior.trim() } : {}) };
  if (finding_id === undefined) return query;
  if (typeof finding_id !== "string" || !findingIdPattern.test(finding_id)) return;
  return { ...query, finding_id };
}

export const advisorPermission = "advisor.query";
export type AdvisorEntitlement = "entitled" | "anonymous" | "no-site" | "denied" | "password-change";

// Mirrors the backend grant so the view can explain a refusal before asking; the backend still decides.
export function advisorEntitlement(session: OperatorSession | undefined, site: string): AdvisorEntitlement {
  if (!session) return "anonymous";
  if (!site) return "no-site";
  if (session.account.must_change_password) return "password-change";
  if (session.administrator && session.global_permissions.includes(advisorPermission)) return "entitled";
  return session.sites.some(grant => grant.site_id === site && grant.permissions.includes(advisorPermission)) ? "entitled" : "denied";
}

export type AdvisorFailure = "anonymous" | "expired" | "csrf" | "denied" | "not-found" | "invalid" | "unavailable" | "offline";

// Maps a refusal to a state the view explains in its own words; server detail is never shown.
export function advisorQueryFailure(status: number, body: unknown): AdvisorFailure {
  const code = record(body) && typeof body.code === "string" ? body.code : undefined;
  if (status === 0) return "offline";
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) return code === "csrf_failed" ? "csrf" : "denied";
  if (status === 404) return "not-found";
  if (status === 400 || status === 413 || status === 415 || status === 422) return "invalid";
  return "unavailable";
}

// Everything that decides what an operator may ask and see: the operator, the sign-in, the password state, the
// administrator flag, global permissions and every site grant. Session timing and the CSRF token are not authority.
export function advisorAuthorityKey(session: OperatorSession | undefined) {
  if (!session) return "anonymous";
  const sorted = (values: string[]) => [...values].sort();
  return JSON.stringify([session.account.operator_id, session.authenticated_at, session.account.must_change_password,
    session.administrator, sorted(session.global_permissions),
    [...session.sites].sort((a, b) => a.site_id.localeCompare(b.site_id)).map(grant => [grant.site_id, grant.role, sorted(grant.permissions)])]);
}

// Orders overlapping session reads: only the most recently started one may apply its result.
export function advisorSequence() {
  let latest = 0;
  return {
    begin: () => ++latest,
    isLatest: (token: number) => token === latest,
    invalidate: () => { latest += 1; },
  };
}

// A reply belongs to one request: the latest question, for the site and operator authority current when it returns.
export type AdvisorRequestKey = { generation: number; site: string; authority: string };
export function advisorReplyIsCurrent(request: AdvisorRequestKey, current: AdvisorRequestKey | undefined) {
  return !!current && request.generation === current.generation && request.site === current.site && request.authority === current.authority;
}

export type AdvisorFindingOption = { id: string; title: string; subject: string; severity?: string };

// Findings the operator can select for the selected site; anything malformed or recorded elsewhere is left out.
export function readAdvisorFindings(body: unknown, site: string): AdvisorFindingOption[] {
  const items = record(body) && Array.isArray(body.items) ? body.items : [];
  return items.flatMap((item: unknown) => {
    if (!record(item) || item.site_id !== site || typeof item.finding_id !== "string" || !findingIdPattern.test(item.finding_id)
      || typeof item.title !== "string" || !item.title.trim()) return [];
    const subject = typeof item.sensor_id === "string" && item.sensor_id ? `Sensor ${item.sensor_id}`
      : typeof item.asset_id === "string" && item.asset_id ? `Asset ${item.asset_id}` : "Site";
    const severity = typeof item.severity === "string" ? item.severity : undefined;
    return [{ id: item.finding_id, title: item.title.trim(), subject, ...(severity ? { severity } : {}) }];
  });
}
