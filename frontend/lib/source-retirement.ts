import type { OperatorSession } from "./operator-access.ts";

// EXPERIMENTAL. Stop using a source in one site: the decision is recorded, and where admission enforcement is wired
// (effect.admission_enforcement === "enforced") new data from it is refused and journaled; findings, evidence and
// credentials already recorded stay exactly as they are. Only an administrator holding ingestion.manage may preview,
// retire or re-enable. No request shape here can name an actor, another site or a finding action.

export const retirementPermission = "ingestion.manage";
// "." and ".." are refused so a site can never become a path segment that walks out of /sites/.
export const siteIdPattern = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}$/;
const sourceIdPattern = /^src_[0-9a-f]{32}$/;
const connectorIdPattern = /^[a-z0-9][a-z0-9._-]{0,95}$/;
const requestIdPattern = /^[A-Za-z0-9_-]{16,64}$/;
const sourceKeyPattern = /^(ingestion:src_[0-9a-f]{32}|connector:[a-z0-9][a-z0-9._-]{0,95}:[a-z-]{1,32})$/;
const reasonPattern = /^[^\x00-\x1f\x7f]{10,500}$/u; // code points, as the server counts them
const actorPattern = /^(api-admin-token|opr_[0-9a-f]{32})$/;
export const connectorTools = ["syft", "grype", "dependency-track", "zap", "nuclei", "zeek", "opentelemetry"] as const;
export const retirementEffect = {
  new_data: "refused-and-journaled-where-guarded", historical_evidence: "preserved", findings: "unchanged",
  finding_attribution: "not-established", credentials: "unchanged", dispatch: "not-enforced",
} as const;
// Whether admission routes actually call the retirement guard. Until "enforced", a retirement records the decision only.
export const admissionEnforcement = ["not-wired", "enforced"] as const;
export type RetirementEffect = typeof retirementEffect & { admission_enforcement: (typeof admissionEnforcement)[number] };

export type SourceRef = { kind: "ingestion"; source_id: string } | { kind: "connector"; connector_id: string; tool: (typeof connectorTools)[number] };
export type RetirementWrite =
  | { operation: "preview"; site_id: string; source: SourceRef }
  | { operation: "change"; site_id: string; action: "retire" | "reenable"; source: SourceRef; expected_revision: number; reason: string; request_id: string };
export type RetirementEvent = { revision: number; action: "retired" | "reenabled"; reason: string; actor_id: string; recorded_at: string; request_id: string };
export type RetirementRefusal = { retirement_revision: number; route_name: string; submission_sha256: string; item_count: number; refused_at: string };
export type RetirementPreview = {
  site_id: string; source: Record<string, unknown> & { source_key: string; kind: SourceRef["kind"] };
  evidence: { records: number; first_recorded_at: string | null; last_recorded_at: string | null };
  state: "active" | "retired"; revision: number; effect: RetirementEffect;
  history: RetirementEvent[]; history_total: number; refusals: RetirementRefusal[]; refusals_total: number; refusals_capped: boolean;
};
export type RetirementChange = { site_id: string; source_key: string; state: "active" | "retired"; revision: number; replayed: boolean; event: RetirementEvent };
export type RetirementListItem = { source_key: string; state: "active" | "retired"; revision: number; changed_at: string; refused_submissions: number; refusals_capped: boolean };
export type RetirementList = { site_id: string; truncated: boolean; items: RetirementListItem[] };

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
const exactKeys = (value: Record<string, unknown>, keys: string[]) =>
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const count = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) <= 10_000_000;
const revision = (value: unknown, min = 0): value is number => Number.isSafeInteger(value) && (value as number) >= min && (value as number) <= 1000;
const time = (value: unknown): value is string => typeof value === "string" && value.length <= 40 && Number.isFinite(Date.parse(value));
const state = (value: unknown): value is "active" | "retired" => value === "active" || value === "retired";

export function readSource(value: unknown): SourceRef | undefined {
  if (!record(value)) return;
  if (value.kind === "ingestion" && exactKeys(value, ["kind", "source_id"]) && typeof value.source_id === "string"
    && sourceIdPattern.test(value.source_id)) return { kind: "ingestion", source_id: value.source_id };
  if (value.kind === "connector" && exactKeys(value, ["kind", "connector_id", "tool"]) && typeof value.connector_id === "string"
    && connectorIdPattern.test(value.connector_id) && connectorTools.includes(value.tool as never))
    return { kind: "connector", connector_id: value.connector_id, tool: value.tool as (typeof connectorTools)[number] };
}

export function sourceKeyOf(source: SourceRef) {
  return source.kind === "ingestion" ? `ingestion:${source.source_id}` : `connector:${source.connector_id}:${source.tool}`;
}

export function newRequestId() {
  return `ui-${crypto.randomUUID()}`;
}

// Rebuild a write from the allowlist. Anything else is refused, never forwarded.
export function readRetirementWrite(value: unknown): RetirementWrite | undefined {
  if (!record(value) || typeof value.site_id !== "string" || !siteIdPattern.test(value.site_id)) return;
  const source = readSource(value.source);
  if (!source) return;
  if (value.operation === "preview" && exactKeys(value, ["operation", "site_id", "source"]))
    return { operation: "preview", site_id: value.site_id, source };
  if (value.operation !== "change" || !exactKeys(value, ["operation", "site_id", "action", "source", "expected_revision", "reason", "request_id"])) return;
  if ((value.action !== "retire" && value.action !== "reenable") || !Number.isSafeInteger(value.expected_revision)
    || (value.expected_revision as number) < 0 || (value.expected_revision as number) > 999
    || typeof value.reason !== "string" || !reasonPattern.test(value.reason.trim())
    || typeof value.request_id !== "string" || !requestIdPattern.test(value.request_id)) return;
  return { operation: "change", site_id: value.site_id, action: value.action, source, expected_revision: value.expected_revision as number,
    reason: value.reason.trim(), request_id: value.request_id };
}

export function retirementUpstream(write: RetirementWrite) {
  const path = `/api/v1/sites/${encodeURIComponent(write.site_id)}/source-retirements`;
  if (write.operation === "preview") return { path: `${path}/preview`, payload: { source: write.source } };
  const { action, source, expected_revision, reason, request_id } = write;
  return { path, payload: { action, source, expected_revision, reason, request_id } };
}

function readEvent(value: unknown): RetirementEvent | undefined {
  if (!record(value) || !revision(value.revision, 1) || (value.action !== "retired" && value.action !== "reenabled")
    || typeof value.reason !== "string" || !reasonPattern.test(value.reason) || typeof value.actor_id !== "string"
    || !actorPattern.test(value.actor_id) || !time(value.recorded_at) || typeof value.request_id !== "string"
    || !requestIdPattern.test(value.request_id)) return;
  return { revision: value.revision, action: value.action, reason: value.reason, actor_id: value.actor_id, recorded_at: value.recorded_at,
    request_id: value.request_id };
}

function readRefusal(value: unknown): RetirementRefusal | undefined {
  if (!record(value) || !revision(value.retirement_revision, 1) || typeof value.route_name !== "string"
    || !/^[a-z0-9][a-z0-9./_-]{0,95}$/.test(value.route_name) || typeof value.submission_sha256 !== "string"
    || !/^[0-9a-f]{64}$/.test(value.submission_sha256) || !count(value.item_count) || !time(value.refused_at)) return;
  return { retirement_revision: value.retirement_revision, route_name: value.route_name, submission_sha256: value.submission_sha256,
    item_count: value.item_count, refused_at: value.refused_at };
}

function all<T>(value: unknown, read: (item: unknown) => T | undefined, max: number): T[] | undefined {
  if (!Array.isArray(value) || value.length > max) return;
  const items = value.map(read);
  return items.every(item => item !== undefined) ? items as T[] : undefined;
}

// A preview is shown only for the requested site and source, and only with the fixed preservation effect.
export function readRetirementPreview(value: unknown, site: string, key: string): RetirementPreview | undefined {
  if (!record(value) || value.site_id !== site || !record(value.source) || value.source.source_key !== key) return;
  const { source, evidence, effect } = value;
  if ((source.kind !== "ingestion" && source.kind !== "connector") || !key.startsWith(`${source.kind}:`)) return;
  if (!record(evidence) || !count(evidence.records) || !(evidence.first_recorded_at === null || time(evidence.first_recorded_at))
    || !(evidence.last_recorded_at === null || time(evidence.last_recorded_at))) return;
  if (!record(effect) || !exactKeys(effect, [...Object.keys(retirementEffect), "admission_enforcement"])
    || Object.entries(retirementEffect).some(([name, expected]) => effect[name] !== expected)
    || !admissionEnforcement.includes(effect.admission_enforcement as never)) return;
  if (!state(value.state) || !revision(value.revision) || !count(value.history_total) || !count(value.refusals_total)
    || typeof value.refusals_capped !== "boolean") return;
  const history = all(value.history, readEvent, 50);
  const refusals = all(value.refusals, readRefusal, 50);
  if (!history || !refusals) return;
  const shown: Record<string, unknown> = {};
  for (const [name, item] of Object.entries(source)) {
    if (typeof item === "string" && item.length <= 160) shown[name] = item;
    else if (item === null) shown[name] = null;
    else if (name === "credentials" && record(item) && count(item.active) && count(item.total)) shown[name] = { active: item.active, total: item.total };
    else return;
  }
  return { site_id: site, source: shown as RetirementPreview["source"], evidence: { records: evidence.records,
    first_recorded_at: evidence.first_recorded_at as string | null, last_recorded_at: evidence.last_recorded_at as string | null },
    state: value.state, revision: value.revision,
    effect: { ...retirementEffect, admission_enforcement: effect.admission_enforcement as RetirementEffect["admission_enforcement"] }, history, history_total: value.history_total, refusals,
    refusals_total: value.refusals_total, refusals_capped: value.refusals_capped };
}

export function readRetirementChange(value: unknown, site: string, key: string): RetirementChange | undefined {
  if (!record(value) || value.site_id !== site || value.source_key !== key || !state(value.state) || !revision(value.revision, 1)
    || typeof value.replayed !== "boolean") return;
  const event = readEvent(value.event);
  // A fresh change answers with the event it recorded; a replay may answer with an older one.
  if (!event || (!value.replayed && event.revision !== value.revision)) return;
  return { site_id: site, source_key: key, state: value.state, revision: value.revision, replayed: value.replayed, event };
}

export function readRetirementList(value: unknown, site: string): RetirementList | undefined {
  if (!record(value) || value.site_id !== site || typeof value.truncated !== "boolean") return;
  const items = all(value.items, item => {
    if (!record(item) || typeof item.source_key !== "string" || !sourceKeyPattern.test(item.source_key) || !state(item.state)
      || !revision(item.revision, 1) || !time(item.changed_at) || !count(item.refused_submissions)
      || typeof item.refusals_capped !== "boolean") return;
    return { source_key: item.source_key, state: item.state, revision: item.revision, changed_at: item.changed_at,
      refused_submissions: item.refused_submissions, refusals_capped: item.refusals_capped };
  }, 500);
  return items && { site_id: site, truncated: value.truncated, items };
}

export type RetirementEntitlement = "manage" | "denied" | "password-change";
export function retirementEntitlement(session: OperatorSession): RetirementEntitlement {
  if (!session.administrator || !session.global_permissions.includes(retirementPermission)) return "denied";
  return session.account.must_change_password ? "password-change" : "manage";
}

export type RetirementFailure = "anonymous" | "expired" | "step-up" | "csrf" | "denied" | "not-found" | "conflict"
  | "request-conflict" | "invalid" | "unavailable";
export function retirementFailure(status: number, body: unknown): RetirementFailure {
  const code = record(body) && typeof body.code === "string" ? body.code : undefined;
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) return code === "recent_authentication_required" ? "step-up" : code === "csrf_failed" ? "csrf" : "denied";
  if (status === 404) return "not-found";
  if (status === 409) return code === "request_conflict" ? "request-conflict" : "conflict";
  if (status === 400 || status === 413 || status === 415 || status === 422) return "invalid";
  return "unavailable";
}
