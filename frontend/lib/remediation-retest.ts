import type { OperatorSession } from "./operator-access.ts";

// Remediation retest queue (oaw.remediation_retest.v1, EXPERIMENTAL). A retest asks a person for fresh, non-invasively
// obtained evidence about one finding. Nothing here runs a check or contacts a target, and a reviewed outcome never
// changes the finding: its status stays owned by deterministic evaluation. Every label, note and reference is
// untrusted operator text. The actor is always the signed-in operator, derived by the backend from the session.

export const retestStates = ["queued", "claimed", "submitted", "reviewed", "exhausted", "cancelled", "superseded"] as const;
export const retestMethods = ["manual-check", "collection-review"] as const;
export const observations = ["condition-absent", "condition-present", "inconclusive"] as const;
export const reviewOutcomes = ["confirmed-remediated", "not-remediated", "unknown"] as const;
const findingStatuses = ["active", "acknowledged", "resolved", "suppressed"] as const;
const eventTypes = ["requested", "assigned", "claimed", "lease-extended", "lease-expired", "failed", "exhausted", "submitted",
  "reviewed", "cancelled", "superseded"] as const;
export type RetestState = (typeof retestStates)[number];
export type Observation = (typeof observations)[number];
export type ReviewOutcome = (typeof reviewOutcomes)[number];

// Dot-only "." and ".." are refused: URL normalization would remove them from an upstream site path.
export const siteIdPattern = /^(?!\.\.?$)[A-Za-z0-9._-]{1,128}$/;
export const findingIdPattern = /^fnd_[0-9a-f]{32}$/;
export const requestIdPattern = /^rrt_[0-9a-f]{32}$/;
const operatorPattern = /^opr_[0-9a-f]{32}$/;
const keyPattern = /^[A-Za-z0-9._-]{8,64}$/;
const claimPattern = /^[0-9a-f]{32,64}$/;
const errorCodePattern = /^[a-z][a-z0-9-]{0,39}$/;
const notePattern = /^[^\x00-\x08\x0b-\x1f\x7f]{1,1000}$/;
const summaryPattern = /^[^\x00-\x08\x0b-\x1f\x7f]{1,500}$/;
const referencePattern = /^[A-Za-z0-9][A-Za-z0-9 ._#-]{0,119}$/;

const supported: Record<Observation, readonly ReviewOutcome[]> = {
  "condition-absent": ["confirmed-remediated", "unknown"],
  "condition-present": ["not-remediated", "unknown"],
  inconclusive: ["unknown"],
};
export function allowedOutcomes(observation: string): readonly ReviewOutcome[] {
  return supported[observation as Observation] ?? [];
}

export type Evidence = { method: (typeof retestMethods)[number]; observed_at: string; summary: string; references: string[] };
export type Retest = {
  request_id: string; site_id: string; finding_id: string; method: Evidence["method"]; state: RetestState; revision: number;
  attempts: number; max_attempts: number; available_at: string; assignee_operator_id: string | null; lease_owner: string | null;
  lease_expires_at: string | null; last_error_code: string | null; observation: Observation | null; evidence: Evidence | null;
  submitted_by: string | null; submitted_at: string | null; review_outcome: ReviewOutcome | null; reviewed_by: string | null;
  reviewed_at: string | null; created_by: string; created_at: string; updated_at: string;
  finding_status_at_request: "active" | "acknowledged"; finding_status: (typeof findingStatuses)[number]; finding_effect: "none";
};
export type RetestEvent = {
  event_id: number; request_id: string; site_id: string; revision: number; event_type: (typeof eventTypes)[number];
  from_state: RetestState | null; to_state: RetestState; actor_kind: "operator" | "system"; actor_id: string | null; attempt: number;
  detail: Record<string, unknown>; occurred_at: string;
};

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
const one = <T extends string>(values: readonly T[], value: unknown): value is T => values.includes(value as T);
const time = (value: unknown): value is string => typeof value === "string" && Number.isFinite(Date.parse(value));
const count = (value: unknown, min = 0, max = 2_000_000_000): value is number =>
  Number.isSafeInteger(value) && (value as number) >= min && (value as number) <= max;
const maybe = <T>(value: unknown, check: (value: unknown) => value is T): value is T | null => value === null || check(value);
const matches = (pattern: RegExp) => (value: unknown): value is string => typeof value === "string" && pattern.test(value);
const operatorId = matches(operatorPattern);

function readEvidence(value: unknown): Evidence | undefined {
  if (!record(value) || !one(retestMethods, value.method) || !time(value.observed_at) || !matches(summaryPattern)(value.summary)
    || !Array.isArray(value.references) || value.references.length > 10 || !value.references.every(matches(referencePattern))) return;
  return { method: value.method, observed_at: value.observed_at, summary: value.summary, references: [...value.references] };
}

const allowedKeys = new Set(["request_id", "site_id", "finding_id", "method", "state", "revision", "attempts", "max_attempts",
  "available_at", "assignee_operator_id", "lease_owner", "lease_claimed_at", "lease_expires_at", "last_error_code", "observation",
  "evidence", "result_attempt", "submitted_by", "submitted_at", "review_outcome", "reviewed_by", "reviewed_at", "created_by",
  "created_at", "updated_at", "finding_status_at_request", "finding_updated_at_request", "finding_status", "finding_last_seen_at",
  "finding_evidence_observed_at", "finding_effect", "contract_version"]);

// A retest belongs to the selected site, has no finding effect, and carries only known fields, or it is not shown.
// The finding's evidence time is a backend guard input: it must be null or a time when present, and is never shown.
export function readRetest(value: unknown, site: string): Retest | undefined {
  if (!record(value) || value.site_id !== site || value.finding_effect !== "none" || Object.keys(value).some(k => !allowedKeys.has(k))) return;
  const v = value;
  if (Object.hasOwn(v, "finding_evidence_observed_at") && !maybe(v.finding_evidence_observed_at, time)) return;
  const evidence = v.evidence === null ? null : readEvidence(v.evidence);
  if (!matches(requestIdPattern)(v.request_id) || !matches(findingIdPattern)(v.finding_id) || !one(retestMethods, v.method)
    || !one(retestStates, v.state) || !count(v.revision, 1) || !count(v.attempts, 0, 10) || !count(v.max_attempts, 1, 10)
    || !time(v.available_at) || !maybe(v.assignee_operator_id, operatorId) || !maybe(v.lease_owner, operatorId)
    || !maybe(v.lease_expires_at, time) || !maybe(v.last_error_code, matches(errorCodePattern)) || !maybe(v.observation, (x): x is Observation => one(observations, x))
    || evidence === undefined || !maybe(v.submitted_by, operatorId) || !maybe(v.submitted_at, time)
    || !maybe(v.review_outcome, (x): x is ReviewOutcome => one(reviewOutcomes, x)) || !maybe(v.reviewed_by, operatorId)
    || !maybe(v.reviewed_at, time) || !operatorId(v.created_by) || !time(v.created_at) || !time(v.updated_at)
    || (v.finding_status_at_request !== "active" && v.finding_status_at_request !== "acknowledged") || !one(findingStatuses, v.finding_status)
    || (v.review_outcome !== null && !allowedOutcomes(String(v.observation)).includes(v.review_outcome as ReviewOutcome))) return;
  return {
    request_id: v.request_id, site_id: site, finding_id: v.finding_id, method: v.method, state: v.state, revision: v.revision as number,
    attempts: v.attempts as number, max_attempts: v.max_attempts as number, available_at: v.available_at,
    assignee_operator_id: v.assignee_operator_id as string | null, lease_owner: v.lease_owner as string | null,
    lease_expires_at: v.lease_expires_at as string | null, last_error_code: v.last_error_code as string | null,
    observation: v.observation as Observation | null, evidence, submitted_by: v.submitted_by as string | null,
    submitted_at: v.submitted_at as string | null, review_outcome: v.review_outcome as ReviewOutcome | null,
    reviewed_by: v.reviewed_by as string | null, reviewed_at: v.reviewed_at as string | null, created_by: v.created_by,
    created_at: v.created_at, updated_at: v.updated_at, finding_status_at_request: v.finding_status_at_request,
    finding_status: v.finding_status, finding_effect: "none",
  };
}

export type RetestPage = { items: Retest[]; total: number; offset: number; truncated: boolean };
export function readRetestList(value: unknown, site: string): RetestPage | undefined {
  if (!record(value) || value.site_id !== site || !Array.isArray(value.items) || value.items.length > 200 || !count(value.total)
    || !count(value.offset, 0, 10_000) || typeof value.truncated !== "boolean") return;
  const items = value.items.map(entry => readRetest(entry, site));
  if (items.some(entry => !entry)) return;
  return { items: items as Retest[], total: value.total as number, offset: value.offset as number, truncated: value.truncated };
}

export function readRetestEvents(value: unknown, site: string, request: string): RetestEvent[] | undefined {
  if (!Array.isArray(value) || value.length > 200) return;
  const events: RetestEvent[] = [];
  for (const e of value) {
    if (!record(e) || e.site_id !== site || e.request_id !== request || !count(e.event_id, 1, Number.MAX_SAFE_INTEGER) || !count(e.revision, 1)
      || !one(eventTypes, e.event_type) || !maybe(e.from_state, (x): x is RetestState => one(retestStates, x)) || !one(retestStates, e.to_state)
      || (e.actor_kind !== "operator" && e.actor_kind !== "system") || !maybe(e.actor_id, operatorId)
      || (e.actor_kind === "operator") !== (e.actor_id !== null) || !count(e.attempt, 0, 10) || !record(e.detail) || !time(e.occurred_at)) return;
    events.push({ event_id: e.event_id as number, request_id: request, site_id: site, revision: e.revision as number, event_type: e.event_type,
      from_state: e.from_state as RetestState | null, to_state: e.to_state, actor_kind: e.actor_kind, actor_id: e.actor_id as string | null,
      attempt: e.attempt as number, detail: e.detail, occurred_at: e.occurred_at });
  }
  return events;
}

export type RetestEntitlement = "update" | "read" | "denied" | "password-change";
export function retestEntitlement(session: OperatorSession, site: string): RetestEntitlement {
  if (session.account.must_change_password) return "password-change";
  if (session.administrator) return "update";
  const grant = session.sites.find(entry => entry.site_id === site);
  if (grant?.permissions.includes("work.update")) return "update";
  return grant?.permissions.includes("work.read") ? "read" : "denied";
}

export type RetestFailure = "anonymous" | "expired" | "csrf" | "denied" | "not-found" | "stale" | "duplicate" | "lease" | "second-reviewer"
  | "seen-after" | "conflict" | "invalid" | "unavailable";
export function retestFailure(status: number, body: unknown): RetestFailure {
  const code = record(body) && typeof body.code === "string" ? body.code : undefined;
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) return code === "csrf_failed" ? "csrf" : code === "second_reviewer_required" ? "second-reviewer" : "denied";
  if (status === 404) return "not-found";
  if (status === 409) {
    const specific: Record<string, RetestFailure> = { stale_finding: "stale", retest_already_active: "duplicate", lease_lost: "lease",
      claim_reused: "lease", finding_observed_after_evidence: "seen-after" };
    return (code && specific[code]) || "conflict";
  }
  if (status === 400 || status === 413 || status === 415 || status === 422) return "invalid";
  return "unavailable";
}

function hex(bytes: number) {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), b => b.toString(16).padStart(2, "0")).join("");
}
// A claim ID is the worker's lease secret: kept in memory only, never stored or shown.
export const newClaimId = () => hex(16);
export const newIdempotencyKey = () => `ui-${hex(12)}`;

// ---------------------------------------------------------------- writes (allowlisted, rebuilt, actor-free)

type Write = { action: string; site_id: string; request_id?: string; payload: Record<string, unknown> };
const text = (pattern: RegExp) => (value: unknown) => typeof value === "string" && pattern.test(value.trim()) ? value.trim() : undefined;
const revisionOf = (value: unknown) => count(value, 1) ? value : undefined;
type Field = [name: string, read: (value: unknown) => unknown, optional?: boolean];

const fields: Record<string, { scoped: boolean; fields: Field[] }> = {
  query: { scoped: false, fields: [["state", v => one(retestStates, v) ? v : undefined, true], ["limit", v => count(v, 1, 200) ? v : undefined, true],
    ["offset", v => count(v, 0, 10_000) ? v : undefined, true]] },
  reconcile: { scoped: false, fields: [] },
  create: { scoped: false, fields: [["finding_id", text(findingIdPattern)], ["idempotency_key", text(keyPattern)],
    ["method", v => one(retestMethods, v) ? v : undefined], ["expected_finding_status", v => one(findingStatuses, v) ? v : undefined],
    ["expected_finding_updated_at", v => time(v) ? v : undefined], ["max_attempts", v => count(v, 1, 10) ? v : undefined, true],
    ["note", text(notePattern), true]] },
  claim: { scoped: false, fields: [["claim_id", text(claimPattern)], ["lease_seconds", v => count(v, 30, 900) ? v : undefined, true]] },
  view: { scoped: true, fields: [] },
  assign: { scoped: true, fields: [["expected_revision", revisionOf], ["assignee_operator_id", v => v === null || operatorId(v) ? v : undefined]] },
  cancel: { scoped: true, fields: [["expected_revision", revisionOf], ["note", text(notePattern)]] },
  heartbeat: { scoped: true, fields: [["claim_id", text(claimPattern)], ["lease_seconds", v => count(v, 30, 900) ? v : undefined, true]] },
  result: { scoped: true, fields: [["claim_id", text(claimPattern)], ["observation", v => one(observations, v) ? v : undefined],
    ["evidence", v => readEvidence(v)]] },
  failure: { scoped: true, fields: [["claim_id", text(claimPattern)], ["error_code", text(errorCodePattern)],
    ["retryable", v => typeof v === "boolean" ? v : undefined]] },
  review: { scoped: true, fields: [["expected_revision", revisionOf], ["outcome", v => one(reviewOutcomes, v) ? v : undefined],
    ["note", text(notePattern)]] },
};

export function readRetestWrite(value: unknown): Write | undefined {
  if (!record(value) || typeof value.action !== "string" || !Object.hasOwn(fields, value.action)) return;
  const spec = fields[value.action];
  if (!matches(siteIdPattern)(value.site_id)) return;
  if (spec.scoped !== matches(requestIdPattern)(value.request_id)) return;
  const known = new Set(["action", "site_id", ...(spec.scoped ? ["request_id"] : []), ...spec.fields.map(([name]) => name)]);
  if (Object.keys(value).some(key => !known.has(key))) return;
  const payload: Record<string, unknown> = {};
  for (const [name, read, optional] of spec.fields) {
    if (!(name in value) || value[name] === undefined) { if (optional) continue; return; }
    const parsed = read(value[name]);
    if (parsed === undefined) return;
    payload[name] = parsed;
  }
  return { action: value.action, site_id: value.site_id, request_id: spec.scoped ? value.request_id as string : undefined, payload };
}

export function retestUpstream(write: Write) {
  const base = `/api/v1/sites/${write.site_id}/remediation/retests`;
  const path = write.action === "create" ? base
    : write.request_id ? `${base}/${write.request_id}/${write.action}` : `${base}/${write.action}`;
  return { path, payload: write.payload };
}
