import type { OperatorSession } from "./operator-access.ts";

// Duplicate asset review. Every value shown here comes from the backend and is untrusted text; the backend decides
// every permission, revision and merge. Nothing in this module selects a survivor or merges on its own.

export const candidateStates = ["open", "dismissed", "merged", "superseded"] as const;
export type CandidateState = (typeof candidateStates)[number];
const confidences = ["high", "medium", "low"] as const;
const mergeStates = ["merged", "reverted"] as const;
const eventTypes = ["detected", "evidence-changed", "reopened", "superseded", "dismissed", "restored", "merged", "reverted"] as const;

// Dot-only "." and ".." are refused: URL normalization would remove them from an upstream site path.
export const siteIdPattern = /^(?!\.\.?$)[A-Za-z0-9._-]{1,128}$/;
export const candidateIdPattern = /^adc_[0-9a-f]{32}$/;
export const mergeIdPattern = /^adm_[0-9a-f]{32}$/;
const digestPattern = /^[0-9a-f]{64}$/;
const keyPattern = /^[A-Za-z0-9._:-]{16,80}$/;
const assetIdPattern = /^[^\x00-\x1f\x7f]{1,160}$/;
const reasonPattern = /^[^\x00-\x08\x0b-\x1f\x7f]{1,500}$/;
const codePattern = /^[a-z0-9-]{1,64}$/;

export type AssetSummary = { asset_id: string; hostname: string | null; primary_ip: string | null; mac: string | null;
  os: string | null; platform: string | null; source_agent_id: string | null; last_seen_at: string | null; missing: boolean };
export type Signal = { code: string; weight: number; value: string };
export type Conflict = { code: string; blocking: boolean; values: string[] };
export type Candidate = { candidate_id: string; site_id: string; state: CandidateState; revision: number;
  confidence: (typeof confidences)[number]; score: number; signals: Signal[]; conflicts: Conflict[]; blocking: boolean;
  requires_acknowledgement: boolean; dismissed_reason: string | null; assets: [AssetSummary, AssetSummary]; last_refreshed_at: string };
export type CandidatePage = { total: number; offset: number; items: Candidate[] };
export type Reference = { reference_kind: string; reference_id: string; disposition: string; counterpart_id: string | null };
export type Preview = { candidate_id: string; candidate_revision: number; candidate_state: CandidateState; survivor_asset_id: string;
  retired_asset_id: string; field_differences: { field: string; survivor: string | null; retired: string | null }[];
  reference_counts: Record<string, Record<string, number>>; references: Reference[]; references_truncated: boolean;
  blocking: string[]; requires_acknowledgement: boolean; effects: string[]; preview_digest: string };
export type Merge = { merge_id: string; candidate_id: string; survivor_asset_id: string; retired_asset_id: string;
  state: (typeof mergeStates)[number]; revision: number; reason: string; actor_id: string; merged_at: string;
  reverted_at: string | null; conflicts_acknowledged: boolean; replayed?: boolean; references?: Reference[] };
export type DuplicateEvent = { event_id: number; candidate_id: string | null; merge_id: string | null;
  event_type: (typeof eventTypes)[number]; revision: number; actor_id: string; occurred_at: string };

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
const one = <T extends string>(values: readonly T[], value: unknown): value is T => values.includes(value as T);
const text = (value: unknown, max: number): value is string => typeof value === "string" && value.length <= max;
const nullableText = (value: unknown, max: number) => value === null || value === undefined || text(value, max);
const time = (value: unknown): value is string => typeof value === "string" && Number.isFinite(Date.parse(value));
const count = (value: unknown, max = 2_000_000_000): value is number =>
  Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) <= max;

function readAsset(value: unknown): AssetSummary | undefined {
  if (!record(value) || typeof value.asset_id !== "string" || !assetIdPattern.test(value.asset_id)) return;
  const fields = ["hostname", "primary_ip", "mac", "os", "platform", "source_agent_id"] as const;
  if (!fields.every(field => nullableText(value[field], 255)) || !(value.last_seen_at == null || time(value.last_seen_at))) return;
  const pick = (field: (typeof fields)[number]) => (value[field] as string | null | undefined) ?? null;
  return { asset_id: value.asset_id, hostname: pick("hostname"), primary_ip: pick("primary_ip"), mac: pick("mac"), os: pick("os"),
    platform: pick("platform"), source_agent_id: pick("source_agent_id"), last_seen_at: (value.last_seen_at as string | null) ?? null,
    missing: value.missing === true };
}

function readCandidate(value: unknown, site: string): Candidate | undefined {
  if (!record(value) || value.site_id !== site || typeof value.candidate_id !== "string" || !candidateIdPattern.test(value.candidate_id)
    || !one(candidateStates, value.state) || !count(value.revision, 1_000_000) || value.revision === 0
    || !one(confidences, value.confidence) || !count(value.score, 100) || typeof value.blocking !== "boolean"
    || typeof value.requires_acknowledgement !== "boolean" || !nullableText(value.dismissed_reason, 500)
    || !Array.isArray(value.signals) || !Array.isArray(value.conflicts) || !Array.isArray(value.assets) || value.assets.length !== 2
    || !time(value.last_refreshed_at)) return;
  const signals: Signal[] = [];
  for (const s of value.signals as unknown[]) {
    if (!record(s) || typeof s.code !== "string" || !codePattern.test(s.code) || !count(s.weight, 100) || !text(s.value, 255)) return;
    signals.push({ code: s.code, weight: s.weight, value: s.value });
  }
  const conflicts: Conflict[] = [];
  for (const c of value.conflicts as unknown[]) {
    if (!record(c) || typeof c.code !== "string" || !codePattern.test(c.code) || typeof c.blocking !== "boolean"
      || !Array.isArray(c.values) || c.values.length !== 2 || !c.values.every(v => text(v, 255))) return;
    conflicts.push({ code: c.code, blocking: c.blocking, values: c.values as string[] });
  }
  const assets = (value.assets as unknown[]).map(readAsset);
  if (!assets[0] || !assets[1] || assets[0].asset_id === assets[1].asset_id) return;
  return { candidate_id: value.candidate_id, site_id: site, state: value.state, revision: value.revision as number,
    confidence: value.confidence, score: value.score as number, signals, conflicts, blocking: value.blocking,
    requires_acknowledgement: value.requires_acknowledgement, dismissed_reason: (value.dismissed_reason as string | null) ?? null,
    assets: [assets[0], assets[1]], last_refreshed_at: value.last_refreshed_at };
}

// A page belongs to the requested site, or it is not shown at all.
export function readCandidatePage(value: unknown, site: string): CandidatePage | undefined {
  if (!record(value) || value.site_id !== site || !count(value.total) || !count(value.offset) || !Array.isArray(value.items)
    || value.items.length > 200) return;
  const items: Candidate[] = [];
  for (const item of value.items as unknown[]) {
    const candidate = readCandidate(item, site);
    if (!candidate) return;
    items.push(candidate);
  }
  return { total: value.total, offset: value.offset, items };
}

export function readCandidateItem(value: unknown, site: string) {
  return readCandidate(value, site);
}

function readReferences(value: unknown): Reference[] | undefined {
  if (!Array.isArray(value) || value.length > 5000) return;
  const refs: Reference[] = [];
  for (const r of value as unknown[]) {
    if (!record(r) || typeof r.reference_kind !== "string" || !codePattern.test(r.reference_kind) || !text(r.reference_id, 200)
      || typeof r.disposition !== "string" || !codePattern.test(r.disposition) || !nullableText(r.counterpart_id, 200)) return;
    refs.push({ reference_kind: r.reference_kind, reference_id: r.reference_id, disposition: r.disposition,
      counterpart_id: (r.counterpart_id as string | null) ?? null });
  }
  return refs;
}

export function readPreview(value: unknown, site: string, candidate: string, survivor: string): Preview | undefined {
  if (!record(value) || value.site_id !== site || value.candidate_id !== candidate || value.survivor_asset_id !== survivor
    || typeof value.retired_asset_id !== "string" || value.retired_asset_id === survivor || !assetIdPattern.test(value.retired_asset_id)
    || !count(value.candidate_revision, 1_000_000) || !one(candidateStates, value.candidate_state)
    || typeof value.preview_digest !== "string" || !digestPattern.test(value.preview_digest)
    || typeof value.requires_acknowledgement !== "boolean" || typeof value.references_truncated !== "boolean"
    || !Array.isArray(value.blocking) || !value.blocking.every(code => typeof code === "string" && codePattern.test(code))
    || !Array.isArray(value.effects) || !value.effects.every(e => text(e, 300))
    || !Array.isArray(value.field_differences) || !record(value.reference_counts)) return;
  const differences: Preview["field_differences"] = [];
  for (const d of value.field_differences as unknown[]) {
    if (!record(d) || typeof d.field !== "string" || !codePattern.test(d.field.replace(/_/g, "-"))
      || !nullableText(d.survivor, 255) || !nullableText(d.retired, 255)) return;
    differences.push({ field: d.field, survivor: (d.survivor as string | null) ?? null, retired: (d.retired as string | null) ?? null });
  }
  const counts: Preview["reference_counts"] = {};
  for (const [kind, buckets] of Object.entries(value.reference_counts)) {
    if (!codePattern.test(kind) || !record(buckets)) return;
    counts[kind] = {};
    for (const [disposition, n] of Object.entries(buckets)) {
      if (!codePattern.test(disposition) || !count(n)) return;
      counts[kind][disposition] = n;
    }
  }
  const references = readReferences(value.references);
  if (!references) return;
  return { candidate_id: candidate, candidate_revision: value.candidate_revision as number, candidate_state: value.candidate_state,
    survivor_asset_id: survivor, retired_asset_id: value.retired_asset_id, field_differences: differences, reference_counts: counts,
    references, references_truncated: value.references_truncated, blocking: value.blocking as string[],
    requires_acknowledgement: value.requires_acknowledgement, effects: value.effects as string[], preview_digest: value.preview_digest };
}

export function readMerge(value: unknown, site: string): Merge | undefined {
  if (!record(value) || value.site_id !== site || typeof value.merge_id !== "string" || !mergeIdPattern.test(value.merge_id)
    || typeof value.candidate_id !== "string" || !candidateIdPattern.test(value.candidate_id)
    || typeof value.survivor_asset_id !== "string" || typeof value.retired_asset_id !== "string"
    || value.survivor_asset_id === value.retired_asset_id || !one(mergeStates, value.state) || !count(value.revision, 2)
    || !text(value.reason, 500) || !text(value.actor_id, 64) || !time(value.merged_at)
    || !(value.reverted_at === null || time(value.reverted_at)) || typeof value.conflicts_acknowledged !== "boolean") return;
  const references = value.references === undefined ? undefined : readReferences(value.references);
  if (value.references !== undefined && !references) return;
  return { merge_id: value.merge_id, candidate_id: value.candidate_id, survivor_asset_id: value.survivor_asset_id,
    retired_asset_id: value.retired_asset_id, state: value.state, revision: value.revision as number, reason: value.reason,
    actor_id: value.actor_id, merged_at: value.merged_at, reverted_at: value.reverted_at as string | null,
    conflicts_acknowledged: value.conflicts_acknowledged,
    ...(typeof value.replayed === "boolean" ? { replayed: value.replayed } : {}), ...(references ? { references } : {}) };
}

export function readMergePage(value: unknown, site: string): { total: number; items: Merge[] } | undefined {
  if (!record(value) || value.site_id !== site || !count(value.total) || !Array.isArray(value.items) || value.items.length > 200) return;
  const items: Merge[] = [];
  for (const item of value.items as unknown[]) {
    const merge = readMerge(item, site);
    if (!merge) return;
    items.push(merge);
  }
  return { total: value.total, items };
}

export function readEvents(value: unknown, site: string): DuplicateEvent[] | undefined {
  if (!record(value) || value.site_id !== site || !Array.isArray(value.items) || value.items.length > 200) return;
  const events: DuplicateEvent[] = [];
  for (const e of value.items as unknown[]) {
    if (!record(e) || !count(e.event_id) || !one(eventTypes, e.event_type) || !count(e.revision, 1_000_000)
      || !(e.candidate_id === null || (typeof e.candidate_id === "string" && candidateIdPattern.test(e.candidate_id)))
      || !(e.merge_id === null || (typeof e.merge_id === "string" && mergeIdPattern.test(e.merge_id)))
      || !text(e.actor_id, 64) || !time(e.occurred_at)) return;
    events.push({ event_id: e.event_id, candidate_id: e.candidate_id as string | null, merge_id: e.merge_id as string | null,
      event_type: e.event_type, revision: e.revision as number, actor_id: e.actor_id, occurred_at: e.occurred_at });
  }
  return events;
}

// ----- reads ---------------------------------------------------------------------------------------------------

export type DuplicateRead =
  | { view: "candidates"; site_id: string; state: CandidateState | "all"; offset: number }
  | { view: "preview"; site_id: string; candidate_id: string; survivor_asset_id: string }
  | { view: "merges"; site_id: string; asset_id?: string }
  | { view: "merge"; site_id: string; merge_id: string }
  | { view: "events"; site_id: string };

const readKeys: Record<DuplicateRead["view"], string[]> = {
  candidates: ["state", "offset"], preview: ["candidate_id", "survivor_asset_id"], merges: ["asset_id"], merge: ["merge_id"], events: [],
};

// Allowlisted read query from the browser. Unknown or repeated parameters refuse the whole read.
export function readDuplicateQuery(params: URLSearchParams): DuplicateRead | undefined {
  const keys = [...params.keys()];
  if (new Set(keys).size !== keys.length) return;
  const view = params.get("view");
  const site_id = params.get("site_id") ?? "";
  if (!one(["candidates", "preview", "merges", "merge", "events"] as const, view) || !siteIdPattern.test(site_id)) return;
  if (!keys.every(key => ["view", "site_id", ...readKeys[view]].includes(key))) return;
  if (view === "candidates") {
    const state = params.get("state") ?? "open";
    const offset = Number(params.get("offset") ?? "0");
    if (!(state === "all" || one(candidateStates, state)) || !Number.isSafeInteger(offset) || offset < 0 || offset > 100_000) return;
    return { view, site_id, state, offset };
  }
  if (view === "preview") {
    const candidate_id = params.get("candidate_id") ?? "";
    const survivor_asset_id = params.get("survivor_asset_id") ?? "";
    if (!candidateIdPattern.test(candidate_id) || !assetIdPattern.test(survivor_asset_id)) return;
    return { view, site_id, candidate_id, survivor_asset_id };
  }
  if (view === "merges") {
    const asset_id = params.get("asset_id");
    if (asset_id !== null && !assetIdPattern.test(asset_id)) return;
    return asset_id === null ? { view, site_id } : { view, site_id, asset_id };
  }
  if (view === "merge") {
    const merge_id = params.get("merge_id") ?? "";
    return mergeIdPattern.test(merge_id) ? { view, site_id, merge_id } : undefined;
  }
  return { view, site_id };
}

export function duplicateReadPath(read: DuplicateRead) {
  const base = `/api/v1/sites/${encodeURIComponent(read.site_id)}/asset-duplicates`;
  if (read.view === "candidates") return `${base}?${new URLSearchParams({ state: read.state, offset: String(read.offset), limit: "50" })}`;
  if (read.view === "preview") return `${base}/${read.candidate_id}/preview?${new URLSearchParams({ survivor_asset_id: read.survivor_asset_id })}`;
  if (read.view === "merges") return `${base}/merges?${new URLSearchParams({ limit: "50", ...(read.asset_id ? { asset_id: read.asset_id } : {}) })}`;
  if (read.view === "merge") return `${base}/merges/${read.merge_id}`;
  return `${base}/events?limit=50`;
}

// ----- writes --------------------------------------------------------------------------------------------------

export type DuplicateWrite =
  | { action: "refresh"; site_id: string }
  | { action: "dismiss" | "restore"; site_id: string; candidate_id: string; expected_revision: number; reason?: string }
  | { action: "merge"; site_id: string; candidate_id: string; expected_revision: number; survivor_asset_id: string;
      preview_digest: string; idempotency_key: string; acknowledge_conflicts: boolean; reason: string }
  | { action: "revert"; site_id: string; merge_id: string; expected_revision: number; reason: string };

const writeKeys: Record<DuplicateWrite["action"], string[]> = {
  refresh: [],
  dismiss: ["candidate_id", "expected_revision", "reason"],
  restore: ["candidate_id", "expected_revision", "reason"],
  merge: ["candidate_id", "expected_revision", "survivor_asset_id", "preview_digest", "idempotency_key", "acknowledge_conflicts", "reason"],
  revert: ["merge_id", "expected_revision", "reason"],
};
const revisionOk = (value: unknown, max: number): value is number => Number.isSafeInteger(value) && (value as number) >= 1 && (value as number) <= max;

// Allowlisted write. Unknown keys (an actor, a principal, tokens) refuse the whole request; the backend derives the actor.
export function readDuplicateWrite(value: unknown): DuplicateWrite | undefined {
  if (!record(value) || !one(["refresh", "dismiss", "restore", "merge", "revert"] as const, value.action)) return;
  const action = value.action;
  const site_id = value.site_id;
  if (typeof site_id !== "string" || !siteIdPattern.test(site_id)) return;
  if (!Object.keys(value).every(key => ["action", "site_id", ...writeKeys[action]].includes(key))) return;
  if (action === "refresh") return { action, site_id };
  const reason = typeof value.reason === "string" ? value.reason.trim() : value.reason;
  if (reason !== undefined && (typeof reason !== "string" || !reasonPattern.test(reason))) return;
  if (action === "revert") {
    if (typeof value.merge_id !== "string" || !mergeIdPattern.test(value.merge_id) || !revisionOk(value.expected_revision, 2) || !reason) return;
    return { action, site_id, merge_id: value.merge_id, expected_revision: value.expected_revision, reason };
  }
  if (typeof value.candidate_id !== "string" || !candidateIdPattern.test(value.candidate_id) || !revisionOk(value.expected_revision, 1_000_000)) return;
  const base = { site_id, candidate_id: value.candidate_id, expected_revision: value.expected_revision };
  if (action === "dismiss") return reason ? { action, ...base, reason } : undefined;
  if (action === "restore") return { action, ...base, ...(reason ? { reason } : {}) };
  if (typeof value.survivor_asset_id !== "string" || !assetIdPattern.test(value.survivor_asset_id)
    || typeof value.preview_digest !== "string" || !digestPattern.test(value.preview_digest)
    || typeof value.idempotency_key !== "string" || !keyPattern.test(value.idempotency_key)
    || typeof value.acknowledge_conflicts !== "boolean" || !reason) return;
  return { action, ...base, survivor_asset_id: value.survivor_asset_id, preview_digest: value.preview_digest,
    idempotency_key: value.idempotency_key, acknowledge_conflicts: value.acknowledge_conflicts, reason };
}

// The backend operation and payload; the site and subject go only in the path, never an actor.
export function duplicateUpstream(write: DuplicateWrite) {
  const base = `/api/v1/sites/${encodeURIComponent(write.site_id)}/asset-duplicates`;
  const payload = Object.fromEntries(Object.entries(write).filter(([key]) =>
    writeKeys[write.action].includes(key) && key !== "candidate_id" && key !== "merge_id"));
  if (write.action === "refresh") return { path: `${base}/refresh`, payload: undefined };
  if (write.action === "revert") return { path: `${base}/merges/${write.merge_id}/revert`, payload };
  return { path: `${base}/${write.candidate_id}/${write.action}`, payload };
}

export function newIdempotencyKey(random: () => string = () => crypto.randomUUID()) {
  return `merge:${random()}`;
}

// ----- entitlement and state -------------------------------------------------------------------------------------

export const duplicateReadPermission = "inventory.read";
export const duplicateManagePermission = "identity.manage";
export type DuplicateEntitlement = "manage" | "read" | "denied" | "password-change";

// Mirrors the backend grant so the view can explain itself before asking; the backend still decides.
export function duplicateSites(session: OperatorSession, requested: string | null) {
  const sites = session.sites.map(entry => entry.site_id).filter(site => {
    const access = duplicateEntitlement(session, site);
    return access === "read" || access === "manage";
  });
  const selected = requested === null ? sites[0] : sites.includes(requested) ? requested : undefined;
  return { sites, selected };
}

export function duplicateEntitlement(session: OperatorSession, site: string): DuplicateEntitlement {
  if (session.account.must_change_password) return "password-change";
  if (session.administrator) return session.global_permissions.includes(duplicateManagePermission) ? "manage" : "read";
  const grant = session.sites.find(entry => entry.site_id === site);
  return grant?.permissions.includes(duplicateReadPermission) ? "read" : "denied";
}

export type CandidateActions = { preview: boolean; dismiss: boolean; restore: boolean };
export function candidateActions(candidate: Candidate, entitlement: DuplicateEntitlement): CandidateActions {
  const manage = entitlement === "manage";
  return { preview: candidate.state === "open" && entitlement !== "denied" && entitlement !== "password-change",
    dismiss: manage && candidate.state === "open", restore: manage && candidate.state === "dismissed" };
}

// A merge may be sent only for a current, unblocked preview of an explicitly chosen survivor, with a reason, the
// typed retired identifier as confirmation, and acknowledgement when the evidence conflicts.
export function mergeReady(input: { entitlement: DuplicateEntitlement; candidate: Candidate; preview?: Preview; survivor?: string;
  reason: string; confirmation: string; acknowledged: boolean }) {
  const { entitlement, candidate, preview, survivor } = input;
  if (entitlement !== "manage" || !preview || !survivor || preview.survivor_asset_id !== survivor) return false;
  if (preview.candidate_id !== candidate.candidate_id || preview.candidate_revision !== candidate.revision) return false;
  if (preview.blocking.length || candidate.state !== "open") return false;
  if (preview.requires_acknowledgement && !input.acknowledged) return false;
  return reasonPattern.test(input.reason.trim()) && input.confirmation === preview.retired_asset_id;
}

export type DuplicateFailure = "anonymous" | "expired" | "csrf" | "denied" | "recent-auth" | "not-found" | "stale" | "unsafe"
  | "acknowledge" | "conflict" | "invalid" | "unavailable";
export function duplicateFailure(status: number, body: unknown): DuplicateFailure {
  const code = record(body) && typeof body.code === "string" ? body.code : undefined;
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) return code === "csrf_failed" ? "csrf" : code === "recent_authentication_required" ? "recent-auth" : "denied";
  if (status === 404) return "not-found";
  if (status === 409) {
    if (code === "stale_revision" || code === "stale_preview" || code === "stale_candidate" || code === "revision_conflict") return "stale";
    if (code === "unsafe_merge") return "unsafe";
    if (code === "acknowledgement_required") return "acknowledge";
    return "conflict";
  }
  if (status === 400 || status === 413 || status === 415 || status === 422) return "invalid";
  return "unavailable";
}

export const failureMessages: Record<DuplicateFailure, string> = {
  anonymous: "Sign in to review duplicate assets.",
  expired: "Your session ended. Sign in again.",
  csrf: "The request could not be verified. Reload the page and try again.",
  denied: "You do not have permission for this action on this site.",
  "recent-auth": "Confirm your password in Settings, then try again.",
  "not-found": "The candidate or merge was not found for this site.",
  stale: "The evidence or candidate changed. Refresh and review it again.",
  unsafe: "This pair has conflicting identity evidence and cannot be merged.",
  acknowledge: "Acknowledge the conflicting evidence before merging.",
  conflict: "The request conflicts with an earlier one.",
  invalid: "The request was refused.",
  unavailable: "Duplicate review is unavailable. Try again later.",
};
