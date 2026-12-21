import type { OperatorSession } from "./operator-access.ts";

// Reviewed false-positive suppression of one finding. A suppression review is a separate, human disposition: it
// never changes the finding's state, evidence, risk decision, technical verification or remediation work. The
// actor is always the signed-in operator as derived by the backend from the session; no request shape here can
// carry one. Rationale, notes and evidence summaries are untrusted operator or collected text, shown as text only.

export const statuses = ["proposed", "effective", "expired", "invalidated", "rejected", "revoked", "superseded"] as const;
export type ReviewStatus = (typeof statuses)[number];
const storedStates = ["proposed", "approved", "rejected", "revoked", "superseded"] as const;
const reasons = ["finding_missing", "subject_changed", "citation_missing", "citation_changed"] as const;
const eventActions = ["proposed", "amended", "approved", "rejected", "revoked", "reviewed", "superseded"] as const;
const actorRoles = ["reviewer", "administrator"] as const;
const findingStatuses = ["active", "acknowledged", "resolved", "suppressed"] as const;
const writeActions = ["propose", "amend", "approve", "reject", "revoke", "review"] as const;
export type WriteAction = (typeof writeActions)[number];

// At least one non-dot character, so "." and ".." never become path segments upstream.
export const siteIdPattern = /^(?=.{1,128}$)[A-Za-z0-9._-]*[A-Za-z0-9_-][A-Za-z0-9._-]*$/;
export const findingIdPattern = /^fnd_[0-9a-f]{32}$/;
export const reviewIdPattern = /^srv_[0-9a-f]{32}$/;
const operatorIdPattern = /^opr_[0-9a-f]{32}$/;
const digestPattern = /^sha256:[0-9a-f]{64}$/;
const keyPattern = /^[A-Za-z0-9_-]{16,128}$/;
export const readPermission = "findings.read";
export const reviewPermission = "findings.suppress";

// The largest valid write a conforming client sends (a proposal: 2000-character rationale, 8 citations of 512
// characters, every character four UTF-8 bytes, compact JSON) is just under 25 KiB, envelope included. The
// backend bounds exactly its propose and amend endpoints by the same value (MAX_DISPOSITION_BODY_BYTES).
export const maxWriteBodyBytes = 25 * 1024;

// The page's one link form: exactly one site, then optionally exactly one finding, in this order. The protected
// entry gate admits nothing else for this page, and it keeps the session on a site it was granted.
export function suppressionReviewHref(site: string, finding?: string) {
  if (!siteIdPattern.test(site) || (finding !== undefined && !findingIdPattern.test(finding))) return;
  return `/suppression-review?${new URLSearchParams(finding === undefined ? { site } : { site, finding_id: finding })}`;
}

export function suppressionReviewEntry(value: string) {
  const match = /^\/suppression-review\?site=([^&#]*)(?:&finding_id=([^&#]*))?$/.exec(value);
  if (!match) return;
  try {
    const site = decodeURIComponent(match[1]), finding = match[2] === undefined ? undefined : decodeURIComponent(match[2]);
    return suppressionReviewHref(site, finding) === value ? value : undefined;
  } catch {
    return;
  }
}

const statusTexts: Record<ReviewStatus, string> = {
  proposed: "Proposed: waiting for a second reviewer. It does not apply yet.",
  effective: "Reviewed false positive. This disposition does not change the finding, its risk decision or verification.",
  expired: "Expired: the disposition no longer applies. Propose a new review if it is still a false positive.",
  invalidated: "Invalidated: the finding (or its severity) or the content of its cited evidence changed, so this disposition no longer applies.",
  rejected: "Rejected by a reviewer. It never applied.",
  revoked: "Revoked. It no longer applies.",
  superseded: "Superseded by a newer review of this finding.",
};
export const statusText = (status: ReviewStatus) => statusTexts[status];

type Person = { operator_id: string; display_name: string | null };
export type Citation = { evidence_ref: string; evidence_type: string; source: string; observed_at: string | null; present: boolean; current: boolean };
export type ReviewRecord = {
  review_id: string; site_id: string; finding_id: string; disposition: "false_positive"; stored_state: (typeof storedStates)[number];
  status: ReviewStatus; status_reason: (typeof reasons)[number] | null; review_overdue: boolean; revision: number; subject_digest: string;
  citations: Citation[]; rationale: string; owner: Person; issuer: Person; issued_at: string; review_by: string; expires_at: string;
  approver: Person | null; approved_at: string | null; last_reviewed_by: Person | null; last_reviewed_at: string | null;
  last_review_note: string | null; closed_by: Person | null; closed_at: string | null; close_reason: string | null;
};
export type FindingSummary = { finding_id: string; status: (typeof findingStatuses)[number]; severity: string; title: string; asset_id: string | null; rule_id: string };
export type Decision = { disclosed: false } | { disclosed: true; state?: "not_evaluated"; decision_state?: string; action_band?: string | null;
  urgency?: string | null; prioritization_excluded?: boolean };
const recordedVerificationStates = ["awaiting-evidence", "insufficient-evidence", "evidence-stale", "still-present",
  "conflicting-evidence", "manual-review-required", "verified", "resolved-before-report", "resolved-by-advisory-change", "report-withdrawn"] as const;
export type Verification = { state: "not_disclosed" } | { state: "unknown"; last_recorded: null |
  { state: (typeof recordedVerificationStates)[number]; evaluated_at: string } };
export type FindingView = {
  site_id: string; finding_id: string; finding: FindingSummary; decision: Decision; verification: Verification;
  suppression: { state: "none" | "reviewed_false_positive"; applicable: { review_id: string; revision: number } | null; subject_revision: number };
  records: ReviewRecord[];
};
export type Evidence = { evidence_ref: string; evidence_type: string; source: string; observed_at: string | null; freshness: string; summary: string };
export type Preview = {
  site_id: string; finding: FindingSummary; subject_digest: string; subject_revision: number; evidence: Evidence[]; evidence_truncated: boolean;
  live: { review_id: string; status: ReviewStatus; revision: number } | null; proposal_allowed: boolean; effects: string[]; max_lifetime_days: number;
};
export type ReviewEvent = { event_id: number; review_id: string; revision: number; action: (typeof eventActions)[number]; actor: Person;
  actor_role: (typeof actorRoles)[number]; occurred_at: string; note: string | null };

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
const one = <T extends string>(values: readonly T[], value: unknown): value is T => values.includes(value as T);
const length = (value: string) => [...value].length;
const bounded = (value: unknown, min: number, max: number): value is string =>
  typeof value === "string" && length(value) >= min && length(value) <= max;
const time = (value: unknown): value is string => typeof value === "string" && Number.isFinite(Date.parse(value));
const optionalTime = (value: unknown): value is string | null => value === null || time(value);
const optionalText = (value: unknown, max: number): value is string | null => value === null || bounded(value, 1, max);
const count = (value: unknown, min = 0, max = 2_000_000_000): value is number =>
  Number.isSafeInteger(value) && (value as number) >= min && (value as number) <= max;

function person(value: unknown): Person | undefined {
  if (!object(value) || typeof value.operator_id !== "string" || !operatorIdPattern.test(value.operator_id)) return;
  if (value.display_name !== null && !bounded(value.display_name, 1, 200)) return;
  return { operator_id: value.operator_id, display_name: value.display_name as string | null };
}
function optionalPerson(value: unknown): Person | null | undefined {
  return value === null ? null : person(value);
}

function citation(value: unknown): Citation | undefined {
  if (!object(value) || !bounded(value.evidence_ref, 1, 256) || !bounded(value.evidence_type, 1, 128) || !bounded(value.source, 1, 128)
    || !optionalTime(value.observed_at) || typeof value.present !== "boolean" || typeof value.current !== "boolean"
    || (value.current && !value.present)) return;
  return { evidence_ref: value.evidence_ref, evidence_type: value.evidence_type, source: value.source,
    observed_at: value.observed_at as string | null, present: value.present, current: value.current };
}

// A record belongs to the requested site, or it is not shown at all.
export function readRecord(value: unknown, site: string, finding?: string): ReviewRecord | undefined {
  if (!object(value) || value.site_id !== site || typeof value.review_id !== "string" || !reviewIdPattern.test(value.review_id)
    || typeof value.finding_id !== "string" || !findingIdPattern.test(value.finding_id) || (finding && value.finding_id !== finding)
    || value.disposition !== "false_positive" || !one(storedStates, value.stored_state) || !one(statuses, value.status)
    || !(value.status_reason === null || one(reasons, value.status_reason)) || (value.status === "invalidated") !== (value.status_reason !== null)
    || typeof value.review_overdue !== "boolean" || !count(value.revision, 1, 200) || typeof value.subject_digest !== "string"
    || !digestPattern.test(value.subject_digest) || !Array.isArray(value.citations) || value.citations.length < 1 || value.citations.length > 8
    || !bounded(value.rationale, 20, 2000) || !time(value.issued_at) || !time(value.review_by) || !time(value.expires_at)
    || !optionalTime(value.approved_at) || !optionalTime(value.last_reviewed_at) || !optionalText(value.last_review_note, 500)
    || !optionalTime(value.closed_at) || !optionalText(value.close_reason, 500)) return;
  const citations = value.citations.map(citation);
  const owner = person(value.owner), issuer = person(value.issuer);
  const approver = optionalPerson(value.approver), reviewer = optionalPerson(value.last_reviewed_by), closer = optionalPerson(value.closed_by);
  if (citations.some(item => !item) || !owner || !issuer || approver === undefined || reviewer === undefined || closer === undefined) return;
  return { review_id: value.review_id, site_id: site, finding_id: value.finding_id, disposition: "false_positive", stored_state: value.stored_state,
    status: value.status, status_reason: value.status_reason as ReviewRecord["status_reason"], review_overdue: value.review_overdue,
    revision: value.revision as number, subject_digest: value.subject_digest, citations: citations as Citation[], rationale: value.rationale,
    owner, issuer, issued_at: value.issued_at, review_by: value.review_by, expires_at: value.expires_at, approver,
    approved_at: value.approved_at as string | null, last_reviewed_by: reviewer, last_reviewed_at: value.last_reviewed_at as string | null,
    last_review_note: value.last_review_note as string | null, closed_by: closer, closed_at: value.closed_at as string | null,
    close_reason: value.close_reason as string | null };
}

function findingSummary(value: unknown, finding: string): FindingSummary | undefined {
  if (!object(value) || value.finding_id !== finding || !one(findingStatuses, value.status) || !bounded(value.severity, 1, 32)
    || !bounded(value.title, 1, 500) || !(value.asset_id === null || bounded(value.asset_id, 1, 256)) || !bounded(value.rule_id, 1, 256)) return;
  return { finding_id: finding, status: value.status, severity: value.severity, title: value.title,
    asset_id: value.asset_id as string | null, rule_id: value.rule_id };
}

function decision(value: unknown): Decision | undefined {
  if (!object(value) || typeof value.disclosed !== "boolean") return;
  if (!value.disclosed) return { disclosed: false };
  if (value.state === "not_evaluated") return { disclosed: true, state: "not_evaluated" };
  if (!bounded(value.decision_state, 1, 32) || !(value.action_band === null || bounded(value.action_band, 1, 32))
    || !(value.urgency === null || bounded(value.urgency, 1, 32)) || typeof value.prioritization_excluded !== "boolean") return;
  return { disclosed: true, decision_state: value.decision_state, action_band: value.action_band as string | null,
    urgency: value.urgency as string | null, prioritization_excluded: value.prioritization_excluded };
}

function readVerification(value: unknown): Verification | undefined {
  if (!object(value)) return;
  if (value.state === "not_disclosed") {
    return "last_recorded" in value ? undefined : { state: "not_disclosed" };
  }
  if (value.state !== "unknown") return; // A history row cannot establish a current outcome.
  if (value.last_recorded === null) return { state: "unknown", last_recorded: null };
  const recorded = value.last_recorded;
  if (!object(recorded) || !one(recordedVerificationStates, recorded.state) || !time(recorded.evaluated_at)) return;
  return { state: "unknown", last_recorded: { state: recorded.state, evaluated_at: recorded.evaluated_at } };
}

export function readFindingView(value: unknown, site: string, finding: string): FindingView | undefined {
  if (!object(value) || value.site_id !== site || value.finding_id !== finding || !object(value.suppression)
    || !Array.isArray(value.records) || value.records.length > 20) return;
  const summary = findingSummary(value.finding, finding);
  const verification = readVerification(value.verification);
  const risk = decision(value.decision);
  const records = value.records.map(item => readRecord(item, site, finding));
  const s = value.suppression;
  if (!summary || !risk || !verification || records.some(item => !item) || !(s.state === "none" || s.state === "reviewed_false_positive")
    || !count(s.subject_revision)) return;
  const effective = (records as ReviewRecord[]).filter(item => item.status === "effective");
  let applicable: FindingView["suppression"]["applicable"] = null;
  if (s.applicable !== null) {
    if (!object(s.applicable) || typeof s.applicable.review_id !== "string" || !count(s.applicable.revision, 1, 200)) return;
    applicable = { review_id: s.applicable.review_id, revision: s.applicable.revision as number };
  }
  // The applicable decision is exactly the one effective record shown, or none.
  if ((s.state === "none") !== (applicable === null) || effective.length > 1
    || (applicable ? effective[0]?.review_id !== applicable.review_id : effective.length !== 0)) return;
  return { site_id: site, finding_id: finding, finding: summary, decision: risk, verification,
    suppression: { state: s.state, applicable, subject_revision: s.subject_revision as number }, records: records as ReviewRecord[] };
}

export function readPreview(value: unknown, site: string, finding: string): Preview | undefined {
  if (!object(value) || value.site_id !== site || typeof value.subject_digest !== "string" || !digestPattern.test(value.subject_digest)
    || !count(value.subject_revision) || !Array.isArray(value.evidence) || value.evidence.length > 50 || typeof value.evidence_truncated !== "boolean"
    || typeof value.proposal_allowed !== "boolean" || !Array.isArray(value.effects) || !value.effects.every(item => bounded(item, 1, 400))
    || !object(value.limits) || !count(value.limits.max_lifetime_days, 1, 365)) return;
  const summary = findingSummary(value.finding, finding);
  const evidence: Evidence[] = [];
  for (const item of value.evidence as unknown[]) {
    if (!object(item) || !bounded(item.evidence_ref, 1, 256) || !bounded(item.evidence_type, 1, 128) || !bounded(item.source, 1, 128)
      || !optionalTime(item.observed_at) || !bounded(item.freshness, 1, 16) || !bounded(item.summary, 0, 200)) return;
    evidence.push({ evidence_ref: item.evidence_ref, evidence_type: item.evidence_type, source: item.source,
      observed_at: item.observed_at as string | null, freshness: item.freshness, summary: item.summary });
  }
  let live: Preview["live"] = null;
  if (value.live !== null) {
    if (!object(value.live) || typeof value.live.review_id !== "string" || !reviewIdPattern.test(value.live.review_id)
      || !one(statuses, value.live.status) || !count(value.live.revision, 1, 200)) return;
    live = { review_id: value.live.review_id, status: value.live.status, revision: value.live.revision as number };
  }
  if (!summary) return;
  return { site_id: site, finding: summary, subject_digest: value.subject_digest, subject_revision: value.subject_revision as number,
    evidence, evidence_truncated: value.evidence_truncated, live, proposal_allowed: value.proposal_allowed,
    effects: value.effects as string[], max_lifetime_days: value.limits.max_lifetime_days as number };
}

export function readHistory(value: unknown, site: string, review: string): { items: ReviewEvent[]; total: number } | undefined {
  if (!object(value) || !Array.isArray(value.items) || value.items.length > 100 || !count(value.total) || value.total < value.items.length) return;
  const items: ReviewEvent[] = [];
  for (const e of value.items as unknown[]) {
    const actor = object(e) ? person(e.actor) : undefined;
    if (!object(e) || !actor || e.site_id !== site || e.review_id !== review || !count(e.event_id, 1) || !count(e.revision, 1, 200)
      || !one(eventActions, e.action) || !one(actorRoles, e.actor_role) || !time(e.occurred_at) || !optionalText(e.note, 500)) return;
    items.push({ event_id: e.event_id as number, review_id: review, revision: e.revision as number, action: e.action, actor,
      actor_role: e.actor_role, occurred_at: e.occurred_at, note: e.note as string | null });
  }
  return { items, total: value.total as number };
}

export function readList(value: unknown, site: string): { items: ReviewRecord[]; total: number } | undefined {
  if (!object(value) || value.site_id !== site || !Array.isArray(value.items) || value.items.length > 100 || !count(value.total)) return;
  const items = value.items.map(item => readRecord(item, site));
  return items.some(item => !item) ? undefined : { items: items as ReviewRecord[], total: value.total as number };
}

// ----- reads: only the lane's own upstream paths -----

const readOps = { list: ["site_id"], finding: ["site_id", "finding_id"], preview: ["site_id", "finding_id"], detail: ["site_id", "review_id"],
  history: ["site_id", "review_id"] } as const;
export type ReviewRead = { op: keyof typeof readOps; site_id: string; finding_id?: string; review_id?: string; path: string };

export function readReviewRead(params: URLSearchParams): ReviewRead | undefined {
  const op = params.get("op");
  if (!op || !Object.hasOwn(readOps, op) || params.getAll("op").length !== 1) return;
  const allowed: readonly string[] = ["op", ...readOps[op as keyof typeof readOps]];
  if ([...params.keys()].some(name => !allowed.includes(name) || params.getAll(name).length !== 1) || params.size !== allowed.length) return;
  const site = params.get("site_id") ?? "", finding = params.get("finding_id"), review = params.get("review_id");
  if (!siteIdPattern.test(site) || (finding !== null && !findingIdPattern.test(finding)) || (review !== null && !reviewIdPattern.test(review))) return;
  const root = `/api/v1/sites/${site}/suppression-reviews`;
  const path = op === "list" ? `${root}?limit=100` : op === "finding" ? `${root}/finding?finding_id=${finding}`
    : op === "preview" ? `${root}/preview?finding_id=${finding}` : op === "detail" ? `${root}/${review}` : `${root}/${review}/history?limit=50`;
  return { op: op as ReviewRead["op"], site_id: site, ...(finding ? { finding_id: finding } : {}), ...(review ? { review_id: review } : {}), path };
}

// ----- writes: rebuilt from an allowlist, never with an actor -----

type CitationRef = { evidence_ref: string; evidence_type: string; source: string };
export type ReviewWrite = { action: WriteAction; site_id: string; review_id?: string; idempotency_key: string; fields: Record<string, unknown> };

const multiline = (value: unknown, min: number, max: number): value is string =>
  bounded(value, min, max) && !/[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(value) && length(value.trim()) >= min;
const aware = (value: unknown): value is string => time(value) && /(?:Z|[+-]\d\d:\d\d)$/.test(value as string);

function citations(value: unknown): CitationRef[] | undefined {
  if (!Array.isArray(value) || value.length < 1 || value.length > 8) return;
  const out: CitationRef[] = [];
  for (const item of value) {
    if (!object(item) || Object.keys(item).sort().join() !== "evidence_ref,evidence_type,source" || !bounded(item.evidence_ref, 1, 256)
      || !bounded(item.evidence_type, 1, 128) || !bounded(item.source, 1, 128)) return;
    out.push({ evidence_ref: item.evidence_ref, evidence_type: item.evidence_type, source: item.source });
  }
  return new Set(out.map(item => JSON.stringify(item))).size === out.length ? out : undefined;
}

const writeFields: Record<WriteAction, readonly string[]> = {
  propose: ["finding_id", "expected_subject_digest", "expected_revision", "rationale", "owner_id", "review_by", "expires_at", "citations"],
  amend: ["expected_subject_digest", "expected_revision", "rationale", "owner_id", "review_by", "expires_at", "citations"],
  approve: ["expected_revision"], reject: ["expected_revision", "reason"], revoke: ["expected_revision", "reason"],
  review: ["expected_revision", "review_by", "note"],
};

export function readReviewWrite(value: unknown): ReviewWrite | undefined {
  if (!object(value) || !one(writeActions, value.action) || typeof value.site_id !== "string" || !siteIdPattern.test(value.site_id)
    || typeof value.idempotency_key !== "string" || !keyPattern.test(value.idempotency_key)) return;
  const action = value.action;
  const envelope = action === "propose" ? ["action", "site_id", "idempotency_key"] : ["action", "site_id", "review_id", "idempotency_key"];
  const names = writeFields[action];
  if (Object.keys(value).some(name => !envelope.includes(name) && !names.includes(name))) return;
  if (action !== "propose" && (typeof value.review_id !== "string" || !reviewIdPattern.test(value.review_id))) return;
  const f = value;
  if (!count(f.expected_revision, action === "propose" || action === "amend" ? 0 : 1, action === "propose" ? 2_000_000_000 : 200)) return;
  const fields: Record<string, unknown> = { expected_revision: f.expected_revision };
  if (action === "propose" || action === "amend") {
    const cited = citations(f.citations);
    if ((action === "propose" && (typeof f.finding_id !== "string" || !findingIdPattern.test(f.finding_id)))
      || typeof f.expected_subject_digest !== "string" || !digestPattern.test(f.expected_subject_digest) || !multiline(f.rationale, 20, 2000)
      || typeof f.owner_id !== "string" || !operatorIdPattern.test(f.owner_id) || !aware(f.review_by) || !aware(f.expires_at) || !cited) return;
    Object.assign(fields, { expected_subject_digest: f.expected_subject_digest, rationale: (f.rationale as string).trim(), owner_id: f.owner_id,
      review_by: f.review_by, expires_at: f.expires_at, citations: cited }, action === "propose" ? { finding_id: f.finding_id } : {});
  } else if (action === "reject" || action === "revoke") {
    if (!multiline(f.reason, 1, 500)) return;
    fields.reason = (f.reason as string).trim();
  } else if (action === "review") {
    if (!aware(f.review_by) || !multiline(f.note, 1, 500)) return;
    Object.assign(fields, { review_by: f.review_by, note: (f.note as string).trim() });
  }
  return { action, site_id: value.site_id, ...(action === "propose" ? {} : { review_id: value.review_id as string }),
    idempotency_key: value.idempotency_key, fields };
}

export function reviewUpstream(write: ReviewWrite) {
  const root = `/api/v1/sites/${write.site_id}/suppression-reviews`;
  return { path: write.action === "propose" ? root : `${root}/${write.review_id}/${write.action}`, key: write.idempotency_key, payload: write.fields };
}

// ----- entitlement and failures -----

export type ReviewEntitlement = "review" | "read" | "denied" | "password-change";
// Mirrors the backend grant so the view can explain itself before asking; the backend still decides.
export function reviewEntitlement(session: OperatorSession, site: string): ReviewEntitlement {
  if (session.account.must_change_password) return "password-change";
  if (session.administrator) return session.global_permissions.includes(reviewPermission) ? "review" : "denied";
  const grant = session.sites.find(entry => entry.site_id === site);
  if (grant?.permissions.includes(reviewPermission)) return "review";
  return grant?.permissions.includes(readPermission) ? "read" : "denied";
}

export type ReviewFailure = "anonymous" | "expired" | "csrf" | "denied" | "self-approval" | "not-issuer" | "reauthenticate" | "not-found"
  | "stale" | "overlap" | "expired-review" | "conflict" | "invalid" | "unavailable";
export function reviewFailure(status: number, body: unknown): ReviewFailure {
  const code = object(body) && typeof body.code === "string" ? body.code : undefined;
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) {
    if (code === "csrf_failed") return "csrf";
    if (code === "self_approval") return "self-approval";
    if (code === "not_issuer") return "not-issuer";
    if (code === "recent_authentication_required") return "reauthenticate";
    return "denied";
  }
  if (status === 404) return "not-found";
  if (status === 409) {
    if (code === "subject_changed" || code === "citation_missing" || code === "citation_changed") return "stale";
    if (code === "overlap_active") return "overlap";
    if (code === "expired") return "expired-review";
    return "conflict";
  }
  if (status === 400 || status === 413 || status === 415 || status === 422) return "invalid";
  return "unavailable";
}
