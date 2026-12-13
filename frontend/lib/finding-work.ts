import type { OperatorSession } from "./operator-access.ts";

// Manual remediation tracking for one finding. Every label is untrusted, unverified operator text. The actor is
// always the signed-in operator as derived by the backend from the session; no request shape here can carry one.

export const workStatuses = ["open", "in_progress", "blocked", "done", "cancelled"] as const;
export type WorkStatus = (typeof workStatuses)[number];
export const workTransitions: Record<WorkStatus, readonly WorkStatus[]> = {
  open: ["in_progress", "blocked", "done", "cancelled"],
  in_progress: ["open", "blocked", "done", "cancelled"],
  blocked: ["open", "in_progress", "done", "cancelled"],
  done: ["open"],
  cancelled: ["open"],
};
const ownerKinds = ["person", "team"] as const;
const findingStatuses = ["active", "acknowledged", "resolved", "suppressed"] as const;
const eventTypes = ["created", "status_changed", "owner_changed", "reference_added", "reference_removed", "note_added"] as const;

export const siteIdPattern = /^[A-Za-z0-9._-]{1,128}$/;
export const findingIdPattern = /^fnd_[0-9a-f]{32}$/;
const labelPattern = /^[^\x00-\x1f\x7f]{1,120}$/;
const notePattern = /^[^\x00-\x08\x0b-\x1f\x7f]{1,1000}$/;
const principalPattern = /^(api-admin-token|opr_[0-9a-f]{32})$/;

type Owner = { kind: (typeof ownerKinds)[number]; label: string; verification: "unverified" };
export type WorkItem = {
  actor_verification: "unverified"; work_item_id: string; finding_id: string; site_id: string; work_status: WorkStatus; owner: Owner | null; revision: number;
  finding_status: (typeof findingStatuses)[number]; created_principal: string; created_actor_label: string;
  created_at: string; updated_at: string;
};
export type WorkEvent = {
  actor_verification: "unverified"; site_id: string; finding_id: string; work_item_id: string; event_id: number; revision: number; event_type: (typeof eventTypes)[number]; from_status: WorkStatus | null;
  to_status: WorkStatus | null; owner_kind: Owner["kind"] | null; owner_label: string | null; note: string | null;
  finding_status: WorkItem["finding_status"]; principal: string; actor_label: string; occurred_at: string;
};

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
const one = <T extends string>(values: readonly T[], value: unknown): value is T => values.includes(value as T);
const bounded = (value: unknown, max: number): value is string => typeof value === "string" && value.length <= max;
const time = (value: unknown): value is string => typeof value === "string" && Number.isFinite(Date.parse(value));
const revision = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 1 && (value as number) <= 2_000_000_000;
const nullable = <T>(value: unknown, check: (value: unknown) => value is T): value is T | null | undefined =>
  value === null || value === undefined || check(value);

// A work item belongs to the requested site and finding, or it is not shown at all.
export function readWorkItem(value: unknown, site: string, finding: string): WorkItem | undefined {
  if (!record(value) || value.site_id !== site || value.finding_id !== finding) return;
  const v = value;
  if (typeof v.work_item_id !== "string" || !/^fwi_[0-9a-f]{32}$/.test(v.work_item_id) || !one(workStatuses, v.work_status)
    || !revision(v.revision) || !one(findingStatuses, v.finding_status) || typeof v.created_principal !== "string"
    || !principalPattern.test(v.created_principal) || !bounded(v.created_actor_label, 120) || v.actor_verification !== "unverified"
    || !time(v.created_at) || !time(v.updated_at)) return;
  let owner: Owner | null = null;
  if (v.owner !== null && v.owner !== undefined) {
    if (!record(v.owner) || !one(ownerKinds, v.owner.kind) || !bounded(v.owner.label, 120) || v.owner.verification !== "unverified") return;
    owner = { kind: v.owner.kind, label: v.owner.label, verification: "unverified" };
  }
  return { actor_verification: "unverified", work_item_id: v.work_item_id, finding_id: finding, site_id: site, work_status: v.work_status, owner, revision: v.revision as number,
    finding_status: v.finding_status, created_principal: v.created_principal, created_actor_label: v.created_actor_label,
    created_at: v.created_at, updated_at: v.updated_at };
}

export function readWorkEvents(value: unknown, site: string, finding: string): WorkEvent[] | undefined {
  if (!record(value) || !Array.isArray(value.items)) return;
  const events: WorkEvent[] = [];
  for (const e of value.items as unknown[]) {
    if (!record(e) || e.site_id !== site || e.finding_id !== finding || !Number.isSafeInteger(e.event_id) || !revision(e.revision)
      || !one(eventTypes, e.event_type) || !nullable(e.from_status, (s): s is WorkStatus => one(workStatuses, s))
      || !nullable(e.to_status, (s): s is WorkStatus => one(workStatuses, s))
      || !nullable(e.owner_kind, (s): s is Owner["kind"] => one(ownerKinds, s))
      || !nullable(e.owner_label, (s): s is string => bounded(s, 120)) || !nullable(e.note, (s): s is string => bounded(s, 1000))
      || !one(findingStatuses, e.finding_status) || typeof e.principal !== "string" || !principalPattern.test(e.principal)
      || !bounded(e.actor_label, 120) || e.actor_verification !== "unverified" || !time(e.occurred_at)) return;
    if (typeof e.work_item_id !== "string" || !/^fwi_[0-9a-f]{32}$/.test(e.work_item_id)) return;
    events.push({ actor_verification: "unverified", site_id: site, finding_id: finding, work_item_id: e.work_item_id, event_id: e.event_id as number, revision: e.revision as number, event_type: e.event_type,
      from_status: e.from_status ?? null, to_status: e.to_status ?? null, owner_kind: e.owner_kind ?? null,
      owner_label: e.owner_label ?? null, note: e.note ?? null, finding_status: e.finding_status, principal: e.principal,
      actor_label: e.actor_label, occurred_at: e.occurred_at });
  }
  return events;
}

export type WorkWrite =
  | { action: "create"; site_id: string; finding_id: string; owner_kind?: Owner["kind"]; owner_label?: string; note?: string }
  | { action: "owner"; site_id: string; finding_id: string; expected_revision: number; owner_kind: Owner["kind"] | null; owner_label: string | null }
  | { action: "status"; site_id: string; finding_id: string; expected_revision: number; status: WorkStatus; note?: string };

const writeKeys: Record<WorkWrite["action"], string[]> = {
  create: ["owner_kind", "owner_label", "note"],
  owner: ["expected_revision", "owner_kind", "owner_label"],
  status: ["expected_revision", "status", "note"],
};

// Allowlisted write request. Unknown keys (actor, principal, tokens, references) refuse the whole request.
export function readWorkWrite(value: unknown): WorkWrite | undefined {
  if (!record(value) || !one(["create", "owner", "status"] as const, value.action)) return;
  const action = value.action;
  const { site_id, finding_id } = value;
  if (typeof site_id !== "string" || !siteIdPattern.test(site_id) || typeof finding_id !== "string" || !findingIdPattern.test(finding_id)) return;
  if (!Object.keys(value).every(key => ["action", "site_id", "finding_id", ...writeKeys[action]].includes(key))) return;
  const note = typeof value.note === "string" ? value.note.trim() : value.note;
  if (note !== undefined && (typeof note !== "string" || !notePattern.test(note))) return;
  const label = typeof value.owner_label === "string" ? value.owner_label.trim() : value.owner_label;
  const kind = value.owner_kind;
  const hasOwner = kind !== undefined && kind !== null;
  if (hasOwner !== (label !== undefined && label !== null)) return;
  if (hasOwner && (!one(ownerKinds, kind) || typeof label !== "string" || !labelPattern.test(label))) return;
  const owner = hasOwner ? { owner_kind: kind as Owner["kind"], owner_label: label as string } : undefined;
  if (action === "create") return { action, site_id, finding_id, ...owner, ...(note ? { note } : {}) };
  if (!revision(value.expected_revision)) return;
  const expected_revision = value.expected_revision as number;
  if (action === "owner") return { action, site_id, finding_id, expected_revision, owner_kind: owner?.owner_kind ?? null, owner_label: owner?.owner_label ?? null };
  if (!one(workStatuses, value.status)) return;
  return { action, site_id, finding_id, expected_revision, status: value.status, ...(note ? { note } : {}) };
}

// The backend operation and payload for a write; site and finding go only in the path, never an actor.
export function workUpstream(write: WorkWrite) {
  const path = `/api/v1/sites/${encodeURIComponent(write.site_id)}/findings/${write.finding_id}/work-item`;
  const payload = Object.fromEntries(Object.entries(write).filter(([key]) => writeKeys[write.action].includes(key)));
  return { path: write.action === "create" ? path : `${path}/${write.action}`, payload };
}

export const workReadPermission = "work.read";
export const workUpdatePermission = "work.update";
export type WorkEntitlement = "update" | "read" | "denied" | "password-change";

// Mirrors the backend grant so the view can explain itself before asking; the backend still decides.
export function workEntitlement(session: OperatorSession, site: string): WorkEntitlement {
  if (session.account.must_change_password) return "password-change";
  if (session.administrator) return "update";
  const grant = session.sites.find(entry => entry.site_id === site);
  if (grant?.permissions.includes(workUpdatePermission)) return "update";
  return grant?.permissions.includes(workReadPermission) ? "read" : "denied";
}

export type WorkFailure = "anonymous" | "expired" | "csrf" | "denied" | "not-found" | "conflict" | "invalid" | "unavailable";
export function workFailure(status: number, body: unknown): WorkFailure {
  const code = record(body) && typeof body.code === "string" ? body.code : undefined;
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) return code === "csrf_failed" ? "csrf" : "denied";
  if (status === 404) return "not-found";
  if (status === 409) return "conflict";
  if (status === 400 || status === 413 || status === 415 || status === 422) return "invalid";
  return "unavailable";
}
