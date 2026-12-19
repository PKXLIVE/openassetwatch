import type { OperatorSession } from "./operator-access.ts";

// My Work: the signed-in operator's assigned finding work, and explicit (re)assignment of existing work items.
// Assignment is coordination only. It never changes a finding, its status or risk, or the work item's own status,
// and the actor is always the signed-in operator: no request built here can name one.
// Every reader below accepts only the exact shape the backend sends, for the site and work item that were asked
// for; anything else is treated as unavailable rather than shown.

// A literal dot segment is normalized by URL parsers even when percent-encoded. Refuse it before building paths.
export const siteIdPattern = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}$/;
export const operatorIdPattern = /^opr_[0-9a-f]{32}$/;
export const workItemIdPattern = /^fwi_[0-9a-f]{32}$/;
const findingIdPattern = /^fnd_[0-9a-f]{32}$/;
const idempotencyKeyPattern = /^[A-Za-z0-9_-]{16,128}$/;

export const workStatuses = ["open", "in_progress", "blocked", "done", "cancelled"] as const;
export const activeStatuses = ["open", "in_progress", "blocked"] as const;
export const workStates = ["active", "all", ...workStatuses] as const;
export const severities = ["critical", "high", "medium", "low", "informational"] as const;
export const assignmentFilters = ["any", "unassigned", "assigned", "ineligible"] as const;
const findingStatuses = ["active", "acknowledged", "resolved", "suppressed"] as const;
const assigneeStates = ["unassigned", "eligible", "ineligible"] as const;
const actions = ["assigned", "reassigned", "released"] as const;
const authorities = ["self", "manager", "administrator"] as const;

export const readPermissions = ["work.read", "findings.read"] as const;
export const takePermission = "work.update";
export const assignPermission = "work.assign";
export const maxReason = 500;
const maxTitle = 300;
export const myWorkPageSize = 100;
export const myWorkMaxOffset = 10_000;
const maxPage = myWorkPageSize;

export type WorkStatus = (typeof workStatuses)[number];
export type WorkState = (typeof workStates)[number];
export type Severity = (typeof severities)[number];
export type AssignmentFilter = (typeof assignmentFilters)[number];
export type Identity = { operator_id: string; display_name: string | null };
export type WorkItem = {
  work_item_id: string; finding_id: string; site_id: string; work_status: WorkStatus; finding_status: (typeof findingStatuses)[number];
  severity: Severity; title: string; revision: number; assignee: Identity | null; assignee_state: (typeof assigneeStates)[number];
  updated_by: Identity | null; updated_at: string | null;
};
export type WorkPage = { items: WorkItem[]; total: number; limit: number; offset: number; truncated: boolean };
export type MyWorkPage = WorkPage & { state: WorkState };
export type QueuePage = WorkPage & { site_id: string };
export type AssignmentEvent = {
  event_id: number; work_item_id: string; site_id: string; revision: number; action: (typeof actions)[number]; from: Identity | null;
  to: Identity | null; actor: Identity; actor_authority: (typeof authorities)[number]; reason: string; work_status: WorkStatus;
  finding_status: (typeof findingStatuses)[number]; occurred_at: string;
};
export type HistoryPage = { site_id: string; work_item_id: string; items: AssignmentEvent[]; total: number; limit: number; offset: number;
  truncated: boolean };
export type Summary = { total_active: number; by_status: Record<WorkStatus, number>; by_severity: Record<Severity, number>;
  sites: { site_id: string; active: number }[]; sites_truncated: boolean };
export type Receipt = { replayed: boolean; item: WorkItem; event: AssignmentEvent };
export type MyWorkWrite =
  | { action: "assign"; site_id: string; work_item_id: string; assignee_operator_id: string; expected_revision: number; reason: string }
  | { action: "release"; site_id: string; work_item_id: string; expected_revision: number; reason: string };
export type Entitlement = "denied" | "password-change" | "read" | "take" | "assign";
export type MyWorkFailure = "anonymous" | "expired" | "csrf" | "denied" | "not-found" | "conflict" | "ineligible" | "not-assignable"
  | "unchanged" | "invalid" | "unavailable";

type Fields = Record<string, unknown>;

function record(value: unknown): value is Fields {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function exact(value: unknown, keys: readonly string[]): value is Fields {
  if (!record(value)) return false;
  const own = Object.keys(value);
  return own.length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function count(value: unknown, maximum = Number.MAX_SAFE_INTEGER): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) <= maximum;
}

function one<T extends string>(values: readonly T[], value: unknown): value is T {
  return typeof value === "string" && (values as readonly string[]).includes(value);
}

function utc(value: unknown): value is string {
  return typeof value === "string" && /(?:Z|[+-]00:00)$/.test(value) && Number.isFinite(Date.parse(value));
}

function printable(value: unknown, maximum: number): value is string {
  return typeof value === "string" && [...value].length <= maximum && !/[\u0000-\u001f\u007f]/.test(value);
}

// The backend's rule: control, format, surrogate, private-use and line or paragraph separator characters are refused
// anywhere in the reason (checked before trimming, because trim() also drops U+FEFF), then surrounding whitespace is
// removed. Lengths are counted in code points, like the backend's character count.
const forbiddenReason = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Zl}\p{Zp}]/u;

export function cleanReason(value: unknown) {
  if (typeof value !== "string" || forbiddenReason.test(value)) return;
  const reason = value.trim();
  const length = [...reason].length;
  return length > 0 && length <= maxReason ? reason : undefined;
}

function identity(value: unknown, named: "optional" | "required" = "optional"): value is Identity {
  return exact(value, ["operator_id", "display_name"]) && typeof value.operator_id === "string" && operatorIdPattern.test(value.operator_id)
    && (value.display_name === null ? named === "optional" : printable(value.display_name, 120) && !!value.display_name);
}

function workItem(value: unknown, site?: string): value is WorkItem {
  if (!exact(value, ["work_item_id", "finding_id", "site_id", "work_status", "finding_status", "severity", "title", "revision", "assignee",
    "assignee_state", "updated_by", "updated_at"])) return false;
  const v = value;
  return typeof v.work_item_id === "string" && workItemIdPattern.test(v.work_item_id) && typeof v.finding_id === "string"
    && findingIdPattern.test(v.finding_id) && typeof v.site_id === "string" && siteIdPattern.test(v.site_id) && (!site || v.site_id === site)
    && one(workStatuses, v.work_status) && one(findingStatuses, v.finding_status) && one(severities, v.severity) && printable(v.title, maxTitle)
    && count(v.revision) && one(assigneeStates, v.assignee_state)
    && (v.assignee === null ? v.assignee_state === "unassigned" : identity(v.assignee) && v.assignee_state !== "unassigned")
    && (v.updated_by === null ? v.updated_at === null && v.revision === 0 : identity(v.updated_by) && utc(v.updated_at) && (v.revision as number) >= 1);
}

function pageShape(v: Fields, length: number) {
  return count(v.total) && count(v.limit, maxPage) && v.limit >= 1 && count(v.offset, myWorkMaxOffset)
    && length <= v.limit && typeof v.truncated === "boolean"
    && (length === 0 || v.total >= v.offset + length)
    && v.truncated === (v.offset + length < v.total)
    && (!v.truncated || length === v.limit);
}

function workPage(value: unknown, extra: string[], site?: string): value is WorkPage & Fields {
  if (!exact(value, ["items", "total", "limit", "offset", "truncated", ...extra])) return false;
  const v = value;
  return Array.isArray(v.items) && v.items.length <= maxPage && v.items.every(i => workItem(i, site)) && pageShape(v, v.items.length);
}

export function readMyWorkPage(value: unknown, site?: string): MyWorkPage | undefined {
  return (site === undefined || siteIdPattern.test(site)) && workPage(value, ["state"], site) && one(workStates, value.state) ? value as MyWorkPage : undefined;
}

export function readQueue(value: unknown, site: string): QueuePage | undefined {
  return siteIdPattern.test(site) && workPage(value, ["site_id"], site) && value.site_id === site ? value as QueuePage : undefined;
}

function assignmentEvent(value: unknown, site: string, work: string): value is AssignmentEvent {
  if (!exact(value, ["event_id", "work_item_id", "site_id", "revision", "action", "from", "to", "actor", "actor_authority", "reason",
    "work_status", "finding_status", "occurred_at"])) return false;
  const v = value;
  const shape = v.action === "assigned" ? v.from === null && identity(v.to)
    : v.action === "reassigned" ? identity(v.from) && identity(v.to) && v.from.operator_id !== v.to.operator_id
    : v.action === "released" ? identity(v.from) && v.to === null : false;
  return count(v.event_id) && (v.event_id as number) >= 1 && v.work_item_id === work && v.site_id === site && count(v.revision)
    && (v.revision as number) >= 1 && shape && identity(v.actor) && one(authorities, v.actor_authority) && cleanReason(v.reason) === v.reason
    && one(workStatuses, v.work_status) && one(findingStatuses, v.finding_status) && utc(v.occurred_at);
}

export function readHistory(value: unknown, site: string, work: string): HistoryPage | undefined {
  if (!siteIdPattern.test(site) || !exact(value, ["site_id", "work_item_id", "items", "total", "limit", "offset", "truncated"])) return;
  const v = value;
  return v.site_id === site && v.work_item_id === work && Array.isArray(v.items) && v.items.length <= maxPage
    && v.items.every(e => assignmentEvent(e, site, work)) && pageShape(v, v.items.length) ? value as HistoryPage : undefined;
}

export function readCandidates(value: unknown, site: string): Identity[] | undefined {
  if (!siteIdPattern.test(site) || !exact(value, ["site_id", "items"]) || value.site_id !== site || !Array.isArray(value.items) || value.items.length > 200) return;
  return value.items.every(i => identity(i, "required")) ? value.items as Identity[] : undefined;
}

function counts<T extends string>(value: unknown, keys: readonly T[]): value is Record<T, number> {
  return exact(value, keys) && keys.every(key => count(value[key]));
}

export function readSummary(value: unknown): Summary | undefined {
  if (!exact(value, ["total_active", "by_status", "by_severity", "sites", "sites_truncated"])) return;
  const v = value;
  if (!count(v.total_active) || !counts(v.by_status, workStatuses) || !counts(v.by_severity, severities) || !Array.isArray(v.sites)
    || v.sites.length > 200 || typeof v.sites_truncated !== "boolean") return;
  const active = activeStatuses.reduce((sum, s) => sum + (v.by_status as Record<WorkStatus, number>)[s], 0);
  const bySeverity = severities.reduce((sum, s) => sum + (v.by_severity as Record<Severity, number>)[s], 0);
  const seen = new Set<string>();
  const sitesOk = v.sites.every(s => exact(s, ["site_id", "active"]) && typeof s.site_id === "string" && siteIdPattern.test(s.site_id)
    && !seen.has(s.site_id) && !!seen.add(s.site_id) && count(s.active) && (s.active as number) >= 1);
  const bySite = v.sites.reduce((sum: number, s) => sum + (s as { active: number }).active, 0);
  if (!sitesOk || v.total_active !== active || bySeverity !== active || (v.sites_truncated ? bySite > active : bySite !== active)) return;
  return value as Summary;
}

export function readReceipt(value: unknown, site: string, work: string): Receipt | undefined {
  if (!exact(value, ["replayed", "item", "event"]) || typeof value.replayed !== "boolean") return;
  return workItem(value.item, site) && value.item.work_item_id === work && assignmentEvent(value.event, site, work) ? value as Receipt : undefined;
}

// The server caps both page size and offset. Never silently truncate the available rows.
export function myWorkPageWindow(page: { items: unknown[]; total: number; limit: number; offset: number; truncated: boolean }) {
  const { items, total, limit, offset, truncated } = page;
  return {
    text: items.length ? `Showing ${offset + 1}–${offset + items.length} of ${total}` : `Showing 0 of ${total}`,
    previous: offset > 0 ? Math.max(0, offset - limit) : undefined,
    next: truncated && offset + limit <= myWorkMaxOffset ? offset + limit : undefined,
  };
}

// Latest request only: invalidation is synchronous, including while a React render is pending. A shared outer
// signal cancels a whole authority or data revision; this scope independently cancels the previous filter/page.
export function myWorkRequestScope() {
  let current: AbortController | undefined;
  return {
    begin(outer?: AbortSignal) {
      current?.abort();
      const controller = new AbortController();
      current = controller;
      const signal = outer ? AbortSignal.any([outer, controller.signal]) : controller.signal;
      return { signal, isCurrent: () => current === controller && !signal.aborted };
    },
    invalidate() { current?.abort(); current = undefined; },
  };
}

// A successful mutation receipt must describe this intent, not just the same work item. A replay can report a
// newer current assignment, but the historical event still identifies the exact original mutation.
export function readBoundReceipt(value: unknown, write: MyWorkWrite, actor?: string) {
  const receipt = readReceipt(value, write.site_id, write.work_item_id);
  if (!receipt) return;
  const { item, event } = receipt;
  const target = write.action === "assign" ? write.assignee_operator_id : null;
  if (event.revision !== write.expected_revision + 1 || event.reason !== write.reason
    || (actor !== undefined && event.actor.operator_id !== actor)
    || (write.action === "release" ? event.action !== "released" : event.action === "released")
    || (event.to?.operator_id ?? null) !== target || item.revision < event.revision
    || (!receipt.replayed && item.revision !== event.revision)
    || (item.revision === event.revision && ((item.assignee?.operator_id ?? null) !== target
      || item.updated_by?.operator_id !== event.actor.operator_id))) return;
  return receipt;
}

// ----- writes ------------------------------------------------------------------------------------------------

export function readMyWorkWrite(value: unknown): MyWorkWrite | undefined {
  if (!record(value)) return;
  const reason = cleanReason(value.reason);
  const { action, site_id, work_item_id, expected_revision } = value;
  if (typeof site_id !== "string" || !siteIdPattern.test(site_id) || typeof work_item_id !== "string" || !workItemIdPattern.test(work_item_id)
    || !reason || !Number.isSafeInteger(expected_revision) || (expected_revision as number) > 2_000_000_000) return;
  if (action === "assign" && exact(value, ["action", "site_id", "work_item_id", "assignee_operator_id", "expected_revision", "reason"])
    && typeof value.assignee_operator_id === "string" && operatorIdPattern.test(value.assignee_operator_id) && (expected_revision as number) >= 0) {
    return { action, site_id, work_item_id, assignee_operator_id: value.assignee_operator_id, expected_revision: expected_revision as number, reason };
  }
  if (action === "release" && exact(value, ["action", "site_id", "work_item_id", "expected_revision", "reason"]) && (expected_revision as number) >= 1) {
    return { action, site_id, work_item_id, expected_revision: expected_revision as number, reason };
  }
}

export function myWorkUpstream(write: MyWorkWrite) {
  const path = `/api/v1/sites/${encodeURIComponent(write.site_id)}/work-assignments/${write.work_item_id}/${write.action}`;
  const payload = write.action === "assign"
    ? { assignee_operator_id: write.assignee_operator_id, expected_revision: write.expected_revision, reason: write.reason }
    : { expected_revision: write.expected_revision, reason: write.reason };
  return { path, payload };
}

// ----- entry and navigation ------------------------------------------------------------------------------------

export const myWorkPath = "/my-work";

// The My Work page, optionally filtered to one valid site. My Work is always the signed-in operator's own, so no
// link or entry can name an operator.
export function myWorkHref(site: string) {
  return siteIdPattern.test(site) ? `${myWorkPath}?${new URLSearchParams({ site_id: site })}` : myWorkPath;
}

// The entry gate admits only the exact page with at most one valid site filter, in its canonical form.
export function myWorkEntry(value: string) {
  const match = /^\/my-work(?:\?([^#]*))?$/.exec(value);
  if (!match) return;
  const query = new URLSearchParams(match[1] ?? "");
  const keys = [...query.keys()];
  const site = query.get("site_id");
  const canonical = keys.length === 0 ? myWorkPath
    : keys.length === 1 && keys[0] === "site_id" && site !== null && siteIdPattern.test(site) ? myWorkHref(site) : undefined;
  return canonical === value ? value : undefined;
}

export function validIdempotencyKey(value: unknown): value is string {
  return typeof value === "string" && idempotencyKeyPattern.test(value);
}

export function newIdempotencyKey() {
  return `my-work-${crypto.randomUUID().replaceAll("-", "")}`;
}

// One key per intended change: a retry of the same change (after a lost or unavailable answer) replays it instead of
// colliding with itself; any different change gets a new key.
export type Intent = { body: string; key: string };
export function intentKey(previous: Intent | undefined, write: MyWorkWrite): Intent {
  const body = JSON.stringify(write);
  return previous && previous.body === body ? previous : { body, key: newIdempotencyKey() };
}

// ----- access and failures -------------------------------------------------------------------------------------

export function myWorkEntitlement(session: OperatorSession | undefined, site: string): Entitlement {
  if (!session) return "denied";
  if (session.account.must_change_password) return "password-change";
  const held = session.administrator ? session.global_permissions : session.sites.find(s => s.site_id === site)?.permissions;
  if (!held || !readPermissions.every(p => held.includes(p))) return "denied";
  if (held.includes(takePermission) && held.includes(assignPermission)) return "assign";
  return held.includes(takePermission) ? "take" : "read";
}

export function myWorkFailure(status: number, code?: string): MyWorkFailure {
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) return code === "csrf_failed" ? "csrf" : "denied";
  if (status === 404) return "not-found";
  if (status === 409) {
    return code === "assignee_ineligible" ? "ineligible" : code === "work_not_assignable" ? "not-assignable"
      : code === "already_assigned" || code === "not_assigned" ? "unchanged" : "conflict";
  }
  return status >= 400 && status < 500 ? "invalid" : "unavailable";
}

export const statusText: Record<WorkStatus, string> = {
  open: "Open", in_progress: "In progress", blocked: "Blocked", done: "Done", cancelled: "Cancelled",
};
export const severityText: Record<Severity, string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Informational",
};

export function identityText(who: Identity | null) {
  if (!who) return "Unassigned";
  return who.display_name ?? `Operator without current site access (${who.operator_id.slice(0, 12)}…)`;
}
