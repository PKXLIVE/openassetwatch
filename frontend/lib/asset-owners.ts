import type { OperatorSession } from "./operator-access.ts";

// Site-scoped asset ownership. An owner is an operator account carrying one responsibility for one asset on one
// site. Ownership grants no access. The actor is always the signed-in operator as derived by the backend from the
// session; no request shape here can carry one. A name is shown only when the backend supplies it: operators who
// no longer hold a grant on the site appear by opaque id alone.

export const ownerRoles = ["accountable", "responsible", "stakeholder", "informed"] as const;
export type OwnerRole = (typeof ownerRoles)[number];
const responsibilities = ["accountable", "accountable_ineligible", "no_accountable", "unowned"] as const;
export type Responsibility = (typeof responsibilities)[number];
const actions = ["assigned", "role_changed", "removed"] as const;
const actorRoles = ["viewer", "responder", "reviewer", "administrator"] as const;
const siteRoles = ["viewer", "responder", "reviewer"] as const;

export const siteIdPattern = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}$/;
// Lengths count code points, as the backend does; the `u` flag makes the quantifier count them too.
export const assetIdPattern = /^[^\x00-\x1f\x7f]{1,160}$/u;
const unprintable = /[\p{Cc}\p{Cf}]/u;
export const operatorIdPattern = /^opr_[0-9a-f]{32}$/;
export const linkIdPattern = /^aol_[0-9a-f]{32}$/;
const keyPattern = /^[A-Za-z0-9_-]{16,128}$/;
export const ownershipReadPermission = "inventory.read";
export const ownershipManagePermission = "ownership.manage";

export const roleText: Record<OwnerRole, string> = {
  accountable: "Accountable — answers for the asset's exposure",
  responsible: "Responsible — carries out remediation work",
  stakeholder: "Stakeholder — consulted on changes",
  informed: "Informed — kept up to date",
};

export function responsibilityText(value: Responsibility) {
  return {
    accountable: "An accountable owner is assigned.",
    accountable_ineligible: "The accountable owner no longer has access to this site. Assign a new accountable owner.",
    no_accountable: "Owners are assigned, but no one is accountable.",
    unowned: "No owners are assigned.",
  }[value];
}

export type Identity = { operator_id: string; display_name: string | null };
export type OwnerLink = {
  link_id: string; site_id: string; asset_id: string; role: OwnerRole; state: "active" | "removed"; eligibility: "eligible" | "ineligible";
  source: "operator"; reason: string; owner: Identity; assigned_by: Identity; assigned_at: string; removed_by: Identity | null; removed_at: string | null;
};
export type OwnerDetail = { site_id: string; asset_id: string; revision: number; responsibility: Responsibility; owners: OwnerLink[] };
export type OwnerEvent = {
  event_id: number; site_id: string; asset_id: string; link_id: string; revision: number; action: (typeof actions)[number]; role: OwnerRole;
  previous_role: OwnerRole | null; reason: string; owner: Identity; actor: Identity; actor_role: (typeof actorRoles)[number]; occurred_at: string;
};
export type Candidate = { operator_id: string; display_name: string; site_role: (typeof siteRoles)[number] };

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
const one = <T extends string>(values: readonly T[], value: unknown): value is T => values.includes(value as T);
const exact = (value: Record<string, unknown>, keys: string[]) => Object.keys(value).length === keys.length && keys.every(k => k in value);
const bounded = (value: unknown, max: number): value is string => typeof value === "string" && value.length >= 1 && [...value].length <= max;
const time = (value: unknown): value is string => typeof value === "string" && Number.isFinite(Date.parse(value));
const count = (value: unknown, min = 0): value is number => Number.isSafeInteger(value) && (value as number) >= min && (value as number) <= 2_000_000_000;

function identity(value: unknown): Identity | undefined {
  if (!record(value) || !exact(value, ["operator_id", "display_name"]) || typeof value.operator_id !== "string"
    || !operatorIdPattern.test(value.operator_id) || !(value.display_name === null || bounded(value.display_name, 120))) return;
  return { operator_id: value.operator_id, display_name: value.display_name as string | null };
}

const linkKeys = ["link_id", "site_id", "asset_id", "role", "state", "eligibility", "source", "reason", "owner", "assigned_by", "assigned_at", "removed_by", "removed_at"];

function ownerLink(value: unknown, site: string, asset?: string): OwnerLink | undefined {
  if (!record(value) || !exact(value, linkKeys) || value.site_id !== site || (asset !== undefined && value.asset_id !== asset)) return;
  const owner = identity(value.owner);
  const assigned_by = identity(value.assigned_by);
  const removed_by = value.removed_by === null ? null : identity(value.removed_by);
  if (typeof value.link_id !== "string" || !linkIdPattern.test(value.link_id) || typeof value.asset_id !== "string" || !assetIdPattern.test(value.asset_id)
    || !one(ownerRoles, value.role) || !one(["active", "removed"] as const, value.state) || !one(["eligible", "ineligible"] as const, value.eligibility)
    || value.source !== "operator" || !bounded(value.reason, 500) || !owner || !assigned_by || removed_by === undefined || !time(value.assigned_at)
    || !(value.removed_at === null || time(value.removed_at)) || (value.state === "removed") !== (value.removed_at !== null)) return;
  // An ineligible owner is never named, whatever the answer says.
  if (value.eligibility === "ineligible" && owner.display_name !== null) return;
  return { link_id: value.link_id, site_id: site, asset_id: value.asset_id, role: value.role, state: value.state, eligibility: value.eligibility,
    source: "operator", reason: value.reason, owner, assigned_by, assigned_at: value.assigned_at, removed_by, removed_at: value.removed_at as string | null };
}

function links(value: unknown, site: string, asset?: string): OwnerLink[] | undefined {
  if (!Array.isArray(value) || value.length > 200) return;
  const result: OwnerLink[] = [];
  for (const item of value) {
    const parsed = ownerLink(item, site, asset);
    if (!parsed) return;
    result.push(parsed);
  }
  return result;
}

// An answer belongs to the requested site and asset, or it is not shown at all.
export function readOwnerDetail(value: unknown, site: string, asset: string): OwnerDetail | undefined {
  if (!record(value) || !exact(value, ["site_id", "asset_id", "revision", "responsibility", "owners"]) || value.site_id !== site
    || value.asset_id !== asset || !count(value.revision) || !one(responsibilities, value.responsibility)) return;
  const owners = links(value.owners, site, asset);
  if (!owners || owners.some(o => o.state !== "active")) return;
  return { site_id: site, asset_id: asset, revision: value.revision as number, responsibility: value.responsibility, owners };
}

type Page<T> = { items: T[]; total: number; limit: number; offset: number };
function page<T>(value: Record<string, unknown>, items: T[] | undefined): Page<T> | undefined {
  if (!items || !count(value.total) || !count(value.limit, 1) || !count(value.offset) || (value.total as number) < items.length) return;
  return { items, total: value.total as number, limit: value.limit as number, offset: value.offset as number };
}

// Each reader returns exactly the wire shape it accepts, rebuilt from its allowlist and bound to the requested site
// (and asset). The bridge sends that projection unchanged and the page reads it with the same reader, so the answer
// keeps one validated shape from backend to page, and reading it again yields the same value.
export type OwnerList = { site_id: string } & Page<OwnerLink>;
export type OwnerListFilters = { asset_id?: string; owner_id?: string; role?: string; include_removed?: boolean };
export function readOwnerList(value: unknown, site: string, filters: OwnerListFilters = {}): OwnerList | undefined {
  if (!record(value) || !exact(value, ["site_id", "items", "total", "limit", "offset"]) || value.site_id !== site) return;
  const items = links(value.items, site);
  if (!items || items.some(item =>
    (filters.asset_id !== undefined && item.asset_id !== filters.asset_id)
    || (filters.owner_id !== undefined && item.owner.operator_id !== filters.owner_id)
    || (filters.role !== undefined && item.role !== filters.role)
    || (!filters.include_removed && item.state !== "active"))) return;
  const result = page(value, items);
  return result && { site_id: site, ...result };
}

const eventKeys = ["event_id", "site_id", "asset_id", "link_id", "revision", "action", "role", "previous_role", "reason", "owner", "actor",
  "actor_role", "occurred_at"];

export type OwnerHistory = { site_id: string; asset_id: string } & Page<OwnerEvent>;
export function readOwnerHistory(value: unknown, site: string, asset: string): OwnerHistory | undefined {
  if (!record(value) || !exact(value, ["site_id", "asset_id", "items", "total", "limit", "offset"]) || value.site_id !== site
    || value.asset_id !== asset || !Array.isArray(value.items)) return;
  const events: OwnerEvent[] = [];
  for (const e of value.items as unknown[]) {
    if (!record(e) || !exact(e, eventKeys) || e.site_id !== site || e.asset_id !== asset || !count(e.event_id, 1) || !count(e.revision, 1)
      || typeof e.link_id !== "string" || !linkIdPattern.test(e.link_id) || !one(actions, e.action) || !one(ownerRoles, e.role)
      || !(e.previous_role === null || one(ownerRoles, e.previous_role)) || !bounded(e.reason, 500) || !one(actorRoles, e.actor_role)
      || !time(e.occurred_at)) return;
    const owner = identity(e.owner);
    const actor = identity(e.actor);
    if (!owner || !actor) return;
    events.push({ event_id: e.event_id as number, site_id: site, asset_id: asset, link_id: e.link_id, revision: e.revision as number,
      action: e.action, role: e.role, previous_role: e.previous_role as OwnerRole | null, reason: e.reason, owner, actor,
      actor_role: e.actor_role, occurred_at: e.occurred_at });
  }
  const result = page(value, events);
  return result && { site_id: site, asset_id: asset, ...result };
}

export type Candidates = { site_id: string; items: Candidate[] };
export function readCandidates(value: unknown, site: string): Candidates | undefined {
  if (!record(value) || !exact(value, ["site_id", "items"]) || value.site_id !== site || !Array.isArray(value.items) || value.items.length > 200) return;
  const result: Candidate[] = [];
  for (const c of value.items as unknown[]) {
    if (!record(c) || !exact(c, ["operator_id", "display_name", "site_role"]) || typeof c.operator_id !== "string"
      || !operatorIdPattern.test(c.operator_id) || !bounded(c.display_name, 120) || !one(siteRoles, c.site_role)) return;
    result.push({ operator_id: c.operator_id, display_name: c.display_name, site_role: c.site_role });
  }
  return { site_id: site, items: result };
}

export type OwnerWrite =
  | { action: "assign"; site_id: string; asset_id: string; owner_id: string; role: OwnerRole; reason: string; expected_revision: number }
  | { action: "role"; site_id: string; link_id: string; role: OwnerRole; reason: string; expected_revision: number }
  | { action: "remove"; site_id: string; link_id: string; reason: string; expected_revision: number };

const writeKeys: Record<OwnerWrite["action"], string[]> = {
  assign: ["asset_id", "owner_id", "role", "reason", "expected_revision"],
  role: ["role", "reason", "expected_revision"],
  remove: ["reason", "expected_revision"],
};

// Allowlisted write request. Unknown keys (actor, assigned_by, tokens, source) refuse the whole request.
export function readOwnerWrite(value: unknown): OwnerWrite | undefined {
  if (!record(value) || !one(["assign", "role", "remove"] as const, value.action)) return;
  const action = value.action;
  const allowed = ["action", "site_id", ...(action === "assign" ? [] : ["link_id"]), ...writeKeys[action]];
  if (!Object.keys(value).every(key => allowed.includes(key)) || typeof value.site_id !== "string" || !siteIdPattern.test(value.site_id)) return;
  const reason = typeof value.reason === "string" ? value.reason.split(/\s+/).filter(Boolean).join(" ") : undefined;
  const revision = value.expected_revision;
  if (!reason || [...reason].length > 500 || unprintable.test(reason) || !count(revision)) return;
  const site_id = value.site_id;
  const expected_revision = revision as number;
  if (action === "assign") {
    if (typeof value.asset_id !== "string" || !assetIdPattern.test(value.asset_id) || typeof value.owner_id !== "string"
      || !operatorIdPattern.test(value.owner_id) || !one(ownerRoles, value.role)) return;
    return { action, site_id, asset_id: value.asset_id, owner_id: value.owner_id, role: value.role, reason, expected_revision };
  }
  if (typeof value.link_id !== "string" || !linkIdPattern.test(value.link_id)) return;
  if (action === "remove") return { action, site_id, link_id: value.link_id, reason, expected_revision };
  if (!one(ownerRoles, value.role)) return;
  return { action, site_id, link_id: value.link_id, role: value.role, reason, expected_revision };
}

// The backend operation and payload for a write; site and link go only in the path, never an actor.
export function ownerUpstream(write: OwnerWrite) {
  if (!siteIdPattern.test(write.site_id)) throw new TypeError("Invalid site identifier");
  const site = `/api/v1/sites/${encodeURIComponent(write.site_id)}/asset-owners`;
  const payload = Object.fromEntries(writeKeys[write.action].map(key => [key, (write as Record<string, unknown>)[key]]));
  return { path: write.action === "assign" ? `${site}/assign` : `${site}/${write.link_id}/${write.action}`, payload };
}

export function validIdempotencyKey(value: unknown): value is string {
  return typeof value === "string" && keyPattern.test(value);
}

// One key per intended change: a retry of the same change reuses it, so the backend answers with the original receipt.
export function newIdempotencyKey() {
  return "aok-" + crypto.randomUUID();
}

export type OwnerEntitlement = "manage" | "read" | "denied" | "password-change";

// Mirrors the backend grant so the view can explain itself before asking; the backend still decides.
export function ownerEntitlement(session: OperatorSession, site: string): OwnerEntitlement {
  if (session.account.must_change_password) return "password-change";
  if (session.administrator) {
    if (session.global_permissions.includes(ownershipManagePermission)) return "manage";
    return session.global_permissions.includes(ownershipReadPermission) ? "read" : "denied";
  }
  const grant = session.sites.find(entry => entry.site_id === site);
  if (grant?.permissions.includes(ownershipManagePermission)) return "manage";
  return grant?.permissions.includes(ownershipReadPermission) ? "read" : "denied";
}

export type OwnerFailure = "anonymous" | "expired" | "csrf" | "denied" | "not-found" | "conflict" | "ineligible" | "duplicate" | "invalid" | "unavailable";
export function ownerFailure(status: number, body: unknown): OwnerFailure {
  const code = record(body) && typeof body.code === "string" ? body.code : undefined;
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) return code === "csrf_failed" ? "csrf" : "denied";
  if (status === 404) return "not-found";
  if (status === 409) {
    if (code === "owner_ineligible") return "ineligible";
    if (code === "owner_already_assigned" || code === "accountable_taken" || code === "owner_limit" || code === "no_change") return "duplicate";
    return "conflict";
  }
  if (status === 400 || status === 413 || status === 415 || status === 422) return "invalid";
  return "unavailable";
}
