import type { OperatorSession } from "./operator-access.ts";

// Remediation notifications (EXPERIMENTAL). The backend is the authority for every read and write: it authorizes the
// site, the session, CSRF and the revision. This module only checks that what it shows belongs to the selected site
// and has the expected shape, and builds actor-free write bodies from an allowlist. Rendered previews are data:
// the UI shows their HTML as text and never inserts it as markup.

export const notificationEventTypes = ["work_item_created", "work_status_changed", "work_owner_changed", "verification_recorded"] as const;
export type NotificationEventType = (typeof notificationEventTypes)[number];
export const deliveryStatuses = ["pending", "delivering", "delivered", "dead", "cancelled"] as const;
export type DeliveryStatus = (typeof deliveryStatuses)[number];
const dispositions = ["queued", "suppressed_disabled", "suppressed_unsubscribed", "suppressed_no_recipients"] as const;
const attemptOutcomes = ["delivered", "failed", "lease_expired"] as const;
const errorCodes = ["timeout", "rejected", "transport_unavailable", "transport_error", "lease_expired"] as const;
const outcomeReasons = ["retries_exhausted", "recipient_removed", "recipient_unauthorized"] as const;
const auditActions = ["settings_changed", "recipient_added", "recipient_removed", "delivery_retried", "dispatch_run"] as const;

// Dot-only "." and ".." are refused: URL normalization would remove them from an upstream site path.
export const siteIdPattern = /^(?!\.\.?$)[A-Za-z0-9._-]{1,128}$/;
const operatorId = /^opr_[0-9a-f]{32}$/;
const recipientId = /^rnr_[0-9a-f]{32}$/;
const eventId = /^rne_[0-9a-f]{32}$/;
const deliveryId = /^rnd_[0-9a-f]{32}$/;
const sourceId = /^(fwi|fnd)_[0-9a-f]{32}$/;

export const eventTypeLabels: Record<NotificationEventType, string> = {
  work_item_created: "Remediation work opened",
  work_status_changed: "Remediation work status changed",
  work_owner_changed: "Remediation work owner changed",
  verification_recorded: "Verification recorded",
};

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
const one = <T extends string>(values: readonly T[], value: unknown): value is T => values.includes(value as T);
const bounded = (value: unknown, max: number): value is string => typeof value === "string" && value.length <= max;
const time = (value: unknown): value is string => typeof value === "string" && Number.isFinite(Date.parse(value));
const optionalTime = (value: unknown): value is string | null => value === null || value === undefined || time(value);
const count = (value: unknown, max = 2_000_000_000): value is number => Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) <= max;
const matches = (pattern: RegExp, value: unknown): value is string => typeof value === "string" && pattern.test(value);

// ----- entitlement -------------------------------------------------------------------------------------------------

export type NotificationAccess = "manage" | "read" | "denied" | "password-change";

// Managing settings, recipients, retries and dispatch is an administrator permission; reading needs work.read.
export function notificationEntitlement(session: OperatorSession, site: string): NotificationAccess {
  if (session.account.must_change_password) return "password-change";
  if (session.administrator && session.global_permissions.includes("policies.manage")) return "manage";
  const grant = session.sites.find(item => item.site_id === site);
  return grant?.permissions.includes("work.read") ? "read" : "denied";
}

// ----- replies -----------------------------------------------------------------------------------------------------

export type NotificationSettings = {
  site_id: string; enabled: boolean; event_types: NotificationEventType[]; revision: number;
  transport: "fake" | "disabled"; external_channels: "off"; status: "experimental";
};

export function readSettings(value: unknown, site: string): NotificationSettings | undefined {
  if (!record(value) || value.site_id !== site || typeof value.enabled !== "boolean" || !Array.isArray(value.event_types)
    || !value.event_types.every(item => one(notificationEventTypes, item)) || !count(value.revision)
    || !one(["fake", "disabled"] as const, value.transport) || value.external_channels !== "off" || value.status !== "experimental") return;
  return { site_id: site, enabled: value.enabled, event_types: [...value.event_types] as NotificationEventType[], revision: value.revision as number,
    transport: value.transport, external_channels: "off", status: "experimental" };
}

export type Recipient = { recipient_id: string; operator_id: string; display_name: string; status: "active" | "removed"; eligible: boolean; added_at: string };

export function readRecipients(value: unknown, site: string): { revision: number; items: Recipient[] } | undefined {
  if (!record(value) || value.site_id !== site || !count(value.revision) || !Array.isArray(value.items) || value.items.length > 500) return;
  const items: Recipient[] = [];
  for (const r of value.items as unknown[]) {
    if (!record(r) || !matches(recipientId, r.recipient_id) || !matches(operatorId, r.operator_id) || !bounded(r.display_name, 120)
      || !one(["active", "removed"] as const, r.status) || typeof r.eligible !== "boolean" || !time(r.added_at)
      || (r.site_id !== undefined && r.site_id !== site) || r.channel !== "in_app") return;
    items.push({ recipient_id: r.recipient_id, operator_id: r.operator_id, display_name: r.display_name, status: r.status,
      eligible: r.eligible, added_at: r.added_at });
  }
  return { revision: value.revision as number, items };
}

type Page<T> = { items: T[]; total: number; offset: number; truncated: boolean };

function page<T>(value: unknown, site: string, read: (item: unknown) => T | undefined): Page<T> | undefined {
  if (!record(value) || value.site_id !== site || !Array.isArray(value.items) || value.items.length > 200 || !count(value.total)
    || !count(value.offset, 10_000) || typeof value.truncated !== "boolean") return;
  const items: T[] = [];
  for (const raw of value.items as unknown[]) {
    if (record(raw) && raw.site_id !== undefined && raw.site_id !== site) return;
    const item = read(raw);
    if (item === undefined) return;
    items.push(item);
  }
  return { items, total: value.total as number, offset: value.offset as number, truncated: value.truncated };
}

export type Redaction = { field: string; kinds: string[] };
function redactions(value: unknown): Redaction[] | undefined {
  if (!Array.isArray(value) || value.length > 8) return;
  const out: Redaction[] = [];
  for (const item of value as unknown[]) {
    if (!record(item) || !bounded(item.field, 40) || !Array.isArray(item.kinds) || !item.kinds.every(kind => bounded(kind, 20))) return;
    out.push({ field: item.field, kinds: [...item.kinds] as string[] });
  }
  return out;
}

export type NotificationEvent = {
  event_id: string; event_type: NotificationEventType; source_id: string; source_revision: number;
  disposition: (typeof dispositions)[number]; occurred_at: string; recorded_at: string; replay_count: number;
  redactions: Redaction[]; deliveries: Record<DeliveryStatus, number>;
};

export function readEvents(value: unknown, site: string) {
  return page<NotificationEvent>(value, site, e => {
    if (!record(e) || !matches(eventId, e.event_id) || !one(notificationEventTypes, e.event_type) || !matches(sourceId, e.source_id)
      || !count(e.source_revision) || !one(dispositions, e.disposition) || !time(e.occurred_at) || !time(e.recorded_at)
      || !count(e.replay_count) || !record(e.deliveries)) return;
    const found = redactions(e.redactions);
    const tally = e.deliveries;
    if (!found || !deliveryStatuses.every(status => count(tally[status]))) return;
    return { event_id: e.event_id, event_type: e.event_type, source_id: e.source_id, source_revision: e.source_revision as number,
      disposition: e.disposition, occurred_at: e.occurred_at, recorded_at: e.recorded_at, replay_count: e.replay_count as number,
      redactions: found, deliveries: Object.fromEntries(deliveryStatuses.map(status => [status, tally[status] as number])) as Record<DeliveryStatus, number> };
  });
}

export type Attempt = { attempt_number: number; outcome: (typeof attemptOutcomes)[number]; error_code: string | null; started_at: string; finished_at: string };
export type Delivery = {
  // Who receives a delivery is shown only to administrators; other readers get null.
  delivery_id: string; event_id: string; recipient_id: string | null; operator_id: string | null; status: DeliveryStatus; attempts: number;
  max_attempts: number; manual_retries: number; next_attempt_at: string | null; last_error_code: string | null;
  outcome_reason: string | null; delivered_at: string | null; updated_at: string; history: Attempt[];
};

export function readDelivery(d: unknown, site: string): Delivery | undefined {
  if (!record(d) || (d.site_id !== undefined && d.site_id !== site) || !matches(deliveryId, d.delivery_id) || !matches(eventId, d.event_id)
    || !(d.recipient_id === null || matches(recipientId, d.recipient_id)) || !(d.operator_id === null || matches(operatorId, d.operator_id))
    || (d.recipient_id === null) !== (d.operator_id === null) || d.channel !== "in_app" || !one(deliveryStatuses, d.status)
    || !count(d.attempts, 20) || !count(d.max_attempts, 20) || !count(d.manual_retries, 3) || !optionalTime(d.next_attempt_at)
    || !(d.last_error_code === null || one(errorCodes, d.last_error_code)) || !(d.outcome_reason === null || one(outcomeReasons, d.outcome_reason))
    || !optionalTime(d.delivered_at) || !time(d.updated_at) || !Array.isArray(d.history) || d.history.length > 20) return;
  const history: Attempt[] = [];
  for (const a of d.history as unknown[]) {
    if (!record(a) || !count(a.attempt_number, 20) || !one(attemptOutcomes, a.outcome) || !(a.error_code === null || one(errorCodes, a.error_code))
      || !time(a.started_at) || !time(a.finished_at)) return;
    history.push({ attempt_number: a.attempt_number as number, outcome: a.outcome, error_code: a.error_code as string | null,
      started_at: a.started_at, finished_at: a.finished_at });
  }
  return { delivery_id: d.delivery_id, event_id: d.event_id, recipient_id: d.recipient_id as string | null, operator_id: d.operator_id as string | null, status: d.status,
    attempts: d.attempts as number, max_attempts: d.max_attempts as number, manual_retries: d.manual_retries as number,
    next_attempt_at: (d.next_attempt_at ?? null) as string | null, last_error_code: d.last_error_code as string | null,
    outcome_reason: d.outcome_reason as string | null, delivered_at: (d.delivered_at ?? null) as string | null, updated_at: d.updated_at, history };
}

export function readDeliveries(value: unknown, site: string) {
  return page<Delivery>(value, site, d => readDelivery(d, site));
}

export type AuditEntry = { audit_id: number; action: (typeof auditActions)[number]; principal: string; settings_revision: number; target_id: string | null; occurred_at: string };

export function readAudit(value: unknown, site: string) {
  return page<AuditEntry>(value, site, a => {
    if (!record(a) || !count(a.audit_id, Number.MAX_SAFE_INTEGER) || !one(auditActions, a.action) || !matches(operatorId, a.principal)
      || !count(a.settings_revision) || !(a.target_id === null || bounded(a.target_id, 36)) || !time(a.occurred_at)) return;
    return { audit_id: a.audit_id as number, action: a.action, principal: a.principal, settings_revision: a.settings_revision as number,
      target_id: a.target_id as string | null, occurred_at: a.occurred_at };
  });
}

export type Preview = { event_type: NotificationEventType; source: "recorded" | "sample"; subject: string; text: string; html: string;
  template_version: string; redactions: Redaction[]; eligible_recipients: number | null };

export function readPreview(value: unknown, site: string): Preview | undefined {
  if (!record(value) || value.site_id !== site || !one(notificationEventTypes, value.event_type) || !one(["recorded", "sample"] as const, value.source)
    || !bounded(value.subject, 120) || !bounded(value.text, 2000) || !bounded(value.html, 12_000) || !bounded(value.template_version, 64)
    || !(value.eligible_recipients === null || count(value.eligible_recipients))) return;
  const found = redactions(value.redactions);
  if (!found) return;
  return { event_type: value.event_type, source: value.source, subject: value.subject, text: value.text, html: value.html,
    template_version: value.template_version, redactions: found, eligible_recipients: value.eligible_recipients as number | null };
}

export type DispatchSummary = { state: "completed" | "disabled"; claimed: number; delivered: number; failed: number; dead: number; cancelled: number; recovered: number };

export function readDispatch(value: unknown, site: string): DispatchSummary | undefined {
  if (!record(value) || value.site_id !== site || !one(["completed", "disabled"] as const, value.state)) return;
  const keys = ["claimed", "delivered", "failed", "dead", "cancelled", "recovered"] as const;
  if (!keys.every(key => count(value[key], 1000))) return;
  return { state: value.state, ...Object.fromEntries(keys.map(key => [key, value[key] as number])) } as DispatchSummary;
}

// ----- reads through the bridge ------------------------------------------------------------------------------------

export const notificationViews = ["settings", "events", "deliveries", "recipients", "audit"] as const;
export type NotificationView = (typeof notificationViews)[number];
export type NotificationRead = { site_id: string; view: NotificationView; status?: DeliveryStatus; offset: number };

export function readNotificationRead(params: URLSearchParams): NotificationRead | undefined {
  const allowed = new Set(["site_id", "view", "status", "offset"]);
  const keys = [...params.keys()];
  if (keys.some(key => !allowed.has(key)) || new Set(keys).size !== keys.length) return;
  const site = params.get("site_id") ?? "";
  const view = params.get("view");
  if (!siteIdPattern.test(site) || !one(notificationViews, view)) return;
  const status = params.get("status");
  if (status !== null && (view !== "deliveries" || !one(deliveryStatuses, status))) return;
  const rawOffset = params.get("offset");
  if (rawOffset !== null && (view === "settings" || view === "recipients" || !/^(0|[1-9][0-9]{0,4})$/.test(rawOffset))) return;
  const offset = rawOffset === null ? 0 : Number(rawOffset);
  if (offset > 10_000) return;
  return { site_id: site, view, ...(status ? { status } : {}), offset };
}

export function notificationReadPath(read: NotificationRead) {
  const query = new URLSearchParams();
  if (read.view === "events" || read.view === "deliveries" || read.view === "audit") {
    query.set("limit", "50");
    query.set("offset", String(read.offset));
  }
  if (read.status) query.set("status", read.status);
  const suffix = query.size ? `?${query}` : "";
  return `/api/v1/sites/${encodeURIComponent(read.site_id)}/remediation-notifications/${read.view}${suffix}`;
}

export function readNotificationReply(read: NotificationRead, value: unknown) {
  switch (read.view) {
    case "settings": return readSettings(value, read.site_id);
    case "recipients": return readRecipients(value, read.site_id);
    case "events": return readEvents(value, read.site_id);
    case "deliveries": return readDeliveries(value, read.site_id);
    case "audit": return readAudit(value, read.site_id);
  }
}

// ----- writes through the bridge -----------------------------------------------------------------------------------

export type NotificationWrite =
  | { action: "settings"; site_id: string; enabled: boolean; event_types: NotificationEventType[]; expected_revision: number }
  | { action: "add-recipient"; site_id: string; operator_id: string; expected_revision: number }
  | { action: "remove-recipient"; site_id: string; recipient_id: string; expected_revision: number }
  | { action: "preview"; site_id: string; event_id?: string; event_type?: NotificationEventType }
  | { action: "retry"; site_id: string; delivery_id: string; expected_attempts: number }
  | { action: "dispatch"; site_id: string; limit: number };

const writeFields: Record<NotificationWrite["action"], readonly string[]> = {
  settings: ["action", "site_id", "enabled", "event_types", "expected_revision"],
  "add-recipient": ["action", "site_id", "operator_id", "expected_revision"],
  "remove-recipient": ["action", "site_id", "recipient_id", "expected_revision"],
  preview: ["action", "site_id", "event_id", "event_type"],
  retry: ["action", "site_id", "delivery_id", "expected_attempts"],
  dispatch: ["action", "site_id", "limit"],
};

// Only these shapes are forwarded; any other field, including an actor, a channel or an address, refuses the request.
export function readNotificationWrite(value: unknown): NotificationWrite | undefined {
  if (!record(value) || typeof value.action !== "string" || !Object.hasOwn(writeFields, value.action)) return;
  const action = value.action as NotificationWrite["action"];
  if (Object.keys(value).some(key => !writeFields[action].includes(key)) || !matches(siteIdPattern, value.site_id)) return;
  const site_id = value.site_id;
  switch (action) {
    case "settings": {
      const types = value.event_types;
      if (typeof value.enabled !== "boolean" || !Array.isArray(types) || types.length > notificationEventTypes.length
        || !types.every(item => one(notificationEventTypes, item)) || new Set(types).size !== types.length || !count(value.expected_revision)) return;
      return { action, site_id, enabled: value.enabled, event_types: [...types] as NotificationEventType[], expected_revision: value.expected_revision as number };
    }
    case "add-recipient":
      if (!matches(operatorId, value.operator_id) || !count(value.expected_revision)) return;
      return { action, site_id, operator_id: value.operator_id, expected_revision: value.expected_revision as number };
    case "remove-recipient":
      if (!matches(recipientId, value.recipient_id) || !count(value.expected_revision) || value.expected_revision === 0) return;
      return { action, site_id, recipient_id: value.recipient_id, expected_revision: value.expected_revision as number };
    case "preview":
      if ((value.event_id === undefined) === (value.event_type === undefined)) return;
      if (value.event_id !== undefined) return matches(eventId, value.event_id) ? { action, site_id, event_id: value.event_id } : undefined;
      return one(notificationEventTypes, value.event_type) ? { action, site_id, event_type: value.event_type } : undefined;
    case "retry":
      if (!matches(deliveryId, value.delivery_id) || !count(value.expected_attempts, 100)) return;
      return { action, site_id, delivery_id: value.delivery_id, expected_attempts: value.expected_attempts as number };
    case "dispatch":
      if (!Number.isSafeInteger(value.limit) || (value.limit as number) < 1 || (value.limit as number) > 50) return;
      return { action, site_id, limit: value.limit as number };
  }
}

export function notificationUpstream(write: NotificationWrite): { path: string; payload: Record<string, unknown> } {
  const base = `/api/v1/sites/${encodeURIComponent(write.site_id)}/remediation-notifications`;
  switch (write.action) {
    case "settings": return { path: `${base}/settings`, payload: { enabled: write.enabled, event_types: write.event_types, expected_revision: write.expected_revision } };
    case "add-recipient": return { path: `${base}/recipients`, payload: { operator_id: write.operator_id, expected_revision: write.expected_revision } };
    case "remove-recipient": return { path: `${base}/recipients/${write.recipient_id}/remove`, payload: { expected_revision: write.expected_revision } };
    case "preview": return { path: `${base}/preview`, payload: write.event_id ? { event_id: write.event_id } : { event_type: write.event_type } };
    case "retry": return { path: `${base}/deliveries/${write.delivery_id}/retry`, payload: { expected_attempts: write.expected_attempts } };
    case "dispatch": return { path: `${base}/dispatch`, payload: { limit: write.limit } };
  }
}

export function readNotificationWriteReply(write: NotificationWrite, value: unknown) {
  switch (write.action) {
    case "settings": return readSettings(value, write.site_id);
    case "add-recipient":
    case "remove-recipient": {
      const reply = readRecipients({ site_id: write.site_id, revision: record(value) ? value.revision : undefined, items: [value] }, write.site_id);
      return reply && { revision: reply.revision, recipient: reply.items[0] };
    }
    case "preview": return readPreview(value, write.site_id);
    case "retry": return readDelivery(value, write.site_id);
    case "dispatch": return readDispatch(value, write.site_id);
  }
}

// ----- failures ----------------------------------------------------------------------------------------------------

export type NotificationFailure = "anonymous" | "expired" | "csrf" | "denied" | "reauthenticate" | "not-found" | "stale" | "conflict"
  | "disabled" | "invalid" | "unavailable";

export function notificationFailure(status: number, body: unknown): NotificationFailure {
  const code = record(body) && typeof body.code === "string" ? body.code : undefined;
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) return code === "csrf_failed" ? "csrf" : code === "recent_authentication_required" ? "reauthenticate" : "denied";
  if (status === 404) return "not-found";
  if (status === 409) return code === "stale_revision" ? "stale" : code === "transport_disabled" ? "disabled" : "conflict";
  if (status >= 400 && status < 500) return "invalid";
  return "unavailable";
}
