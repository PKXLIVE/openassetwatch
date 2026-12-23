import { readOperatorSession, type OperatorSession } from "./operator-access.ts";
import { operatorSignInHref } from "./workspaces.ts";

// EXPERIMENTAL. Browser-side contract for site-bound license policy findings. The backend is the only authority for
// identities, verdicts, findings and permissions; this module validates what it returns and rebuilds every request
// from an allowlist so nothing the page holds (actor, status, evidence) can be forwarded.
// Each reader returns only allowlisted fields in the backend's own shape, site binding included, so the page can
// validate the bridge's projected reply with the same reader: reading a projection returns it unchanged.

// Dot-only segments are normalized out of a URL path even after encodeURIComponent.
export const siteIdPattern = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}$/;
export const findingKeyPattern = /^[a-f0-9]{64}$/;
const hex64 = /^[a-f0-9]{64}$/;
const identity = /^[\x21-\x7e][\x20-\x7e]{0,199}$/;
export const maxRules = 512;

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown, max = 4096): v is string => typeof v === "string" && v.length <= max;
const count = (v: unknown, min = 0): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= min;
const strings = (v: unknown, max: number, min = 0): v is string[] =>
  Array.isArray(v) && v.length >= min && v.length <= max && v.every(s => text(s, 200));
const timestamp = (v: unknown) => text(v, 64) && !Number.isNaN(Date.parse(v as string));
const optional = (v: unknown, check: (v: unknown) => boolean) => v === null || check(v);

export type PolicyRevision = { site_id: string; revision: number; state: "approved" | "proposed";
  rules: { deny: string[]; allow: string[] }; digest: string; proposed_at: string; decided_at: string | null };
export type LicensePolicy = { site_id: string; latest_revision: number; approved: PolicyRevision | null;
  proposed: PolicyRevision | null };

function readRevision(value: unknown, site: string, state: "approved" | "proposed"): PolicyRevision | null | undefined {
  if (value === null) return null;
  if (!isObject(value) || value.site_id !== site || value.state !== state || !count(value.revision, 1)
    || !text(value.digest) || !hex64.test(value.digest) || !isObject(value.rules)) return undefined;
  const { deny, allow } = value.rules;
  if (!strings(deny, maxRules, 1) || !strings(allow, maxRules) || !timestamp(value.proposed_at)
    || !optional(value.decided_at, timestamp) || (state === "approved") !== (value.decided_at !== null)) return undefined;
  return { site_id: site, revision: value.revision, state, rules: { deny, allow }, digest: value.digest,
    proposed_at: value.proposed_at as string, decided_at: value.decided_at as string | null };
}

export function readLicensePolicy(value: unknown, site: string): LicensePolicy | undefined {
  if (!isObject(value) || value.site_id !== site || !count(value.latest_revision)) return undefined;
  const approved = readRevision(value.approved, site, "approved");
  const proposed = readRevision(value.proposed, site, "proposed");
  if (approved === undefined || proposed === undefined) return undefined;
  // The latest revision of any state (rejected and superseded included) is at least every revision shown.
  if (Math.max(approved?.revision ?? 0, proposed?.revision ?? 0) > value.latest_revision) return undefined;
  return { site_id: site, latest_revision: value.latest_revision, approved, proposed };
}

// A new proposal must name the highest revision of any state, which the backend checks under its lock.
export function nextExpectedRevision(policy: LicensePolicy) {
  return policy.latest_revision;
}

const bases = ["concluded", "declared", "unspecified"];
export type LicenseEvidence = { artifact: string; digest: string; generation: number; purl: string; version: string;
  basis: string; expression: string | null };
export type LicenseFinding = { site_id: string; finding_key: string; asset_id: string; component: string; denied_licenses: string[];
  status: "open" | "closed"; evidence_state: "current" | "not_current"; revision: number; versions: string[];
  evidence: LicenseEvidence[]; first_policy_revision: number; last_policy_revision: number; first_seen_at: string;
  updated_at: string; closed_at: string | null; close_reason: string | null };

function readEvidence(value: unknown): LicenseEvidence | undefined {
  if (!isObject(value) || !text(value.artifact) || !hex64.test(value.artifact) || !text(value.digest)
    || !hex64.test(value.digest) || !count(value.generation, 1) || !text(value.purl, 600) || !value.purl.startsWith("pkg:")
    || !text(value.version, 600) || !bases.includes(value.basis as string) || !optional(value.expression, v => text(v, 8192))) {
    return undefined;
  }
  return { artifact: value.artifact, digest: value.digest, generation: value.generation, purl: value.purl,
    version: value.version, basis: value.basis as string, expression: value.expression as string | null };
}

function readFinding(value: unknown, site: string): LicenseFinding | undefined {
  if (!isObject(value) || value.site_id !== site || !text(value.finding_key) || !findingKeyPattern.test(value.finding_key)
    || !text(value.asset_id, 160) || !text(value.component, 600) || !strings(value.denied_licenses, maxRules, 1)
    || (value.status !== "open" && value.status !== "closed")
    || (value.evidence_state !== "current" && value.evidence_state !== "not_current")
    || !count(value.revision, 1) || !strings(value.versions, 4096) || !Array.isArray(value.evidence)
    || value.evidence.length > 4096 || !count(value.first_policy_revision, 1) || !count(value.last_policy_revision, 1)
    || !timestamp(value.first_seen_at) || !timestamp(value.updated_at)) return undefined;
  // Closure is a reviewed decision recorded only when current evidence no longer shows the denied set.
  const closed = value.status === "closed";
  if (closed !== (value.closed_at !== null) || closed !== (value.close_reason !== null)
    || (closed && value.evidence_state !== "not_current") || !optional(value.closed_at, timestamp)
    || !optional(value.close_reason, v => text(v, 500))) return undefined;
  const evidence = value.evidence.map(readEvidence);
  if (evidence.some(e => !e)) return undefined;
  return { site_id: site, finding_key: value.finding_key, asset_id: value.asset_id, component: value.component,
    denied_licenses: value.denied_licenses, status: value.status, evidence_state: value.evidence_state,
    revision: value.revision, versions: value.versions, evidence: evidence as LicenseEvidence[],
    first_policy_revision: value.first_policy_revision, last_policy_revision: value.last_policy_revision,
    first_seen_at: value.first_seen_at as string, updated_at: value.updated_at as string,
    closed_at: value.closed_at as string | null, close_reason: value.close_reason as string | null };
}

export function readLicenseFindings(value: unknown, site: string) {
  if (!isObject(value) || value.site_id !== site || typeof value.more !== "boolean" || !Array.isArray(value.findings)
    || value.findings.length > 500) return undefined;
  const findings = value.findings.map(f => readFinding(f, site));
  return findings.some(f => !f) ? undefined : { site_id: site, findings: findings as LicenseFinding[], more: value.more };
}

export function readLicenseFinding(value: unknown, site: string) {
  return readFinding(value, site);
}

export type LicenseEvaluation = { site_id: string; evidence_fingerprint: string; policy_revision: number; declarations: number; opened: number; reopened: number;
  updated: number; not_current: number; unchanged: number; verdicts: Record<Verdict, number> };
export const verdicts = ["denied", "review", "allowed", "not-covered", "unresolved"] as const;
export type Verdict = (typeof verdicts)[number];

export function readLicenseEvaluation(value: unknown, site: string): LicenseEvaluation | undefined {
  if (!isObject(value) || value.site_id !== site || !text(value.evidence_fingerprint)
    || !hex64.test(value.evidence_fingerprint) || !isObject(value.verdicts)) return undefined;
  const fields = ["policy_revision", "declarations", "opened", "reopened", "updated", "not_current", "unchanged"] as const;
  if (!fields.every(f => count(value[f], f === "policy_revision" ? 1 : 0))) return undefined;
  const counted = value.verdicts;
  if (Object.keys(counted).length !== verdicts.length || !verdicts.every(v => count(counted[v]))) return undefined;
  return { site_id: site, evidence_fingerprint: value.evidence_fingerprint, ...Object.fromEntries(fields.map(f => [f, value[f]])),
    verdicts: Object.fromEntries(verdicts.map(v => [v, counted[v]])) } as LicenseEvaluation;
}

export function readLicenseRevision(value: unknown, site: string) {
  if (!isObject(value)) return undefined;
  const state = value.state;
  if (state !== "approved" && state !== "proposed" && state !== "rejected") return undefined;
  const view = readRevision({ ...value, state: state === "rejected" ? "approved" : state }, site,
    state === "proposed" ? "proposed" : "approved");
  return view ? { ...view, state } : undefined;
}

// Mirrors the backend: printable characters only (no control, format, separator other than the space, or lone
// surrogate), 1 to 500 code points after trimming.
const printable = /^(?:[^\p{C}\p{Z}]| )*$/u;
const reason = (v: unknown) => {
  if (typeof v !== "string") return undefined;
  const trimmed = v.trim();
  const length = [...trimmed].length;
  // Checked before trimming: JavaScript trims characters (such as U+FEFF) that the backend treats as unprintable.
  return length > 0 && length <= 500 && printable.test(v) ? trimmed : undefined;
};

export type LicenseWrite =
  | { op: "policy" | "findings" | "evaluate"; site_id: string }
  | { op: "propose"; site_id: string; expected_revision: number; deny: string[]; allow: string[] }
  | { op: "approve" | "reject"; site_id: string; revision: number; digest: string; reason?: string }
  | { op: "close"; site_id: string; finding_key: string; expected_revision: number; reason: string };

const shape: Record<LicenseWrite["op"], string[]> = {
  policy: ["op", "site_id"], findings: ["op", "site_id"], evaluate: ["op", "site_id"],
  propose: ["op", "site_id", "expected_revision", "deny", "allow"],
  approve: ["op", "site_id", "revision", "digest", "reason"], reject: ["op", "site_id", "revision", "digest", "reason"],
  close: ["op", "site_id", "finding_key", "expected_revision", "reason"],
};

const ruleList = (v: unknown, min: number) => strings(v, maxRules, min) && v.every(s => identity.test(s) && s === s.trim());

export function readLicenseWrite(value: unknown): LicenseWrite | undefined {
  if (!isObject(value) || typeof value.op !== "string" || !Object.hasOwn(shape, value.op)) return undefined;
  const op = value.op as LicenseWrite["op"];
  if (Object.keys(value).some(k => !shape[op].includes(k)) || !text(value.site_id) || !siteIdPattern.test(value.site_id)) {
    return undefined;
  }
  const site_id = value.site_id;
  if (op === "policy" || op === "findings" || op === "evaluate") return { op, site_id };
  if (op === "propose") {
    if (!count(value.expected_revision) || !ruleList(value.deny, 1) || !ruleList(value.allow, 0)
      || (value.deny as string[]).length + (value.allow as string[]).length > maxRules) return undefined;
    return { op, site_id, expected_revision: value.expected_revision, deny: value.deny as string[], allow: value.allow as string[] };
  }
  if (op === "approve" || op === "reject") {
    if (!count(value.revision, 1) || !text(value.digest) || !hex64.test(value.digest)) return undefined;
    if (value.reason === undefined) return op === "reject" ? undefined : { op, site_id, revision: value.revision, digest: value.digest };
    const why = reason(value.reason);
    return why ? { op, site_id, revision: value.revision, digest: value.digest, reason: why } : undefined;
  }
  const why = reason(value.reason);
  if (!text(value.finding_key) || !findingKeyPattern.test(value.finding_key) || !count(value.expected_revision, 1) || !why) {
    return undefined;
  }
  return { op, site_id, finding_key: value.finding_key, expected_revision: value.expected_revision, reason: why };
}

export function licenseUpstream(write: LicenseWrite): { path: string; payload: Json | undefined } {
  if (!siteIdPattern.test(write.site_id)) throw new TypeError("Invalid license policy site ID");
  const base = `/api/v1/sites/${encodeURIComponent(write.site_id)}/license-policy`;
  switch (write.op) {
    case "policy": return { path: base, payload: undefined };
    case "findings": return { path: `${base}/findings`, payload: undefined };
    case "evaluate": return { path: `${base}/evaluate`, payload: undefined };
    case "propose": return { path: `${base}/proposals`,
      payload: { expected_revision: write.expected_revision, rules: { deny: write.deny, allow: write.allow } } };
    case "approve":
    case "reject": return { path: `${base}/revisions/${write.revision}/${write.op}`,
      payload: write.reason === undefined ? { digest: write.digest } : { digest: write.digest, reason: write.reason } };
    case "close": return { path: `${base}/findings/${write.finding_key}/close`,
      payload: { expected_revision: write.expected_revision, reason: write.reason } };
  }
}

export function parseRuleLines(value: string): string[] | undefined {
  const lines = value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  return lines.length <= maxRules && lines.every(line => identity.test(line)) ? lines : undefined;
}

type SessionView = Pick<OperatorSession, "administrator" | "global_permissions" | "sites">;
// Controls only; the backend checks every permission again before reading or writing.
export function licensePermissions(session: SessionView, site: string) {
  if (session.administrator) {
    const manage = session.global_permissions.includes("policies.manage");
    return { read: true, close: true, manage };
  }
  const grant = session.sites.find(s => s.site_id === site);
  const has = (p: string) => !!grant && grant.permissions.includes(p);
  return { read: has("findings.read") && has("inventory.read"), close: has("findings.suppress"), manage: false };
}

// ----- Page scope, navigation and refusals ---------------------------------------------------------------------

export const licensePolicyPath = "/license-policy";
const accountHref = "/workspaces/settings?tab=account";

// The page for one site, or the site chooser. Only a well-formed site identity is ever placed in a link.
export function licensePolicyHref(site?: string | null) {
  return site && siteIdPattern.test(site) ? `${licensePolicyPath}?${new URLSearchParams({ site })}` : licensePolicyPath;
}

// Sign-in returns to exactly this page and site; the entry gate still refuses a site the new session was not granted.
export function licenseSignInHref(site?: string | null) {
  return operatorSignInHref(accountHref, licensePolicyHref(site), true);
}

export type LicenseSite = { site_id: string; name: string };

// The sites this session may review, from the backend's permission-filtered site list. Choices only: the backend
// checks every read and write again.
export function licenseSiteChoices(session: SessionView, value: unknown): LicenseSite[] | undefined {
  const rows = isObject(value) && Array.isArray(value.sites) ? value.sites : undefined;
  if (!rows || rows.length > 1000) return undefined;
  const seen = new Map<string, LicenseSite>();
  for (const row of rows) {
    if (!isObject(row) || !text(row.site_id, 128) || !siteIdPattern.test(row.site_id)) return undefined;
    if (seen.has(row.site_id) || !licensePermissions(session, row.site_id).read) continue;
    const name = text(row.name, 200) && row.name.trim() ? row.name.trim() : row.site_id;
    seen.set(row.site_id, { site_id: row.site_id, name });
  }
  return [...seen.values()].sort((a, b) => a.name.localeCompare(b.name) || a.site_id.localeCompare(b.site_id));
}

export type LicenseScope = { site: string; authority: string };

// A reply is shown only while it answers the site on screen; a reply for an earlier site is dropped.
export function licenseInScope<T>(loaded: { site: string; value: T } | undefined, site: string): T | undefined {
  return loaded && loaded.site === site ? loaded.value : undefined;
}

// A write leaves the page only for the site on screen, under the same session the page was authorized with.
export function licenseWriteInScope(write: LicenseWrite, scope: LicenseScope, site: string, authority: string | undefined) {
  return write.site_id === site && scope.site === site && authority !== undefined && authority === scope.authority;
}

export const licenseMessages: Record<string, string> = {
  authentication_required: "Your operator session has ended. Sign in again.",
  session_expired: "Your operator session expired. Sign in again.",
  csrf_failed: "The request could not be verified for this session. Reload the page and try again.",
  recent_authentication_required: "Confirm your password, then try again.",
  permission_denied: "Your access does not include this action for this site.",
  site_unavailable: "This site is not available to your session.",
  no_approved_policy: "No reviewed license policy is approved for this site yet.",
  denied_in_current_evidence: "Current declarations still contain this denied license set, so it cannot be closed.",
  evaluation_stale: "The policy or declarations changed since the last evaluation. Evaluate again first.",
  revision_conflict: "This changed in another session. The latest state is shown; review it and try again.",
  digest_mismatch: "The proposal changed since it was reviewed. Review the latest proposal.",
  not_proposed: "This revision is no longer awaiting review.",
  not_open: "This finding is no longer open.",
  invalid_rules: "Each rule must be exactly one license identity, with no identity both denied and allowed.",
  policy_integrity: "The stored policy failed verification. Evaluation was refused.",
  evidence_integrity: "A stored declaration failed verification. Evaluation was refused.",
  capacity_exceeded: "Too many declarations to evaluate at once.",
  invalid_credentials: "The password was not correct. Nothing was changed.",
  rate_limited: "Too many attempts. Wait before trying again.",
  authentication_busy: "Authentication is temporarily busy. Try again shortly.",
  password_required: "Enter your password to confirm.",
  reauthenticated: "Password confirmed. Nothing was submitted for you: choose the action again to continue.",
  session_changed: "Your session changed. Reload to check access before continuing.",
};
export const licenseFallback = "The request could not be completed. Try again shortly.";

export type LicenseRefusal = { kind: "signin" | "denied" | "retry"; message: string };

// "signin" and "denied" end the page's authority: everything it showed is removed before the message appears.
export function licenseRefusal(status: number, code: string): LicenseRefusal {
  if (status === 401 || code === "session_expired" || code === "authentication_required") {
    return { kind: "signin", message: licenseMessages[code] ?? licenseMessages.authentication_required };
  }
  if (status === 404) return { kind: "denied", message: licenseMessages.site_unavailable };
  if (status === 403 && code === "permission_denied") return { kind: "denied", message: licenseMessages.permission_denied };
  return { kind: "retry", message: licenseMessages[code] ?? licenseFallback };
}

export type LicenseReauthentication = { kind: "confirmed"; session: OperatorSession; message: string }
  | { kind: "wrong" | "signin" | "denied" | "retry"; message: string };

// Reads the answer to a password confirmation made under `previous`. A new session is adopted only when it is the same
// operator, still allowed to manage this site, with a rotated CSRF token and a newer authentication time. Messages are
// fixed text chosen by code; nothing the reply carries (and never the password) is shown.
export function licenseReauthentication(reply: { status: number; body: unknown; retryAfter: string | null },
  previous: OperatorSession, site: string): LicenseReauthentication {
  const { status, body } = reply;
  const code = isObject(body) && typeof body.code === "string" ? body.code : "";
  if (status === 200) {
    const session = readOperatorSession(body);
    if (!session || session.csrf_token === previous.csrf_token
      || !(Date.parse(session.authenticated_at) > Date.parse(previous.authenticated_at))) {
      return { kind: "retry", message: licenseFallback };
    }
    if (session.account.operator_id !== previous.account.operator_id || session.account.must_change_password
      || !licensePermissions(session, site).manage) {
      return { kind: "denied", message: licenseMessages.session_changed };
    }
    return { kind: "confirmed", session, message: licenseMessages.reauthenticated };
  }
  if (status === 401 && code === "invalid_credentials") return { kind: "wrong", message: licenseMessages.invalid_credentials };
  if (status === 401) {
    return { kind: "signin", message: licenseMessages[code === "session_expired" ? code : "authentication_required"] };
  }
  if (status === 429 && code === "rate_limited") {
    const seconds = /^\d{1,9}$/.test(reply.retryAfter ?? "") ? Number(reply.retryAfter) : 0;
    return { kind: "retry", message: seconds > 0 ? `Too many attempts. Wait ${seconds} seconds before trying again.`
      : licenseMessages.rate_limited };
  }
  const known = ["csrf_failed", "authentication_busy"].includes(code) ? licenseMessages[code] : undefined;
  return { kind: "retry", message: known ?? licenseFallback };
}
