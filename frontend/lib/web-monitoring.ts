import type { OperatorSession } from "./operator-access.ts";

// Web page monitoring (EXPERIMENTAL). Every value here came from an imported capture and is untrusted text: it is
// shown as plain text, never as a link, markup or script. Parsers accept only the closed vocabulary the backend
// defines and only records of the requested site and watch, and they are idempotent so the page accepts exactly
// what the bridge returns. Captures never establish reachability or ownership; the view says so.

export const siteIdPattern = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}$/;
export const watchIdPattern = /^wmw_[0-9a-f]{32}$/;
const captureIdPattern = /^wmc_[0-9a-f]{32}$/;
const scopeIdPattern = /^scp_[0-9a-f]{32}$/;
const operatorPattern = /^opr_[0-9a-f]{32}$/;
const sha = /^[0-9a-f]{64}$/;
const sourcePattern = /^[a-z0-9][a-z0-9-]{0,63}$/;
const reasonPattern = /^[^\x00-\x08\x0b-\x1f\x7f]+$/u;

export const watchStates = ["no-captures", "baseline", "unchanged", "changed", "no-content", "fetch-failed", "redirected-off-subject",
  "unknown"] as const;
const outcomes = ["captured", "no-content", "fetch-failed", "redirected-off-subject"] as const;
const kinds = ["html", "script", "other"] as const;
export const severities = ["info", "low", "medium", "high"] as const;
const comparisons = ["baseline", "unchanged", "changed", "not-compared"] as const;
const cutoffStates = ["active", "withdrawn", "unknown"] as const;
const reasonCodes = ["WEB_NO_CAPTURES", "WEB_BASELINE_RECORDED", "WEB_CONTENT_UNCHANGED", "WEB_CONTENT_CHANGED", "WEB_NO_CONTENT", "WEB_FETCH_FAILED",
  "WEB_REDIRECTED_OFF_SUBJECT", "WEB_CHANGES_MUTED_DYNAMIC", "WEB_HISTORY_INCONSISTENT", "WEB_SCOPE_NOT_CURRENT"] as const;
const limitationCodes = ["REACHABILITY_NOT_INFERRED", "SCRIPT_HOST_OWNERSHIP_NOT_INFERRED"] as const;

export type Severity = (typeof severities)[number];
export type Watch = {
  watch_id: string; site_id: string; url: string; scheme: "http" | "https"; host: string; port: number; service_key: string;
  source: string; asset_id: string | null; enabled: boolean; revision: number; created_by: string; created_at: string; updated_at: string;
};
export type Script = { identity: string; src: string | null; host: string | null; inline: boolean; sha256: string | null;
  host_class: "same-host" | "unattributed" | null; query_removed: boolean };
export type Capture = {
  capture_id: string; watch_id: string; site_id: string; source: string; source_record_id: string; request_sha256: string;
  captured_at: string; recorded_at: string; recorded_by: string; outcome: (typeof outcomes)[number]; kind: (typeof kinds)[number] | null;
  status_code: number; content_type: string | null; final_url: string | null; body_sha256: string | null; body_bytes: number | null;
  truncated: boolean; script_count: number; screenshot_sha256: string | null; content_hash: string | null; scope_id: string;
  scope_revision: number; integrity_state: "consistent" | "inconsistent"; state_at_cutoff: (typeof cutoffStates)[number];
  comparison: (typeof comparisons)[number]; withdrawn_at: string | null;
};
export type Diff = {
  scripts_added: string[]; scripts_removed: string[]; scripts_changed: string[]; new_unattributed_hosts: string[];
  gone_unattributed_hosts: string[]; status_from: number; status_to: number; bytes_from: number | null; bytes_to: number | null;
  body_sha256_from: string | null; body_sha256_to: string | null; screenshot_changed: boolean; truncated: boolean;
};
export type Change = { capture_id: string; from_capture_id: string; detected_at: string; severity: Severity; muted: boolean; diff: Diff };
export type ExposureContext = { source: "exposure-evidence"; asset_id: string; service_key: string; available: boolean;
  exposure_state: string | null; reason_codes: string[]; derivation_version: string | null };
export type WatchView = {
  site_id: string; watch: Watch; integrity_state: "consistent" | "inconsistent";
  scope: { scope_id: string | null; reason_code: string; current: boolean }; captures_total: number;
  exposure_context: ExposureContext | null;
  result: {
    derivation_version: "oaw.web-monitoring.derivation.v1"; as_of: string; watch_state: (typeof watchStates)[number];
    reason_codes: (typeof reasonCodes)[number][]; limitations: (typeof limitationCodes)[number][]; latest_capture_id: string | null;
    baseline_capture_id: string | null; content_hash: string | null; unattributed_script_hosts: string[]; latest_scripts: Script[];
    dynamic: boolean; captures: Capture[]; changes: Change[]; capture_count: number; change_count: number; history_truncated: boolean;
    withheld_captures: number; exposure_inference: "none"; ownership_inference: "none";
    decision_input: "not-used";
  };
};

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
const one = <T extends string>(values: readonly T[], value: unknown): value is T => values.includes(value as T);
// Lengths are counted in code points, as the backend counts them.
const codePoints = (value: string) => [...value].length;
const text = (value: unknown, max: number): value is string => typeof value === "string" && codePoints(value) <= max;
const match = (value: unknown, pattern: RegExp): value is string => typeof value === "string" && pattern.test(value);
const time = (value: unknown): value is string => typeof value === "string" && Number.isFinite(Date.parse(value));
const int = (value: unknown, low: number, high: number): value is number =>
  Number.isSafeInteger(value) && (value as number) >= low && (value as number) <= high;
const opt = <T>(value: unknown, check: (value: unknown) => value is T): value is T | null => value === null || check(value);
const bool = (value: unknown): value is boolean => typeof value === "boolean";
const webUrl = (value: unknown): value is string => text(value, 2048) && /^https?:\/\/[^\s]+$/.test(value as string);
const strings = (value: unknown, check: (value: unknown) => value is string, max = 1000): value is string[] =>
  Array.isArray(value) && value.length <= max && value.every(check);
const hostText = (value: unknown): value is string => text(value, 253) && /^[A-Za-z0-9.:-]+$/.test(value as string);
const scriptIdentity = (value: unknown): value is string => referenceUrl(value) || match(value, /^inline:[0-9a-f]{64}$/);
// The backend's view bounds: recent history only, and capped diff lists.
const viewCaptures = 100;
const viewChanges = 50;
const diffItems = 25;
const maxScripts = 200;

// Match the backend's already-sanitized ASCII path; never repair the response.
function canonicalPath(path: string): boolean {
  if (!/^\/(?:[A-Za-z0-9\-._~!$&'()*+,=:@/]|%[0-9A-F]{2})*$/.test(path)
    || /[^\x21-\x7e]/.test(path) || path.split("/").some(segment => segment === "." || segment === "..")) return false;
  for (const escape of path.match(/%[0-9A-F]{2}/g) ?? []) {
    if (/^[A-Za-z0-9._~-]$/.test(String.fromCharCode(Number.parseInt(escape.slice(1), 16)))) return false;
  }
  return true;
}

function canonicalDnsHost(host: string): boolean {
  const labels = host.split(".");
  return host.length <= 253 && labels.length >= 2 && !/^[0-9]+$/.test(labels[labels.length - 1])
    && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

// Defense in depth for literal addresses: backend Python 3.12 rejects
// non-global or multicast references. These network-purpose exclusions mirror
// that boundary; the backend is still the authoritative admission check.
function publicIpv4(parts: number[]): boolean {
  if (parts.length !== 4 || parts.some(part => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  const [a, b, c, d] = parts;
  return !(a === 0 || a === 10 || a === 127 || a >= 224
    || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168)
    || (a === 192 && b === 0 && (c === 2 || (c === 0 && d !== 9 && d !== 10)))
    || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100)))
    || (a === 203 && b === 0 && c === 113));
}

function publicIpv6(host: string): boolean {
  // URL.hostname already proved canonical IPv6 spelling, including compression.
  const split = host.split("::");
  const left = split[0] ? split[0].split(":") : [];
  const right = split.length === 2 && split[1] ? split[1].split(":") : [];
  const words = (split.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill("0"), ...right] : left)
    .map(word => Number.parseInt(word, 16));
  if (words.length !== 8 || words.some(word => !Number.isInteger(word) || word < 0 || word > 65535)) return false;
  const [a, b, c, d, e, f, g, h] = words;
  if (words.slice(0, 5).every(word => word === 0) && f === 0xffff) {
    return publicIpv4([g >>> 8, g & 255, h >>> 8, h & 255]);
  }
  if (words.slice(0, 7).every(word => word === 0) && h <= 1) return false;
  if ((a === 0x64 && b === 0xff9b && c === 1) || (a === 0x100 && b === 0 && c === 0 && d === 0)
    || (a === 0x2001 && b === 0xdb8) || a === 0x2002 || (a === 0x3fff && (b & 0xf000) === 0)
    || (a & 0xfe00) === 0xfc00 || (a & 0xffc0) === 0xfe80 || (a & 0xff00) === 0xff00) return false;
  if (a === 0x2001 && b < 0x200) {
    return (b === 1 && c === 0 && d === 0 && e === 0 && f === 0 && g === 0 && (h === 1 || h === 2))
      || b === 3 || (b === 4 && c === 0x112) || (b >= 0x20 && b <= 0x3f);
  }
  return true;
}

// Script and redirect references differ from watched URLs: the backend can
// return canonical IPv4/IPv6 addresses. The browser URL parser is used only for
// syntax/canonical host checks, never for a network request or authority claim.
function referenceHost(value: unknown): string | undefined {
  if (typeof value !== "string" || !value || value.length > 512 || /[^\x21-\x7e]/.test(value)) return;
  const found = /^(https?):\/\/(\[[0-9a-f:]+\]|[a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?(\/.*)$/.exec(value);
  if (!found) return;
  const [, scheme, authorityHost, port, path] = found;
  if (!canonicalPath(path)) return;
  const defaultPort = scheme === "https" ? 443 : 80;
  if (port && (Number(port) > 65535 || Number(port) === defaultPort)) return;
  const host = authorityHost.startsWith("[") ? authorityHost.slice(1, -1) : authorityHost;
  if (!authorityHost.startsWith("[") && !canonicalDnsHost(host)
    && !/^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(host)) return;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== `${scheme}:` || parsed.hostname !== authorityHost
      || parsed.username || parsed.password || parsed.search || parsed.hash
      || (parsed.port ? Number(parsed.port) : defaultPort) !== (port ? Number(port) : defaultPort)) return;
    if (authorityHost.startsWith("[")) return publicIpv6(host) ? host : undefined;
    if (!canonicalDnsHost(host)) return publicIpv4(host.split(".").map(Number)) ? host : undefined;
    return host;
  } catch { return; }
}

const referenceUrl = (value: unknown): value is string => referenceHost(value) !== undefined;

// Watch URLs arrive already normalized by the backend. Do not repair malformed
// input: the URL, exact DNS name, port and advisory service must agree as stored.
function canonicalWatchUrl(url: string, scheme: "http" | "https", host: string, port: number, service: string): boolean {
  if (!canonicalDnsHost(host) || service !== `tcp/${port}`) return false;
  const defaultPort = scheme === "https" ? 443 : 80;
  const origin = `${scheme}://${host}${port === defaultPort ? "" : `:${port}`}`;
  if (!url.startsWith(origin + "/")) return false;
  const path = url.slice(origin.length);
  if (!canonicalPath(path)) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === scheme + ":" && parsed.hostname === host && !parsed.username && !parsed.password
      && !parsed.search && !parsed.hash && (parsed.port ? Number(parsed.port) : defaultPort) === port;
  } catch {
    return false;
  }
}

function readWatch(value: unknown, site: string): Watch | undefined {
  if (!record(value) || value.site_id !== site) return;
  const v = value;
  if (!match(v.watch_id, watchIdPattern) || !webUrl(v.url) || !one(["http", "https"] as const, v.scheme) || !hostText(v.host)
    || !int(v.port, 1, 65535) || !match(v.service_key, /^tcp\/[0-9]{1,5}$/) || !match(v.source, sourcePattern)
    || !opt(v.asset_id, (s): s is string => text(s, 160)) || !bool(v.enabled) || !int(v.revision, 1, 2_000_000_000)
    || !match(v.created_by, operatorPattern) || !time(v.created_at) || !time(v.updated_at)) return;
  if (!canonicalWatchUrl(v.url, v.scheme, v.host, v.port, v.service_key)) return;
  return { watch_id: v.watch_id, site_id: site, url: v.url, scheme: v.scheme, host: v.host, port: v.port, service_key: v.service_key,
    source: v.source, asset_id: v.asset_id, enabled: v.enabled, revision: v.revision, created_by: v.created_by,
    created_at: v.created_at, updated_at: v.updated_at };
}

function readScript(value: unknown, watchHost: string): Script | undefined {
  if (!record(value)) return;
  const v = value;
  if (!scriptIdentity(v.identity) || !opt(v.src, referenceUrl) || !opt(v.host, hostText) || !bool(v.inline) || !opt(v.sha256, (s): s is string => match(s, sha))
    || !(v.host_class === null || one(["same-host", "unattributed"] as const, v.host_class)) || !bool(v.query_removed)) return;
  if (v.inline) {
    if (v.src !== null || v.host !== null || v.host_class !== null || v.sha256 === null
      || v.identity !== `inline:${v.sha256}` || v.query_removed) return;
  } else {
    const reference = referenceHost(v.src);
    if (reference === undefined || v.identity !== v.src || v.host !== reference
      || v.host_class !== (reference === watchHost ? "same-host" : "unattributed")) return;
  }
  return { identity: v.identity, src: v.src, host: v.host, inline: v.inline, sha256: v.sha256, host_class: v.host_class, query_removed: v.query_removed };
}

function readCapture(value: unknown, site: string, watch: string): Capture | undefined {
  if (!record(value) || value.site_id !== site || value.watch_id !== watch) return;
  const v = value;
  const hex = (s: unknown): s is string => match(s, sha);
  if (!match(v.capture_id, captureIdPattern) || !match(v.source, sourcePattern) || !match(v.source_record_id, /^[A-Za-z0-9._:-]{1,128}$/)
    || !hex(v.request_sha256) || !time(v.captured_at) || !time(v.recorded_at) || !match(v.recorded_by, operatorPattern)
    || !one(outcomes, v.outcome) || !(v.kind === null || one(kinds, v.kind)) || !int(v.status_code, 0, 599)
    || !opt(v.content_type, (s): s is string => text(s, 200)) || !opt(v.final_url, referenceUrl) || !opt(v.body_sha256, hex)
    || !opt(v.body_bytes, (n): n is number => int(n, 0, 10_000_000_000)) || !bool(v.truncated) || "scripts" in v
    || !int(v.script_count, 0, maxScripts) || !opt(v.screenshot_sha256, hex) || !opt(v.content_hash, hex) || !match(v.scope_id, scopeIdPattern)
    || !int(v.scope_revision, 1, 2_000_000_000) || !one(["consistent", "inconsistent"] as const, v.integrity_state)
    || !one(cutoffStates, v.state_at_cutoff) || !one(comparisons, v.comparison) || !opt(v.withdrawn_at, time)) return;
  return { capture_id: v.capture_id, watch_id: watch, site_id: site, source: v.source, source_record_id: v.source_record_id,
    request_sha256: v.request_sha256, captured_at: v.captured_at, recorded_at: v.recorded_at, recorded_by: v.recorded_by,
    outcome: v.outcome, kind: v.kind, status_code: v.status_code, content_type: v.content_type, final_url: v.final_url,
    body_sha256: v.body_sha256, body_bytes: v.body_bytes, truncated: v.truncated, script_count: v.script_count,
    screenshot_sha256: v.screenshot_sha256, content_hash: v.content_hash, scope_id: v.scope_id, scope_revision: v.scope_revision,
    integrity_state: v.integrity_state, state_at_cutoff: v.state_at_cutoff, comparison: v.comparison, withdrawn_at: v.withdrawn_at };
}

function readDiff(value: unknown): Diff | undefined {
  if (!record(value)) return;
  const v = value;
  const hex = (s: unknown): s is string => match(s, sha);
  const bytes = (n: unknown): n is number => int(n, 0, 10_000_000_000);
  if (!strings(v.scripts_added, scriptIdentity, diffItems) || !strings(v.scripts_removed, scriptIdentity, diffItems)
    || !strings(v.scripts_changed, scriptIdentity, diffItems) || !strings(v.new_unattributed_hosts, hostText, diffItems)
    || !strings(v.gone_unattributed_hosts, hostText, diffItems) || !int(v.status_from, 0, 599) || !int(v.status_to, 0, 599)
    || !opt(v.bytes_from, bytes) || !opt(v.bytes_to, bytes) || !opt(v.body_sha256_from, hex) || !opt(v.body_sha256_to, hex)
    || !bool(v.screenshot_changed) || !bool(v.truncated)) return;
  return { scripts_added: [...v.scripts_added], scripts_removed: [...v.scripts_removed], scripts_changed: [...v.scripts_changed],
    new_unattributed_hosts: [...v.new_unattributed_hosts], gone_unattributed_hosts: [...v.gone_unattributed_hosts],
    status_from: v.status_from, status_to: v.status_to, bytes_from: v.bytes_from, bytes_to: v.bytes_to,
    body_sha256_from: v.body_sha256_from, body_sha256_to: v.body_sha256_to, screenshot_changed: v.screenshot_changed, truncated: v.truncated };
}

function readExposure(value: unknown): ExposureContext | null | undefined {
  if (value === null) return null;
  if (!record(value) || value.source !== "exposure-evidence") return;
  const v = value;
  if (!text(v.asset_id, 160) || !match(v.service_key, /^tcp\/[0-9]{1,5}$/) || !bool(v.available)
    || !opt(v.exposure_state, (s): s is string => match(s, /^[a-z-]{1,40}$/))
    || !strings(v.reason_codes, (s): s is string => match(s, /^[A-Z_]{1,64}$/), 20)
    || !opt(v.derivation_version, (s): s is string => text(s, 64))) return;
  return { source: "exposure-evidence", asset_id: v.asset_id, service_key: v.service_key, available: v.available,
    exposure_state: v.exposure_state, reason_codes: [...v.reason_codes], derivation_version: v.derivation_version };
}

// A view belongs to the requested site and watch, or it is not shown at all.
export function readWatchView(value: unknown, site: string, watch: string): WatchView | undefined {
  if (!record(value) || value.site_id !== site || !record(value.result) || !record(value.scope)) return;
  const parsedWatch = readWatch(value.watch, site);
  if (!parsedWatch || parsedWatch.watch_id !== watch) return;
  const r = value.result;
  const s = value.scope;
  const exposure = readExposure(value.exposure_context ?? null);
  if (exposure === undefined || !one(["consistent", "inconsistent"] as const, value.integrity_state)
    || !opt(s.scope_id, (x): x is string => match(x, scopeIdPattern)) || !match(s.reason_code, /^[A-Z_]{1,64}$/) || !bool(s.current)
    || !int(value.captures_total, 0, 1_000_000)) return;
  if (r.derivation_version !== "oaw.web-monitoring.derivation.v1" || !time(r.as_of) || !one(watchStates, r.watch_state)
    || !Array.isArray(r.reason_codes) || !r.reason_codes.every(code => one(reasonCodes, code))
    || !Array.isArray(r.limitations) || !r.limitations.every(code => one(limitationCodes, code))
    || !opt(r.latest_capture_id, (x): x is string => match(x, captureIdPattern))
    || !opt(r.baseline_capture_id, (x): x is string => match(x, captureIdPattern)) || !opt(r.content_hash, (x): x is string => match(x, sha))
    || !strings(r.unattributed_script_hosts, hostText, maxScripts) || !bool(r.dynamic) || !Array.isArray(r.latest_scripts)
    || r.latest_scripts.length > maxScripts || !Array.isArray(r.captures) || r.captures.length > viewCaptures
    || !Array.isArray(r.changes) || r.changes.length > viewChanges || !int(r.capture_count, 0, 1_000_000)
    || !int(r.change_count, 0, 1_000_000) || !bool(r.history_truncated) || !int(r.withheld_captures, 0, 1_000_000)
    || r.exposure_inference !== "none" || r.ownership_inference !== "none" || r.decision_input !== "not-used") return;
  // An untrusted or out-of-scope history must carry no evidence, even if each field is individually well-formed.
  if (s.current !== (s.reason_code === "SCOPE_AUTHORIZED") || (s.current && s.scope_id === null)) return;
  if (!s.current || value.integrity_state === "inconsistent") {
    const reason = !s.current ? "WEB_SCOPE_NOT_CURRENT" : "WEB_HISTORY_INCONSISTENT";
    if (r.watch_state !== "unknown" || r.reason_codes.length !== 1 || r.reason_codes[0] !== reason
      || r.latest_capture_id !== null || r.baseline_capture_id !== null || r.content_hash !== null
      || r.unattributed_script_hosts.length || r.latest_scripts.length || r.captures.length || r.changes.length
      || r.capture_count !== 0 || r.change_count !== 0 || r.dynamic || r.history_truncated || exposure !== null) return;
  }
  // Exposure is a separate reviewed source; it must describe the exact linked asset and service.
  if (exposure !== null && (exposure.asset_id !== parsedWatch.asset_id || exposure.service_key !== parsedWatch.service_key)) return;
  const captures = (r.captures as unknown[]).map(item => readCapture(item, site, watch));
  if (captures.some(item => !item || item.source !== parsedWatch.source || item.scope_id !== s.scope_id
    || item.integrity_state !== "consistent")) return;
  const latestScripts = (r.latest_scripts as unknown[]).map(item => readScript(item, parsedWatch.host));
  if (latestScripts.some(item => !item)) return;
  const changes: Change[] = [];
  for (const item of r.changes as unknown[]) {
    if (!record(item) || !match(item.capture_id, captureIdPattern) || !match(item.from_capture_id, captureIdPattern)
      || !time(item.detected_at) || !one(severities, item.severity) || !bool(item.muted)) return;
    const diff = readDiff(item.diff);
    if (!diff) return;
    changes.push({ capture_id: item.capture_id, from_capture_id: item.from_capture_id, detected_at: item.detected_at,
      severity: item.severity, muted: item.muted, diff });
  }
  return {
    site_id: site, watch: parsedWatch, integrity_state: value.integrity_state,
    scope: { scope_id: s.scope_id, reason_code: s.reason_code, current: s.current }, captures_total: value.captures_total as number,
    exposure_context: exposure,
    result: { derivation_version: r.derivation_version, as_of: r.as_of, watch_state: r.watch_state,
      reason_codes: [...r.reason_codes], limitations: [...r.limitations], latest_capture_id: r.latest_capture_id,
      baseline_capture_id: r.baseline_capture_id, content_hash: r.content_hash, unattributed_script_hosts: [...r.unattributed_script_hosts],
      latest_scripts: latestScripts as Script[], dynamic: r.dynamic, captures: captures as Capture[], changes,
      capture_count: r.capture_count as number, change_count: r.change_count as number, history_truncated: r.history_truncated,
      withheld_captures: r.withheld_captures,
      exposure_inference: "none", ownership_inference: "none", decision_input: "not-used" },
  };
}

export function readWatchList(value: unknown, site: string): { items: Watch[]; total: number; truncated: boolean } | undefined {
  if (!record(value) || !Array.isArray(value.items) || value.items.length > 200 || !int(value.total, 0, 1_000_000)
    || !bool(value.truncated) || (value.total as number) < value.items.length) return;
  const items = (value.items as unknown[]).map(item => readWatch(item, site));
  if (items.some(item => !item)) return;
  return { items: items as Watch[], total: value.total as number, truncated: value.truncated };
}

export function readMutationWatch(value: unknown, site: string, watch: string): Watch | undefined {
  if (!record(value)) return;
  const parsed = readWatch(value.watch, site);
  return parsed && parsed.watch_id === watch ? parsed : undefined;
}

export type ToggleWrite = { action: "pause" | "resume"; site_id: string; watch_id: string; expected_revision: number; reason: string };

// Rebuilt from an allowlist; no actor can be sent: the backend takes it from the session.
export function readToggleWrite(value: unknown): ToggleWrite | undefined {
  if (!record(value) || Object.keys(value).some(key => !["action", "site_id", "watch_id", "expected_revision", "reason"].includes(key))) return;
  const { action, site_id, watch_id, expected_revision, reason } = value;
  if (!one(["pause", "resume"] as const, action) || !match(site_id, siteIdPattern) || !match(watch_id, watchIdPattern)
    || !int(expected_revision, 1, 2_000_000_000) || typeof reason !== "string" || !reason.trim() || codePoints(reason) > 500
    || !reasonPattern.test(reason)) return;
  return { action, site_id, watch_id, expected_revision, reason };
}

export type MonitoringEntitlement = "password-change" | "denied" | "read" | "manage";
export function monitoringEntitlement(session: OperatorSession, site: string): MonitoringEntitlement {
  if (session.account.must_change_password) return "password-change";
  if (session.administrator) return "manage";
  const permissions = session.sites.find(entry => entry.site_id === site)?.permissions ?? [];
  if (!permissions.includes("exposure.read") || !permissions.includes("scope.read")) return "denied";
  return permissions.includes("exposure.manage") ? "manage" : "read";
}

export type MonitoringFailure = "anonymous" | "expired" | "csrf" | "denied" | "not-found" | "conflict" | "inconsistent" | "invalid" | "unavailable";
export function monitoringFailure(status: number, body: unknown): MonitoringFailure {
  const code = record(body) && typeof body.code === "string" ? body.code : undefined;
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) return code === "csrf_failed" ? "csrf" : "denied";
  if (status === 404) return "not-found";
  if (status === 409) return code === "history_inconsistent" ? "inconsistent" : "conflict";
  if (status === 400 || status === 413 || status === 415 || status === 422) return "invalid";
  return "unavailable";
}

export function severityRank(severity: Severity) {
  return severities.indexOf(severity);
}

export function summarizeChange(change: Change) {
  const parts: string[] = [];
  for (const host of change.diff.new_unattributed_hosts) parts.push(`new unattributed script host: ${host}`);
  if (change.diff.scripts_added.length) parts.push(`${change.diff.scripts_added.length} script(s) added`);
  if (change.diff.scripts_removed.length) parts.push(`${change.diff.scripts_removed.length} script(s) removed`);
  if (change.diff.scripts_changed.length) parts.push(`${change.diff.scripts_changed.length} script digest(s) changed`);
  if (change.diff.body_sha256_from !== change.diff.body_sha256_to) parts.push("body digest changed");
  if (change.diff.status_from !== change.diff.status_to) parts.push(`status ${change.diff.status_from} to ${change.diff.status_to}`);
  if (!parts.length) parts.push("content hash changed");
  return `${change.severity}${change.muted ? " (muted: page changes on every check)" : ""}: ${parts.join("; ")}`;
}

// The page link for a site scope. An empty or malformed site links to the page without a site.
export const webMonitoringPath = "/web-monitoring";
export function webMonitoringHref(site: string) {
  return siteIdPattern.test(site) ? `${webMonitoringPath}?${new URLSearchParams({ site })}` : webMonitoringPath;
}

// The site the workspace opens on: the requested one only when the session may monitor it, else the first such site.
export function initialMonitoringSite(sites: readonly string[], requested: string | undefined) {
  return requested !== undefined && sites.includes(requested) ? requested : sites[0];
}

export type ViewKey = { site: string; watch: string; generation: number };
export function sameView(a: ViewKey, b: ViewKey) {
  return a.site === b.site && a.watch === b.watch && a.generation === b.generation;
}
