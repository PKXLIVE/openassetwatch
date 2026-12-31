import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { lstat, mkdir, mkdtemp, readFile, realpath, rm, stat, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const frontend = fileURLToPath(new URL("../", import.meta.url));
const repository = fileURLToPath(new URL("../../", import.meta.url));
const useFixtures = process.env.OAW_TEST_FIXTURE_API === "1";
// The opt-in masking preview checks, fixture (OAW_W_FIXTURE=1) and real-API (OAW_W_REAL_API=1), each run alone. Their
// flags are checked here, before any real-API seed is loaded or any other check runs and exits, so combining one with
// another mode is refused, never skipped. Every check reads its flag by exact name, which ignores case on Windows, so
// another check's flag is found here by that same read, whatever case it was set in; elsewhere case still matters.
const W_FLAGS = ["OAW_W_FIXTURE", "OAW_W_REAL_API"];
const effectiveFlag = name => process.env[name.toUpperCase()];
for (const name of W_FLAGS) assert.ok(process.env[name] === undefined || process.env[name] === "1", `${name} is either unset or exactly 1.`);
assert.ok(W_FLAGS.every(name => process.env[name] !== "1") || (!useFixtures && W_FLAGS.filter(name => process.env[name] === "1").length === 1
  && Object.keys(process.env).every(name => W_FLAGS.includes(name.toUpperCase())
    || !/^OAW_[A-Z0-9]+_(REAL_API|FIXTURE)$/i.test(name) || effectiveFlag(name) !== "1")),
  "Run a masking preview check alone: without the shared fixture flow, a real-API check, another lane fixture or the other masking check.");
// Opt-in real-API acceptance of scoped filter value completion (EXPERIMENTAL), distinct from the default fixture mode.
// It needs a disposable, laboratory-declared backend on loopback holding an unused l_browser_standalone_seed run of
// backend/tests/test_suppression_review_postgres.py, refuses any other target before signing in, and intercepts
// nothing. It runs alone: this guard runs before any seed is loaded and before any other check can start or exit.
// Names are compared without letter case, because Windows reads a lower-case flag as the upper-case one.
assert.ok(process.env.OAW_O_REAL_API === undefined || process.env.OAW_O_REAL_API === "1", "OAW_O_REAL_API is either unset or exactly 1.");
const oRealApi = process.env.OAW_O_REAL_API === "1";
assert.ok(!oRealApi || (!useFixtures && !Object.keys(process.env).some(name => name.toUpperCase() !== "OAW_O_REAL_API"
  && /^OAW_[A-Z0-9]+_(REAL_API|FIXTURE)$/i.test(name) && process.env[name] === "1")),
"Run the real-API scoped value completion check alone: never with fixtures or another real-API or fixture check.");
// Opt-in real-API acceptance of site-scoped asset ownership (EXPERIMENTAL). It needs a disposable, laboratory-declared
// backend on loopback seeded by f_browser_standalone_seed in backend/tests/test_asset_owner_postgres.py, intercepts
// nothing, and refuses any other target before signing in. Only a completed run prints its PASS line.
assert.ok(process.env.OAW_F_REAL_API === undefined || process.env.OAW_F_REAL_API === "1", "Set OAW_F_REAL_API=1, or leave it unset.");
// Opt-in real-API acceptance of My Work (EXPERIMENTAL). It needs a disposable, laboratory-declared backend on loopback
// seeded by n_browser_standalone_seed in backend/tests/test_my_work_postgres.py, refuses any other target before
// signing in, and intercepts nothing. Any value other than unset or "1" is refused, so the check is never skipped silently.
assert.ok(process.env.OAW_N_REAL_API === undefined || process.env.OAW_N_REAL_API === "1", "OAW_N_REAL_API is either unset or exactly 1.");
// Opt-in real-API acceptance of duplicate review, the retest queue and remediation notifications (EXPERIMENTAL).
// It needs a disposable, laboratory-declared backend on loopback seeded by bcd_browser_standalone_seed in
// backend/tests/test_remediation_notification_postgres.py, and refuses any other target before signing in.
// Each real-API check has its own seeded backend and trusted frontend port, so at most one runs per invocation.
assert.ok(!(process.env.OAW_N_REAL_API === "1" && process.env.OAW_BCD_REAL_API === "1"), "Run the real-API My Work and B/C/D checks separately.");
// Opt-in real-API acceptance of reviewed suppression (EXPERIMENTAL). It needs a disposable, laboratory-declared backend
// on 127.0.0.1 seeded by l_browser_standalone_seed in backend/tests/test_suppression_review_postgres.py, refuses any
// other target before signing in, and intercepts nothing. Any value other than unset or "1" is refused, so the check
// is never skipped silently.
assert.ok(process.env.OAW_L_REAL_API === undefined || process.env.OAW_L_REAL_API === "1", "OAW_L_REAL_API is either unset or exactly 1.");
const L_CONTRACT = "oaw.l-suppression-review-browser-seed.v1";
const L_ROLES = {
  administrator: [null, null], reviewer: ["l-browser-a", "reviewer"], second_reviewer: ["l-browser-a", "reviewer"],
  viewer: ["l-browser-a", "viewer"], responder: ["l-browser-a", "responder"], foreign: ["l-browser-b", "reviewer"], unentitled: [null, null],
};
// Opt-in real-API acceptance of web page monitoring (EXPERIMENTAL), distinct from fixture mode. It needs a disposable,
// laboratory-declared backend on loopback seeded by x_browser_standalone_seed in
// backend/tests/test_web_monitoring_postgres.py, refuses any other target before signing in, intercepts nothing and
// never requests a watched page or script host. Any other value than unset, empty, 0 or 1 is refused, never skipped.
assert.ok([undefined, "", "0", "1"].includes(process.env.OAW_X_REAL_API), "Set OAW_X_REAL_API=1 to opt in, or leave it unset.");
// Opt-in real-API acceptance of source retirement (EXPERIMENTAL). It needs a disposable, laboratory-declared backend on
// loopback seeded by r_browser_standalone_seed in backend/tests/test_source_retirement_postgres.py, and refuses any
// other target before signing in. Nothing is intercepted or fulfilled synthetically in this mode.
assert.ok(process.env.OAW_R_REAL_API === undefined || process.env.OAW_R_REAL_API === "1", "OAW_R_REAL_API is either unset or exactly 1.");
// The real-API ownership, suppression review, web monitoring and source retirement checks also have their own seeded
// backend and trusted frontend port: never with another one.
assert.ok(["OAW_F_REAL_API", "OAW_N_REAL_API", "OAW_BCD_REAL_API", "OAW_L_REAL_API", "OAW_X_REAL_API", "OAW_R_REAL_API"]
  .filter(name => process.env[name] === "1").length <= 1,
  "Run the real-API ownership, My Work, B/C/D, suppression review, web monitoring and source retirement checks separately.");
// The real-API license policy check also has its own seeded backend and trusted frontend port: never with another one.
assert.ok(!(process.env.OAW_P_REAL_API === "1" && ["OAW_F_REAL_API", "OAW_N_REAL_API", "OAW_BCD_REAL_API", "OAW_L_REAL_API",
  "OAW_X_REAL_API", "OAW_R_REAL_API"]
  .some(name => process.env[name] === "1")), "Run the real-API license policy check separately from the other real-API checks.");
const fSeed = process.env.OAW_F_REAL_API === "1" ? await loadFSeed() : undefined;
const nSeed = process.env.OAW_N_REAL_API === "1" ? await loadNSeed() : undefined;
const bcdSeed = process.env.OAW_BCD_REAL_API === "1" ? await loadBcdSeed() : undefined;
const lSeed = process.env.OAW_L_REAL_API === "1" ? await loadLSeed() : undefined;
const xSeed = process.env.OAW_X_REAL_API === "1" ? await loadXSeed() : undefined;
const rSeed = process.env.OAW_R_REAL_API === "1" ? await loadRSeed() : undefined;
const realSeed = fSeed ?? nSeed ?? bcdSeed ?? lSeed ?? xSeed ?? rSeed;
// Opt-in real-API acceptance of license policy (EXPERIMENTAL), distinct from the default fixture mode. It needs a
// disposable, laboratory-declared backend on loopback seeded by p_browser_standalone_seed in
// backend/tests/test_license_policy_postgres.py and refuses any other target before signing in. Nothing is intercepted
// or fulfilled synthetically in this mode: every exchange reaches the production frontend and the mounted backend.
const pRealApi = process.env.OAW_P_REAL_API === "1";
const site = realSeed?.manifest.sites.primary ?? process.env.OAW_TEST_SITE ?? (useFixtures ? "fixture-site" : "demo-lab");
const secondSite = "second-fixture-site";
const assetKey = "fixture asset & #key";
const screenshots = process.env.OAW_TEST_SCREENSHOTS;
const chromePath = process.env.CHROME_PATH ?? join(process.env.ProgramFiles ?? "", "Google", "Chrome", "Application", "chrome.exe");
assert.ok(existsSync(chromePath), "Set CHROME_PATH to the installed Chrome executable.");
assert.ok(existsSync(join(frontend, ".next/BUILD_ID")), "Run the production build first.");

let fixtureAuthenticatedAt = new Date().toISOString();
let denyFixtureAssetRead = false;
let operatorFixtureExpired = false;
let rejectNextFixtureLogin = false;
let fixtureSessionRevoked = false;
const bridgeCatalogRequests = [];
const valueRequests = [];
const assetQueries = [];
let denyFixtureValues = false;
let temporaryPassword = true;
const initialFixturePassword = "fixture-password";
const changedFixturePassword = "fixture-new-password";
let fixturePassword = initialFixturePassword;
// Synthetic grants for the one fixture operator. Two independent modes, never both away from "viewer" at once; the
// web monitoring grants (`monitoringGrants`) are set only while both are "viewer".
// Ownership mode mirrors the backend mapping: viewers read inventory, reviewers on their sites and administrators
// (globally) also hold `ownership.manage`. Changed only between full navigations.
let ownerFixtureGrants = "viewer";
// "viewer" is the grant every earlier check runs with. The module checks sign in again with remediation work on the
// primary site only ("remediation"), then as an identity administrator ("identity-admin").
let fixtureGrantMode = "viewer";
// Source retirement signs the same synthetic account in as a site reviewer and as an administrator (the backend's
// administrator permission set).
let fixtureRole = "viewer";
const fixtureOperatorId = `opr_${"4".repeat(32)}`;
const administratorPermissions = ["audit.read", "catalog.manage", "decisions.read", "exposure.manage", "exposure.read",
  "findings.acknowledge", "findings.read", "findings.suppress", "identity.manage", "importance.manage", "importance.read",
  "ingestion.manage", "inventory.read", "metrics.read", "operators.manage", "ownership.manage", "policies.manage", "scope.manage",
  "scope.read", "sites.manage", "verification.read", "work.read", "work.update", "advisor.query"].sort();
function fixtureGrants() {
  if ([ownerFixtureGrants, fixtureGrantMode, fixtureRole].filter(mode => mode !== "viewer").length > 1) {
    throw new Error("Only one fixture grant mode is active at a time.");
  }
  if (Object.keys(monitoringGrants).length && (ownerFixtureGrants !== "viewer" || fixtureGrantMode !== "viewer"
    || fixtureRole !== "viewer")) {
    throw new Error("Only one fixture grant mode is active at a time.");
  }
  if (fixtureRole !== "viewer") {
    const administrator = fixtureRole === "administrator";
    const permissions = ["findings.suppress", "inventory.read", "scope.manage"];
    return { administrator, global_permissions: administrator ? administratorPermissions : [],
      sites: [{ site_id: site, name: "Fixture site", role: "reviewer", permissions },
        { site_id: secondSite, name: "Second fixture site", role: "reviewer", permissions }] };
  }
  if (ownerFixtureGrants === "administrator") return { administrator: true, global_permissions: ["inventory.read", "ownership.manage"], sites: [] };
  if (ownerFixtureGrants === "reviewer") {
    return { administrator: false, global_permissions: [],
      sites: [{ site_id: site, name: "Fixture site", role: "reviewer", permissions: ["inventory.read", "ownership.manage"] },
        { site_id: secondSite, name: "Second fixture site", role: "viewer", permissions: ["inventory.read"] }] };
  }
  if (fixtureGrantMode === "viewer") {
    // Without a monitoring grant this is the narrow inventory-only viewer grant every earlier check uses.
    return { administrator: false, global_permissions: [], sites: [monitoringSiteGrant(site, "Fixture site"),
      monitoringSiteGrant(secondSite, "Second fixture site")] };
  }
  const sites = [{ site_id: site, name: "Fixture site", role: "responder", permissions: ["inventory.read", "work.read", "work.update"] },
    { site_id: secondSite, name: "Second fixture site", role: "viewer", permissions: ["inventory.read"] }];
  return fixtureGrantMode === "identity-admin" ? { administrator: true, global_permissions: ["identity.manage"], sites }
    : { administrator: false, global_permissions: [], sites };
}

// Web page monitoring (EXPERIMENTAL) fixture: a synthetic stand-in for the backend web monitoring routes, used only
// in fixture mode. Watched URLs are reserved example names and are never requested; captures are imported metadata
// recorded here in process (recording is API-only), with the backend's replay rule: the same source record with the
// same content returns the original, different content conflicts and a paused watch takes no new capture.
const monitoringOperator = `opr_${"4".repeat(32)}`;
const monitoringScope = `scp_${"5".repeat(32)}`;
const monitoredWatch = id => `wmw_${String(id).repeat(32)}`;
// Model actual backend SITE_ROLES permission sets while the monitoring fixtures are active.
const monitoringViewerPermissions = ["inventory.read", "findings.read", "decisions.read", "exposure.read", "scope.read",
  "importance.read", "work.read", "verification.read", "metrics.read"];
const monitoringReviewerPermissions = [...monitoringViewerPermissions, "work.update", "findings.acknowledge", "advisor.query",
  "findings.suppress", "scope.manage", "exposure.manage", "importance.manage"];
const monitoringGrants = {};
function monitoringPermissions(role) {
  return role === "reviewer" ? monitoringReviewerPermissions : role === "viewer" ? monitoringViewerPermissions : [];
}
function monitoringSiteGrant(siteId, name) {
  const role = monitoringGrants[siteId];
  // Existing unrelated synthetic fixture routes retain their narrow inventory-only grant.
  return { site_id: siteId, name, role: role ?? "viewer", permissions: role ? monitoringPermissions(role) : ["inventory.read"] };
}
const monitoringRequests = [];
let monitoringWatches = [];
let monitoringCaptures = new Map();
let monitoringScopeExpired = false;
let monitoringCaptureCount = 0;
function resetMonitoringFixture() {
  const created = new Date(Date.now() - 6 * 3600_000).toISOString();
  const watch = (id, siteId, host, path, extra = {}) => ({ watch_id: monitoredWatch(id), site_id: siteId, url: `https://${host}${path}`,
    scheme: "https", host, port: 443, service_key: "tcp/443", source: "fixture-import", asset_id: null, enabled: true, revision: 3,
    created_by: monitoringOperator, created_at: created, updated_at: created, ...extra });
  monitoringWatches = [watch(1, site, "www.example.com", "/login"), watch(2, site, "portal.example.com", "/"),
    watch(3, secondSite, "status.example.org", "/health"), watch(6, "another-fixture-site", "other.example.net", "/")];
  monitoringCaptures = new Map(monitoringWatches.map(item => [item.watch_id, []]));
  monitoringScopeExpired = false;
  monitoringCaptureCount = 0;
  monitoringRequests.length = 0;
  for (const key of Object.keys(monitoringGrants)) delete monitoringGrants[key];
}
// Returns the backend's status and whether the source record was a replay of the original.
function ingestMonitoringCapture(watchId, record) {
  const watch = monitoringWatches.find(item => item.watch_id === watchId);
  const history = monitoringCaptures.get(watchId);
  const original = history.find(item => item.record.source_record_id === record.source_record_id);
  if (original) return JSON.stringify(original.record) === JSON.stringify(record) ? { status: 200, replayed: true } : { status: 409, code: "replay_mismatch" };
  if (!watch.enabled) return { status: 409, code: "watch_paused" };
  if (history.length && history.at(-1).record.captured_at >= record.captured_at) return { status: 409, code: "capture_out_of_order" };
  history.push({ capture_id: `wmc_${String(++monitoringCaptureCount).padStart(32, "0")}`, record, recorded_at: new Date().toISOString() });
  return { status: 201, replayed: false };
}
function monitoringView(watch) {
  const history = monitoringCaptures.get(watch.watch_id);
  const scriptsOf = entry => entry.record.scripts.map(src => {
    const host = new URL(src).hostname;
    return { identity: src, src, host, inline: false, sha256: null, host_class: host === watch.host ? "same-host" : "unattributed", query_removed: false };
  });
  const unattributed = entry => [...new Set(scriptsOf(entry).filter(item => item.host_class === "unattributed").map(item => item.host))];
  const captures = history.map((entry, index) => ({ capture_id: entry.capture_id, watch_id: watch.watch_id, site_id: watch.site_id,
    source: watch.source, source_record_id: entry.record.source_record_id, request_sha256: "c".repeat(64), captured_at: entry.record.captured_at,
    recorded_at: entry.recorded_at, recorded_by: monitoringOperator, outcome: "captured", kind: "html", status_code: 200, content_type: "text/html",
    final_url: null, body_sha256: entry.record.body.repeat(64), body_bytes: 2048, truncated: false, script_count: entry.record.scripts.length,
    screenshot_sha256: null, content_hash: entry.record.body.repeat(64), scope_id: monitoringScope, scope_revision: 1, integrity_state: "consistent",
    state_at_cutoff: "active", withdrawn_at: null,
    comparison: index === 0 ? "baseline" : history[index - 1].record.body === entry.record.body ? "unchanged" : "changed" }));
  const changes = history.flatMap((entry, index) => {
    if (index === 0 || history[index - 1].record.body === entry.record.body) return [];
    const before = history[index - 1];
    const added = entry.record.scripts.filter(src => !before.record.scripts.includes(src));
    const removed = before.record.scripts.filter(src => !entry.record.scripts.includes(src));
    const newHosts = unattributed(entry).filter(host => !unattributed(before).includes(host));
    return [{ capture_id: entry.capture_id, from_capture_id: before.capture_id, detected_at: entry.record.captured_at,
      severity: newHosts.length ? "high" : "low", muted: false, diff: { scripts_added: added, scripts_removed: removed, scripts_changed: [],
        new_unattributed_hosts: newHosts, gone_unattributed_hosts: unattributed(before).filter(host => !unattributed(entry).includes(host)),
        status_from: 200, status_to: 200, bytes_from: 2048, bytes_to: 2048, body_sha256_from: before.record.body.repeat(64),
        body_sha256_to: entry.record.body.repeat(64), screenshot_changed: false, truncated: false } }];
  });
  const latest = history.at(-1);
  const state = !latest ? "no-captures" : captures.at(-1).comparison === "baseline" ? "baseline" : captures.at(-1).comparison;
  const reason = { "no-captures": "WEB_NO_CAPTURES", baseline: "WEB_BASELINE_RECORDED", unchanged: "WEB_CONTENT_UNCHANGED", changed: "WEB_CONTENT_CHANGED" }[state];
  const result = { derivation_version: "oaw.web-monitoring.derivation.v1", as_of: new Date().toISOString(), watch_state: state,
    reason_codes: [reason], limitations: ["REACHABILITY_NOT_INFERRED", "SCRIPT_HOST_OWNERSHIP_NOT_INFERRED"],
    latest_capture_id: latest?.capture_id ?? null, baseline_capture_id: history[0]?.capture_id ?? null, content_hash: latest ? latest.record.body.repeat(64) : null,
    unattributed_script_hosts: latest ? unattributed(latest) : [], latest_scripts: latest ? scriptsOf(latest) : [], dynamic: false, captures, changes,
    capture_count: captures.length, change_count: changes.length, history_truncated: false, withheld_captures: 0,
    exposure_inference: "none", ownership_inference: "none", decision_input: "not-used" };
  const view = { site_id: watch.site_id, watch, integrity_state: "consistent", captures_total: captures.length, exposure_context: null,
    scope: { scope_id: monitoringScope, reason_code: "SCOPE_AUTHORIZED", current: true }, result };
  if (!monitoringScopeExpired) return view;
  // An expired scope approval withholds every capture and change, as the backend does.
  return { ...view, scope: { scope_id: monitoringScope, reason_code: "SCOPE_EXPIRED", current: false }, result: { ...result,
    watch_state: "unknown", reason_codes: ["WEB_SCOPE_NOT_CURRENT"], latest_capture_id: null, baseline_capture_id: null, content_hash: null,
    unattributed_script_hosts: [], latest_scripts: [], captures: [], changes: [], capture_count: 0, change_count: 0, withheld_captures: captures.length } };
}
const monitoringRoute = /^\/api\/v1\/sites\/([^/]+)\/web-monitoring\/watches(?:\/([^/]+)(?:\/([^/]+))?)?$/;
async function monitoringFixture(request, path, searchParams, response) {
  const reply = (status, body) => {
    response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    response.end(JSON.stringify(body));
  };
  const [, rawSite = "", watchId, action] = monitoringRoute.exec(path) ?? [];
  const siteId = decodeURIComponent(rawSite);
  const text = Buffer.concat(await Array.fromAsync(request)).toString();
  let body;
  try { body = text ? JSON.parse(text) : undefined; } catch { body = null; }
  // Only names, header presence and the rebuilt body shape are recorded; no secret value is kept.
  monitoringRequests.push({ method: request.method, site: siteId, watch: watchId ?? null, action: action ?? null,
    query: searchParams.toString(), cookieNames: (request.headers.cookie ?? "").split(";").map(part => part.trim().split("=")[0]).filter(Boolean),
    extraHeaders: ["authorization", "x-openassetwatch-admin-token", "x-forwarded-for"].filter(name => Object.hasOwn(request.headers, name)),
    csrf: request.headers["x-openassetwatch-csrf"] === "session-csrf-fixture", origin: request.headers.origin === origin,
    bodyKeys: body && typeof body === "object" ? Object.keys(body).sort() : [], body: body ?? null });
  const active = request.headers.cookie === "__Host-oaw_session=operator-fixture" && !operatorFixtureExpired && !fixtureSessionRevoked;
  if (!active) return reply(401, { code: operatorFixtureExpired ? "session_expired" : "authentication_required" });
  const granted = monitoringPermissions(monitoringGrants[siteId]);
  const watch = monitoringWatches.find(item => item.site_id === siteId && item.watch_id === watchId);
  if (request.method === "GET") {
    if (!granted.includes("exposure.read") || !granted.includes("scope.read")) return reply(404, { detail: "site not found" });
    if (watchId === undefined) {
      if (searchParams.toString() !== "limit=200") return reply(400, { code: "invalid_query" });
      const items = monitoringWatches.filter(item => item.site_id === siteId);
      return reply(200, { items, total: items.length, limit: 200, offset: 0, truncated: false });
    }
    return watch && !action ? reply(200, monitoringView(watch)) : reply(404, { detail: "watch not found" });
  }
  if (request.method !== "POST" || !["pause", "resume"].includes(action)) return reply(405, { detail: "Method Not Allowed" });
  if (request.headers.origin !== origin || request.headers["x-openassetwatch-csrf"] !== "session-csrf-fixture") return reply(403, { code: "csrf_failed" });
  if (!granted.includes("exposure.manage") || !granted.includes("scope.read")) return reply(403, { code: "permission_denied" });
  if (!watch) return reply(404, { code: "not_found" });
  if (!body || JSON.stringify(Object.keys(body).sort()) !== JSON.stringify(["expected_revision", "reason"])) return reply(422, { code: "invalid_request" });
  if (body.expected_revision !== watch.revision) return reply(409, { code: "revision_conflict" });
  watch.enabled = action === "resume";
  watch.revision += 1;
  watch.updated_at = new Date().toISOString();
  const digest = "d".repeat(64);
  return reply(200, { watch, capture: null, replayed: false, event: { event_id: watch.revision, watch_id: watch.watch_id, site_id: watch.site_id,
    revision: watch.revision, event_type: action === "pause" ? "paused" : "resumed", capture_id: null, subject_digest: digest,
    actor_id: monitoringOperator, reason: body.reason, occurred_at: watch.updated_at, previous_digest: digest, event_digest: digest } });
}

async function operatorFixture(request, path, response) {
  const instant = seconds => new Date(Date.now() + seconds * 1000).toISOString();
  const presented = request.headers.cookie?.includes("__Host-oaw_session=operator-fixture");
  const active = presented && !operatorFixtureExpired && !fixtureSessionRevoked;
  const session = {
    account: { operator_id: `opr_${"4".repeat(32)}`, username: "fixture-operator", display_name: "Fixture operator", must_change_password: temporaryPassword },
    ...fixtureGrants(),
    csrf_token: "session-csrf-fixture", authenticated_at: fixtureAuthenticatedAt, idle_expires_at: instant(1800), expires_at: instant(28800),
  };
  const cookie = (name, value, extra = "") => `${name}=${value}; Secure; HttpOnly; SameSite=Strict; Path=/${extra}`;
  const reply = (status, body, headers = {}) => {
    response.writeHead(status, { "Content-Type": "application/json", ...headers });
    response.end(body ? JSON.stringify(body) : undefined);
  };
  if (request.headers["x-openassetwatch-admin-token"] || request.headers.authorization) return reply(400, { code: "ambiguous_principal" });
  const licensePresented = licenseSessionFor(request);
  if (licensePresented && !path.endsWith("/login-challenge") && !path.endsWith("/login")) {
    if (request.method === "POST" && !path.endsWith("/reauthenticate") && request.headers.origin !== origin) return reply(403, { code: "csrf_failed" });
    return licenseAuthFixture(request, path, response, licensePresented);
  }
  if (path.endsWith("/session")) return active ? reply(200, session)
    : reply(401, { code: operatorFixtureExpired ? "session_expired" : "authentication_required" });
  if (path.endsWith("/login-challenge")) return reply(200, { login_token: "challenge-csrf-fixture", expires_at: instant(60) },
    { "Set-Cookie": cookie("__Host-oaw_login", "challenge-fixture") });
  if (request.method !== "POST" || request.headers.origin !== origin) return reply(403, { code: "csrf_failed" });
  if (path.endsWith("/login")) {
    if (rejectNextFixtureLogin) {
      rejectNextFixtureLogin = false;
      return reply(403, { code: "csrf_failed" });
    }
    if (!request.headers.cookie?.includes("__Host-oaw_login=challenge-fixture") || request.headers["x-openassetwatch-csrf"] !== "challenge-csrf-fixture") {
      return reply(403, { code: "csrf_failed" });
    }
    const chunks = await Array.fromAsync(request);
    const credentials = JSON.parse(Buffer.concat(chunks).toString());
    if (Object.hasOwn(licenseAccounts, credentials.username)) return licenseAuthFixture(request, path, response, {}, credentials);
    const { username, password } = credentials;
    if (username !== "fixture-operator" || password !== fixturePassword) return reply(401, { code: "invalid_credentials" });
    // A new sign-in issues a new session: earlier expiry or revocation no longer applies.
    operatorFixtureExpired = false;
    fixtureSessionRevoked = false;
    fixtureAuthenticatedAt = new Date().toISOString();
    return reply(200, { ...session, authenticated_at: fixtureAuthenticatedAt }, { "Set-Cookie": [cookie("__Host-oaw_session", "operator-fixture"), cookie("__Host-oaw_login", "", "; Max-Age=0")] });
  }
  if (!active || request.headers["x-openassetwatch-csrf"] !== "session-csrf-fixture") return reply(403, { code: "csrf_failed" });
  if (path.endsWith("/password")) {
    const chunks = await Array.fromAsync(request);
    const { current_password, new_password } = JSON.parse(Buffer.concat(chunks).toString());
    const expectedNewPassword = fixturePassword === initialFixturePassword ? changedFixturePassword : initialFixturePassword;
    if (current_password !== fixturePassword || new_password !== expectedNewPassword) return reply(401, { code: "invalid_credentials" });
    fixturePassword = new_password;
    temporaryPassword = false;
    return reply(200, { ...session, account: { ...session.account, must_change_password: false } });
  }
  if (path.endsWith("/logout")) return reply(204, undefined, { "Set-Cookie": cookie("__Host-oaw_session", "", "; Max-Age=0") });
  return reply(404, { detail: "Unknown fixture route" });
}

// Synthetic site-scoped asset ownership, shaped like the backend contract. The actor always comes from the session,
// never the body; reads need `inventory.read` and changes `ownership.manage` on a site the session can see, and an
// ungranted site is refused as not found. Only names, counts and header names are recorded.
const fixtureOperators = {
  me: { operator_id: `opr_${"4".repeat(32)}`, display_name: "Fixture operator" },
  responder: { operator_id: `opr_${"5".repeat(32)}`, display_name: "Fixture responder" },
  peer: { operator_id: `opr_${"6".repeat(32)}`, display_name: "Fixture peer" },
  admin: { operator_id: `opr_${"7".repeat(32)}`, display_name: "Fixture administrator" },
};
const ownedAsset = "fixture-owned-asset";
const secondSiteAsset = "second-site-asset";
const foreignSite = "another-fixture-site";
const foreignAsset = "other-site-asset";
const ownerRequests = [];
const ownerReceipts = new Map();
let ownerRecords = new Map();
let ownerSequence = 0;
let ownerEventSequence = 0;
let ownerFailNextWrite = false;
let ownerForeignAnswer = false;
// When set, the list answer stays on the requested site but carries one extra link that breaks a requested filter:
// another owner, another asset, another role, or a removed link while removed links were not requested.
let ownerListStray = null;
const ownerCandidates = {
  [site]: [{ ...fixtureOperators.responder, site_role: "responder" }, { ...fixtureOperators.peer, site_role: "viewer" }],
  [secondSite]: [{ ...fixtureOperators.peer, site_role: "viewer" }],
  [foreignSite]: [{ ...fixtureOperators.responder, site_role: "reviewer" }],
};
const ownerKey = (siteId, assetId) => `${siteId}\n${assetId}`;
const ownerId = prefix => `${prefix}_${String(++ownerSequence).padStart(32, "0")}`;
function ownerEvent(record, link, action, actor, actorRole, previousRole = null) {
  record.revision += 1;
  record.events.unshift({ event_id: ++ownerEventSequence, site_id: link.site_id, asset_id: link.asset_id, link_id: link.link_id,
    revision: record.revision, action, role: link.role, previous_role: previousRole, reason: link.reason, owner: link.owner, actor,
    actor_role: actorRole, occurred_at: new Date().toISOString() });
}
function ownerAssign(record, siteId, assetId, owner, role, reason, actor, actorRole) {
  const link = { link_id: ownerId("aol"), site_id: siteId, asset_id: assetId, role, state: "active", eligibility: "eligible", source: "operator",
    reason, owner, assigned_by: actor, assigned_at: new Date().toISOString(), removed_by: null, removed_at: null };
  record.links.push(link);
  ownerEvent(record, link, "assigned", actor, actorRole);
}
function resetOwnerFixture() {
  ownerRecords = new Map([[site, ownedAsset], [secondSite, secondSiteAsset], [foreignSite, foreignAsset]]
    .map(([siteId, assetId]) => [ownerKey(siteId, assetId), { site_id: siteId, asset_id: assetId, revision: 0, links: [], events: [] }]));
  ownerAssign(ownerRecords.get(ownerKey(site, ownedAsset)), site, ownedAsset, fixtureOperators.responder, "responsible",
    "Synthetic seed owner", fixtureOperators.admin, "administrator");
  ownerAssign(ownerRecords.get(ownerKey(secondSite, secondSiteAsset)), secondSite, secondSiteAsset, fixtureOperators.peer, "accountable",
    "Synthetic second-site owner", fixtureOperators.admin, "administrator");
  ownerReceipts.clear();
  ownerRequests.length = 0;
  ownerFailNextWrite = false;
  ownerForeignAnswer = false;
  ownerListStray = null;
}
// A change made by someone else while the page is open: the page's expected revision becomes stale.
function ownerExternalRoleChange() {
  const record = ownerRecords.get(ownerKey(site, ownedAsset));
  const link = record.links.find(item => item.owner.operator_id === fixtureOperators.responder.operator_id);
  const previous = link.role;
  link.role = "stakeholder";
  ownerEvent(record, link, "role_changed", fixtureOperators.admin, "administrator", previous);
}
function ownerDetail(record) {
  const owners = record.links.map(link => ({ ...link }));
  const responsibility = !owners.length ? "unowned" : owners.some(link => link.role === "accountable") ? "accountable" : "no_accountable";
  return { site_id: record.site_id, asset_id: record.asset_id, revision: record.revision, responsibility, owners };
}

async function ownerFixture(request, siteId, operation, query, response) {
  const reply = (status, body) => {
    response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    response.end(JSON.stringify(body));
  };
  const chunks = request.method === "POST" ? await Array.fromAsync(request) : [];
  let body;
  try { body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : undefined; } catch { body = null; }
  const header = name => request.headers[name];
  ownerRequests.push({ method: request.method, site: siteId, operation, query: Object.fromEntries(query),
    cookieNames: (header("cookie") ?? "").split(";").map(part => part.trim().split("=")[0]).filter(Boolean),
    extraHeaders: ["authorization", "x-openassetwatch-admin-token", "x-forwarded-for"].filter(name => Object.hasOwn(request.headers, name)),
    csrf: header("x-openassetwatch-csrf") === "session-csrf-fixture", origin: header("origin") === origin,
    idempotencyKey: header("idempotency-key"), bodyKeys: body && typeof body === "object" ? Object.keys(body).sort() : [] });
  if (header("cookie") !== "__Host-oaw_session=operator-fixture" || fixtureSessionRevoked || operatorFixtureExpired) {
    return reply(401, { code: operatorFixtureExpired ? "session_expired" : "authentication_required" });
  }
  const grants = fixtureGrants();
  const grant = grants.sites.find(entry => entry.site_id === siteId);
  const known = Object.hasOwn(ownerCandidates, siteId);
  if (!known || (!grants.administrator && !grant)) return reply(404, { detail: "site not found" });
  const can = permission => grants.administrator ? grants.global_permissions.includes(permission) : grant.permissions.includes(permission);
  const actorRole = grants.administrator ? "administrator" : grant.role;
  if (request.method === "GET") {
    if (!can("inventory.read")) return reply(403, { code: "permission_denied" });
    const records = [...ownerRecords.values()].filter(record => record.site_id === siteId);
    const asset = query.get("asset_id");
    if (operation === "candidates") return reply(200, { site_id: siteId, items: ownerCandidates[siteId] });
    if (operation === "") {
      if (ownerForeignAnswer) return reply(200, { site_id: foreignSite, items: [], total: 0, limit: 100, offset: 0 });
      const items = records.flatMap(record => record.links).filter(link => (!asset || link.asset_id === asset)
        && (!query.has("owner_id") || link.owner.operator_id === query.get("owner_id")) && (!query.has("role") || link.role === query.get("role")));
      if (ownerListStray) {
        const filteredOwner = Object.values(fixtureOperators).find(operator => operator.operator_id === query.get("owner_id"));
        const filteredRole = query.get("role") ?? "informed";
        const stray = { link_id: ownerId("aol"), site_id: siteId, asset_id: asset || ownedAsset, role: filteredRole, state: "active",
          eligibility: "eligible", source: "operator", reason: "Synthetic stray link", owner: { ...(filteredOwner ?? fixtureOperators.peer) },
          assigned_by: { ...fixtureOperators.admin }, assigned_at: new Date().toISOString(), removed_by: null, removed_at: null };
        if (ownerListStray === "owner") stray.owner = { ...(filteredOwner === fixtureOperators.responder ? fixtureOperators.peer : fixtureOperators.responder) };
        if (ownerListStray === "asset") stray.asset_id = "fixture-unrequested-asset";
        if (ownerListStray === "role") stray.role = filteredRole === "responsible" ? "informed" : "responsible";
        if (ownerListStray === "removed") Object.assign(stray, { state: "removed", removed_by: { ...fixtureOperators.admin }, removed_at: new Date().toISOString() });
        items.push(stray);
      }
      return reply(200, { site_id: siteId, items, total: items.length, limit: 100, offset: 0 });
    }
    const record = ownerRecords.get(ownerKey(siteId, asset));
    if (!record) return reply(404, { detail: "asset not found" });
    if (operation === "asset") return reply(200, ownerDetail(record));
    if (operation === "history") return reply(200, { site_id: siteId, asset_id: asset, items: record.events, total: record.events.length, limit: 50, offset: 0 });
    return reply(404, { detail: "Unknown fixture route" });
  }
  if (request.method !== "POST") return reply(405, { detail: "method not allowed" });
  if (header("origin") !== origin || header("x-openassetwatch-csrf") !== "session-csrf-fixture") return reply(403, { code: "csrf_failed" });
  if (!can("ownership.manage")) return reply(403, { code: "permission_denied" });
  const key = header("idempotency-key");
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(key ?? "")) return reply(400, { code: "idempotency_key_required" });
  const receipt = ownerReceipts.get(key);
  if (receipt) return reply(200, { replayed: true, asset: receipt });
  const [linkId, action] = operation === "assign" ? [undefined, "assign"] : operation.split("/");
  const fields = { assign: ["asset_id", "expected_revision", "owner_id", "reason", "role"], role: ["expected_revision", "reason", "role"],
    remove: ["expected_revision", "reason"] }[action];
  if (!fields || !body || JSON.stringify(Object.keys(body).sort()) !== JSON.stringify(fields)) return reply(422, { detail: "invalid request" });
  const record = action === "assign" ? ownerRecords.get(ownerKey(siteId, body.asset_id))
    : [...ownerRecords.values()].find(item => item.site_id === siteId && item.links.some(link => link.link_id === linkId));
  if (!record) return reply(404, { detail: "not found" });
  if (body.expected_revision !== record.revision) return reply(409, { code: "revision_conflict" });
  const actor = fixtureOperators.me;
  if (action === "assign") {
    const owner = ownerCandidates[siteId].find(candidate => candidate.operator_id === body.owner_id);
    if (!owner) return reply(409, { code: "owner_ineligible" });
    if (record.links.some(link => link.owner.operator_id === owner.operator_id)) return reply(409, { code: "owner_already_assigned" });
    if (body.role === "accountable" && record.links.some(link => link.role === "accountable")) return reply(409, { code: "accountable_taken" });
    ownerAssign(record, siteId, record.asset_id, { operator_id: owner.operator_id, display_name: owner.display_name }, body.role, body.reason, actor, actorRole);
  } else {
    const link = record.links.find(item => item.link_id === linkId);
    if (action === "role") {
      if (link.role === body.role) return reply(409, { code: "no_change" });
      const previous = link.role;
      link.role = body.role;
      link.reason = body.reason;
      ownerEvent(record, link, "role_changed", actor, actorRole, previous);
    } else {
      record.links = record.links.filter(item => item !== link);
      ownerEvent(record, { ...link, reason: body.reason }, "removed", actor, actorRole);
    }
  }
  const detail = ownerDetail(record);
  ownerReceipts.set(key, detail);
  // The change is applied and its receipt kept; only the answer is lost, as after a dropped connection.
  if (ownerFailNextWrite) {
    ownerFailNextWrite = false;
    return reply(502, { detail: "fixture answer lost" });
  }
  return reply(200, { replayed: false, asset: detail });
}

// Synthetic stand-ins for the duplicate review, retest queue and notification backends. They apply the backend's own
// session, CSRF, origin and site-grant checks so the run shows what each same-origin bridge forwards and refuses.
// Only route, site, header names, body keys and the CSRF/origin verdict are recorded, never a value.
const fixtureOperator = `opr_${"4".repeat(32)}`;
const fixtureFinding = `fnd_${"1".repeat(32)}`;
const fixtureFindingUpdatedAt = new Date(Date.now() - 3_600_000).toISOString();
const moduleRequests = [];
// The reply status of each recorded module request, by the same index, once its exchange closes ("aborted" if it
// closed unanswered). Kept apart so the recorded requests keep their shape.
const moduleReplies = [];
const fixtureRetests = [];
let denyModuleSite = false;
let leakForeignDuplicates = false;
let duplicatesRefreshed = false;

function fixtureAllows(siteId, permission, globalPermission) {
  const grants = fixtureGrants();
  if (globalPermission) return grants.administrator && grants.global_permissions.includes(globalPermission);
  return grants.administrator || grants.sites.some(grant => grant.site_id === siteId && grant.permissions.includes(permission));
}

function duplicateCandidate(owner, now) {
  const asset = asset_id => ({ asset_id, hostname: "fixture-duplicate-host", primary_ip: "192.0.2.10", mac: "02:00:00:00:00:01", os: null,
    platform: "Linux", source_agent_id: "fixture-agent", last_seen_at: now, missing: false });
  return { candidate_id: `adc_${"b".repeat(32)}`, site_id: owner, state: "open", revision: 1, confidence: "high", score: 90,
    signals: [{ code: "agent-id", weight: 60, value: "fixture-agent" }, { code: "mac", weight: 30, value: "02:00:00:00:00:01" }],
    conflicts: [], blocking: false, requires_acknowledgement: false, dismissed_reason: null,
    assets: [asset("fixture-dup-a"), asset("fixture-dup-b")], last_refreshed_at: now };
}

async function moduleFixture(request, path, query, response) {
  const now = new Date().toISOString();
  const raw = request.method === "POST" ? Buffer.concat(await Array.fromAsync(request)).toString() : "";
  const body = raw ? JSON.parse(raw) : undefined;
  const scoped = /^\/api\/v1\/sites\/([^/]+)\/(.+)$/.exec(path);
  const siteId = scoped ? decodeURIComponent(scoped[1]) : site;
  const route = scoped ? scoped[2] : "finding";
  const csrf = request.headers["x-openassetwatch-csrf"];
  moduleRequests.push({ method: request.method, route, site: siteId,
    cookieNames: (request.headers.cookie ?? "").split(";").map(part => part.trim().split("=")[0]).filter(Boolean),
    csrf: csrf === undefined ? "none" : csrf === "session-csrf-fixture" ? "session" : "other",
    origin: request.headers.origin === undefined ? "none" : request.headers.origin === origin ? "frontend" : "other",
    extraHeaders: ["authorization", "x-openassetwatch-admin-token", "x-forwarded-for"].filter(name => Object.hasOwn(request.headers, name)),
    bodyKeys: body && typeof body === "object" ? Object.keys(body).sort() : [] });
  const index = moduleRequests.length - 1;
  response.once("close", () => { moduleReplies[index] = response.writableFinished ? response.statusCode : "aborted"; });
  const reply = (status, value) => {
    response.writeHead(status, { "Content-Type": "application/json" });
    response.end(JSON.stringify(value));
  };
  const active = !operatorFixtureExpired && !fixtureSessionRevoked && request.headers.cookie === "__Host-oaw_session=operator-fixture";
  if (!active) return reply(401, { code: operatorFixtureExpired ? "session_expired" : "authentication_required" });
  if (request.method === "POST" && (csrf !== "session-csrf-fixture" || request.headers.origin !== origin)) return reply(403, { code: "csrf_failed" });
  // Upstream refusal text must never reach the browser: the bridges answer with their own fixed text.
  const forbidden = () => reply(403, { code: "forbidden", detail: "Fixture upstream refusal text" });
  const notFound = () => reply(404, { code: "not_found" });
  if (denyModuleSite) return forbidden();

  if (route === "finding") {
    if (!fixtureAllows(site, "work.read")) return forbidden();
    if (path !== `/api/v1/findings/${fixtureFinding}`) return notFound();
    return reply(200, { finding_id: fixtureFinding, site_id: site, status: "active", updated_at: fixtureFindingUpdatedAt, title: "Fixture retest finding" });
  }

  if (route.startsWith("asset-duplicates")) {
    if (!fixtureAllows(siteId, "inventory.read")) return forbidden();
    const owner = leakForeignDuplicates ? "another-fixture-site" : siteId;
    if (route === "asset-duplicates" && request.method === "GET") {
      const state = query.get("state");
      const items = duplicatesRefreshed && (state === "open" || state === "all") ? [duplicateCandidate(owner, now)] : [];
      return reply(200, { site_id: owner, total: items.length, offset: 0, items });
    }
    if (route === "asset-duplicates/merges" && request.method === "GET") return reply(200, { site_id: owner, total: 0, items: [] });
    if (route === "asset-duplicates/refresh" && request.method === "POST") {
      if (!fixtureAllows(siteId, undefined, "identity.manage")) return forbidden();
      const detected = duplicatesRefreshed ? 0 : 1;
      duplicatesRefreshed = true;
      return reply(200, { site_id: siteId, detected, evidence_changed: 0, reopened: 0, superseded: 0, unchanged: 1 - detected, retired_reobserved: 0 });
    }
    return notFound();
  }

  if (route.startsWith("remediation/retests")) {
    if (!fixtureAllows(siteId, "work.read")) return forbidden();
    const own = fixtureRetests.filter(entry => entry.request.site_id === siteId);
    if (route === "remediation/retests/query" && request.method === "POST") {
      return reply(200, { site_id: siteId, items: own.map(entry => entry.request), total: own.length, offset: 0, truncated: false });
    }
    if (route === "remediation/retests" && request.method === "POST") {
      if (!fixtureAllows(siteId, "work.update")) return forbidden();
      const expected = ["expected_finding_status", "expected_finding_updated_at", "finding_id", "idempotency_key", "method"];
      if (JSON.stringify(Object.keys(body).filter(key => key !== "note").sort()) !== JSON.stringify(expected)) return reply(422, { code: "invalid_request" });
      const replayed = own.find(entry => entry.key === body.idempotency_key);
      if (replayed) return reply(200, { request: replayed.request, replayed: true });
      if (body.finding_id !== fixtureFinding) return notFound();
      if (body.expected_finding_status !== "active" || body.expected_finding_updated_at !== fixtureFindingUpdatedAt) return reply(409, { code: "stale_finding" });
      if (own.some(entry => entry.request.finding_id === body.finding_id && ["queued", "claimed", "submitted"].includes(entry.request.state))) {
        return reply(409, { code: "retest_already_active" });
      }
      const created = { request_id: `rrt_${"a".repeat(32)}`, site_id: siteId, finding_id: body.finding_id, method: body.method, state: "queued",
        revision: 1, attempts: 0, max_attempts: 3, available_at: now, assignee_operator_id: null, lease_owner: null, lease_expires_at: null,
        last_error_code: null, observation: null, evidence: null, submitted_by: null, submitted_at: null, review_outcome: null,
        reviewed_by: null, reviewed_at: null, created_by: fixtureOperator, created_at: now, updated_at: now,
        finding_status_at_request: "active", finding_status: "active", finding_effect: "none" };
      fixtureRetests.push({ key: body.idempotency_key, request: created });
      return reply(201, { request: created, replayed: false });
    }
    const viewed = /^remediation\/retests\/(rrt_[0-9a-f]{32})\/view$/.exec(route);
    const entry = viewed && request.method === "POST" && own.find(item => item.request.request_id === viewed[1]);
    if (!entry) return notFound();
    return reply(200, { request: entry.request, events_total: 1, events_truncated: false, events: [{ event_id: 1,
      request_id: entry.request.request_id, site_id: siteId, revision: 1, event_type: "requested", from_state: null, to_state: "queued",
      actor_kind: "operator", actor_id: fixtureOperator, attempt: 0, detail: {}, occurred_at: entry.request.created_at }] });
  }

  if (route.startsWith("remediation-notifications/")) {
    if (!fixtureAllows(siteId, "work.read")) return forbidden();
    const view = route.slice("remediation-notifications/".length);
    const event = `rne_${"c".repeat(32)}`;
    const page = items => ({ site_id: siteId, items, total: items.length, offset: 0, truncated: false });
    if (view === "settings" && request.method === "GET") {
      return reply(200, { site_id: siteId, enabled: true, event_types: ["work_item_created"], revision: 1, transport: "fake",
        external_channels: "off", status: "experimental" });
    }
    if (view === "events" && request.method === "GET") {
      // One queued remediation event, replayed once: the replay is counted, not delivered twice.
      return reply(200, page([{ event_id: event, event_type: "work_item_created", source_id: `fwi_${"d".repeat(32)}`, source_revision: 1,
        disposition: "queued", occurred_at: now, recorded_at: now, replay_count: 1, redactions: [],
        deliveries: { pending: 1, delivering: 0, delivered: 0, dead: 0, cancelled: 0 } }]));
    }
    if (view === "deliveries" && request.method === "GET") {
      const status = query.get("status");
      return reply(200, page(status && status !== "pending" ? [] : [{ delivery_id: `rnd_${"e".repeat(32)}`, event_id: event,
        recipient_id: null, operator_id: null, channel: "in_app", status: "pending", attempts: 0, max_attempts: 5, manual_retries: 0,
        next_attempt_at: now, last_error_code: null, outcome_reason: null, delivered_at: null, updated_at: now, history: [] }]));
    }
    if (view === "preview" && request.method === "POST") {
      return reply(200, { site_id: siteId, event_type: body.event_type, source: "sample", subject: "Fixture remediation work opened",
        text: "Synthetic preview text.", html: '<p>Synthetic preview</p><img src="x" onerror="window.__oawPreviewInjected = true">',
        template_version: "oaw.remediation_notification.v1", redactions: [], eligible_recipients: null });
    }
    return notFound();
  }
  return notFound();
}

// ----- License policy: synthetic loopback copy of the mounted backend contracts -------------------------------------
// Mirrors app.license_policy_api, app.license_policy_store and the operator session view (operator_access_api._view):
// the same check order, status codes, refusal codes, reply shapes, Python ISO timestamps and no-store on every answer.
// The browser reaches it only through the real Next bridge; nothing on the license path is intercepted or rewritten.
const licenseSites = { [site]: "Fixture site", [secondSite]: "Second fixture site", "another-fixture-site": "Other fixture site" };
const viewerPermissions = ["inventory.read", "findings.read", "decisions.read", "exposure.read", "scope.read",
  "importance.read", "work.read", "verification.read", "metrics.read"];
const reviewerPermissions = [...viewerPermissions, "work.update", "findings.acknowledge", "advisor.query",
  "findings.suppress", "scope.manage", "exposure.manage", "importance.manage"];
const rolePermissions = { viewer: viewerPermissions, reviewer: reviewerPermissions };
// Administrators hold the backend administrator set declared once above (operator_access._ADMINISTRATOR).
const licenseAccounts = {
  "license-admin": { password: "license-admin-password", display: "License administrator", administrator: true, grants: {} },
  "license-reviewer": { password: "license-reviewer-password", display: "License reviewer", administrator: false, grants: { [site]: "reviewer" } },
  "license-viewer": { password: "license-viewer-password", display: "License viewer", administrator: false, grants: { [site]: "viewer" } },
};
const licenseSessions = new Map();
const licenseControl = { staleLogin: false, revokeOnWrite: false };
const licenseUpstream = [];
const licenseReauthentications = [];
const pyTime = (date = new Date()) => date.toISOString().replace("Z", "000+00:00");
const sha256 = value => createHash("sha256").update(value).digest("hex");
const hexOf = label => sha256(`fixture:${label}`);
const licenseState = Object.fromEntries(Object.keys(licenseSites).map(id => [id,
  { revisions: [], findings: new Map(), evaluations: [], declarations: [] }]));
// Current protected declarations of the main site: four components on two assets; the test policy denies two.
function licenseDeclarations(generation, packages) {
  return [
    { asset_key: "fixture-asset-key-1", asset_id: "fixture-asset", artifact: hexOf("artifact-1"), digest: hexOf(`decl-1-${generation}`),
      generation, packages: packages.filter(p => p.asset === 1) },
    { asset_key: "fixture-asset-key-2", asset_id: "fixture-asset-2", artifact: hexOf("artifact-2"), digest: hexOf(`decl-2-${generation}`),
      generation, packages: packages.filter(p => p.asset === 2) },
  ];
}
const allLicensePackages = [
  { asset: 1, purl: "pkg:npm/fixture-copyleft@1.2.0", license: "GPL-3.0-only" },
  { asset: 1, purl: "pkg:npm/fixture-permissive@4.0.1", license: "MIT" },
  { asset: 2, purl: "pkg:npm/fixture-network@2.0.0", license: "AGPL-3.0-only" },
  { asset: 2, purl: "pkg:npm/fixture-unlisted@0.3.0", license: "BSD-3-Clause" },
];
licenseState[site].declarations = licenseDeclarations(1, allLicensePackages);
const fingerprint = declarations => sha256(JSON.stringify(["oaw.license-policy.evidence.v1",
  declarations.map(d => [d.asset_key, d.artifact, d.digest, d.generation]).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))]));
const revisionView = (siteId, r) => r && ({ site_id: siteId, revision: r.revision, state: r.state, rules: { deny: r.deny, allow: r.allow },
  digest: r.digest, proposed_at: r.proposed_at, decided_at: r.decided_at, decision_reason: r.decision_reason });
const findingView = (siteId, f) => ({ site_id: siteId, finding_key: f.finding_key, asset_id: f.asset_id, component: f.component,
  denied_licenses: f.denied_licenses, status: f.status, evidence_state: f.evidence_state, revision: f.revision, versions: f.versions,
  evidence: f.evidence, first_policy_revision: f.first_policy_revision, last_policy_revision: f.last_policy_revision,
  first_seen_at: f.first_seen_at, updated_at: f.updated_at, closed_at: f.closed_at, close_reason: f.close_reason });

function licenseSessionView(entry) {
  const account = licenseAccounts[entry.username];
  const sites = account.administrator
    ? Object.entries(licenseSites).sort().map(([site_id, name]) => ({ site_id, name, role: "reviewer", permissions: [...reviewerPermissions].sort() }))
    : Object.entries(account.grants).sort().map(([site_id, role]) => ({ site_id, name: licenseSites[site_id], role, permissions: [...rolePermissions[role]].sort() }));
  const later = seconds => pyTime(new Date(Date.now() + seconds * 1000));
  return { account: { operator_id: `opr_${sha256(entry.username).slice(0, 32)}`, username: entry.username, display_name: account.display,
    must_change_password: false }, administrator: account.administrator, global_permissions: account.administrator ? administratorPermissions : [],
  sites, csrf_token: entry.csrf, authenticated_at: pyTime(entry.authenticatedAt), idle_expires_at: later(1800), expires_at: later(28800) };
}

function licenseSessionFor(request) {
  const token = /(?:^|;\s*)__Host-oaw_session=(license-[a-z0-9-]+)/.exec(request.headers.cookie ?? "")?.[1];
  return token ? { token, entry: licenseSessions.get(token) } : undefined;
}

function licenseReply(response, status, body) {
  response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  response.end(JSON.stringify(body));
}

// Session, login and logout for the license accounts (operator_access_api: _session, _csrf, login, logout).
async function licenseAuthFixture(request, path, response, presented, body) {
  const cookie = (name, value, extra = "") => `${name}=${value}; Secure; HttpOnly; SameSite=Strict; Path=/${extra}`;
  if (path.endsWith("/login")) {
    const { username, password } = body;
    const account = licenseAccounts[username];
    if (!account || password !== account.password) return licenseReply(response, 401, { detail: "invalid credentials", code: "invalid_credentials" });
    const token = `license-${randomUUID()}`;
    const entry = { username, csrf: `csrf-${randomUUID()}`, active: true, expired: false,
      authenticatedAt: new Date(Date.now() - (licenseControl.staleLogin ? 6 * 60_000 : 0)) };
    licenseSessions.set(token, entry);
    response.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store",
      "Set-Cookie": [cookie("__Host-oaw_session", token), cookie("__Host-oaw_login", "", "; Max-Age=0")] });
    return response.end(JSON.stringify(licenseSessionView(entry)));
  }
  if (path.endsWith("/reauthenticate")) return licenseReauthenticate(request, response, presented, cookie);
  const entry = presented.entry;
  if (!entry || !entry.active) return licenseReply(response, 401, entry?.expired
    ? { detail: "the session has ended; sign in again", code: "session_expired" }
    : { detail: "sign in to continue", code: "authentication_required" });
  if (path.endsWith("/session")) return licenseReply(response, 200, licenseSessionView(entry));
  if (request.headers["x-openassetwatch-csrf"] !== entry.csrf) return licenseReply(response, 403, { detail: "missing or stale CSRF token", code: "csrf_failed" });
  if (path.endsWith("/logout")) {
    entry.active = false;
    response.writeHead(204, { "Cache-Control": "no-store", "Set-Cookie": cookie("__Host-oaw_session", "", "; Max-Age=0") });
    return response.end();
  }
  return licenseReply(response, 404, { detail: "Unknown fixture route" });
}

// operator_access_api.reauthenticate: strict body (ReauthenticateRequest, validated before the route runs), then
// _session_post (origin, session, CSRF), then the password check. Success rotates the cookie token, CSRF token and
// authentication time in place (operator_access_store._rotate): the previous cookie no longer names a session.
async function licenseReauthenticate(request, response, presented, cookie) {
  const raw = Buffer.concat(await Array.fromAsync(request)).toString();
  let body;
  try { body = JSON.parse(raw); } catch { body = undefined; }
  const record = { cookieNames: (request.headers.cookie ?? "").split(";").map(part => part.trim().split("=")[0]).filter(Boolean),
    headers: Object.keys(request.headers).sort(), keys: body && typeof body === "object" ? Object.keys(body) : [],
    csrf: request.headers["x-openassetwatch-csrf"], token: presented.token };
  licenseReauthentications.push(record);
  response.on("finish", () => { record.status = response.statusCode; });
  if (request.method !== "POST") return licenseReply(response, 405, { detail: "Method Not Allowed" });
  if (!body || typeof body !== "object" || Array.isArray(body) || Object.keys(body).some(k => k !== "password")
    || typeof body.password !== "string" || body.password.length > 1024) {
    return licenseReply(response, 422, { detail: [{ type: "invalid", loc: ["body"], msg: "invalid body" }] });
  }
  if (request.headers.origin !== origin) return licenseReply(response, 403, { detail: "request origin is not trusted", code: "csrf_failed" });
  const entry = presented.entry;
  if (!entry || !entry.active) return licenseReply(response, 401, entry?.expired
    ? { detail: "the session has ended; sign in again", code: "session_expired" }
    : { detail: "sign in to continue", code: "authentication_required" });
  if (request.headers["x-openassetwatch-csrf"] !== entry.csrf) return licenseReply(response, 403, { detail: "missing or stale CSRF token", code: "csrf_failed" });
  if (body.password !== licenseAccounts[entry.username].password) {
    return licenseReply(response, 401, { detail: "the password is not correct", code: "invalid_credentials" });
  }
  const token = `license-${randomUUID()}`;
  licenseSessions.delete(presented.token);
  licenseSessions.set(token, entry);
  Object.assign(entry, { csrf: `csrf-${randomUUID()}`, authenticatedAt: new Date() });
  response.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store", "Set-Cookie": cookie("__Host-oaw_session", token) });
  return response.end(JSON.stringify(licenseSessionView(entry)));
}

function licenseRules(rules) {
  // parse_rules: deny required, only deny/allow, exact single identities, no duplicates or overlap, at most 512.
  if (!rules || typeof rules !== "object" || Array.isArray(rules) || Object.keys(rules).some(k => k !== "deny" && k !== "allow") || !("deny" in rules)) return;
  const lists = {};
  for (const kind of ["deny", "allow"]) {
    const raw = rules[kind] ?? [];
    if (!Array.isArray(raw) || raw.some(v => typeof v !== "string" || !/^[A-Za-z0-9][A-Za-z0-9.+-]*$/.test(v))) return;
    if (new Set(raw).size !== raw.length) return;
    lists[kind] = raw;
  }
  if (!lists.deny.length || lists.deny.length + lists.allow.length > 512 || lists.deny.some(v => lists.allow.includes(v))) return;
  const canonical = JSON.stringify({ allow: [...lists.allow].sort(), deny: [...lists.deny].sort() });
  return { deny: [...lists.deny].sort(), allow: [...lists.allow].sort(), digest: sha256(`oaw.license-policy.rules.v1\n${canonical}`) };
}

function licenseEvaluate(siteId, approved) {
  const state = licenseState[siteId];
  const verdicts = { denied: 0, review: 0, allowed: 0, "not-covered": 0, unresolved: 0 };
  const found = new Map();
  for (const declaration of state.declarations) {
    for (const pkg of declaration.packages) {
      const [component, version] = pkg.purl.split("@");
      const verdict = !pkg.license ? "unresolved" : approved.deny.includes(pkg.license) ? "denied"
        : approved.allow.includes(pkg.license) ? "allowed" : "not-covered";
      verdicts[verdict] += 1;
      if (verdict !== "denied") continue;
      const denied = [pkg.license];
      const key = sha256(JSON.stringify(["oaw.license-policy.finding.v1", siteId, declaration.asset_key, component, [...denied].sort()]));
      const finding = found.get(key) ?? { asset_id: declaration.asset_id, component, denied_licenses: denied, versions: [], evidence: [] };
      if (!finding.versions.includes(version)) finding.versions.push(version);
      finding.evidence.push({ artifact: declaration.artifact, digest: declaration.digest, generation: declaration.generation, purl: pkg.purl,
        version, basis: "concluded", expression: pkg.license });
      found.set(key, finding);
    }
  }
  const counts = { opened: 0, reopened: 0, updated: 0, not_current: 0, unchanged: 0 };
  const now = pyTime();
  for (const [key, finding] of [...found].sort()) {
    const evidence = JSON.stringify({ versions: finding.versions, evidence: finding.evidence });
    const current = state.findings.get(key);
    if (!current) {
      state.findings.set(key, { finding_key: key, ...finding, status: "open", evidence_state: "current", revision: 1, evidenceKey: evidence,
        first_policy_revision: approved.revision, last_policy_revision: approved.revision, first_seen_at: now, updated_at: now, closed_at: null, close_reason: null });
      counts.opened += 1;
      continue;
    }
    const counter = current.status === "closed" ? "reopened" : current.evidence_state === "not_current" || current.evidenceKey !== evidence ? "updated" : undefined;
    if (!counter) { counts.unchanged += 1; continue; }
    Object.assign(current, { status: "open", evidence_state: "current", versions: finding.versions, evidence: finding.evidence, evidenceKey: evidence,
      asset_id: finding.asset_id, last_policy_revision: approved.revision, updated_at: now, closed_at: null, close_reason: null, revision: current.revision + 1 });
    counts[counter] += 1;
  }
  for (const [key, current] of [...state.findings].sort()) {
    if (found.has(key) || current.status !== "open" || current.evidence_state !== "current") continue;
    Object.assign(current, { evidence_state: "not_current", last_policy_revision: approved.revision, updated_at: now, revision: current.revision + 1 });
    counts.not_current += 1;
  }
  const evidence_fingerprint = fingerprint(state.declarations);
  state.evaluations.push({ policy_revision: approved.revision, evidence_fingerprint });
  return { ...counts, site_id: siteId, policy_revision: approved.revision, evidence_fingerprint, declarations: state.declarations.length, verdicts };
}

// The mounted router: /api/v1/sites/{site_id}/license-policy[...], POST only, no-store on every answer.
async function licensePolicyFixture(request, path, response, siteId, rest) {
  const chunks = await Array.fromAsync(request);
  const raw = Buffer.concat(chunks).toString();
  const record = { site: siteId, rest, method: request.method, body: raw,
    cookieNames: (request.headers.cookie ?? "").split(";").map(part => part.trim().split("=")[0]).filter(Boolean),
    headers: Object.keys(request.headers).sort() };
  licenseUpstream.push(record);
  response.on("finish", () => { record.status = response.statusCode; });
  const refuse = (status, code, detail) => licenseReply(response, status, code ? { detail, code } : { detail });
  if (request.method !== "POST") return refuse(405, undefined, "Method Not Allowed");
  const route = rest === "" ? "policy" : rest === "/findings" ? "findings" : rest === "/proposals" ? "propose" : rest === "/evaluate" ? "evaluate"
    : /^\/revisions\/-?\d+\/(approve|reject)$/.test(rest) ? "decide" : /^\/findings\/[^/]+\/close$/.test(rest) ? "close" : undefined;
  if (!route) return refuse(404, undefined, "Not Found");
  // FastAPI validates a declared body before the route runs.
  let body;
  if (route === "propose" || route === "decide" || route === "close") {
    try { body = JSON.parse(raw); } catch { return refuse(422, undefined, "invalid body"); }
    const keys = route === "propose" ? ["expected_revision", "rules"] : route === "decide" ? ["digest", "reason"] : ["expected_revision", "reason"];
    const required = route === "decide" ? ["digest"] : keys;
    const printable = v => typeof v === "string" && v.length >= 1 && v.length <= 500 && v === v.trim() && /^(?:[^\p{C}\p{Z}]| )*$/u.test(v);
    const valid = body && typeof body === "object" && !Array.isArray(body) && Object.keys(body).every(k => keys.includes(k)) && required.every(k => k in body)
      && (route !== "decide" || (typeof body.digest === "string" && /^[a-f0-9]{64}$/.test(body.digest) && (body.reason === undefined || body.reason === null || printable(body.reason))))
      && (route === "decide" || (Number.isSafeInteger(body.expected_revision) && body.expected_revision >= 0))
      && (route !== "propose" || (body.rules && typeof body.rules === "object" && !Array.isArray(body.rules)))
      && (route !== "close" || printable(body.reason));
    if (!valid) return refuse(422, undefined, "validation error");
  }
  // operator_site_post: single principal, trusted origin, session, CSRF, then the site entitlement.
  const presented = licenseSessionFor(request);
  if (request.headers["x-openassetwatch-admin-token"] && presented) return refuse(400, "ambiguous_principal", "send either a session or the administrative token, not both");
  if (request.headers.origin !== origin) return refuse(403, "csrf_failed", "request origin is not trusted");
  if (!presented) return refuse(401, "authentication_required", "sign in to continue");
  const entry = presented.entry;
  if (!entry?.active) return refuse(401, "session_expired", "the session has ended; sign in again");
  if (request.headers["x-openassetwatch-csrf"] !== entry.csrf) return refuse(403, "csrf_failed", "missing or stale CSRF token");
  const account = licenseAccounts[entry.username];
  const entitled = permission => {
    if (account.administrator) {
      if (!administratorPermissions.includes(permission)) return [403, "permission_denied", "this action is not allowed"];
      return Object.hasOwn(licenseSites, siteId) ? undefined : [404, undefined, "site not found"];
    }
    const role = account.grants[siteId];
    if (!role) return [404, undefined, "site not found"];
    return rolePermissions[role].includes(permission) ? undefined : [403, "permission_denied", "this action is not allowed"];
  };
  const admin = () => entitled("policies.manage") ?? (!account.administrator ? [403, "permission_denied", "this action is not allowed"]
    : Date.now() - entry.authenticatedAt.getTime() > 5 * 60_000 ? [403, "recent_authentication_required", "confirm your password to continue"] : undefined);
  const refusal = route === "policy" || route === "findings" ? entitled("findings.read") ?? entitled("inventory.read")
    : route === "close" ? entitled("findings.suppress") : admin();
  if (refusal) return refuse(...refusal);
  const state = licenseState[siteId];
  const ok = value => licenseReply(response, 200, value);
  if (route === "policy") {
    const view = s => revisionView(siteId, state.revisions.find(r => r.state === s) ?? null);
    return ok({ site_id: siteId, latest_revision: state.revisions.length, approved: view("approved"), proposed: view("proposed") });
  }
  if (route === "findings") return ok({ site_id: siteId, findings: [...state.findings.values()].map(f => findingView(siteId, f)), more: false });
  // A write rechecks the session on its own transaction: a revocation during the request refuses it, persisting nothing.
  if (licenseControl.revokeOnWrite) {
    licenseControl.revokeOnWrite = false;
    entry.active = false;
    entry.expired = true;
    return refuse(401, "session_expired", "the session has ended; sign in again");
  }
  const approved = state.revisions.find(r => r.state === "approved");
  if (route === "propose") {
    const rules = licenseRules(body.rules);
    if (!rules) return refuse(422, "invalid_rules", "invalid rules");
    if (body.expected_revision !== state.revisions.length) return refuse(409, "revision_conflict", "the policy changed; reload and retry");
    for (const r of state.revisions) if (r.state === "proposed") Object.assign(r, { state: "superseded", decided_at: pyTime() });
    const row = { revision: state.revisions.length + 1, state: "proposed", ...rules, proposed_at: pyTime(), decided_at: null, decision_reason: null };
    state.revisions.push(row);
    return ok(revisionView(siteId, row));
  }
  if (route === "decide") {
    const [, number, decision] = /^\/revisions\/(-?\d+)\/(approve|reject)$/.exec(rest);
    const revision = Number(number);
    if (!(revision > 0)) return refuse(400, undefined, "invalid revision");
    const row = state.revisions.find(r => r.revision === revision);
    if (!row) return refuse(404, undefined, "not found");
    if (row.state !== "proposed") return refuse(409, "not_proposed", "this revision is no longer awaiting review");
    if (row.digest !== body.digest) return refuse(409, "digest_mismatch", "the reviewed rules do not match this revision");
    if (decision === "approve" && approved) approved.state = "superseded";
    Object.assign(row, { state: decision === "approve" ? "approved" : "rejected", decided_at: pyTime(), decision_reason: body.reason ?? null });
    return ok(revisionView(siteId, row));
  }
  if (route === "evaluate") {
    if (raw.length) return refuse(400, "unexpected_input", "evaluation accepts no request content");
    if (!approved) return refuse(409, "no_approved_policy", "no reviewed license policy is approved for this site");
    return ok(licenseEvaluate(siteId, approved));
  }
  const key = rest.split("/")[2];
  if (!/^[a-f0-9]{64}$/.test(key)) return refuse(400, undefined, "invalid finding");
  const finding = state.findings.get(key);
  if (!finding) return refuse(404, undefined, "not found");
  if (finding.status !== "open") return refuse(409, "not_open", "this finding is not open");
  if (finding.revision !== body.expected_revision) return refuse(409, "revision_conflict", "the finding changed; reload and retry");
  if (finding.evidence_state === "current") return refuse(409, "denied_in_current_evidence", "current declarations still contain the denied license set");
  if (!approved) return refuse(409, "no_approved_policy", "no reviewed license policy is approved for this site");
  const latest = state.evaluations.at(-1);
  if (!latest || latest.policy_revision !== approved.revision || latest.evidence_fingerprint !== fingerprint(state.declarations)) {
    return refuse(409, "evaluation_stale", "evaluate the current policy and declarations first");
  }
  const now = pyTime();
  Object.assign(finding, { status: "closed", closed_at: now, close_reason: body.reason, updated_at: now, revision: finding.revision + 1 });
  return ok(findingView(siteId, finding));
}

// Synthetic source retirement API with the backend's authority rules: administrator-only ingestion.manage, session
// CSRF and origin on writes, a recent sign-in for changes, the shown revision and one request identifier per change.
// Only the connector and the bound-credential source are enforced; the legacy source's identity is claimed by its
// submitter, so retiring it records the decision only ("not-wired").
const retirementObserved = new Date(Date.now() - 3600_000).toISOString();
const retirementRequests = [];
const retirementState = { failNextChangeAfterCommit: false, events: new Map(), refusals: new Map(), attempts: new Map() };
const retirementEffect = { new_data: "refused-and-journaled-where-guarded", historical_evidence: "preserved", findings: "unchanged",
  finding_attribution: "not-established", credentials: "unchanged", dispatch: "not-enforced" };
const enforcedIngestion = `src_${"a".repeat(32)}`;
const legacyIngestion = `src_${"b".repeat(32)}`;
const retirementSources = new Map([
  [`${site}|connector:fixture-scanner:zap`, { kind: "connector", connector_id: "fixture-scanner", tool: "zap", credentials: { active: 1, total: 2 }, records: 3 }],
  [`${site}|ingestion:${enforcedIngestion}`, { kind: "ingestion", source_id: enforcedIngestion, source_type: "endpoint-agent",
    adapter_type: "endpoint-agent", authentication_class: "bound-credential", records: 4 }],
  [`${site}|ingestion:${legacyIngestion}`, { kind: "ingestion", source_id: legacyIngestion, source_type: "legacy-collector",
    adapter_type: "python-collector", authentication_class: "legacy-shared", records: 2 }],
]);
const retirementKey = source => source?.kind === "ingestion" ? `ingestion:${source.source_id}` : `connector:${source?.connector_id}:${source?.tool}`;
const retirementEvents = scoped => retirementState.events.get(scoped) ?? [];
const retirementStatus = scoped => {
  const last = retirementEvents(scoped).at(-1);
  return last ? [last.action === "retired" ? "retired" : "active", last.revision] : ["active", 0];
};
// Another administrator's change, recorded directly so the page's shown revision becomes stale.
function recordRetirementEvent(target, key, action, requestId) {
  const scoped = `${target}|${key}`;
  const event = { revision: retirementStatus(scoped)[1] + 1, action, reason: "Recorded by another fixture administrator.",
    actor_id: `opr_${"5".repeat(32)}`, recorded_at: new Date().toISOString(), request_id: requestId };
  retirementState.events.set(scoped, [...retirementEvents(scoped), event]);
}
function recordRetirementRefusal(target, key) {
  const scoped = `${target}|${key}`;
  const refusal = { retirement_revision: retirementStatus(scoped)[1], route_name: "connectors.evidence", submission_sha256: "c".repeat(64),
    item_count: 1, refused_at: new Date().toISOString() };
  retirementState.refusals.set(scoped, [refusal, ...(retirementState.refusals.get(scoped) ?? [])]);
}
function retirementPreview(target, key, found) {
  const scoped = `${target}|${key}`;
  const [state, revision] = retirementStatus(scoped);
  const source = found.kind === "connector"
    ? { kind: "connector", connector_id: found.connector_id, tool: found.tool, source_key: key, credentials: found.credentials }
    : { kind: "ingestion", source_id: found.source_id, source_key: key, source_type: found.source_type, adapter_type: found.adapter_type,
      authentication_class: found.authentication_class, first_seen_at: retirementObserved, last_seen_at: retirementObserved };
  const enforced = found.kind === "connector" || found.authentication_class === "bound-credential";
  const refusals = retirementState.refusals.get(scoped) ?? [];
  return { site_id: target, source, evidence: { records: found.records, first_recorded_at: retirementObserved, last_recorded_at: retirementObserved },
    state, revision, effect: { ...retirementEffect, admission_enforcement: enforced ? "enforced" : "not-wired" },
    history: retirementEvents(scoped), history_total: retirementEvents(scoped).length, refusals, refusals_total: refusals.length, refusals_capped: false };
}
async function retirementFixture(request, path, response) {
  const [, encodedSite, previewPath] = /^\/api\/v1\/sites\/([^/]+)\/source-retirements(\/preview)?$/.exec(path);
  const target = decodeURIComponent(encodedSite);
  const reply = (status, body) => {
    response.writeHead(status, { "Content-Type": "application/json" });
    response.end(body === undefined ? undefined : JSON.stringify(body));
  };
  const text = request.method === "POST" ? Buffer.concat(await Array.fromAsync(request)).toString() : "";
  const body = text ? JSON.parse(text) : undefined;
  // Only names and shapes are recorded: which cookies and headers arrived and which body fields were forwarded.
  retirementRequests.push({
    method: request.method, operation: request.method === "GET" ? "list" : previewPath ? "preview" : "change", site: target,
    cookieNames: (request.headers.cookie ?? "").split(";").map(part => part.trim().split("=")[0]).filter(Boolean),
    extraHeaders: ["authorization", "x-openassetwatch-admin-token", "x-forwarded-for"].filter(name => Object.hasOwn(request.headers, name)),
    bodyKeys: body ? Object.keys(body).sort() : [], requestId: body?.request_id, expectedRevision: body?.expected_revision,
  });
  const active = !operatorFixtureExpired && !fixtureSessionRevoked && request.headers.cookie === "__Host-oaw_session=operator-fixture";
  if (!active) return reply(401, { code: operatorFixtureExpired ? "session_expired" : "authentication_required" });
  const administrator = fixtureRole === "administrator";
  const known = [site, secondSite, "another-fixture-site"].includes(target);
  if (request.method === "GET") {
    if (previewPath || !administrator || !known) return reply(404, { detail: "site not found" });
    const items = [...retirementState.events].filter(([scoped]) => scoped.startsWith(`${target}|`)).map(([scoped, events]) => ({
      source_key: scoped.slice(target.length + 1), state: retirementStatus(scoped)[0], revision: events.at(-1).revision,
      changed_at: events.at(-1).recorded_at, refused_submissions: (retirementState.refusals.get(scoped) ?? []).length, refusals_capped: false,
    }));
    return reply(200, { site_id: target, truncated: false, items });
  }
  if (request.headers.origin !== origin || request.headers["x-openassetwatch-csrf"] !== "session-csrf-fixture") return reply(403, { code: "csrf_failed" });
  if (!administrator) return reply(403, { code: "permission_denied", detail: "this action is not allowed" });
  if (!known) return reply(404, { detail: "site not found" });
  const key = retirementKey(body.source);
  const scoped = `${target}|${key}`;
  const found = retirementSources.get(scoped);
  if (previewPath) return found ? reply(200, retirementPreview(target, key, found)) : reply(404, { code: "source_not_found" });
  if (Date.now() - Date.parse(fixtureAuthenticatedAt) > 5 * 60_000) return reply(403, { code: "recent_authentication_required" });
  const asked = JSON.stringify([target, body.action, key, body.expected_revision, body.reason]);
  const prior = retirementState.attempts.get(`${target}|${body.request_id}`);
  if (prior) return prior.asked === asked ? reply(200, { ...prior.result, replayed: true }) : reply(409, { code: "request_conflict" });
  if (!found) return reply(404, { code: "source_not_found" });
  const [state, revision] = retirementStatus(scoped);
  if (body.expected_revision !== revision) return reply(409, { code: "revision_conflict" });
  if ((body.action === "retire") !== (state === "active")) return reply(409, { code: "state_conflict" });
  const event = { revision: revision + 1, action: body.action === "retire" ? "retired" : "reenabled", reason: body.reason,
    actor_id: fixtureOperatorId, recorded_at: new Date().toISOString(), request_id: body.request_id };
  retirementState.events.set(scoped, [...retirementEvents(scoped), event]);
  const result = { site_id: target, source_key: key, state: retirementStatus(scoped)[0], revision: event.revision, replayed: false, event };
  retirementState.attempts.set(`${target}|${body.request_id}`, { asked, result });
  if (retirementState.failNextChangeAfterCommit) {
    // The change is recorded but its answer is lost, as after a dropped connection.
    retirementState.failNextChangeAfterCommit = false;
    return reply(500, { detail: "fixture lost the reply" });
  }
  return reply(200, result);
}

async function startFixtureApi() {
  const observed = new Date().toISOString();
  const server = createServer((request, response) => {
    const { pathname: path, searchParams } = new URL(request.url, "http://127.0.0.1");
    const licensePath = /^\/api\/v1\/sites\/([^/]+)\/license-policy(\/.*)?$/s.exec(path);
    if (licensePath) {
      void licensePolicyFixture(request, path, response, decodeURIComponent(licensePath[1]), licensePath[2] ?? "")
        .catch(() => { response.writeHead(502); response.end(); });
      return;
    }
    if (path === "/api/v1/sites" && licenseSessionFor(request)) {
      // operator_read_sites("inventory.read"): every site for an administrator, otherwise the granted ones.
      const entry = licenseSessionFor(request).entry;
      if (!entry?.active) return licenseReply(response, 401, { detail: "the session has ended; sign in again", code: "session_expired" });
      const account = licenseAccounts[entry.username];
      return licenseReply(response, 200, { sites: Object.entries(licenseSites)
        .filter(([id]) => account.administrator || rolePermissions[account.grants[id]]?.includes("inventory.read"))
        .map(([site_id, name]) => ({ site_id, name })) });
    }
    if (path.startsWith("/api/v1/auth/")) {
      void operatorFixture(request, path, response).catch(() => { response.writeHead(502); response.end(); });
      return;
    }
    const owners = /^\/api\/v1\/sites\/([^/]+)\/asset-owners(?:\/(.+))?$/.exec(path);
    if (owners) {
      void ownerFixture(request, decodeURIComponent(owners[1]), owners[2] ?? "", searchParams, response)
        .catch(() => { response.writeHead(502); response.end(); });
      return;
    }
    if (/^\/api\/v1\/(sites\/[^/]+\/(asset-duplicates|remediation\/retests|remediation-notifications)(\/|$)|findings\/fnd_[0-9a-f]{32}$)/.test(path)) {
      void moduleFixture(request, path, searchParams, response).catch(() => { response.writeHead(502); response.end(); });
      return;
    }
    if (/^\/api\/v1\/sites\/[^/]+\/source-retirements(\/preview)?$/.test(path)) {
      void retirementFixture(request, path, response).catch(() => { response.writeHead(502); response.end(); });
      return;
    }
    if (/^\/api\/v1\/sites\/[^/]+\/web-monitoring(?:\/|$)/.test(path)) {
      void monitoringFixture(request, path, searchParams, response).catch(() => { response.writeHead(502); response.end(); });
      return;
    }
    if (path === "/api/v1/metrics/catalog") {
      // A protected read through the real dashboard bridge: only counts and header names are recorded.
      bridgeCatalogRequests.push({
        sites: searchParams.getAll("site_id"),
        cookieNames: (request.headers.cookie ?? "").split(";").map(part => part.trim().split("=")[0]).filter(Boolean),
        extraHeaders: ["authorization", "x-openassetwatch-admin-token", "x-openassetwatch-csrf", "x-forwarded-for", "origin"]
          .filter(name => Object.hasOwn(request.headers, name)),
      });
      const active = !operatorFixtureExpired && !fixtureSessionRevoked
        && request.headers.cookie === "__Host-oaw_session=operator-fixture";
      const siteId = searchParams.get("site_id");
      const [status, body] = !active ? [401, { code: operatorFixtureExpired ? "session_expired" : "authentication_required" }]
        : siteId === null ? [400, { detail: "site_id is required" }]
        : siteId !== site ? [404, { detail: "site not found" }]
        : [200, { metrics: [{ metric_id: "work.verified", display_name: "Bridge catalog fixture", version: "1", time_semantics: "window" }] }];
      response.writeHead(status, { "Content-Type": "application/json" });
      response.end(JSON.stringify(body));
      return;
    }
    if (path === "/api/v1/scoped-query-values") {
      // Value completion through the real values bridge: only parameters and header names are recorded.
      valueRequests.push({
        params: Object.fromEntries(searchParams),
        cookieNames: (request.headers.cookie ?? "").split(";").map(part => part.trim().split("=")[0]).filter(Boolean),
        extraHeaders: ["authorization", "x-openassetwatch-admin-token", "x-openassetwatch-csrf", "x-forwarded-for", "origin"]
          .filter(name => Object.hasOwn(request.headers, name)),
      });
      const active = !operatorFixtureExpired && !fixtureSessionRevoked
        && request.headers.cookie === "__Host-oaw_session=operator-fixture";
      const field = searchParams.get("field");
      const prefix = searchParams.get("prefix") ?? "";
      const values = (field === "severity" ? [{ value: "high", count: 7 }, { value: "low", count: 2 }]
        : field === "platform" ? [{ value: "Linux", count: 1 }]
        : searchParams.get("entity") === "inventory" ? []
        : [{ value: "active", count: 5 }, { value: "resolved", count: 1 }]).filter(item => item.value.startsWith(prefix));
      const filters = Object.fromEntries([...searchParams].filter(([name]) => !["entity", "field", "prefix", "limit"].includes(name)));
      const [status, body] = !active ? [401, { code: "authentication_required" }]
        : denyFixtureValues ? [403, { code: "permission_denied" }]
        : [200, { entity: searchParams.get("entity"), field, prefix, limit: Number(searchParams.get("limit")), filters, counted: true,
          truncated: false, matched_total: values.reduce((sum, item) => sum + item.count, 0), values }];
      response.writeHead(status, { "Content-Type": "application/json" });
      response.end(JSON.stringify(body));
      return;
    }
    const sources = {
      "/ready": { status: "ready", service: "openassetwatch-control-tower", schema_state: "ready" },
      "/api/v1/sites": { sites: [{ site_id: site, name: "Fixture site" }, { site_id: secondSite, name: "Second fixture site" },
        { site_id: "another-fixture-site", name: "Other fixture site" }] },
      "/api/v1/agents": { agents: [
        { agent_id: "collector-fixture-1", site_id: site, display_name: "Fixture gateway sensor", agent_type: "sensor", identity_status: "authenticated", last_seen_at: observed },
        { agent_id: "collector-fixture-2", site_id: site, display_name: "Fixture endpoint agent", agent_type: "endpoint-agent", identity_status: "authenticated", last_seen_at: observed },
        { agent_id: "collector-fixture-3", site_id: "another-fixture-site", display_name: "Other fixture collector" },
      ] },
      "/api/v1/control-tower/assets": { assets: [
        { asset_key: assetKey, asset_id: "fixture-asset", site_id: site, hostname: "Fixture inventory asset", platform: "Linux", last_seen_at: observed },
        { asset_key: assetKey, asset_id: "other-asset", site_id: "another-fixture-site", hostname: "Other site asset", last_seen_at: observed },
      ] },
      "/api/v1/components": { items: [{
        site_id: searchParams.get("site_id"), component_id: "fixture-component",
        name: `Fixture ${searchParams.get("component_type") ?? "unfiltered"} software`,
      }], total: 1 },
    };
    const denied = denyFixtureAssetRead && path === "/api/v1/control-tower/assets";
    if (path === "/api/v1/control-tower/assets" && !denied) {
      // The inventory list's typed filters arrive as exact equality, as the backend applies them.
      assetQueries.push(Object.fromEntries(searchParams));
      sources[path] = { assets: sources[path].assets.filter(asset => [...searchParams].every(([name, value]) => asset[name] === value)) };
    }
    const fixture = !denied && request.method === "GET" && Object.hasOwn(sources, path) ? sources[path] : undefined;
    response.writeHead(fixture ? 200 : denied || path === "/api/v1/finding-work-items" ? 403 : 401, { "Content-Type": "application/json" });
    response.end(JSON.stringify(fixture ?? { detail: "Fixture denies protected reads" }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server;
}

// Reads the seed manifest and credentials from private files outside the repository; passwords are only ever typed
// into the sign-in form, never printed.
async function loadFSeed() {
  assert.notEqual(process.env.OAW_TEST_FIXTURE_API, "1", "The real-API ownership check never runs against fixtures.");
  const configured = process.env.OAW_API_ORIGIN;
  assert.ok(configured, "Set OAW_API_ORIGIN to the seeded loopback validation backend.");
  const api = new URL(configured);
  assert.ok(api.protocol === "http:" && ["127.0.0.1", "localhost"].includes(api.hostname) && api.port !== ""
    && api.pathname === "/" && !api.search && !api.hash && !api.username && !api.password,
  "OAW_API_ORIGIN must be an explicit loopback http origin; the real-API ownership check never targets a shared deployment.");
  const portText = process.env.OAW_F_FRONTEND_PORT ?? "";
  const port = Number(portText);
  assert.ok(/^[1-9][0-9]{3,4}$/.test(portText) && port >= 1024 && port <= 65535 && portText !== api.port,
    "Set OAW_F_FRONTEND_PORT to the loopback frontend port the seeded backend trusts.");
  const repository = resolve(frontend, "..");
  const files = {};
  for (const [label, variable] of [["manifest", "OAW_F_SEED_MANIFEST"], ["credentials", "OAW_F_CREDENTIALS"]]) {
    const path = process.env[variable];
    assert.ok(path && isAbsolute(path), `Set ${variable} to an absolute local file path.`);
    const inside = relative(repository, resolve(path));
    assert.ok(inside.startsWith("..") || isAbsolute(inside), `${variable} must be outside the repository.`);
    const info = await stat(path);
    assert.ok(info.isFile(), `${variable} must name a regular file.`);
    if (process.platform !== "win32") assert.equal(info.mode & 0o077, 0, `${variable} must be readable by its owner only.`);
    files[label] = path;
  }
  const manifest = JSON.parse(await readFile(files.manifest, "utf8"));
  assert.equal(manifest.contract, "oaw.f-browser-seed.v1");
  assert.equal(manifest.synthetic, true);
  const sites = { primary: "f-browser-a", foreign: "f-browser-b" };
  assert.deepEqual(manifest.sites, sites, "Only the synthetic seeded sites are accepted.");
  assert.deepEqual(Object.keys(manifest.assets).sort(), ["foreign", "open", "owned", "replay", "second"]);
  for (const [name, entry] of Object.entries(manifest.assets)) {
    assert.deepEqual(entry, { asset_id: `f-asset-${name}`, site_id: name === "foreign" ? sites.foreign : sites.primary }, `Synthetic asset ${name}.`);
  }
  assert.deepEqual(manifest.revisions, { owned: 2, second: 1, open: 0, replay: 0, foreign: 1 });
  assert.deepEqual(manifest.links.map(link => [link.asset_id, link.owner, link.role, link.actor]),
    [["f-asset-owned", "responder", "responsible", "reviewer"], ["f-asset-owned", "viewer", "informed", "reviewer"],
      ["f-asset-second", "viewer", "accountable", "reviewer"], ["f-asset-foreign", "foreign", "accountable", "administrator"]]);
  assert.ok(manifest.links.every(link => /^aol_[0-9a-f]{32}$/.test(link.link_id)));
  const credentials = JSON.parse(await readFile(files.credentials, "utf8"));
  assert.deepEqual(Object.keys(credentials).sort(), ["administrator", "responder", "reviewer", "viewer"]);
  for (const role of ["administrator", "reviewer", "responder", "viewer", "foreign"]) {
    const account = manifest.operators[role];
    assert.ok(/^opr_[0-9a-f]{32}$/.test(account?.operator_id ?? ""), `The seed names the ${role} account.`);
    if (role !== "administrator") {
      assert.deepEqual([account.site_id, account.role], role === "foreign" ? [sites.foreign, "reviewer"] : [sites.primary, role]);
    }
    if (role !== "foreign") {
      assert.ok(credentials[role]?.username === account.username && typeof credentials[role].password === "string"
        && credentials[role].password.length > 0, `The credentials name the seeded ${role} account.`);
    }
  }
  return { api: api.origin, port, manifest, credentials };
}

// Reads the My Work seed manifest and credentials; passwords are only ever typed into the sign-in form, never printed.
async function loadNSeed() {
  assert.notEqual(process.env.OAW_TEST_FIXTURE_API, "1", "The real-API My Work check never runs against fixtures.");
  const configured = process.env.OAW_API_ORIGIN;
  assert.ok(configured, "Set OAW_API_ORIGIN to the seeded loopback validation backend.");
  const api = new URL(configured);
  assert.ok(api.protocol === "http:" && ["127.0.0.1", "localhost"].includes(api.hostname) && api.port !== ""
    && api.pathname === "/" && !api.search && !api.hash && !api.username && !api.password,
  "OAW_API_ORIGIN must be an explicit loopback http origin; the real-API My Work check never targets a shared deployment.");
  const portText = process.env.OAW_N_FRONTEND_PORT ?? "3313";
  const port = Number(portText);
  assert.ok(/^[1-9][0-9]{3,4}$/.test(portText) && port <= 65535, "OAW_N_FRONTEND_PORT must be the port the backend trusts.");
  assert.notEqual(portText, api.port, "The frontend and the backend listen on different ports.");
  const files = {};
  for (const name of ["OAW_N_SEED_MANIFEST", "OAW_N_CREDENTIALS"]) {
    const configuredPath = process.env[name];
    assert.ok(configuredPath && isAbsolute(configuredPath), `Set ${name} to the absolute path the seed printed.`);
    const resolved = await realpath(configuredPath);
    const inside = relative(await realpath(repository), resolved);
    assert.ok(inside.startsWith("..") || isAbsolute(inside), `${name} must be outside the repository.`);
    const info = await stat(resolved);
    assert.ok(info.isFile(), `${name} must name a file.`);
    if (process.platform !== "win32") assert.equal(info.mode & 0o077, 0, `${name} must be readable by its owner only.`);
    files[name] = resolved;
  }
  assert.equal(dirname(files.OAW_N_SEED_MANIFEST), dirname(files.OAW_N_CREDENTIALS), "The manifest and credentials come from one seed directory.");
  const manifest = JSON.parse(await readFile(files.OAW_N_SEED_MANIFEST, "utf8"));
  assert.equal(manifest.contract, "oaw.n-my-work-browser-seed.v1");
  assert.equal(manifest.synthetic, true);
  assert.deepEqual(manifest.sites, { primary: "n-browser-a", foreign: "n-browser-b" }, "Only the synthetic seeded sites are accepted.");
  for (const [key, siteId] of [["take", "n-browser-a"], ["held", "n-browser-a"], ["foreign", "n-browser-b"]]) {
    const entry = manifest.work?.[key];
    assert.ok(entry?.site_id === siteId && /^fwi_[0-9a-f]{32}$/.test(entry.work_item_id) && /^fnd_[0-9a-f]{32}$/.test(entry.finding_id)
      && typeof entry.title === "string", `The seed names the ${key} work.`);
  }
  const credentials = JSON.parse(await readFile(files.OAW_N_CREDENTIALS, "utf8"));
  for (const role of ["administrator", "responder", "viewer", "reviewer"]) {
    assert.ok(credentials[role]?.username === manifest.operators[role]?.username && typeof credentials[role].password === "string"
      && credentials[role].password.length >= 12 && /^opr_[0-9a-f]{32}$/.test(manifest.operators[role].operator_id), `The seed names the ${role} account.`);
  }
  assert.deepEqual([manifest.held.work_item_id, manifest.held.assignee_operator_id, manifest.held.revision, manifest.held.actor_authority],
    [manifest.work.held.work_item_id, manifest.operators.responder.operator_id, 1, "self"], "The seed holds the held work for the responder.");
  assert.deepEqual([manifest.unassigned.work_item_id, manifest.unassigned.revision], [manifest.work.take.work_item_id, 0]);
  return { api: api.origin, port, manifest, credentials };
}

// Reads the seed manifest and credentials; passwords are only ever typed into the sign-in form, never printed.
async function loadBcdSeed() {
  assert.notEqual(process.env.OAW_TEST_FIXTURE_API, "1", "The real-API B/C/D check never runs against fixtures.");
  const configured = process.env.OAW_API_ORIGIN;
  assert.ok(configured, "Set OAW_API_ORIGIN to the seeded loopback validation backend.");
  const api = new URL(configured);
  assert.ok(api.protocol === "http:" && ["127.0.0.1", "localhost"].includes(api.hostname) && api.port !== ""
    && api.pathname === "/" && !api.search && !api.hash && !api.username && !api.password,
  "OAW_API_ORIGIN must be an explicit loopback http origin; the real-API B/C/D check never targets a shared deployment.");
  const port = Number(process.env.OAW_BCD_FRONTEND_PORT ?? "3312");
  assert.ok(Number.isSafeInteger(port) && port >= 1024 && port <= 65535, "OAW_BCD_FRONTEND_PORT must be the port the backend trusts.");
  assert.ok(process.env.OAW_BCD_SEED_MANIFEST && process.env.OAW_BCD_CREDENTIALS, "Set OAW_BCD_SEED_MANIFEST and OAW_BCD_CREDENTIALS.");
  const manifest = JSON.parse(await readFile(process.env.OAW_BCD_SEED_MANIFEST, "utf8"));
  assert.equal(manifest.contract, "oaw.bcd-browser-seed.v1");
  assert.equal(manifest.synthetic, true);
  assert.deepEqual(manifest.sites, { primary: "bcd-browser-a", foreign: "bcd-browser-b" }, "Only the synthetic seeded sites are accepted.");
  const credentials = JSON.parse(await readFile(process.env.OAW_BCD_CREDENTIALS, "utf8"));
  for (const role of ["administrator", "reviewer", "responder", "viewer"]) {
    assert.ok(credentials[role]?.username === manifest.operators[role]?.username && typeof credentials[role].password === "string"
      && /^opr_[0-9a-f]{32}$/.test(manifest.operators[role].operator_id), `The seed names the ${role} account.`);
  }
  return { api: api.origin, port, manifest, credentials };
}

// Reads the seed manifest and credentials from protected local files outside the repository; passwords are only ever
// typed into the sign-in form, never printed.
async function loadRSeed() {
  assert.notEqual(process.env.OAW_TEST_FIXTURE_API, "1", "The real-API source retirement check never runs against fixtures.");
  const configured = process.env.OAW_API_ORIGIN;
  assert.ok(configured, "Set OAW_API_ORIGIN to the seeded loopback validation backend.");
  const api = new URL(configured);
  assert.ok(api.protocol === "http:" && ["127.0.0.1", "localhost"].includes(api.hostname) && api.port !== ""
    && api.pathname === "/" && !api.search && !api.hash && !api.username && !api.password,
  "OAW_API_ORIGIN must be an explicit loopback http origin; the real-API source retirement check never targets a shared deployment.");
  const port = Number(process.env.OAW_R_FRONTEND_PORT ?? "3313");
  assert.ok(Number.isSafeInteger(port) && port >= 1024 && port <= 65535, "OAW_R_FRONTEND_PORT must be the port the backend trusts.");
  const repository = await realpath(fileURLToPath(new URL("../../", import.meta.url)));
  const files = {};
  for (const name of ["OAW_R_SEED_MANIFEST", "OAW_R_CREDENTIALS"]) {
    const configuredPath = process.env[name];
    assert.ok(configuredPath && isAbsolute(configuredPath), `Set ${name} to the absolute path the seed printed.`);
    const resolved = await realpath(configuredPath);
    const inside = relative(repository, resolved);
    assert.ok(inside.startsWith("..") || isAbsolute(inside), `${name} must stay outside the repository.`);
    const info = await stat(resolved);
    assert.ok(info.isFile(), `${name} must name a file.`);
    if (process.platform !== "win32") assert.equal(info.mode & 0o077, 0, `${name} must be readable only by its owner.`);
    files[name] = resolved;
  }
  assert.equal(dirname(files.OAW_R_SEED_MANIFEST), dirname(files.OAW_R_CREDENTIALS), "The manifest and credentials come from one seed run.");
  const manifest = JSON.parse(await readFile(files.OAW_R_SEED_MANIFEST, "utf8"));
  assert.equal(manifest.contract, "oaw.r-browser-seed.v1");
  assert.equal(manifest.synthetic, true);
  assert.deepEqual(manifest.sites, { primary: "r-browser-a", foreign: "r-browser-b" }, "Only the synthetic seeded sites are accepted.");
  assert.equal(manifest.frontend_origin, `http://127.0.0.1:${port}`, "The seeded backend must trust exactly this frontend origin.");
  assert.equal(manifest.admission_enforcement, "enforced");
  for (const [name, siteId, connector, tool] of [["active", "r-browser-a", "r-browser-scanner", "zap"],
    ["retired", "r-browser-a", "r-browser-retired", "nuclei"], ["foreign", "r-browser-b", "r-browser-foreign", "zap"],
    ["unknown", undefined, "r-browser-unknown", "zap"]]) {
    const entry = manifest.sources[name];
    assert.ok(entry?.kind === "connector" && entry.connector_id === connector && entry.tool === tool && entry.site_id === siteId
      && entry.source_key === `connector:${connector}:${tool}`, `The seed names the synthetic ${name} source.`);
  }
  assert.deepEqual([manifest.sources.active.state, manifest.sources.active.revision], ["active", 0], "The browser starts from an unchanged active source.");
  assert.deepEqual([manifest.sources.retired.state, manifest.sources.retired.revision, manifest.sources.retired.event?.revision], ["retired", 1, 1]);
  const credentials = JSON.parse(await readFile(files.OAW_R_CREDENTIALS, "utf8"));
  assert.deepEqual(Object.keys(credentials).sort(), ["administrator", "reviewer", "viewer"], "The seed names exactly its accounts.");
  for (const role of Object.keys(credentials)) {
    assert.ok(credentials[role]?.username === manifest.operators[role]?.username && typeof credentials[role].password === "string"
      && credentials[role].password.length > 0 && /^opr_[0-9a-f]{32}$/.test(manifest.operators[role].operator_id), `The seed names the ${role} account.`);
  }
  assert.equal(manifest.operators.administrator.administrator, true);
  return { api: api.origin, port, manifest, credentials };
}

// Reads the suppression review seed manifest and credentials; passwords are only typed into the sign-in form, never
// printed, logged or sent anywhere else.
async function loadLSeed() {
  assert.notEqual(process.env.OAW_TEST_FIXTURE_API, "1", "The real-API suppression review check never runs against fixtures.");
  const configured = process.env.OAW_API_ORIGIN;
  assert.ok(configured, "Set OAW_API_ORIGIN to the seeded loopback validation backend.");
  const api = new URL(configured);
  assert.ok(api.protocol === "http:" && api.hostname === "127.0.0.1" && /^[1-9][0-9]{0,4}$/.test(api.port) && Number(api.port) <= 65535
    && configured === api.origin, "OAW_API_ORIGIN must be exactly http://127.0.0.1:<port>; the real-API suppression check never targets a shared deployment.");
  const portText = process.env.OAW_L_FRONTEND_PORT ?? "";
  const port = Number(portText);
  assert.ok(/^[1-9][0-9]{0,4}$/.test(portText) && port <= 65535, "OAW_L_FRONTEND_PORT must be the frontend port the seeded backend trusts.");
  assert.notEqual(portText, api.port, "The frontend and the backend listen on different ports.");
  const files = {};
  for (const [name, file] of [["OAW_L_SEED_MANIFEST", "manifest.json"], ["OAW_L_CREDENTIALS", "credentials.json"]]) {
    const configuredPath = process.env[name];
    assert.ok(configuredPath && isAbsolute(configuredPath), `Set ${name} to the absolute path the seed printed.`);
    const link = await lstat(configuredPath);
    assert.ok(link.isFile() && !link.isSymbolicLink(), `${name} must name a regular file, not a link.`);
    const resolved = await realpath(configuredPath);
    assert.equal(basename(resolved), file, `${name} must name the seed's ${file}.`);
    const inside = relative(await realpath(repository), resolved);
    assert.ok(inside.startsWith("..") || isAbsolute(inside), `${name} must be outside the repository.`);
    const info = await stat(resolved);
    if (process.platform !== "win32") {
      assert.equal(info.mode & 0o077, 0, `${name} must be readable by its owner only.`);
      assert.equal((await stat(dirname(resolved))).mode & 0o077, 0, "The seed directory must be private to its owner.");
    }
    files[name] = resolved;
  }
  assert.equal(dirname(files.OAW_L_SEED_MANIFEST), dirname(files.OAW_L_CREDENTIALS), "The manifest and credentials come from one seed run.");
  const manifest = JSON.parse(await readFile(files.OAW_L_SEED_MANIFEST, "utf8"));
  assert.equal(manifest.contract, L_CONTRACT);
  assert.equal(manifest.synthetic, true);
  assert.equal(manifest.api_base, api.origin, "OAW_API_ORIGIN must be the backend the seed ran against.");
  assert.equal(manifest.frontend_origin, `http://127.0.0.1:${port}`, "OAW_L_FRONTEND_PORT must match the frontend origin the seed trusts.");
  assert.deepEqual(manifest.sites, { primary: "l-browser-a", foreign: "l-browser-b" }, "Only the synthetic seeded sites are accepted.");
  assert.equal(manifest.reviews, 0, "The seed recorded no suppression review.");
  const credentials = JSON.parse(await readFile(files.OAW_L_CREDENTIALS, "utf8"));
  assert.deepEqual(Object.keys(credentials).sort(), Object.keys(L_ROLES).sort(), "The credentials name exactly the seeded roles.");
  assert.deepEqual(Object.keys(manifest.operators).sort(), Object.keys(L_ROLES).sort(), "The manifest names exactly the seeded roles.");
  for (const [role, [siteId, siteRole]] of Object.entries(L_ROLES)) {
    const entry = manifest.operators[role];
    assert.ok(credentials[role]?.username === entry.username && typeof credentials[role].password === "string"
      && credentials[role].password.length >= 12 && /^opr_[0-9a-f]{32}$/.test(entry.operator_id), `The seed names the ${role} account.`);
    if (role === "administrator") assert.equal(entry.administrator, true, "The administrator is the bootstrap administrator.");
    else assert.deepEqual([entry.site_id, entry.role, typeof entry.display_name], [siteId, siteRole, "string"], `The ${role} grant is exact.`);
  }
  assert.equal(new Set(Object.values(manifest.operators).map(entry => entry.operator_id)).size, 7, "Every seeded role is a distinct account.");
  assert.equal(new Set(Object.values(credentials).map(entry => entry.password)).size, 7, "Every seeded role has its own password.");
  for (const [key, siteId, evidence] of [["primary", "l-browser-a", ["l-ev-1", "l-ev-2"]], ["foreign", "l-browser-b", ["l-ev-b"]]]) {
    const entry = manifest.findings?.[key];
    assert.ok(entry && /^fnd_[0-9a-f]{32}$/.test(entry.finding_id) && entry.site_id === siteId && entry.status === "active"
      && typeof entry.title === "string" && entry.title.length > 0, `The seed names the ${key} finding.`);
    assert.deepEqual(entry.evidence.map(item => item.evidence_ref), evidence, `The ${key} finding has its seeded evidence.`);
    assert.deepEqual(entry.decision, { action_band: "plan", prioritization_excluded: false }, `The ${key} finding has its seeded decision.`);
  }
  assert.match(manifest.findings.unknown?.finding_id ?? "", /^fnd_[0-9a-f]{32}$/);
  const today = new Date().toISOString().slice(0, 10);
  const { review_by: reviewBy, expires_at: expiresAt } = manifest.window ?? {};
  assert.ok(/^\d{4}-\d{2}-\d{2}$/.test(reviewBy) && /^\d{4}-\d{2}-\d{2}$/.test(expiresAt) && today < reviewBy && reviewBy < expiresAt,
    "The seed window is a future review date before a later expiry.");
  return { api: api.origin, port, manifest, credentials };
}

async function waitFor(check, label) {
  for (let attempt = 0; attempt < 150; attempt++) {
    const result = await check();
    if (result) return result;
    await delay(75);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

// A seed file must be an absolute local path to a regular file, not a link, and outside Windows private to its owner.
async function protectedSeedFile(name) {
  const value = process.env[name];
  assert.ok(value && isAbsolute(value) && !/^(\\\\|\/\/)/.test(value), `${name} must be an absolute local file path.`);
  const info = await lstat(value);
  assert.ok(info.isFile() && !info.isSymbolicLink(), `${name} must name a regular file.`);
  if (process.platform !== "win32") assert.equal(info.mode & 0o077, 0, `${name} must be readable by its owner only.`);
  return value;
}

// Reads the X seed manifest and credentials; passwords are only ever typed into the sign-in form or sent to the
// seeded loopback backend, never printed.
async function loadXSeed() {
  assert.notEqual(process.env.OAW_TEST_FIXTURE_API, "1", "The real-API web monitoring check never runs against fixtures.");
  const configured = process.env.OAW_API_ORIGIN;
  assert.ok(configured, "Set OAW_API_ORIGIN to the seeded loopback validation backend.");
  const api = new URL(configured);
  assert.ok(api.protocol === "http:" && ["127.0.0.1", "localhost"].includes(api.hostname) && api.port !== ""
    && api.pathname === "/" && !api.search && !api.hash && !api.username && !api.password,
  "OAW_API_ORIGIN must be an explicit loopback http origin; the real-API web monitoring check never targets a shared deployment.");
  const port = Number(process.env.OAW_X_FRONTEND_PORT ?? "3313");
  assert.ok(Number.isSafeInteger(port) && port >= 1024 && port <= 65535 && String(port) !== api.port,
    "OAW_X_FRONTEND_PORT must be the loopback frontend port the backend trusts.");
  const manifestPath = await protectedSeedFile("OAW_X_SEED_MANIFEST");
  const credentialsPath = await protectedSeedFile("OAW_X_CREDENTIALS");
  assert.notEqual(manifestPath, credentialsPath);
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  assert.equal(manifest.contract, "oaw.x-browser-seed.v1");
  assert.equal(manifest.synthetic, true);
  assert.deepEqual(manifest.sites, { primary: "x-browser-a", foreign: "x-browser-b" }, "Only the synthetic seeded sites are accepted.");
  assert.equal(manifest.source, "x-browser-import");
  // Reserved example names only: they are shown as text and never requested.
  const reserved = /^https:\/\/[a-z0-9-]+\.example\.(com|org)\/[a-z0-9/]*$/;
  for (const [key, siteId] of [["changed", "x-browser-a"], ["quiet", "x-browser-a"], ["foreign", "x-browser-b"]]) {
    const watch = manifest.watches?.[key];
    assert.ok(watch && watch.site_id === siteId && /^wmw_[0-9a-f]{32}$/.test(watch.watch_id) && reserved.test(watch.url)
      && Number.isSafeInteger(watch.revision) && watch.enabled === true, `The seed names the ${key} watch.`);
  }
  assert.ok(manifest.watches.changed.captures.length === 2 && manifest.watches.changed.captures.every(item =>
    /^wmc_[0-9a-f]{32}$/.test(item.capture_id) && !Number.isNaN(Date.parse(item.captured_at))), "The seed names two synthetic captures.");
  const credentials = JSON.parse(await readFile(credentialsPath, "utf8"));
  for (const role of ["administrator", "reviewer", "viewer"]) {
    assert.ok(credentials[role]?.username === manifest.operators[role]?.username && typeof credentials[role].password === "string"
      && credentials[role].password.length > 0 && /^opr_[0-9a-f]{32}$/.test(manifest.operators[role].operator_id), `The seed names the ${role} account.`);
  }
  return { api: api.origin, port, manifest, credentials };
}

function findingsFixture(query) {
  const offset = Number(query.get("offset"));
  const status = query.get("status") ?? "active";
  const title = `Browser fixture ${status} ${offset}`;
  return { items: [{ finding_id: `fixture-finding-${offset}`, site_id: site, title, status }], total: status === "resolved" ? 1 : 51 };
}

function metricFixture(query) {
  const end = query.get("end");
  return {
    metric_id: "work.verified", unit: "findings", status: "measured", status_reasons: [], total: { value: 0 },
    filters: { site_id: query.get("site") }, time_semantics: "window", time_range: { start: query.get("start"), end }, computed_at: end,
  };
}

// ----- opt-in real-API scoped value completion acceptance (OAW_O_REAL_API=1; EXPERIMENTAL) ------------------------
// Reads an unused suppression review seed's manifest and private credentials: the reviewed synthetic dataset of two
// sites with one high-severity finding each, a viewer granted site A only and the bootstrap administrator. Anything
// but those synthetic sites on loopback is refused. Passwords are only typed into the sign-in form or sent to that
// backend, never printed.
async function loadOSeed() {
  const { isAbsolute, relative } = await import("node:path");
  const { stat } = await import("node:fs/promises");
  assert.notEqual(process.env.OAW_TEST_FIXTURE_API, "1", "The real-API value completion check never runs against fixtures.");
  const port = Number(process.env.OAW_O_FRONTEND_PORT);
  assert.ok(Number.isSafeInteger(port) && port >= 1024 && port <= 65535, "Set OAW_O_FRONTEND_PORT to the frontend port the seeded backend trusts.");
  const repository = await realpath(fileURLToPath(new URL("../../", import.meta.url)));
  const files = {};
  for (const name of ["OAW_O_SEED_MANIFEST", "OAW_O_CREDENTIALS"]) {
    const configured = process.env[name];
    assert.ok(configured && isAbsolute(configured) && !/^(\\\\|\/\/)/.test(configured), `Set ${name} to the absolute local path the seed printed.`);
    const resolved = await realpath(configured);
    const inside = relative(repository, resolved);
    assert.ok(inside.startsWith("..") || isAbsolute(inside), `${name} must stay outside the repository.`);
    const info = await stat(resolved);
    assert.ok(info.isFile(), `${name} must name a file.`);
    if (process.platform !== "win32") assert.equal(info.mode & 0o077, 0, `${name} must be readable only by its owner.`);
    files[name] = resolved;
  }
  assert.equal(dirname(files.OAW_O_SEED_MANIFEST), dirname(files.OAW_O_CREDENTIALS), "The manifest and credentials come from one seed run.");
  const manifest = JSON.parse(await readFile(files.OAW_O_SEED_MANIFEST, "utf8"));
  assert.equal(manifest.contract, "oaw.l-suppression-review-browser-seed.v1");
  assert.equal(manifest.synthetic, true);
  assert.deepEqual(manifest.sites, { primary: "l-browser-a", foreign: "l-browser-b" }, "Only the synthetic seeded sites are accepted.");
  assert.equal(manifest.frontend_origin, `http://127.0.0.1:${port}`, "The seeded backend must trust exactly this frontend origin.");
  const api = new URL(manifest.api_base);
  assert.ok(api.protocol === "http:" && api.hostname === "127.0.0.1" && api.port !== "" && api.pathname === "/" && !api.search
    && !api.hash && !api.username && !api.password && api.origin !== manifest.frontend_origin,
  "The seeded backend must be an explicit loopback http origin; this check never targets a shared deployment.");
  const finding = key => {
    const { site_id: siteId, severity, status } = manifest.findings?.[key] ?? {};
    return { siteId, severity, status };
  };
  assert.deepEqual(finding("primary"), { siteId: "l-browser-a", severity: "high", status: "active" }, "The seed holds one site A finding.");
  assert.deepEqual(finding("foreign"), { siteId: "l-browser-b", severity: "high", status: "active" }, "The seed holds one site B finding.");
  const viewer = manifest.operators?.viewer;
  assert.ok(typeof viewer?.operator_id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(viewer.operator_id), "The seed names the viewer.");
  assert.deepEqual([viewer.username, viewer.site_id, viewer.role], ["l-viewer", "l-browser-a", "viewer"], "The viewer holds only a site A grant.");
  assert.equal(manifest.operators.administrator?.administrator, true);
  const credentials = JSON.parse(await readFile(files.OAW_O_CREDENTIALS, "utf8"));
  assert.deepEqual(Object.keys(credentials).sort(), ["administrator", "foreign", "responder", "reviewer", "second_reviewer", "unentitled", "viewer"],
    "The seed names exactly its accounts.");
  for (const role of ["administrator", "viewer"]) {
    assert.ok(credentials[role]?.username === manifest.operators[role].username && typeof credentials[role].password === "string"
      && credentials[role].password.length > 0, `The seed names the ${role} account.`);
  }
  const account = role => ({ username: credentials[role].username, password: credentials[role].password });
  return { api: api.origin, port, origin: manifest.frontend_origin, manifest, administrator: account("administrator"), viewer: account("viewer") };
}

// Opens the findings workspace of the production frontend as the seeded viewer against the seeded mounted backend;
// nothing is intercepted. While the viewer's session and page stay open, the administrator changes the viewer's grants
// and then revokes the viewer's sessions through the real API from this process. A7a: the next identical value request
// is narrowed to the current grants. A7b: once the session guard detects the revocation, no value request starts and
// nothing is painted. A7c: the delays are reported raw, with no threshold.
async function runORealApi() {
  const { api, port, origin, manifest, administrator, viewer } = await loadOSeed();
  const primary = manifest.sites.primary;
  const foreign = manifest.sites.foreign;
  const viewerId = encodeURIComponent(manifest.operators.viewer.operator_id);
  const sessionCookie = "__Host-oaw_session";
  const valuesPath = "/scoped-query-values/values";
  const valuesUrl = siteId => `${origin}${valuesPath}?${new URLSearchParams({ entity: "findings", field: "severity", limit: "10", site_id: siteId })}`;
  const anonymous = await fetch(new URL("/api/v1/auth/session", api), { redirect: "error" });
  await anonymous.body?.cancel();
  assert.equal(anonymous.status, 401, "The seeded backend must be running and refuse a session read without a session.");
  const tempRoot = await realpath(tmpdir());
  const profile = await mkdtemp(join(tempRoot, "oaw-o-browser-"));
  const started = performance.now();
  const at = () => Math.round((performance.now() - started) * 10) / 10;
  const failures = [];
  const unexpected = [];
  // Ordered browser network events of the value bridge and the session read, stamped on this runner's clock.
  const log = [];
  const viewports = [];
  let intercepted = 0;
  let chrome, next, ws;
  // The administrator's own user agent: its cookies, its CSRF token and the frontend origin the backend trusts.
  const jar = new Map();
  let csrf;
  const admin = async (method, path, body, token = csrf) => {
    const headers = { Accept: "application/json", Origin: origin };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (jar.size) headers.Cookie = [...jar].map(([name, value]) => `${name}=${value}`).join("; ");
    if (token) headers["X-OpenAssetWatch-CSRF"] = token;
    const reply = await fetch(new URL(`/api/v1${path}`, api), { method, headers, redirect: "error",
      body: body === undefined ? undefined : JSON.stringify(body) });
    for (const line of reply.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const name = pair.slice(0, pair.indexOf("=")).trim();
      if (/;\s*max-age=0\b/i.test(line)) jar.delete(name);
      else jar.set(name, pair.slice(pair.indexOf("=") + 1).trim().replace(/^"|"$/g, ""));
    }
    const text = await reply.text();
    const parsed = text ? JSON.parse(text) : null;
    if (typeof parsed?.csrf_token === "string") csrf = parsed.csrf_token;
    return { status: reply.status, body: parsed };
  };
  const adminSignIn = async () => {
    const challenge = await admin("GET", "/auth/login-challenge");
    assert.equal(challenge.status, 200, "The seeded backend issues a login challenge.");
    const signedIn = await admin("POST", "/auth/login", administrator, challenge.body.login_token);
    assert.deepEqual([signedIn.status, signedIn.body?.administrator], [200, true], "The administrator signs in to the seeded backend.");
  };
  const viewerRevision = async () => {
    const summary = await admin("GET", `/admin/operators/${viewerId}`);
    assert.equal(summary.status, 200, "The administrator reads the viewer's account.");
    return summary.body.revision;
  };
  const grant = async (siteId, role) => {
    const reply = await admin("POST", `/admin/operators/${viewerId}/site-grants`, { expected_revision: await viewerRevision(), site_id: siteId, role });
    assert.equal(reply.status, 200, `The administrator grants ${siteId}.`);
  };
  const revokeGrant = async siteId => {
    const reply = await admin("POST", `/admin/operators/${viewerId}/site-grants/${encodeURIComponent(siteId)}/revoke`,
      { expected_revision: await viewerRevision() });
    assert.equal(reply.status, 200, `The administrator revokes ${siteId}.`);
  };
  const revokeSessions = async () => {
    const reply = await admin("POST", `/admin/operators/${viewerId}/sessions/revoke`,
      { reason: "Synthetic O browser check: sessions revoked while the workspace is open" });
    assert.equal(reply.status, 204, "The administrator revokes the viewer's sessions.");
  };
  try {
    const env = { ...process.env, OAW_API_ORIGIN: api };
    delete env.OPENASSETWATCH_ADMIN_TOKEN;
    next = spawn(process.execPath, [join(frontend, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", String(port)],
      { cwd: frontend, env, stdio: "ignore", windowsHide: true });
    await waitFor(async () => {
      if (next.exitCode !== null) throw new Error("Production frontend exited; is the port in use?");
      try {
        const reply = await fetch(origin + "/", { redirect: "manual" });
        await reply.body?.cancel();
        return reply.status < 500;
      } catch { return false; }
    }, "production frontend");
    chrome = spawn(chromePath, ["--headless=new", "--disable-gpu", "--disable-background-networking", "--disable-component-update",
      "--no-first-run", "--no-default-browser-check", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"],
    { stdio: "ignore", windowsHide: true });
    const chromePort = await waitFor(async () => {
      try { return Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]); } catch { return false; }
    }, "Chrome");
    const target = (await (await fetch(`http://127.0.0.1:${chromePort}/json/list`)).json()).find(item => item.type === "page");
    ws = new WebSocket(target.webSocketDebuggerUrl);
    await once(ws, "open");
    let nextId = 0;
    const pending = new Map();
    ws.addEventListener("message", ({ data }) => {
      const message = JSON.parse(data);
      if (message.id) {
        const request = pending.get(message.id);
        if (!request) return;
        pending.delete(message.id);
        if (message.error) request.reject(new Error(message.error.message));
        else request.resolve(message.result);
      } else if (message.method === "Fetch.requestPaused") {
        intercepted += 1;
      } else if (message.method === "Runtime.exceptionThrown"
        || (message.method === "Runtime.consoleAPICalled" && message.params.type === "error")) {
        failures.push(message.method);
      } else if (message.method === "Network.requestWillBeSent") {
        const { request } = message.params;
        if (/^(https?|wss?):/.test(request.url) && !request.url.startsWith(origin + "/")) unexpected.push("request outside the frontend origin");
        if (!request.url.startsWith(origin + "/")) return;
        const { pathname } = new URL(request.url);
        const approvedPost = request.method === "POST" && /^\/api\/operator\/(login|logout)$/.test(pathname);
        if ((pathname.startsWith("/api/") || pathname.startsWith("/scoped-query-values/")) && ((request.method !== "GET" && !approvedPost)
          || Object.keys(request.headers).some(name => /^(authorization|x-openassetwatch-.*token)$/i.test(name)))) {
          unexpected.push(`${request.method} ${pathname}`);
        }
        if (pathname === valuesPath) log.push({ kind: "values-request", url: request.url, at: at() });
      } else if (message.method === "Network.responseReceived") {
        const { url, status, headers } = message.params.response;
        if (!url.startsWith(origin + "/")) return;
        const { pathname } = new URL(url);
        const cache = Object.entries(headers).find(([name]) => name.toLowerCase() === "cache-control")?.[1] ?? "";
        if (pathname === valuesPath) log.push({ kind: "values-answer", url, status, cache, at: at() });
        else if (pathname === "/api/operator/session") log.push({ kind: "session", status, at: at() });
      }
    });
    const call = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
    const evaluate = async expression => {
      const result = await call("Runtime.evaluate", { expression, returnByValue: true });
      assert.ok(!result.exceptionDetails, "Browser expression failed.");
      return result.result.value;
    };
    const inPage = async expression => {
      const result = await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression });
      assert.ok(!result.exceptionDetails, "Browser request failed.");
      return result.result.value;
    };
    const key = async (name, code) => {
      await call("Input.dispatchKeyEvent", { type: "keyDown", key: name, code: name, windowsVirtualKeyCode: code, ...(name === "Enter" ? { text: "\r" } : {}) });
      await call("Input.dispatchKeyEvent", { type: "keyUp", key: name, code: name, windowsVirtualKeyCode: code });
    };
    const fill = async (selector, value) => {
      await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)}))`), selector);
      await evaluate(`(() => { const field = document.querySelector(${JSON.stringify(selector)}); field.focus(); field.select?.(); })()`);
      await call("Input.insertText", { text: value });
    };
    const viewport = async width => {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: false });
      if (!viewports.includes(width)) viewports.push(width);
    };
    const navigateFresh = async url => {
      await evaluate("window.__oawPreviousDocument = true");
      await call("Page.navigate", { url });
      await waitFor(() => evaluate("!window.__oawPreviousDocument && document.readyState !== 'loading'").catch(() => false), `fresh document for ${url}`);
    };
    const atEntry = () => evaluate('Boolean(document.querySelector("main.operator-entry"))');
    const sessionView = () => inPage(`(async () => {
      const response = await fetch("/api/operator/session", { cache: "no-store" });
      const view = response.ok ? await response.json() : null;
      return { status: response.status, operator: view?.account.operator_id, sites: view?.sites.map(grant => [grant.site_id, grant.role]).sort() };
    })()`);
    const cookieValue = async () => (await call("Network.getCookies", { urls: [origin + "/"] })).cookies
      .find(cookie => cookie.name === sessionCookie)?.value;
    // The page's own value bridge, called as the completion calls it: same origin, the session cookie only.
    const bridgeRead = url => inPage(`(async () => {
      const response = await fetch(${JSON.stringify(url)}, { cache: "no-store", credentials: "same-origin" });
      return { status: response.status, cache: response.headers.get("Cache-Control") ?? "", body: await response.json().catch(() => null) };
    })()`);
    const counted = reply => [reply.status, reply.body?.values, reply.body?.matched_total];
    const completion = ".workspace-controls .workspace-filter-completion";
    const options = `document.querySelectorAll(${JSON.stringify(completion)})[0].querySelectorAll("[role=option]")`;
    const offered = () => evaluate(`[...${options}].map(option => option.getAttribute("aria-label"))`);
    const note = () => evaluate(`document.querySelectorAll(${JSON.stringify(completion)})[0].querySelector("p").textContent`);
    const openFindings = async siteId => {
      await navigateFresh(`${origin}/workspaces/findings?${new URLSearchParams({ site: siteId })}`);
      await waitFor(() => evaluate(`document.querySelectorAll(${JSON.stringify(completion)}).length === 2`), `value completion for ${siteId}`);
      assert.deepEqual(await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${completion} label`)})].map(label => label.textContent)`),
        ["Find severity", "Find status"]);
    };
    // Opens "Find severity" as a user would and returns the browser's record of the answer to the request it started.
    const openSeverity = async () => {
      await evaluate("document.activeElement?.blur()");
      const from = log.length;
      await evaluate(`document.querySelectorAll(${JSON.stringify(`${completion} input`)})[0].focus()`);
      return waitFor(() => log.slice(from).find(entry => entry.kind === "values-answer"), "severity value answer");
    };
    const offers = (labels, label) => waitFor(async () => JSON.stringify(await offered()) === JSON.stringify(labels), label);
    const signalSessionChange = () => evaluate('new BroadcastChannel("openassetwatch.operator-session").postMessage("session-changed")');

    for (const command of ["Page.enable", "Runtime.enable", "Network.enable"]) await call(command);
    // Fetch interception is never enabled in this mode; a paused request would be counted and fail the check.
    await call("Page.bringToFront");
    await viewport(1280);

    // 1. Without a session: only the sign-in entry, and the value bridge refuses.
    await navigateFresh(`${origin}/workspaces/findings?${new URLSearchParams({ site: primary })}`);
    await waitFor(atEntry, "sign-in entry for an anonymous workspace request");
    assert.equal(await evaluate(`document.querySelectorAll(${JSON.stringify(completion)}).length`), 0);
    const refused = await bridgeRead(valuesUrl(primary));
    assert.deepEqual([refused.status, refused.body?.code], [401, "authentication_required"], "An anonymous value read is refused.");
    assert.match(refused.cache, /\bno-store\b/);

    // 2. The viewer signs in through the entry form; the session holds only the site A viewer grant.
    await fill('main.operator-entry input[name="username"]', viewer.username);
    await fill('main.operator-entry input[name="password"]', viewer.password);
    await evaluate('document.querySelector("main.operator-entry form button[type=submit]").focus()');
    await key("Enter", 13);
    await waitFor(async () => !await atEntry() && await evaluate('Boolean(document.querySelector(".account-control"))'), "viewer workspace after sign-in");
    const signedIn = await sessionView();
    assert.deepEqual([signedIn.status, signedIn.operator, signedIn.sites], [200, manifest.operators.viewer.operator_id, [[primary, "viewer"]]]);
    const viewerCookie = await cookieValue();
    assert.ok(viewerCookie, "The viewer holds a session cookie.");

    // 3. Site A: completion asks only when opened, presents exactly the list's site and offers the seeded value.
    let from = log.length;
    await openFindings(primary);
    await delay(500);
    assert.deepEqual(log.slice(from).filter(entry => entry.kind === "values-request"), [], "Completion asks only when opened.");
    let answer = await openSeverity();
    assert.deepEqual([answer.url, answer.status], [valuesUrl(primary), 200], "The completion presents the list's site and nothing else.");
    await offers(["high (1)"], "site A severity values");
    await viewport(390);
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true, "Value completion fits a narrow viewport.");
    await viewport(1280);
    assert.deepEqual(counted(await bridgeRead(valuesUrl(foreign))), [200, [], 0], "An ungranted site counts nothing.");

    // 4. The administrator grants site B; the viewer's session is unchanged and the site B list offers its value.
    await adminSignIn();
    await grant(foreign, "viewer");
    assert.equal(await cookieValue(), viewerCookie, "The viewer's session cookie is unchanged by the grant.");
    assert.deepEqual((await sessionView()).sites, [[primary, "viewer"], [foreign, "viewer"]]);
    await openFindings(foreign);
    answer = await openSeverity();
    assert.deepEqual([answer.url, answer.status], [valuesUrl(foreign), 200]);
    await offers(["high (1)"], "site B severity values after the grant");

    // 5. A7a: the site B grant is revoked while the viewer's session and page stay open; the next identical request
    // counts only what the current grants allow.
    await evaluate("document.activeElement?.blur()");
    await revokeGrant(foreign);
    const grantRevokedAt = at();
    answer = await openSeverity();
    assert.deepEqual([answer.url, answer.status], [valuesUrl(foreign), 200], "The same request as before the revocation.");
    const narrowedAt = answer.at;
    await waitFor(async () => await note() === "No matching values in the sites you can read.", "narrowed site B values");
    assert.equal(await evaluate(`${options}.length`), 0, "No value of the revoked site is offered.");
    assert.deepEqual(counted(await bridgeRead(valuesUrl(foreign))), [200, [], 0], "The revoked site counts nothing.");
    assert.deepEqual(counted(await bridgeRead(valuesUrl(primary))), [200, [{ value: "high", count: 1 }], 1], "Site A still counts.");
    assert.equal(await cookieValue(), viewerCookie, "The viewer's session stayed the same throughout.");
    assert.deepEqual(await sessionView(), { status: 200, operator: manifest.operators.viewer.operator_id, sites: [[primary, "viewer"]] });
    // The page still carries the authority it was admitted with. The guard's next check sees the changed grant and
    // reloads through the entry gate, which no longer admits site B, and no value request follows that check.
    from = log.length;
    await signalSessionChange();
    await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'
      + ' && document.readyState !== "loading"').catch(() => false), "authorized Overview after the changed grant");
    const grantCheck = log.findIndex((entry, index) => index >= from && entry.kind === "session");
    assert.ok(grantCheck >= 0 && log[grantCheck].status === 200, "The guard read the still-active session.");
    await delay(1000);
    assert.deepEqual(log.slice(grantCheck + 1).filter(entry => entry.kind === "values-request"), [],
      "No value request follows the guard's check of the changed grant.");

    // 6. A7b and A7c: the viewer's sessions are revoked while site A's completion is open.
    await openFindings(primary);
    await openSeverity();
    await offers(["high (1)"], "site A values before the session revocation");
    assert.equal(await evaluate(`document.querySelector(${JSON.stringify(`${completion} input`)}).getAttribute("aria-expanded")`), "true");
    from = log.length;
    await revokeSessions();
    const sessionRevokedAt = at();
    const retired = await fetch(new URL("/api/v1/auth/session", api), { headers: { Cookie: `${sessionCookie}=${viewerCookie}` }, redirect: "error" });
    await retired.body?.cancel();
    assert.equal(retired.status, 401, "The revoked session no longer authenticates at the backend.");
    // The product learns of a remote revocation at its next check (foreground, another tab's session change, or its
    // timer); this run gives it the session-change signal another tab would send.
    const signalledAt = at();
    await signalSessionChange();
    const firstSeen = await waitFor(async () => {
      const state = await evaluate('document.documentElement.hasAttribute("data-operator-concealed") ? "concealed"'
        + ' : document.querySelector("main.operator-entry") ? "entry" : ""').catch(() => "");
      return state ? { state, at: at() } : false;
    }, "concealment after the session revocation");
    await waitFor(() => log.slice(from).some(entry => entry.kind === "session" && entry.status === 401), "the guard's session read");
    const detected = log.findIndex((entry, index) => index >= from && entry.kind === "session" && entry.status === 401);
    await waitFor(() => atEntry().catch(() => false), "sign-in entry after the session revocation");
    const entryAt = at();
    await delay(1500);
    assert.deepEqual(log.slice(detected + 1).filter(entry => entry.kind === "values-request"), [],
      "No value request starts once the revocation is detected.");
    assert.equal(await evaluate('document.querySelectorAll("[role=option]").length'), 0, "No value is painted after the revocation.");
    assert.equal(await evaluate(`document.querySelectorAll(${JSON.stringify(completion)}).length`), 0);
    assert.equal(await evaluate('Boolean(document.querySelector(".sidebar, .account-control, .workspace-site, .workspace-table"))'), false,
      "Only the sign-in entry remains.");
    const afterRevocation = log.slice(from).filter(entry => entry.kind === "values-request").map(entry => entry.at);

    // 7. Every exchange was real and unstored, and the administrator signs out.
    assert.equal((await admin("POST", "/auth/logout")).status, 204, "The administrator signs out.");
    assert.equal(intercepted, 0, "No browser request was intercepted or fulfilled synthetically.");
    assert.deepEqual(unexpected, []);
    assert.deepEqual(failures, []);
    const answers = log.filter(entry => entry.kind === "values-answer");
    assert.deepEqual(answers.filter(entry => !/\bno-store\b/.test(entry.cache)), [], "Every value answer is no-store.");
    assert.deepEqual([...new Set(answers.map(entry => entry.status))].sort(), [200, 401]);
    const since = (end, start) => end === undefined ? null : Math.round((end - start) * 10) / 10;
    const receipt = JSON.stringify({ result: "PASS", mode: "real-api", contract: manifest.contract, api, frontend: origin, sites: manifest.sites,
      roles: ["viewer (browser)", "administrator (real API from the runner)"], viewports, intercepted,
      valueAnswers: answers.length, sessionReads: log.filter(entry => entry.kind === "session").length,
      a7a: "after the site B grant was revoked, the identical value request answered 200 with no values while the session stayed active",
      a7b: "after the guard's session read detected the revoked session, no value request started and no value was painted",
      // Raw delays on this runner's clock, in milliseconds after the administrator's revocation reply. No threshold.
      a7cRawMs: { grantRevocationToNarrowedAnswer: since(narrowedAt, grantRevokedAt),
        sessionRevocationToSignal: since(signalledAt, sessionRevokedAt),
        sessionRevocationToFirstObservation: { state: firstSeen.state, ms: since(firstSeen.at, sessionRevokedAt) },
        sessionRevocationToDetectingRead: since(log[detected].at, sessionRevokedAt),
        sessionRevocationToEntry: since(entryAt, sessionRevokedAt),
        sessionRevocationToLastValueRequest: since(afterRevocation.at(-1), sessionRevokedAt) },
      notVerified: "detection without a signal (the guard's 60 s timer or returning to the foreground) and other browsers" });
    await new Promise(resolve => process.stdout.write(receipt + "\n", resolve));
  } finally {
    if (jar.has(sessionCookie)) await admin("POST", "/auth/logout").catch(() => undefined);
    ws?.close();
    chrome?.kill();
    next?.kill();
    await delay(700);
    const resolved = await realpath(profile);
    assert.equal(dirname(resolved), tempRoot);
    assert.ok(resolved.startsWith(join(tempRoot, "oaw-o-browser-")));
    await rm(resolved, { recursive: true, force: true, maxRetries: 3, retryDelay: 500 });
  }
}

if (oRealApi) {
  await runORealApi();
  process.exit(0);
}

// ----- opt-in real-API license policy acceptance (OAW_P_REAL_API=1; EXPERIMENTAL) ----------------------------------
// Reads the seed's manifest and private credentials, refusing anything but the synthetic seeded sites on loopback.
async function loadPSeed() {
  assert.notEqual(process.env.OAW_TEST_FIXTURE_API, "1", "The real-API license policy check never runs against fixtures.");
  const port = Number(process.env.OAW_P_FRONTEND_PORT);
  assert.ok(Number.isSafeInteger(port) && port >= 1024 && port <= 65535, "Set OAW_P_FRONTEND_PORT to the frontend port the seeded backend trusts.");
  const repository = await realpath(fileURLToPath(new URL("../../", import.meta.url)));
  const files = {};
  for (const name of ["OAW_P_SEED_MANIFEST", "OAW_P_CREDENTIALS"]) {
    const configured = process.env[name];
    assert.ok(configured && isAbsolute(configured), `Set ${name} to the absolute path the seed printed.`);
    const resolved = await realpath(configured);
    const inside = relative(repository, resolved);
    assert.ok(inside.startsWith("..") || isAbsolute(inside), `${name} must stay outside the repository.`);
    const info = await stat(resolved);
    assert.ok(info.isFile(), `${name} must name a file.`);
    if (process.platform !== "win32") assert.equal(info.mode & 0o077, 0, `${name} must be readable only by its owner.`);
    files[name] = resolved;
  }
  assert.equal(dirname(files.OAW_P_SEED_MANIFEST), dirname(files.OAW_P_CREDENTIALS), "The manifest and credentials come from one seed run.");
  const manifest = JSON.parse(await readFile(files.OAW_P_SEED_MANIFEST, "utf8"));
  assert.equal(manifest.contract, "oaw.p-browser-seed.v1");
  assert.equal(manifest.synthetic, true);
  assert.deepEqual(manifest.sites, { primary: "p-browser-a", foreign: "p-browser-b" }, "Only the synthetic seeded sites are accepted.");
  assert.deepEqual(manifest.site_names, { "p-browser-a": "P browser site A", "p-browser-b": "P browser site B" });
  assert.equal(manifest.frontend_origin, `http://127.0.0.1:${port}`, "The seeded backend must trust exactly this frontend origin.");
  const api = new URL(manifest.api_base);
  assert.ok(api.protocol === "http:" && ["127.0.0.1", "localhost"].includes(api.hostname) && api.port !== ""
    && api.pathname === "/" && !api.search && !api.hash && !api.username && !api.password && api.origin !== manifest.frontend_origin,
  "The seeded backend must be an explicit loopback http origin; this check never targets a shared deployment.");
  const approved = manifest.policy?.primary?.approved;
  assert.ok(approved && /^[0-9a-f]{64}$/.test(approved.digest), "The seed names its approved policy digest.");
  assert.deepEqual(manifest.policy, { primary: { latest_revision: 1, approved: { revision: 1, digest: approved.digest,
    rules: { deny: ["gpl-3.0-only"], allow: ["mit"] } } }, foreign: { latest_revision: 0, approved: null } }, "The browser starts from the seeded policy.");
  assert.equal(manifest.findings.primary.length, 1);
  const [retired] = manifest.findings.primary;
  assert.ok(typeof retired.finding_key === "string" && retired.finding_key.length > 0);
  assert.deepEqual({ ...retired, finding_key: "" }, { finding_key: "", asset_id: "p-browser-asset-a",
    component: "pkg:generic/p-browser-retired", denied_licenses: ["gpl-3.0-only"], status: "open", evidence_state: "not_current",
    revision: 2, versions: ["1.0.0"] }, "The browser starts from the one seeded finding no longer in current declarations.");
  assert.deepEqual(manifest.findings.foreign, []);
  assert.equal(manifest.step_up?.role, "administrator");
  const credentials = JSON.parse(await readFile(files.OAW_P_CREDENTIALS, "utf8"));
  assert.deepEqual(Object.keys(credentials).sort(), ["administrator", "reviewer", "step_up", "viewer"], "The seed names exactly its accounts.");
  for (const role of ["administrator", "reviewer", "viewer"]) {
    assert.ok(credentials[role]?.username === manifest.operators[role]?.username && typeof credentials[role].password === "string"
      && credentials[role].password.length > 0 && typeof manifest.operators[role].operator_id === "string"
      && manifest.operators[role].operator_id.length > 0, `The seed names the ${role} account.`);
  }
  assert.equal(manifest.operators.administrator.administrator, true);
  for (const role of ["reviewer", "viewer"]) {
    assert.deepEqual([manifest.operators[role].role, manifest.operators[role].site_id], [role, "p-browser-a"], `The ${role} holds only a site A grant.`);
  }
  assert.ok(Object.keys(credentials.step_up).sort().join() === "role,session_token" && credentials.step_up.role === "administrator"
    && typeof credentials.step_up.session_token === "string" && /^[\x21-\x7e]{16,}$/.test(credentials.step_up.session_token),
  "The seed names its aged administrator session.");
  return { api: api.origin, port, origin: manifest.frontend_origin, manifest, credentials };
}

// Runs the license policy page and its bridge against the production frontend and the seeded mounted backend. Every
// request is real; the only test-side setup is adopting the seed's aged administrator session as the browser cookie.
async function runPRealApi() {
  const { api, port, origin, manifest, credentials } = await loadPSeed();
  const primary = manifest.sites.primary;
  const foreign = manifest.sites.foreign;
  const names = manifest.site_names;
  const operatorId = role => manifest.operators[role].operator_id;
  const sessionCookie = "__Host-oaw_session";
  const anonymous = await fetch(new URL("/api/v1/auth/session", api), { redirect: "error" });
  await anonymous.body?.cancel();
  assert.equal(anonymous.status, 401, "The seeded backend must be running and refuse a session read without a session.");
  const tempRoot = await realpath(tmpdir());
  const profile = await mkdtemp(join(tempRoot, "oaw-p-browser-"));
  const failures = [];
  const unexpected = [];
  const exchanges = [];
  const requestMethods = new Map();
  const viewports = [];
  let intercepted = 0;
  let chrome, next, ws;
  try {
    const env = { ...process.env, OAW_API_ORIGIN: api };
    delete env.OPENASSETWATCH_ADMIN_TOKEN;
    next = spawn(process.execPath, [join(frontend, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", String(port)],
      { cwd: frontend, env, stdio: "ignore", windowsHide: true });
    await waitFor(async () => {
      if (next.exitCode !== null) throw new Error("Production frontend exited; is the port in use?");
      try {
        const reply = await fetch(origin + "/", { redirect: "manual" });
        await reply.body?.cancel();
        return reply.status < 500;
      } catch { return false; }
    }, "production frontend");
    chrome = spawn(chromePath, ["--headless=new", "--disable-gpu", "--disable-background-networking", "--disable-component-update",
      "--no-first-run", "--no-default-browser-check", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"],
    { stdio: "ignore", windowsHide: true });
    const chromePort = await waitFor(async () => {
      try { return Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]); } catch { return false; }
    }, "Chrome");
    const target = (await (await fetch(`http://127.0.0.1:${chromePort}/json/list`)).json()).find(item => item.type === "page");
    ws = new WebSocket(target.webSocketDebuggerUrl);
    await once(ws, "open");
    let nextId = 0;
    const pending = new Map();
    ws.addEventListener("message", ({ data }) => {
      const message = JSON.parse(data);
      if (message.id) {
        const request = pending.get(message.id);
        if (!request) return;
        pending.delete(message.id);
        if (message.error) request.reject(new Error(message.error.message));
        else request.resolve(message.result);
      } else if (message.method === "Fetch.requestPaused") {
        intercepted += 1;
      } else if (message.method === "Runtime.exceptionThrown"
        || (message.method === "Runtime.consoleAPICalled" && message.params.type === "error")) {
        failures.push(message.method);
      } else if (message.method === "Network.requestWillBeSent") {
        const { request, requestId } = message.params;
        requestMethods.set(requestId, request.method);
        if (/^(https?|wss?):/.test(request.url) && !request.url.startsWith(origin + "/")) unexpected.push("request outside the frontend origin");
        if (!request.url.startsWith(origin + "/")) return;
        const { pathname } = new URL(request.url);
        const approvedPost = request.method === "POST"
          && (/^\/api\/operator\/(login|logout|reauthenticate)$/.test(pathname) || pathname === "/license-policy/bridge");
        if ((pathname.startsWith("/api/") || pathname === "/license-policy/bridge") && ((request.method !== "GET" && !approvedPost)
          || Object.keys(request.headers).some(name => /^(authorization|x-openassetwatch-.*token)$/i.test(name)))) {
          unexpected.push(`${request.method} ${pathname}`);
        }
      } else if (message.method === "Network.responseReceived") {
        const { url, status, headers } = message.params.response;
        if (!url.startsWith(origin + "/")) return;
        const { pathname } = new URL(url);
        if (pathname === "/license-policy" || pathname === "/license-policy/bridge" || pathname.startsWith("/api/operator/")) {
          const cache = Object.entries(headers).find(([name]) => name.toLowerCase() === "cache-control")?.[1] ?? "";
          exchanges.push({ method: requestMethods.get(message.params.requestId) ?? "?", pathname, status, cache, type: message.params.type });
        }
      }
    });
    const call = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
    const evaluate = async expression => {
      const result = await call("Runtime.evaluate", { expression, returnByValue: true });
      assert.ok(!result.exceptionDetails, "Browser expression failed.");
      return result.result.value;
    };
    const inPage = async expression => {
      const result = await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression });
      assert.ok(!result.exceptionDetails, "Browser request failed.");
      return result.result.value;
    };
    const key = async (name, code) => {
      await call("Input.dispatchKeyEvent", { type: "keyDown", key: name, code: name, windowsVirtualKeyCode: code, ...(name === "Enter" ? { text: "\r" } : {}) });
      await call("Input.dispatchKeyEvent", { type: "keyUp", key: name, code: name, windowsVirtualKeyCode: code });
    };
    // Types into a field as a user would; a line break is typed as Enter.
    const fill = async (selector, value) => {
      await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)}))`), selector);
      await evaluate(`(() => { const field = document.querySelector(${JSON.stringify(selector)}); field.focus(); field.select?.(); })()`);
      for (const [index, line] of value.split("\n").entries()) {
        if (index) await key("Enter", 13);
        if (line) await call("Input.insertText", { text: line });
      }
    };
    // Presses a visible, enabled button of the page by its exact label, as a keyboard user would.
    const press = async label => {
      const found = `[...document.querySelectorAll("main button")].find(button => button.textContent === ${JSON.stringify(label)}
        && !button.disabled && button.getClientRects().length)`;
      await waitFor(() => evaluate(`Boolean(${found})`), `button ${label}`);
      await evaluate(`${found}.focus()`);
      await key("Enter", 13);
    };
    const viewport = async width => {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: false });
      if (!viewports.includes(width)) viewports.push(width);
    };
    const navigateFresh = async url => {
      await evaluate("window.__oawPreviousDocument = true");
      await call("Page.navigate", { url });
      await waitFor(() => evaluate("!window.__oawPreviousDocument && document.readyState !== 'loading'").catch(() => false), `fresh document for ${url}`);
    };
    const atEntry = () => evaluate('Boolean(document.querySelector("main.operator-entry"))');
    const licensePage = target => `${origin}/license-policy?${new URLSearchParams({ site: target })}`;
    const message = () => evaluate('document.querySelector("main p.message")?.textContent ?? null');
    const messageIs = (text, label) => waitFor(async () => await message() === text, label);
    // The rendered page: approved policy, awaiting proposal, findings rows, and which actions it offers.
    const rendered = () => evaluate(`(() => {
      const main = document.querySelector("main");
      const pairs = dl => dl ? Object.fromEntries([...dl.querySelectorAll("dt")].map(dt => [dt.textContent, dt.nextElementSibling.textContent])) : null;
      const sections = [...main.querySelectorAll("section")];
      const heading = text => sections.find(section => section.querySelector("h2")?.textContent.startsWith(text));
      return {
        approved: pairs(heading("Approved policy")?.querySelector("dl")),
        noPolicy: Boolean(heading("Approved policy")?.textContent.includes("No policy is approved for this site.")),
        proposal: heading("Proposal awaiting review")?.querySelector("h2").textContent ?? null,
        proposed: pairs(heading("Proposal awaiting review")?.querySelector("dl")),
        rows: [...main.querySelectorAll("tbody tr")].map(row => [...row.children].slice(0, 6).map(cell => cell.textContent)
          .concat(Boolean([...row.querySelectorAll("button")].find(button => button.textContent === "Close after review")))),
        noFindings: Boolean(heading("License findings")?.textContent.includes("No license findings for this site.")),
        buttons: [...main.querySelectorAll("button")].filter(button => button.getClientRects().length).map(button => button.textContent).sort(),
        confirming: Boolean(main.querySelector('form input[type="password"][name="password"]')),
      };
    })()`);
    const openLicense = async target => {
      await navigateFresh(licensePage(target));
      await waitFor(() => evaluate(`document.querySelector("main h1")?.textContent.startsWith("License policy")
        && document.querySelector("main > p > code")?.textContent === ${JSON.stringify(target)}
        && Boolean(document.querySelector("main tbody tr")
          || [...document.querySelectorAll("main section p")].some(p => p.textContent === "No license findings for this site."))`),
      `license policy page for ${target}`);
      await evaluate('window.licenseDocumentMarker = "same document"');
    };
    // The page's own same-origin bridge, called as the page calls it: the session CSRF token, never an actor.
    const bridge = (payload, { query = "", csrf = true } = {}) => inPage(`(async () => {
      const session = await fetch("/api/operator/session", { cache: "no-store" }).then(reply => reply.ok ? reply.json() : null);
      const headers = { "Content-Type": "application/json" };
      if (${JSON.stringify(csrf)} && session?.csrf_token) headers["X-OpenAssetWatch-CSRF"] = session.csrf_token;
      const response = await fetch("/license-policy/bridge" + ${JSON.stringify(query)}, { method: "POST", cache: "no-store", redirect: "error",
        headers, body: ${JSON.stringify(JSON.stringify(payload))} });
      return { status: response.status, cache: response.headers.get("Cache-Control") ?? "", body: await response.json().catch(() => null) };
    })()`);
    const refused = (reply, status, label, code) => {
      assert.equal(reply.status, status, `${label}: refused with ${status}`);
      assert.equal(reply.cache, "private, no-store", `${label}: refusal is private, no-store`);
      assert.deepEqual(reply.body, { detail: "License policy request refused", ...(code ? { code } : {}) }, `${label}: constant refusal`);
    };
    const read = async (op, target = primary) => {
      const reply = await bridge({ op, site_id: target });
      assert.equal(reply.status, 200, `${op} read of ${target}`);
      assert.equal(reply.cache, "private, no-store");
      return reply.body;
    };
    const actorKeys = /^(decision_reason|proposed_by|decided_by|closed_by|operator_id|actor)$/;
    const namesActor = value => JSON.stringify(value, (name, entry) => (actorKeys.test(name) ? "<actor>" : entry)).includes("<actor>");
    const sessionView = () => inPage(`(async () => {
      const response = await fetch("/api/operator/session", { cache: "no-store" });
      const view = response.ok ? await response.json() : null;
      return { status: response.status, operator: view?.account.operator_id, administrator: view?.administrator, csrf: view?.csrf_token,
        sites: view?.sites.map(grant => [grant.site_id, grant.role]) };
    })()`);
    const cookieValue = async () => (await call("Network.getCookies", { urls: [origin + "/"] })).cookies
      .find(cookie => cookie.name === sessionCookie)?.value;
    const signIn = async role => {
      await navigateFresh(origin + "/");
      await waitFor(() => evaluate('document.querySelector("main.operator-entry h1")?.textContent === "Operator sign-in"'), "standalone sign-in");
      await fill('main.operator-entry input[name="username"]', credentials[role].username);
      await fill('main.operator-entry input[name="password"]', credentials[role].password);
      await evaluate('document.querySelector("main.operator-entry form button[type=submit]").focus()');
      await key("Enter", 13);
      await waitFor(async () => !await atEntry() && await evaluate('Boolean(document.querySelector(".account-control"))'), `${role} workspace after sign-in`);
      const view = await sessionView();
      assert.equal(view.status, 200);
      assert.equal(view.operator, operatorId(role), `The ${role} session belongs to the seeded account.`);
      return view;
    };
    // Ends the session through the product's sign-out route from the signed-in page; no session cookie remains.
    const signOut = async () => {
      const status = await inPage(`(async () => {
        const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
        return (await fetch("/api/operator/logout", { method: "POST", cache: "no-store", redirect: "error",
          headers: { "X-OpenAssetWatch-CSRF": session.csrf_token } })).status;
      })()`);
      assert.equal(status, 204, "Sign-out ended the session.");
      assert.equal(await cookieValue(), undefined, "No session cookie remains after sign-out.");
      assert.equal((await sessionView()).status, 401);
      await navigateFresh(origin + "/");
      await waitFor(atEntry, "standalone entry after sign-out");
    };
    const chooser = async () => {
      await navigateFresh(`${origin}/license-policy`);
      await waitFor(() => evaluate('Boolean(document.querySelector(\'nav[aria-label="Sites with license policy access"] a\'))'), "site chooser");
      return evaluate(`[...document.querySelectorAll('nav[aria-label="Sites with license policy access"] a')]
        .map(link => [link.textContent, new URL(link.href).pathname, new URL(link.href).searchParams.get("site")])`);
    };
    const choice = target => [names[target], "/license-policy", target];
    const seededRow = closure => ["p-browser-asset-a", "pkg:generic/p-browser-retired", "gpl-3.0-only", "1.0.0", "open",
      "Not in current declarations", closure];

    for (const command of ["Page.enable", "Runtime.enable", "Network.enable"]) await call(command);
    // Fetch interception is never enabled in this mode; a paused request would be counted and fail the check.
    await call("Page.bringToFront");
    await viewport(1280);

    // 1. Without a session: the page shows only the sign-in entry and the bridge refuses before any backend read.
    await navigateFresh(licensePage(primary));
    await waitFor(atEntry, "sign-in entry for an anonymous license policy request");
    assert.equal(await evaluate(`(() => {
      const signin = document.querySelector("main.operator-entry > section.operator-signin");
      return !signin
        || [...document.querySelectorAll("main section")].some(section => section !== signin)
        || Boolean(document.querySelector("main table, main.workspace-detail, .sidebar, .account-control, .workspace-navigation-desktop, .workspace-site, .workspace-table"))
        || ["Approved policy", "License findings", "Proposal awaiting review"].some(marker => document.body.innerText.includes(marker))
        || ["p-browser-asset-a", "pkg:generic/p-browser-retired", "gpl-3.0-only"].some(marker => document.body.textContent.includes(marker));
    })()`), false, "No license data or workspace shell before sign-in.");
    refused(await bridge({ op: "policy", site_id: primary }), 401, "anonymous read", "authentication_required");
    refused(await bridge({ op: "policy", site_id: primary }, { query: `?site_id=${primary}` }), 400, "anonymous query string");

    // 2. Administrator: both seeded sites, the seeded policy and finding, the stripped wire shape and negative probes.
    const adminView = await signIn("administrator");
    assert.equal(adminView.administrator, true);
    const adminChoices = (await chooser()).filter(([, , siteId]) => siteId?.startsWith("p-browser-"));
    assert.deepEqual(adminChoices.sort((a, b) => a[2].localeCompare(b[2])), [choice(primary), choice(foreign)], "The chooser lists both seeded sites.");
    await openLicense(primary);
    let page = await rendered();
    assert.deepEqual(page.approved, { Revision: "1", Denied: "gpl-3.0-only", Allowed: "mit" });
    assert.deepEqual(page.rows, [seededRow(true)]);
    assert.ok(["Evaluate current declarations", "Submit for review"].every(action => page.buttons.includes(action)));
    const policyRead = await read("policy");
    assert.deepEqual(Object.keys(policyRead).sort(), ["approved", "latest_revision", "proposed", "site_id"]);
    assert.deepEqual(Object.keys(policyRead.approved).sort(), ["decided_at", "digest", "proposed_at", "revision", "rules", "site_id", "state"],
      "The bridge forwards no decision reason or actor, though the backend answer carries the seeded decision reason.");
    assert.deepEqual([policyRead.latest_revision, policyRead.approved.digest, policyRead.proposed], [1, manifest.policy.primary.approved.digest, null]);
    const findingsRead = await read("findings");
    assert.equal(namesActor(findingsRead), false, "The findings projection names no actor.");
    assert.deepEqual(findingsRead.findings.map(finding => [finding.finding_key, finding.status, finding.revision]),
      [[manifest.findings.primary[0].finding_key, "open", 2]]);
    for (const dotOnly of [".", ".."]) refused(await bridge({ op: "policy", site_id: dotOnly }), 400, `dot-only site ${dotOnly}`);
    refused(await bridge({ op: "policy", site_id: primary, actor: operatorId("administrator") }), 400, "extra key");
    refused(await bridge({ op: "policy", site_id: primary }, { query: "?op=policy" }), 400, "query string with a session");
    refused(await bridge({ op: "policy", site_id: primary }, { csrf: false }), 403, "missing CSRF token", "csrf_failed");
    await openLicense(foreign);
    page = await rendered();
    assert.deepEqual([page.noPolicy, page.noFindings, page.rows], [true, true, []], "Site B holds no policy and no finding.");
    assert.deepEqual(await read("policy", foreign), { site_id: foreign, latest_revision: 0, approved: null, proposed: null });
    await signOut();

    // 3. Viewer: reads site A only, offered no action, refused every write and site B, at desktop and narrow widths.
    const viewerView = await signIn("viewer");
    assert.deepEqual([viewerView.administrator, viewerView.sites], [false, [[primary, "viewer"]]]);
    assert.deepEqual(await chooser(), [choice(primary)], "The viewer's chooser lists only the granted site.");
    for (const width of [1280, 390]) {
      await viewport(width);
      await openLicense(primary);
      page = await rendered();
      assert.deepEqual(page.rows, [seededRow(false)], `viewer at ${width}`);
      assert.deepEqual(page.buttons, [], `The viewer is offered no policy or closure action at ${width}.`);
    }
    await viewport(1280);
    const closeRetired = { op: "close", site_id: primary, finding_key: manifest.findings.primary[0].finding_key, expected_revision: 2,
      reason: "Refused probe" };
    const managementProbes = [
      ["propose", { op: "propose", site_id: primary, expected_revision: 1, deny: ["MPL-2.0"], allow: [] }],
      ["approve", { op: "approve", site_id: primary, revision: 1, digest: manifest.policy.primary.approved.digest }],
      ["reject", { op: "reject", site_id: primary, revision: 1, digest: manifest.policy.primary.approved.digest, reason: "Refused probe" }],
      ["evaluate", { op: "evaluate", site_id: primary }],
    ];
    for (const [label, payload] of [...managementProbes, ["close", closeRetired]]) {
      refused(await bridge(payload), 403, `viewer ${label}`, "permission_denied");
    }
    refused(await bridge({ op: "policy", site_id: foreign }), 404, "viewer read of site B");
    await navigateFresh(licensePage(foreign));
    await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'),
      "viewer's ungranted site falls back to Overview");
    await signOut();

    // 4. Reviewer: refused policy management, then closes the retired finding through the page after review.
    const reviewerView = await signIn("reviewer");
    assert.deepEqual([reviewerView.administrator, reviewerView.sites], [false, [[primary, "reviewer"]]]);
    assert.deepEqual(await chooser(), [choice(primary)], "The reviewer's chooser lists only the granted site.");
    for (const [label, payload] of managementProbes) refused(await bridge(payload), 403, `reviewer ${label}`, "permission_denied");
    refused(await bridge({ ...closeRetired, site_id: foreign }), 404, "reviewer close through site B");
    await openLicense(primary);
    page = await rendered();
    assert.deepEqual(page.buttons, ["Close after review"], "The reviewer is offered closure only.");
    const reviewerReason = "Retired component removed from current declarations";
    await fill("main tbody tr form input", reviewerReason);
    await press("Close after review");
    await messageIs("Finding closed.", "reviewer closure");
    page = await rendered();
    assert.deepEqual(page.rows, [["p-browser-asset-a", "pkg:generic/p-browser-retired", "gpl-3.0-only", "1.0.0",
      `closed: ${reviewerReason}`, "Not in current declarations", false]]);
    await signOut();

    // 5. The seed's administrator session, signed in longer ago than recent authentication allows: refused, a wrong
    // password changes nothing, a correct one rotates the session without replaying the refused proposal, then the
    // administrator explicitly proposes, approves exactly the reviewed digest and evaluates.
    await call("Network.clearBrowserCookies");
    const adopted = await call("Network.setCookie", { name: sessionCookie, value: credentials.step_up.session_token, url: origin + "/",
      path: "/", secure: true, httpOnly: true, sameSite: "Strict" });
    assert.equal(adopted.success, true, "The browser adopted the seeded administrator session.");
    const staleView = await sessionView();
    assert.deepEqual([staleView.status, staleView.operator, staleView.administrator], [200, operatorId("administrator"), true]);
    await openLicense(primary);
    await fill("main form textarea[required]", "GPL-3.0-only\nAGPL-3.0-only");
    await fill("main form textarea:not([required])", "MIT");
    await press("Submit for review");
    await messageIs("Confirm your password, then try again.", "recent authentication refusal");
    assert.equal((await rendered()).confirming, true, "The page offers an in-place password confirmation.");
    assert.equal((await read("policy")).latest_revision, 1, "The refused proposal was not recorded.");
    const staleCookie = await cookieValue();
    const wrongPassword = `not ${credentials.administrator.password}`;
    await fill('main form input[type="password"]', wrongPassword);
    await press("Confirm password");
    await messageIs("The password was not correct. Nothing was changed.", "wrong password");
    assert.equal(await evaluate('document.querySelector(\'main form input[type="password"]\').value'), "", "The password field was cleared.");
    assert.equal(await evaluate(`document.body.innerText.includes(${JSON.stringify(wrongPassword)})`), false, "The password is never shown.");
    assert.equal(await cookieValue(), staleCookie, "A wrong password rotates nothing.");
    assert.equal((await sessionView()).csrf, staleView.csrf);
    assert.equal((await read("policy")).latest_revision, 1);
    await fill('main form input[type="password"]', credentials.administrator.password);
    await press("Confirm password");
    await messageIs("Password confirmed. Nothing was submitted for you: choose the action again to continue.", "password confirmed");
    assert.equal(await evaluate(`document.body.innerText.includes(${JSON.stringify(credentials.administrator.password)})`), false);
    assert.notEqual(await cookieValue(), staleCookie, "The session cookie rotated.");
    assert.notEqual((await sessionView()).csrf, staleView.csrf, "The CSRF token rotated.");
    assert.equal((await read("policy")).latest_revision, 1, "Confirming the password replayed nothing.");
    const retiredToken = await fetch(new URL("/api/v1/auth/session", api),
      { headers: { Cookie: `${sessionCookie}=${credentials.step_up.session_token}` }, redirect: "error" });
    await retiredToken.body?.cancel();
    assert.equal(retiredToken.status, 401, "The pre-confirmation session no longer authenticates.");
    assert.equal(await evaluate("window.licenseDocumentMarker"), "same document", "The page was not reloaded or re-entered.");
    await press("Submit for review");
    await messageIs("Proposal recorded. It does not apply until reviewed and approved.", "explicit proposal");
    page = await rendered();
    assert.equal(page.proposal, "Proposal awaiting review (revision 2)");
    assert.deepEqual([page.proposed.Denied, page.proposed.Allowed], ["agpl-3.0-only, gpl-3.0-only", "mit"]);
    const reviewed = (await read("policy")).proposed;
    assert.equal(page.proposed.Digest, reviewed.digest, "The page shows the exact digest it approves.");
    await press("Approve these rules");
    await messageIs("Policy approved.", "approval");
    await press("Evaluate current declarations");
    await messageIs("Evaluated 1 declarations under policy revision 2: 1 opened, 0 reopened, 0 updated, 0 no longer in current declarations. "
      + "Components: 1 denied, 0 need a license choice, 1 allowed, 0 not covered, 1 unresolved.", "evaluation");
    page = await rendered();
    assert.deepEqual(page.approved, { Revision: "2", Denied: "agpl-3.0-only, gpl-3.0-only", Allowed: "mit" });
    assert.deepEqual([...page.rows].sort((a, b) => a[1].localeCompare(b[1])), [
      ["p-browser-asset-a", "pkg:generic/p-browser-network", "agpl-3.0-only", "2.0.0", "open", "In current declarations", false],
      ["p-browser-asset-a", "pkg:generic/p-browser-retired", "gpl-3.0-only", "1.0.0", `closed: ${reviewerReason}`, "Not in current declarations", false],
    ], "A finding in current declarations offers no closure.");
    const network = (await read("findings")).findings.find(finding => finding.component === "pkg:generic/p-browser-network");
    refused(await bridge({ op: "close", site_id: primary, finding_key: network.finding_key, expected_revision: network.revision, reason: "Probe" }),
      409, "closing current evidence", "denied_in_current_evidence");

    // 6. The exact final durable state, read back through the bridge.
    const finalPolicy = await read("policy");
    assert.deepEqual([finalPolicy.latest_revision, finalPolicy.approved.revision, finalPolicy.approved.digest, finalPolicy.approved.rules,
      finalPolicy.proposed], [2, 2, reviewed.digest, { deny: ["agpl-3.0-only", "gpl-3.0-only"], allow: ["mit"] }, null]);
    const finalFindings = (await read("findings")).findings.map(finding => [finding.component, finding.status, finding.evidence_state,
      finding.revision, finding.close_reason]).sort((a, b) => a[0].localeCompare(b[0]));
    assert.deepEqual(finalFindings, [["pkg:generic/p-browser-network", "open", "current", 1, null],
      ["pkg:generic/p-browser-retired", "closed", "not_current", 3, reviewerReason]]);
    assert.deepEqual(await read("policy", foreign), { site_id: foreign, latest_revision: 0, approved: null, proposed: null });
    assert.deepEqual((await read("findings", foreign)).findings, []);
    await signOut();

    // 7. Every exchange was real, private and unstored.
    assert.equal(intercepted, 0, "No browser request was intercepted or fulfilled synthetically.");
    assert.deepEqual(unexpected, []);
    assert.deepEqual(failures, []);
    const bridgeAnswers = exchanges.filter(entry => entry.pathname === "/license-policy/bridge");
    assert.deepEqual(bridgeAnswers.filter(entry => entry.cache !== "private, no-store"), [], "Every bridge answer is private, no-store.");
    assert.deepEqual([...new Set(bridgeAnswers.map(entry => entry.status))].sort(), [200, 400, 401, 403, 404, 409]);
    const reauthAnswers = exchanges.filter(entry => entry.pathname === "/api/operator/reauthenticate");
    assert.deepEqual(reauthAnswers.map(entry => [entry.status, /\bno-store\b/.test(entry.cache)]), [[401, true], [200, true]]);
    const documents = exchanges.filter(entry => entry.pathname === "/license-policy" && entry.type === "Document");
    assert.ok(documents.length > 0);
    assert.deepEqual(documents.filter(entry => !/\bno-store\b/.test(entry.cache)), [], "The license policy document is not stored.");
    const tally = {};
    for (const entry of exchanges) {
      const name = `${entry.method} ${entry.pathname} ${entry.status}`;
      tally[name] = (tally[name] ?? 0) + 1;
    }
    const receipt = JSON.stringify({ result: "PASS", mode: "real-api", contract: manifest.contract, api, frontend: origin, sites: manifest.sites,
      roles: ["administrator", "viewer", "reviewer", "administrator (seeded aged session)"], viewports, narrowViewport: "viewer read-only page only",
      intercepted, exchanges: tally,
      finalState: { primary: { latest_revision: 2, approved_revision: 2, findings: finalFindings.map(row => row.slice(0, 4)) },
        foreign: { latest_revision: 0, findings: 0 } },
      setup: "the seed's aged administrator session adopted as the browser cookie through the DevTools protocol; no request was intercepted",
      notVerified: "repeated wrong-password rate limiting, and expiry or revocation during an open page (covered by the PostgreSQL and fixture suites)" });
    await new Promise(resolve => process.stdout.write(receipt + "\n", resolve));
  } finally {
    ws?.close();
    chrome?.kill();
    next?.kill();
    await delay(700);
    const resolved = await realpath(profile);
    assert.equal(dirname(resolved), tempRoot);
    assert.ok(resolved.startsWith(join(tempRoot, "oaw-p-browser-")));
    await rm(resolved, { recursive: true, force: true, maxRetries: 3, retryDelay: 500 });
  }
}

if (pRealApi) {
  await runPRealApi();
  process.exit(0);
}

// ----- opt-in AI data masking preview fixture acceptance (OAW_W_FIXTURE=1; EXPERIMENTAL) ------------------------------
// Signs in through the real standalone entry and drives the masking preview page and its same-origin bridge against a
// synthetic loopback API that mirrors the preview contract: advisor.query on exactly one site, origin and CSRF, a
// strict policy, and a reply that is a preview only. Nothing reaches a model or a real backend, and this is not
// real-API or real sign-in acceptance. It runs alone, with its own frontend, browser and fixture API, so no other
// check changes. Any value other than unset or "1" is refused.
assert.ok(process.env.OAW_W_FIXTURE === undefined || process.env.OAW_W_FIXTURE === "1", "OAW_W_FIXTURE is either unset or exactly 1.");
const wFixture = process.env.OAW_W_FIXTURE === "1";
const W_SITE = "w-site-a";
const W_VIEW_SITE = "w-site-c";
const W_FOREIGN = "w-site-b";
const W_CSRF = "w-session-csrf-fixture";
const W_PASSWORD = "w-fixture-password";
// The backend's role permission sets: a viewer holds no advisor.query; a responder adds it.
const W_VIEWER = ["decisions.read", "exposure.read", "findings.read", "importance.read", "inventory.read", "metrics.read",
  "scope.read", "verification.read", "work.read"];
const W_RESPONDER = [...W_VIEWER, "advisor.query", "findings.acknowledge", "work.update"].sort();
const W_OPERATORS = {
  responder: { id: `opr_${"7".repeat(32)}`, sites: { [W_SITE]: ["responder", W_RESPONDER], [W_VIEW_SITE]: ["viewer", W_VIEWER] } },
  viewer: { id: `opr_${"8".repeat(32)}`, sites: { [W_SITE]: ["viewer", W_VIEWER] } },
};
// Synthetic evidence the fixture backend holds for the site. A raw value appears in a preview only when its class
// is switched to readable; the secret never appears.
const W_RAW = { host: "db01.w.example", ip: "10.20.30.40", term: "Project Falcon", secret: "sk-fixture-0000", site: "Fixture w-site-a" };
const W_LIMITATIONS = ["Experimental: masking is previewed only and is not applied to Advisor answers yet.",
  "Detection in free text is pattern based; an unusual name or a value inside encoded text can be missed."];
const W_CLASSES = ["secrets", "email_addresses", "ip_addresses", "hardware_addresses", "hostnames", "usernames",
  "asset_identifiers", "site_names", "operator_terms"];

function wSession(username, state) {
  const operator = W_OPERATORS[username];
  const instant = seconds => new Date(Date.now() + seconds * 1000).toISOString();
  const sites = Object.entries(operator.sites).map(([site_id, [role, permissions]]) => {
    const withdrawn = state.withdrawn && username === "responder" && site_id === W_SITE;
    return { site_id, name: `Fixture ${site_id}`, role: withdrawn ? "viewer" : role, permissions: withdrawn ? W_VIEWER : permissions };
  });
  return { account: { operator_id: operator.id, username, display_name: `Fixture ${username}`, must_change_password: false },
    administrator: false, global_permissions: [], sites, csrf_token: W_CSRF, authenticated_at: state.authenticatedAt,
    idle_expires_at: instant(1800), expires_at: instant(28800) };
}

// The preview the fixture prepares: each raw value of a masked class becomes a numbered placeholder in the backend's
// token vocabulary. The placeholder mapping is never part of the reply.
function wPreview(body, siteId) {
  const masked = name => name === "secrets" || body.policy?.classes?.[name] !== false;
  const terms = body.policy?.operator_terms ?? [];
  const placeholders = [];
  const counts = {};
  const replacements = [];
  const issue = (value, token, maskingClass, kind = null) => {
    replacements.push([value, token]);
    placeholders.push({ token, masking_class: maskingClass, kind });
    counts[maskingClass] = (counts[maskingClass] ?? 0) + 1;
  };
  issue(W_RAW.secret, "SECRET_1", "secrets", "authorization");
  if (masked("hostnames")) issue(W_RAW.host, "HOST_1", "hostnames");
  if (masked("ip_addresses")) issue(W_RAW.ip, "IP_PRIV_1", "ip_addresses");
  if (masked("site_names")) issue(W_RAW.site, "SITE_1", "site_names");
  if (masked("operator_terms")) terms.forEach((term, index) => issue(term, `TERM_${index + 1}`, "operator_terms"));
  const apply = text => replacements.reduce((value, [raw, token]) => value.split(raw).join(token), text);
  const context = apply(JSON.stringify({ site: { site_id: siteId, name: W_RAW.site },
    assets: [{ hostname: W_RAW.host, primary_ip: W_RAW.ip, owner: W_RAW.term, note: `authorization: ${W_RAW.secret}` }] }));
  return { preview_version: "oaw.ai-masking.preview.v1", status: "experimental", site_id: siteId,
    policy: { version: "oaw.ai-masking.policy.v1", classes: W_CLASSES.map(name => ({ masking_class: name, masked: masked(name),
      locked: name === "secrets" })), operator_term_count: terms.length },
    question: apply(body.question), context, context_chars: context.length, provider_context_limit: 24000,
    within_provider_limit: true, placeholders, class_counts: counts, tools_used: ["site_summary", "list_assets"],
    sent_to_model: false, mapping_retained: false, applied_to_advisor_runs: false, limitations: W_LIMITATIONS };
}

async function startWFixtureApi(state, origin) {
  const server = createServer((request, response) => {
    void (async () => {
      const { pathname: path } = new URL(request.url, "http://127.0.0.1");
      const reply = (status, body, headers = {}) => {
        response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers });
        response.end(body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body));
      };
      const raw = Buffer.concat(await Array.fromAsync(request)).toString();
      let body;
      try { body = raw ? JSON.parse(raw) : undefined; } catch { body = null; }
      const cookie = request.headers.cookie ?? "";
      const username = /^__Host-oaw_session=w-([a-z]+)$/.exec(cookie)?.[1];
      const known = Object.hasOwn(W_OPERATORS, username ?? "");
      const active = known && !state.revoked;
      // Only names, header presence, body keys and the masking request body are recorded; no session value is kept.
      state.requests.push({ method: request.method, path,
        cookieNames: cookie.split(";").map(part => part.trim().split("=")[0]).filter(Boolean),
        extraHeaders: ["authorization", "x-openassetwatch-admin-token", "x-forwarded-for"].filter(name => Object.hasOwn(request.headers, name)),
        csrf: request.headers["x-openassetwatch-csrf"] === W_CSRF, origin: request.headers.origin === origin,
        bodyKeys: body && typeof body === "object" ? Object.keys(body).sort() : [],
        body: path === "/api/v1/ai/masking/preview" ? body ?? null : null });
      if (request.headers["x-openassetwatch-admin-token"] || request.headers.authorization) return reply(400, { code: "ambiguous_principal" });
      if (path === "/api/v1/auth/session") {
        return active ? reply(200, wSession(username, state))
          : reply(401, { code: known && state.revoked ? "session_expired" : "authentication_required" });
      }
      if (path === "/api/v1/auth/login-challenge") {
        return reply(200, { login_token: "w-challenge-csrf", expires_at: new Date(Date.now() + 60_000).toISOString() },
          { "Set-Cookie": "__Host-oaw_login=w-challenge; Secure; HttpOnly; SameSite=Strict; Path=/" });
      }
      if (path === "/api/v1/auth/login") {
        if (request.method !== "POST" || request.headers.origin !== origin || !cookie.includes("__Host-oaw_login=w-challenge")
          || request.headers["x-openassetwatch-csrf"] !== "w-challenge-csrf") return reply(403, { code: "csrf_failed" });
        if (!Object.hasOwn(W_OPERATORS, body?.username ?? "") || body.password !== W_PASSWORD) return reply(401, { code: "invalid_credentials" });
        // A new sign-in is a new session: an earlier revocation no longer applies.
        state.revoked = false;
        state.authenticatedAt = new Date().toISOString();
        return reply(200, wSession(body.username, state), { "Set-Cookie": [
          `__Host-oaw_session=w-${body.username}; Secure; HttpOnly; SameSite=Strict; Path=/`,
          "__Host-oaw_login=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"] });
      }
      if (path !== "/api/v1/ai/masking/preview") return reply(404, { detail: "Not Found" });
      if (request.method !== "POST") return reply(405, { detail: "Method Not Allowed" });
      if (request.headers.origin !== origin) return reply(403, { detail: "request origin is not trusted", code: "csrf_failed" });
      if (!cookie) return reply(401, { detail: "sign in to continue", code: "authentication_required" });
      if (!active) return reply(401, { detail: "the session has ended; sign in again", code: "session_expired" });
      if (request.headers["x-openassetwatch-csrf"] !== W_CSRF) return reply(403, { detail: "missing or stale CSRF token", code: "csrf_failed" });
      const allowed = ["question", "previous_question", "site_id", "asset_id", "finding_id", "policy"];
      if (!body || typeof body !== "object" || !Object.keys(body).every(key => allowed.includes(key))
        || typeof body.question !== "string" || typeof body.site_id !== "string") {
        return reply(422, { detail: "the masking preview request is invalid", code: "invalid_request" });
      }
      const grant = wSession(username, state).sites.find(entry => entry.site_id === body.site_id);
      if (!grant) return reply(404, { detail: "site not found" });
      if (!grant.permissions.includes("advisor.query")) return reply(403, { detail: "this action is not allowed", code: "permission_denied" });
      if (body.policy?.version !== "oaw.ai-masking.policy.v1") return reply(422, { detail: "unknown policy", code: "masking_policy_unknown" });
      if (body.policy.classes?.secrets === false) return reply(422, { detail: "secrets are always masked", code: "masking_policy_locked" });
      const mode = state.replyMode;
      state.replyMode = "normal";
      const preview = wPreview(body, body.site_id);
      // Injected faults: each is one reply the bridge must withhold, showing nothing of it.
      if (mode === "fault") return reply(500, { detail: `Internal server error near ${W_RAW.host}` });
      if (mode === "malformed") return reply(200, `{"preview_version": "oaw.ai-masking.preview.v1", "context": "${W_RAW.host}`);
      if (mode === "mapping") return reply(200, { ...preview, mapping: { HOST_1: W_RAW.host } });
      if (mode === "foreign-reply") return reply(200, { ...preview, site_id: W_VIEW_SITE });
      if (mode === "sent") return reply(200, { ...preview, sent_to_model: true });
      return reply(200, preview);
    })().catch(() => { response.writeHead(502); response.end(); });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server;
}

async function runWFixture() {
  assert.notEqual(process.env.OAW_TEST_FIXTURE_API, "1", "The masking preview check runs alone, without the shared fixture flow.");
  assert.ok(Object.keys(process.env).every(name => !/^OAW_[A-Z0-9]+_REAL_API$/i.test(name) || effectiveFlag(name) !== "1"),
    "The masking preview fixture check never runs with a real-API check.");
  assert.ok(Object.keys(process.env).every(name => name.toUpperCase() === "OAW_W_FIXTURE" || !/^OAW_[A-Z0-9]+_FIXTURE$/i.test(name)
    || effectiveFlag(name) !== "1"), "The masking preview fixture check runs without another lane fixture check.");
  const state = { requests: [], revoked: false, withdrawn: false, replyMode: "normal", authenticatedAt: new Date().toISOString() };
  const reservation = createServer();
  reservation.listen(0, "127.0.0.1");
  await once(reservation, "listening");
  const port = reservation.address().port;
  await new Promise(resolve => reservation.close(resolve));
  const origin = `http://127.0.0.1:${port}`;
  const tempRoot = await realpath(tmpdir());
  const profile = await mkdtemp(join(tempRoot, "oaw-w-browser-"));
  const failures = [];
  const browserRequests = [];
  let api, frontendProcess, browser, socket;
  try {
    api = await startWFixtureApi(state, origin);
    const env = { ...process.env, OAW_API_ORIGIN: `http://127.0.0.1:${api.address().port}` };
    delete env.OPENASSETWATCH_ADMIN_TOKEN;
    frontendProcess = spawn(process.execPath, [join(frontend, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1",
      "--port", String(port)], { cwd: frontend, env, stdio: "ignore", windowsHide: true });
    await waitFor(async () => {
      if (frontendProcess.exitCode !== null) throw new Error("Production frontend exited.");
      try { return (await fetch(`${origin}/ai-masking`, { redirect: "manual" })).status === 200; } catch { return false; }
    }, "production frontend");
    browser = spawn(chromePath, ["--headless=new", "--disable-gpu", "--disable-background-networking", "--no-first-run",
      "--no-default-browser-check", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], { stdio: "ignore", windowsHide: true });
    const chromePort = await waitFor(async () => {
      try { return Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]); } catch { return false; }
    }, "Chrome");
    const page = (await (await fetch(`http://127.0.0.1:${chromePort}/json/list`)).json()).find(item => item.type === "page");
    socket = new WebSocket(page.webSocketDebuggerUrl);
    await once(socket, "open");
    let nextId = 0;
    const pending = new Map();
    socket.addEventListener("message", ({ data }) => {
      const message = JSON.parse(data);
      if (message.id) {
        const request = pending.get(message.id);
        if (!request) return;
        pending.delete(message.id);
        if (message.error) request.reject(new Error(message.error.message));
        else request.resolve(message.result);
      } else if (message.method === "Runtime.exceptionThrown") {
        failures.push(message.params.exceptionDetails?.text ?? "exception");
      } else if (message.method === "Network.requestWillBeSent") {
        const { url, method, headers } = message.params.request;
        browserRequests.push({ url, path: url.startsWith(origin) ? new URL(url).pathname : null, method, headerNames: Object.keys(headers) });
      }
    });
    const call = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params }));
    });
    const evaluate = async expression => {
      const result = await call("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
      assert.ok(!result.exceptionDetails, `Browser expression failed: ${expression.slice(0, 80)}`);
      return result.result.value;
    };
    const press = async () => {
      await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
      await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
    };
    const activate = async selector => {
      await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)})?.getClientRects().length)`), selector);
      await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
      await press();
    };
    // Replaces a field's whole value as typed input.
    const fill = async (selector, value) => {
      await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)}))`), selector);
      await evaluate(`(field => { field.focus(); field.select?.(); })(document.querySelector(${JSON.stringify(selector)}))`);
      await call("Input.insertText", { text: value });
    };
    const location = () => evaluate("location.pathname + location.search");
    const capture = async name => {
      if (!screenshots) return;
      await mkdir(screenshots, { recursive: true });
      const { data } = await call("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
      await writeFile(join(screenshots, `ai-masking-${name}.png`), Buffer.from(data, "base64"));
    };
    const form = 'section[aria-label="AI data masking preview"]';
    const question = `${form} textarea[maxlength="500"]`;
    const terms = `${form} textarea:not([maxlength])`;
    const submit = `${form} button[type="submit"]`;
    const result = 'article[aria-label="What the model would get"]';
    const resultText = () => evaluate(`document.querySelector(${JSON.stringify(result)})?.innerText ?? ""`);
    const alertText = () => evaluate(`document.querySelector(${JSON.stringify(`${form} [role=alert]`)})?.innerText ?? ""`);
    const pageUrl = target => `${origin}/ai-masking?${new URLSearchParams({ site: target })}`;
    const previews = () => state.requests.filter(entry => entry.path === "/api/v1/ai/masking/preview");
    const signIn = async (username, reason) => {
      await waitFor(() => evaluate('document.querySelector("main.operator-entry h1")?.textContent === "Operator sign-in"'), `sign-in (${reason})`);
      assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(form)}))`), false, "No preview form before sign-in.");
      await fill('main.operator-entry input[name="username"]', username);
      await fill('main.operator-entry input[name="password"]', W_PASSWORD);
      await activate('main.operator-entry form button[type="submit"]');
      await waitFor(async () => await location() === `/ai-masking?site=${W_SITE}`
        && await evaluate(`document.querySelector(${JSON.stringify(`${form} h1`)})?.textContent === "AI data masking preview"`),
      `preview page after sign-in (${reason})`);
    };
    // Each run first clears the previous outcome, so a stale result or message never satisfies the wait.
    const runPreview = async () => {
      await activate(submit);
      await waitFor(async () => !(await evaluate(`document.querySelector(${JSON.stringify(submit)}).disabled`))
        && ((await resultText()).includes("Nothing was sent to a model.") || (await alertText()) !== ""), "preview outcome");
    };
    // The bridge as the page calls it: same origin, the session's CSRF token, no-store.
    const bridge = (body, { csrf = W_CSRF, query = "", contentType = "application/json" } = {}) => evaluate(`(async () => {
      const response = await fetch("/ai-masking/bridge" + ${JSON.stringify(query)}, { method: "POST", cache: "no-store", redirect: "error",
        headers: { "Content-Type": ${JSON.stringify(contentType)}, ...(${JSON.stringify(csrf)} ? { "X-OpenAssetWatch-CSRF": ${JSON.stringify(csrf)} } : {}) },
        body: ${JSON.stringify(typeof body === "string" ? body : JSON.stringify(body))} });
      const text = await response.text();
      let parsed = null;
      try { parsed = JSON.parse(text); } catch {}
      return { status: response.status, body: parsed, text, cache: response.headers.get("Cache-Control"),
        nosniff: response.headers.get("X-Content-Type-Options") };
    })()`);
    const policy = (overrides = {}) => ({ version: "oaw.ai-masking.policy.v1",
      classes: Object.fromEntries(W_CLASSES.map(name => [name, true])), operator_terms: [W_RAW.term], ...overrides });
    // The entry gate as the server applies it, for a given operator session.
    const entryFor = async (username, target) => {
      const response = await fetch(`${origin}${target}`, { redirect: "manual",
        headers: username ? { Cookie: `__Host-oaw_session=w-${username}` } : {} });
      void response.body?.cancel().catch(() => undefined);
      return { status: response.status, location: response.headers.get("Location") };
    };
    const rawShown = text => Object.values(W_RAW).filter(value => text.includes(value));

    for (const command of ["Page.enable", "Runtime.enable", "Network.enable"]) await call(command);
    const askedQuestion = `Which assets talk to ${W_RAW.ip} from ${W_RAW.host} for ${W_RAW.term}?`;
    const overflow = {};
    for (const width of [1280, 390]) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 600 });
      await call("Network.clearBrowserCookies");
      state.requests.length = 0;
      await call("Page.navigate", { url: pageUrl(W_SITE) });
      await signIn("responder", `${width}px`);
      // The page link names one site: only that site is offered, the secrets switch is locked on, and nothing is
      // requested until the operator asks.
      assert.deepEqual(await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${form} select option`)})].map(option => option.value)`), [W_SITE]);
      assert.deepEqual(await evaluate(`(box => [box.checked, box.disabled])([...document.querySelectorAll(${JSON.stringify(`${form} fieldset label`)})]
        .find(label => label.innerText.startsWith("Secrets")).querySelector("input"))`), [true, true]);
      await delay(300);
      assert.equal(previews().length, 0, "Opening the page requests no preview.");
      await fill(question, askedQuestion);
      await fill(terms, W_RAW.term);
      await runPreview();
      const shown = await resultText();
      assert.equal(await alertText(), "", "The preview succeeded.");
      for (const fragment of ["HOST_1", "IP_PRIV_1", "TERM_1", "SECRET_1", "SITE_1", "Nothing was sent to a model.",
        "The placeholder mapping was discarded.", "1 masked terms.", "secrets: masked (always)", "hostnames: masked",
        "Experimental: masking is previewed only and is not applied to Advisor answers yet."]) {
        assert.ok(shown.includes(fragment), `The preview shows: ${fragment}`);
      }
      assert.deepEqual(rawShown(shown), [], "No masked value appears in the preview.");
      assert.deepEqual(await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${result} tbody tr`)})].map(row =>
        [...row.querySelectorAll("td")].map(cell => cell.innerText.trim()))`),
      [["SECRET_1", "secrets", "authorization"], ["HOST_1", "hostnames", ""], ["IP_PRIV_1", "ip_addresses", ""],
        ["SITE_1", "site_names", ""], ["TERM_1", "operator_terms", ""]]);
      // One request through the bridge: the session cookie, origin and CSRF token only, and the allowlisted body.
      assert.equal(previews().length, 1);
      const [sent] = previews();
      assert.deepEqual([sent.method, sent.cookieNames, sent.extraHeaders, sent.csrf, sent.origin, sent.bodyKeys, sent.body.site_id,
        sent.body.question, sent.body.policy.classes.secrets, sent.body.policy.operator_terms],
      ["POST", ["__Host-oaw_session"], [], true, true, ["policy", "question", "site_id"], W_SITE, askedQuestion, true, [W_RAW.term]]);
      overflow[width] = await evaluate("document.documentElement.scrollWidth - innerWidth");
      assert.ok(overflow[width] <= 0, `No horizontal overflow at ${width}px (${overflow[width]}px).`);
      // The document may clip rather than scroll, so also find content that runs past the viewport or out of a box
      // that does not scroll: it would be cut off for the operator. Content inside a scrolling box is reachable.
      const clipped = await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${form} *`)})].filter(element => {
        for (let parent = element.parentElement; parent; parent = parent.parentElement) {
          if (/auto|scroll/.test(getComputedStyle(parent).overflowX)) return false;
        }
        const spills = element.scrollWidth > element.clientWidth + 1 && !/auto|scroll/.test(getComputedStyle(element).overflowX);
        return spills || element.getBoundingClientRect().right > innerWidth + 1;
      }).map(element => element.tagName.toLowerCase() + ":" + (element.scrollWidth - element.clientWidth))`);
      assert.deepEqual(clipped, [], `No preview content is cut off at ${width}px.`);
      await capture(`preview-${width}`);
    }
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });

    // A class switched to readable is sent as such and shown readable; secrets stay masked regardless.
    await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${form} fieldset label`)})]
      .find(label => label.innerText.startsWith("Host names")).querySelector("input").click()`);
    await waitFor(async () => (await resultText()) === "", "an edited form discards the shown preview");
    await runPreview();
    const readable = await resultText();
    assert.ok(readable.includes(W_RAW.host) && readable.includes("hostnames: readable") && !readable.includes("HOST_1"));
    assert.deepEqual(rawShown(readable), [W_RAW.host], "Only the switched-off class is readable.");
    assert.equal(previews().at(-1).body.policy.classes.hostnames, false);
    await capture("readable-1280");

    // Malformed input never reaches the backend: the bridge refuses it itself, without echoing anything.
    let before = previews().length;
    const refusedLocally = [
      [await bridge("{not json"), 400],
      [await bridge(`{"question": "${W_RAW.host}"`), 400],
      [await bridge({ question: "Which hosts?", site_id: W_SITE, mapping: true }), 400],
      [await bridge({ question: "Which hosts?", site_id: W_SITE, policy: policy({ classes: { secrets: false } }) }), 400],
      [await bridge({ question: "Which hosts?", site_id: W_SITE, policy: policy({ version: "oaw.ai-masking.policy.v2" }) }), 400],
      [await bridge({ question: "Which hosts?", site_id: W_SITE }, { query: "?site_id=w-site-a" }), 400],
      [await bridge({ question: "Which hosts?", site_id: W_SITE }, { contentType: "text/plain" }), 415],
      [await bridge({ question: "Which hosts?", site_id: W_SITE }, { csrf: "" }), 403],
    ];
    for (const [reply, status] of refusedLocally) {
      assert.deepEqual([reply.status, reply.cache, reply.nosniff, Object.keys(reply.body ?? {}).every(key => key === "detail" || key === "code")],
        [status, "no-store", "nosniff", true]);
      assert.deepEqual(rawShown(reply.text), [], "A refusal echoes nothing from the request.");
    }
    assert.equal(previews().length, before, "No malformed request reached the backend.");
    // The page reports a term the bridge refuses in its own words, and nothing is requested.
    await fill(terms, "ab");
    await runPreview();
    assert.equal(await alertText(), "The preview could not be requested. Check the question and terms and try again.");
    assert.deepEqual([await resultText(), previews().length], ["", before]);
    await fill(terms, W_RAW.term);

    // Replies the bridge must withhold: a fault, malformed JSON, a mapping, another site's preview, or one claiming it
    // was sent. Each becomes the bridge's own unavailable answer, showing nothing of the reply.
    for (const mode of ["fault", "malformed", "mapping", "foreign-reply", "sent"]) {
      state.replyMode = mode;
      const reply = await bridge({ question: askedQuestion, site_id: W_SITE, policy: policy() });
      assert.deepEqual([reply.status, reply.body, reply.cache, reply.nosniff],
        [502, { detail: "The masking preview is unavailable", code: "preview_unavailable" }, "no-store", "nosniff"], mode);
      assert.equal(state.replyMode, "normal", `${mode} reached the backend`);
    }
    state.replyMode = "mapping";
    await runPreview();
    assert.deepEqual([await alertText(), state.replyMode], ["The masking preview is unavailable. Try again.", "normal"]);
    assert.equal(await resultText(), "", "A withheld reply shows no preview.");
    state.replyMode = "fault";
    await runPreview();
    assert.deepEqual([await alertText(), state.replyMode], ["The masking preview is unavailable. Try again.", "normal"]);
    assert.ok(!(await evaluate("document.body.innerText")).includes("Internal server error"), "The fault detail never reaches the page.");
    await capture("withheld-1280");

    // A foreign site and a site granted without advisor.query: the entry gate never renders the page for them, and
    // the bridge passes on the backend's refusal without detail. Nothing is prepared for either.
    for (const target of [W_FOREIGN, W_VIEW_SITE]) {
      assert.deepEqual(await entryFor("responder", `/ai-masking?site=${target}`), { status: 307, location: "/" }, target);
    }
    before = previews().length;
    const foreign = await bridge({ question: askedQuestion, site_id: W_FOREIGN, policy: policy() });
    assert.deepEqual([foreign.status, foreign.body, foreign.cache], [404, { detail: "The selected site, asset or finding was not found" }, "no-store"]);
    const viewOnly = await bridge({ question: askedQuestion, site_id: W_VIEW_SITE, policy: policy() });
    assert.deepEqual([viewOnly.status, viewOnly.body, viewOnly.cache],
      [403, { detail: "Access denied for this masking preview", code: "permission_denied" }, "no-store"]);
    assert.equal(previews().length, before + 2);

    // An operator without advisor.query anywhere is never shown the page, and a forged request is refused.
    for (const target of ["/ai-masking", `/ai-masking?site=${W_SITE}`]) {
      assert.deepEqual(await entryFor("viewer", target), { status: 307, location: "/" }, target);
    }
    const forged = await fetch(`${origin}/ai-masking/bridge`, { method: "POST", redirect: "manual",
      headers: { Cookie: "__Host-oaw_session=w-viewer", Origin: origin, "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": W_CSRF },
      body: JSON.stringify({ question: askedQuestion, site_id: W_SITE, policy: policy() }) });
    assert.deepEqual([forged.status, await forged.json(), forged.headers.get("Cache-Control")],
      [403, { detail: "Access denied for this masking preview", code: "permission_denied" }, "no-store"]);
    const anonymous = await fetch(`${origin}/ai-masking/bridge`, { method: "POST", redirect: "manual",
      headers: { Origin: origin, "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": W_CSRF },
      body: JSON.stringify({ question: askedQuestion, site_id: W_SITE }) });
    assert.deepEqual([anonymous.status, await anonymous.json(), anonymous.headers.get("Cache-Control")],
      [401, { detail: "Sign in to preview masking", code: "authentication_required" }, "no-store"]);
    assert.equal((await entryFor(undefined, `/ai-masking?site=${W_SITE}`)).status, 200, "Signed out, the page renders sign-in only.");

    // A withdrawn grant: the page re-reads the session before every preview and refuses without asking the backend.
    state.withdrawn = true;
    before = previews().length;
    await runPreview();
    assert.equal(await alertText(), "Your access does not include the Advisor for this site.");
    assert.deepEqual([await resultText(), previews().length], ["", before]);
    assert.deepEqual(await entryFor("responder", `/ai-masking?site=${W_SITE}`), { status: 307, location: "/" });
    state.withdrawn = false;

    // A revoked session: the page refuses without asking the backend, the bridge passes on the expiry, and reloading
    // returns to sign-in, which brings the operator back to the same page.
    state.revoked = true;
    await runPreview();
    assert.equal(await alertText(), "Your operator session has ended. Sign in again to preview masking.");
    assert.deepEqual([await resultText(), previews().length], ["", before]);
    const expired = await bridge({ question: askedQuestion, site_id: W_SITE, policy: policy() });
    assert.deepEqual([expired.status, expired.body, expired.cache], [401, { detail: "Sign in to preview masking", code: "session_expired" }, "no-store"]);
    await call("Page.navigate", { url: pageUrl(W_SITE) });
    await waitFor(async () => (await evaluate('document.querySelector("main.operator-entry")?.innerText ?? ""'))
      .includes("Your operator session expired. Sign in again."), "expired-session notice");
    assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(result)}))`), false, "No preview survives the expiry.");
    await capture("expired-1280");
    await signIn("responder", "after revocation");

    assert.deepEqual(failures, [], "The page threw no exception.");
    assert.equal(state.requests.filter(entry => entry.extraHeaders.length).length, 0, "No request carried an admin token or authorization.");
    assert.equal(browserRequests.filter(entry => entry.headerNames.some(name => /^(authorization|x-openassetwatch-.*token)$/i.test(name))).length, 0);
    assert.deepEqual(browserRequests.filter(entry => !entry.path && !/^(data|about|blob|chrome[a-z-]*):/.test(entry.url)).map(entry => entry.url), [],
      "The browser made no request outside the frontend origin.");
    assert.equal(browserRequests.filter(entry => entry.path === "/api/operator/advisor-query").length, 0, "Nothing was asked of the Advisor.");
    assert.ok(state.requests.every(entry => !entry.path.startsWith("/api/v1/") || entry.path.startsWith("/api/v1/auth/")
      || entry.path === "/api/v1/ai/masking/preview"), "Only the session and masking preview contracts were used.");
    console.log(`PASS AI data masking preview fixture acceptance (EXPERIMENTAL; synthetic preview contract; not real-API or real sign-in `
      + `acceptance); horizontal overflow px at 1280/390: ${overflow[1280]}/${overflow[390]}`);
  } finally {
    socket?.close();
    browser?.kill();
    frontendProcess?.kill();
    await new Promise(resolve => (api ? api.close(resolve) : resolve()));
    if (browser && browser.exitCode === null) await once(browser, "exit").catch(() => undefined);
    const resolved = await realpath(profile).catch(() => profile);
    assert.equal(dirname(resolved), tempRoot);
    await rm(resolved, { recursive: true, force: true, maxRetries: 3, retryDelay: 500 });
  }
}

if (wFixture) {
  await runWFixture();
  process.exit(0);
}

// ----- opt-in real-API AI data masking preview acceptance (OAW_W_REAL_API=1; EXPERIMENTAL) ------------------------
// Signs in through the real standalone entry and drives the masking preview page and its bridge against the production
// frontend and a disposable, laboratory-declared backend on loopback seeded by w_browser_standalone_seed in
// backend/tests/test_ai_masking_postgres.py. Nothing is intercepted or fulfilled synthetically, and no model is
// configured or contacted. Test-side setup is limited to adopting the seed's expired session as a cookie, and the
// seeded administrator withdrawing and restoring one grant and ending one session through the backend's own routes.
// It refuses any other target before signing in. Only a completed run prints its PASS line.
const wRealApi = process.env.OAW_W_REAL_API === "1";
const WR_CONTRACT = "oaw.w-ai-masking-browser-seed.v1";
const WR_SITES = { primary: "w-browser-a", foreign: "w-browser-b" };
const WR_SITE_NAMES = { "w-browser-a": "W browser site A", "w-browser-b": "W browser site B" };
// Synthetic evidence the seed writes for each site. No value is a substring of another, so each is found alone.
const WR_ASSETS = {
  primary: { site_id: "w-browser-a", asset_key: "wa-key-01", asset_id: "wa-asset-01", hostname: "wa-host-01.example.test",
    primary_ip: "10.88.0.21", mac: "02:00:5e:88:00:21" },
  foreign: { site_id: "w-browser-b", asset_key: "wb-key-02", asset_id: "wb-asset-02", hostname: "wb-host-02.example.test",
    primary_ip: "10.88.1.22", mac: "02:00:5e:88:01:22" },
};
// Synthetic operator input the browser types: a credential-shaped value and an operator term. Neither is real.
const WR_SECRET = "w-synthetic-bearer-0000000000000000";
const WR_TERM = "Project Kestrel";

// Reads the seed's manifest and private credentials, refusing anything but the synthetic seeded sites on loopback.
async function loadWSeed() {
  const { isAbsolute, relative } = await import("node:path");
  const { lstat, stat } = await import("node:fs/promises");
  assert.notEqual(process.env.OAW_TEST_FIXTURE_API, "1", "The real-API masking preview check never runs against fixtures.");
  const port = Number(process.env.OAW_W_FRONTEND_PORT);
  assert.ok(Number.isSafeInteger(port) && port >= 1024 && port <= 65535, "Set OAW_W_FRONTEND_PORT to the frontend port the seeded backend trusts.");
  const repository = await realpath(fileURLToPath(new URL("../../", import.meta.url)));
  const uncPrefix = String.fromCharCode(92).repeat(2);
  const files = {};
  for (const name of ["OAW_W_SEED_MANIFEST", "OAW_W_CREDENTIALS"]) {
    const configured = process.env[name];
    assert.ok(configured && isAbsolute(configured) && !configured.startsWith("//") && !configured.startsWith(uncPrefix),
      `Set ${name} to the absolute local path the seed printed.`);
    assert.ok(!(await lstat(configured)).isSymbolicLink(), `${name} must not be a link.`);
    const resolved = await realpath(configured);
    const inside = relative(repository, resolved);
    assert.ok(inside.startsWith("..") || isAbsolute(inside), `${name} must stay outside the repository.`);
    const info = await stat(resolved);
    assert.ok(info.isFile(), `${name} must name a file.`);
    if (process.platform !== "win32") assert.equal(info.mode & 0o077, 0, `${name} must be readable only by its owner.`);
    files[name] = resolved;
  }
  assert.equal(dirname(files.OAW_W_SEED_MANIFEST), dirname(files.OAW_W_CREDENTIALS), "The manifest and credentials come from one seed run.");
  const manifest = JSON.parse(await readFile(files.OAW_W_SEED_MANIFEST, "utf8"));
  assert.equal(manifest.contract, WR_CONTRACT);
  assert.equal(manifest.synthetic, true);
  assert.deepEqual(manifest.sites, WR_SITES, "Only the synthetic seeded sites are accepted.");
  assert.deepEqual(manifest.site_names, WR_SITE_NAMES);
  assert.deepEqual(manifest.assets, WR_ASSETS, "The browser starts from the seeded synthetic evidence.");
  assert.equal(manifest.frontend_origin, `http://127.0.0.1:${port}`, "The seeded backend must trust exactly this frontend origin.");
  const api = new URL(manifest.api_base);
  assert.ok(api.protocol === "http:" && ["127.0.0.1", "localhost"].includes(api.hostname) && api.port !== ""
    && api.pathname === "/" && !api.search && !api.hash && !api.username && !api.password && api.origin !== manifest.frontend_origin,
  "The seeded backend must be an explicit loopback http origin; this check never targets a shared deployment.");
  const credentials = JSON.parse(await readFile(files.OAW_W_CREDENTIALS, "utf8"));
  assert.deepEqual(Object.keys(credentials).sort(), ["administrator", "expired", "responder", "viewer"], "The seed names exactly its accounts.");
  for (const role of ["administrator", "responder", "viewer"]) {
    assert.ok(credentials[role]?.username === manifest.operators?.[role]?.username && typeof credentials[role].password === "string"
      && credentials[role].password.length > 0 && typeof manifest.operators[role].operator_id === "string"
      && manifest.operators[role].operator_id.length > 0, `The seed names the ${role} account.`);
  }
  assert.equal(manifest.operators.administrator.administrator, true);
  for (const role of ["responder", "viewer"]) {
    assert.deepEqual([manifest.operators[role].role, manifest.operators[role].site_id], [role, WR_SITES.primary], `The ${role} holds only a site A grant.`);
  }
  assert.ok(Object.keys(credentials.expired).sort().join() === "role,session_token" && credentials.expired.role === "responder"
    && typeof credentials.expired.session_token === "string" && /^[!-~]{16,}$/.test(credentials.expired.session_token)
    && manifest.expired?.role === "responder", "The seed names its expired responder session.");
  return { api: api.origin, port, origin: manifest.frontend_origin, manifest, credentials };
}

// Runs the masking preview page and its bridge against the production frontend and the seeded mounted backend.
async function runWRealApi() {
  const { api, port, origin, manifest, credentials } = await loadWSeed();
  const primary = WR_SITES.primary;
  const foreign = WR_SITES.foreign;
  const own = WR_ASSETS.primary;
  const other = WR_ASSETS.foreign;
  const sessionCookie = "__Host-oaw_session";
  const anonymousRead = await fetch(new URL("/api/v1/auth/session", api), { redirect: "error" });
  await anonymousRead.body?.cancel();
  assert.equal(anonymousRead.status, 401, "The seeded backend must be running and refuse a session read without a session.");
  // The backend's own routes, called from the trusted frontend origin for the seeded administrator and viewer only.
  const backend = async (method, path, { cookie, csrf, body } = {}) => {
    const response = await fetch(new URL(`/api/v1${path}`, api), { method, redirect: "error", headers: {
      Origin: origin, Accept: "application/json", ...(cookie ? { Cookie: cookie } : {}), ...(csrf ? { "X-OpenAssetWatch-CSRF": csrf } : {}),
      ...(body === undefined ? {} : { "Content-Type": "application/json" }) }, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await response.text();
    let parsed = null;
    try { parsed = text ? JSON.parse(text) : null; } catch {}
    const cookies = Object.fromEntries(response.headers.getSetCookie().map(line => {
      const pair = line.split(";", 1)[0];
      return [pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1)];
    }));
    return { status: response.status, body: parsed, cookies };
  };
  const backendSignIn = async role => {
    const challenge = await backend("GET", "/auth/login-challenge");
    assert.equal(challenge.status, 200, `${role} login challenge`);
    const login = await backend("POST", "/auth/login", { cookie: `__Host-oaw_login=${challenge.cookies["__Host-oaw_login"]}`,
      csrf: challenge.body.login_token, body: { username: credentials[role].username, password: credentials[role].password } });
    assert.equal(login.status, 200, `${role} sign-in through the backend`);
    assert.equal(login.body.account.operator_id, manifest.operators[role].operator_id, `The ${role} session belongs to the seeded account.`);
    return { cookie: `${sessionCookie}=${login.cookies[sessionCookie]}`, csrf: login.body.csrf_token };
  };
  const backendSignOut = async principal => assert.equal((await backend("POST", "/auth/logout", principal)).status, 204, "A backend session ended.");
  const responderId = manifest.operators.responder.operator_id;
  const responderGrant = async (admin, action) => {
    const current = await backend("GET", `/admin/operators/${responderId}`, admin);
    assert.equal(current.status, 200, "The administrator reads the responder.");
    const reply = action === "withdraw"
      ? await backend("POST", `/admin/operators/${responderId}/site-grants/${primary}/revoke`, { ...admin,
        body: { expected_revision: current.body.revision } })
      : await backend("POST", `/admin/operators/${responderId}/site-grants`, { ...admin,
        body: { expected_revision: current.body.revision, site_id: primary, role: "responder" } });
    assert.equal(reply.status, 200, `The administrator could ${action} the responder's grant.`);
  };
  const tempRoot = await realpath(tmpdir());
  const profile = await mkdtemp(join(tempRoot, "oaw-w-real-browser-"));
  const failures = [];
  const unexpected = [];
  const exchanges = [];
  const bridgePosts = [];
  const advisorRequests = [];
  const requestMethods = new Map();
  const viewports = [];
  let intercepted = 0;
  let chrome, next, ws;
  try {
    const env = { ...process.env, OAW_API_ORIGIN: api };
    delete env.OPENASSETWATCH_ADMIN_TOKEN;
    next = spawn(process.execPath, [join(frontend, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", String(port)],
      { cwd: frontend, env, stdio: "ignore", windowsHide: true });
    await waitFor(async () => {
      if (next.exitCode !== null) throw new Error("Production frontend exited; is the port in use?");
      try {
        const reply = await fetch(origin + "/", { redirect: "manual" });
        await reply.body?.cancel();
        return reply.status < 500;
      } catch { return false; }
    }, "production frontend");
    chrome = spawn(chromePath, ["--headless=new", "--disable-gpu", "--disable-background-networking", "--disable-component-update",
      "--no-first-run", "--no-default-browser-check", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"],
    { stdio: "ignore", windowsHide: true });
    const chromePort = await waitFor(async () => {
      try { return Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]); } catch { return false; }
    }, "Chrome");
    const target = (await (await fetch(`http://127.0.0.1:${chromePort}/json/list`)).json()).find(item => item.type === "page");
    ws = new WebSocket(target.webSocketDebuggerUrl);
    await once(ws, "open");
    let nextId = 0;
    const pending = new Map();
    ws.addEventListener("message", ({ data }) => {
      const message = JSON.parse(data);
      if (message.id) {
        const request = pending.get(message.id);
        if (!request) return;
        pending.delete(message.id);
        if (message.error) request.reject(new Error(message.error.message));
        else request.resolve(message.result);
      } else if (message.method === "Fetch.requestPaused") {
        intercepted += 1;
      } else if (message.method === "Runtime.exceptionThrown") {
        failures.push(message.params.exceptionDetails?.text ?? "exception");
      } else if (message.method === "Network.requestWillBeSent") {
        const { request, requestId } = message.params;
        requestMethods.set(requestId, request.method);
        if (/^(https?|wss?):/.test(request.url) && !request.url.startsWith(origin + "/")) unexpected.push("request outside the frontend origin");
        if (!request.url.startsWith(origin + "/")) return;
        const { pathname } = new URL(request.url);
        if (pathname === "/ai-masking/bridge" && request.method === "POST") bridgePosts.push(pathname);
        if (pathname === "/api/operator/advisor-query") advisorRequests.push(pathname);
        const approvedPost = request.method === "POST" && (/^\/api\/operator\/(login|logout)$/.test(pathname) || pathname === "/ai-masking/bridge");
        if ((pathname.startsWith("/api/") || pathname === "/ai-masking/bridge") && ((request.method !== "GET" && !approvedPost)
          || Object.keys(request.headers).some(name => /^(authorization|x-openassetwatch-.*token)$/i.test(name)))) {
          unexpected.push(`${request.method} ${pathname}`);
        }
      } else if (message.method === "Network.responseReceived") {
        const { url, status, headers } = message.params.response;
        if (!url.startsWith(origin + "/")) return;
        const { pathname } = new URL(url);
        if (pathname === "/ai-masking" || pathname === "/ai-masking/bridge" || pathname.startsWith("/api/operator/")) {
          const cache = Object.entries(headers).find(([name]) => name.toLowerCase() === "cache-control")?.[1] ?? "";
          exchanges.push({ method: requestMethods.get(message.params.requestId) ?? "?", pathname, status, cache, type: message.params.type });
        }
      }
    });
    const call = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
    const evaluate = async expression => {
      const result = await call("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
      assert.ok(!result.exceptionDetails, `Browser expression failed: ${expression.slice(0, 80)}`);
      return result.result.value;
    };
    const press = async () => {
      await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
      await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
    };
    const activate = async selector => {
      await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)})?.getClientRects().length)`), selector);
      await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
      await press();
    };
    // Replaces a field's whole value as typed input.
    const fill = async (selector, value) => {
      await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)}))`), selector);
      await evaluate(`(field => { field.focus(); field.select?.(); })(document.querySelector(${JSON.stringify(selector)}))`);
      await call("Input.insertText", { text: value });
    };
    const location = () => evaluate("location.pathname + location.search");
    const capture = async name => {
      if (!screenshots) return;
      await mkdir(screenshots, { recursive: true });
      const { data } = await call("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
      await writeFile(join(screenshots, `ai-masking-real-${name}.png`), Buffer.from(data, "base64"));
    };
    const form = 'section[aria-label="AI data masking preview"]';
    const questionField = `${form} textarea[maxlength="500"]`;
    const termsField = `${form} textarea:not([maxlength])`;
    const submit = `${form} button[type="submit"]`;
    const result = 'article[aria-label="What the model would get"]';
    const resultText = () => evaluate(`document.querySelector(${JSON.stringify(result)})?.innerText ?? ""`);
    const alertText = () => evaluate(`document.querySelector(${JSON.stringify(`${form} [role=alert]`)})?.innerText ?? ""`);
    const pageUrl = siteId => `${origin}/ai-masking?${new URLSearchParams({ site: siteId })}`;
    const cookieValue = async () => (await call("Network.getCookies", { urls: [origin + "/"] })).cookies
      .find(cookie => cookie.name === sessionCookie)?.value;
    const signIn = async (role, reason) => {
      await waitFor(() => evaluate('document.querySelector("main.operator-entry h1")?.textContent === "Operator sign-in"'), `sign-in (${reason})`);
      assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(form)}))`), false, "No preview form before sign-in.");
      await fill('main.operator-entry input[name="username"]', credentials[role].username);
      await fill('main.operator-entry input[name="password"]', credentials[role].password);
      await activate('main.operator-entry form button[type="submit"]');
      await waitFor(async () => await location() === `/ai-masking?site=${primary}`
        && await evaluate(`document.querySelector(${JSON.stringify(`${form} h1`)})?.textContent === "AI data masking preview"`),
      `preview page after sign-in (${reason})`);
    };
    // Each run first clears the previous outcome, so a stale result or message never satisfies the wait.
    const runPreview = async () => {
      await activate(submit);
      await waitFor(async () => !(await evaluate(`document.querySelector(${JSON.stringify(submit)}).disabled`))
        && ((await resultText()).includes("Nothing was sent to a model.") || (await alertText()) !== ""), "preview outcome");
    };
    const sessionCsrf = () => evaluate(`fetch("/api/operator/session", { cache: "no-store" }).then(reply => reply.ok ? reply.json() : null)
      .then(view => view?.csrf_token ?? null)`);
    // The bridge as the page calls it: same origin, the session's CSRF token, no-store.
    const bridge = async (body, { csrf } = {}) => {
      const token = csrf === undefined ? await sessionCsrf() : csrf;
      return evaluate(`(async () => {
        const response = await fetch("/ai-masking/bridge", { method: "POST", cache: "no-store", redirect: "error",
          headers: { "Content-Type": "application/json", ...(${JSON.stringify(token)} ? { "X-OpenAssetWatch-CSRF": ${JSON.stringify(token)} } : {}) },
          body: ${JSON.stringify(JSON.stringify(body))} });
        const text = await response.text();
        let parsed = null;
        try { parsed = JSON.parse(text); } catch {}
        return { status: response.status, body: parsed, text, cache: response.headers.get("Cache-Control"),
          nosniff: response.headers.get("X-Content-Type-Options") };
      })()`);
    };
    // The bridge for another principal, outside the browser: the given session cookie, origin and CSRF token only.
    const outsideBridge = async (cookie, csrf, body) => {
      const response = await fetch(`${origin}/ai-masking/bridge`, { method: "POST", redirect: "manual", headers: {
        ...(cookie ? { Cookie: cookie } : {}), Origin: origin, "Content-Type": "application/json", ...(csrf ? { "X-OpenAssetWatch-CSRF": csrf } : {}) },
      body: JSON.stringify(body) });
      const text = await response.text();
      return { status: response.status, body: JSON.parse(text), text, cache: response.headers.get("Cache-Control") };
    };
    // The entry gate as the server applies it, for a given session cookie.
    const entryFor = async (cookie, path) => {
      const response = await fetch(`${origin}${path}`, { redirect: "manual", headers: cookie ? { Cookie: cookie } : {} });
      void response.body?.cancel().catch(() => undefined);
      return { status: response.status, location: response.headers.get("Location") };
    };
    const policy = (overrides = {}) => ({ version: "oaw.ai-masking.policy.v1",
      classes: Object.fromEntries(W_CLASSES.map(name => [name, true])), operator_terms: [WR_TERM], ...overrides });
    // Raw values that must never reach the page or a reply, and those that must also never reach the model input.
    const raw = [WR_SECRET, WR_TERM, own.hostname, own.primary_ip, own.mac, other.hostname, other.primary_ip, other.mac,
      other.asset_id, WR_SITE_NAMES[foreign], foreign];
    const modelRaw = [...raw, own.asset_id, WR_SITE_NAMES[primary], primary];
    const rawIn = (text, values = raw) => values.filter(value => text.includes(value));
    const asked = `Which assets talk to ${own.primary_ip} from ${own.hostname} for ${WR_TERM}? authorization: Bearer ${WR_SECRET}`;
    const placeholderRows = () => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${result} tbody tr`)})].map(row =>
      [...row.querySelectorAll("td")].map(cell => cell.innerText.trim()))`);
    const refusal = (reply, status, body, label) => {
      assert.deepEqual([reply.status, reply.body, reply.cache], [status, body, "no-store"], label);
      assert.deepEqual(rawIn(reply.text), [], `${label}: the refusal names nothing from the request or the site.`);
    };

    for (const command of ["Page.enable", "Runtime.enable", "Network.enable"]) await call(command);
    // Fetch interception is never enabled in this mode; a paused request would be counted and fail the check.
    const overflow = {};
    for (const width of [1280, 390]) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 600 });
      viewports.push(width);
      await call("Network.clearBrowserCookies");
      await call("Page.navigate", { url: pageUrl(primary) });
      await signIn("responder", `${width}px`);
      // Only the linked site is offered, the secrets switch is locked on, and nothing is requested until asked.
      assert.deepEqual(await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${form} select option`)})].map(option => option.value)`), [primary]);
      assert.deepEqual(await evaluate(`(box => [box.checked, box.disabled])([...document.querySelectorAll(${JSON.stringify(`${form} fieldset label`)})]
        .find(label => label.innerText.startsWith("Secrets")).querySelector("input"))`), [true, true]);
      const posted = bridgePosts.length;
      await delay(300);
      assert.equal(bridgePosts.length, posted, "Opening the page requests no preview.");
      await fill(questionField, asked);
      await fill(termsField, WR_TERM);
      await runPreview();
      assert.equal(await alertText(), "", "The real preview succeeded.");
      const shown = await resultText();
      for (const fragment of ["Nothing was sent to a model.", "The placeholder mapping was discarded.", "1 masked terms.",
        "secrets: masked (always)", "hostnames: masked", "Experimental: masking is previewed only and is not applied to Advisor answers yet."]) {
        assert.ok(shown.includes(fragment), `The preview shows: ${fragment}`);
      }
      for (const token of [/SECRET_[0-9]+/, /HOST_[0-9]+/, /IP_PRIV_[0-9]+/, /TERM_[0-9]+/]) assert.match(shown, token);
      assert.deepEqual(rawIn(shown, modelRaw), [], "No raw value appears in the masked model input.");
      assert.deepEqual(rawIn(await evaluate("document.body.innerText")), [], "No raw value appears anywhere on the page.");
      const rows = await placeholderRows();
      assert.ok(rows.length > 0 && rows.every(([token]) => /^[A-Z]+(?:_[A-Z]+)*_[0-9]+(?:[/][0-9]{1,3})?$/.test(token)), "Placeholders only.");
      for (const maskingClass of ["secrets", "hostnames", "ip_addresses", "operator_terms"]) {
        assert.ok(rows.some(row => row[1] === maskingClass), `A ${maskingClass} placeholder is listed.`);
      }
      assert.equal(bridgePosts.length, posted + 1, "One preview request went through the bridge.");
      overflow[width] = await evaluate("document.documentElement.scrollWidth - innerWidth");
      assert.ok(overflow[width] <= 0, `No horizontal overflow at ${width}px (${overflow[width]}px).`);
      // The document may clip rather than scroll, so also find content that runs past the viewport or out of a box
      // that does not scroll: it would be cut off for the operator. Content inside a scrolling box is reachable.
      const clipped = await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${form} *`)})].filter(element => {
        for (let parent = element.parentElement; parent; parent = parent.parentElement) {
          if (/auto|scroll/.test(getComputedStyle(parent).overflowX)) return false;
        }
        const spills = element.scrollWidth > element.clientWidth + 1 && !/auto|scroll/.test(getComputedStyle(element).overflowX);
        return spills || element.getBoundingClientRect().right > innerWidth + 1;
      }).map(element => element.tagName.toLowerCase() + ":" + (element.scrollWidth - element.clientWidth))`);
      assert.deepEqual(clipped, [], `No preview content is cut off at ${width}px.`);
      await capture(`preview-${width}`);
    }
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });

    // The bridge reply itself: a preview for the requested site only, placeholders without a mapping, never stored.
    const direct = await bridge({ question: asked, site_id: primary, policy: policy() });
    assert.deepEqual([direct.status, direct.cache, direct.nosniff], [200, "no-store", "nosniff"]);
    assert.deepEqual([direct.body.site_id, direct.body.sent_to_model, direct.body.mapping_retained, direct.body.applied_to_advisor_runs,
      Object.hasOwn(direct.body, "mapping")], [primary, false, false, false, false]);
    assert.deepEqual(rawIn(direct.body.question + direct.body.context, modelRaw), [], "The model input holds no raw value.");
    assert.deepEqual(rawIn(direct.text), [], "The reply holds no raw value.");

    // A class switched to readable is sent as such and shown readable; secrets stay masked regardless.
    await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${form} fieldset label`)})]
      .find(label => label.innerText.startsWith("Host names")).querySelector("input").click()`);
    await waitFor(async () => (await resultText()) === "", "an edited form discards the shown preview");
    await runPreview();
    const readable = await resultText();
    assert.ok(readable.includes("hostnames: readable"));
    assert.deepEqual(rawIn(readable, modelRaw), [own.hostname], "Only the switched-off class is readable.");
    await capture("readable-1280");
    await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${form} fieldset label`)})]
      .find(label => label.innerText.startsWith("Host names")).querySelector("input").click()`);
    await waitFor(async () => (await resultText()) === "", "the restored switch discards the readable preview");

    // A foreign site: the entry gate never renders the page for it, and the backend's refusal passes without detail.
    const responderCookie = `${sessionCookie}=${await cookieValue()}`;
    assert.deepEqual(await entryFor(responderCookie, `/ai-masking?site=${foreign}`), { status: 307, location: "/" });
    let before = bridgePosts.length;
    refusal(await bridge({ question: asked, site_id: foreign, policy: policy() }), 404,
      { detail: "The selected site, asset or finding was not found" }, "foreign site");

    // A viewer of the same site holds no advisor.query: never shown the page, and a forged request is refused.
    const viewer = await backendSignIn("viewer");
    for (const path of ["/ai-masking", `/ai-masking?site=${primary}`]) {
      assert.deepEqual(await entryFor(viewer.cookie, path), { status: 307, location: "/" }, `viewer ${path}`);
    }
    refusal(await outsideBridge(viewer.cookie, viewer.csrf, { question: asked, site_id: primary, policy: policy() }), 403,
      { detail: "Access denied for this masking preview", code: "permission_denied" }, "viewer");
    await backendSignOut(viewer);
    refusal(await outsideBridge(undefined, "no-session", { question: asked, site_id: primary }), 401,
      { detail: "Sign in to preview masking", code: "authentication_required" }, "anonymous");
    assert.equal((await entryFor(undefined, `/ai-masking?site=${primary}`)).status, 200, "Signed out, the page renders sign-in only.");

    // A withdrawn grant: the page re-reads the session before every preview and refuses without asking the backend;
    // the backend refuses a forged request. Restored, the same page previews again.
    let admin = await backendSignIn("administrator");
    await responderGrant(admin, "withdraw");
    before = bridgePosts.length;
    await runPreview();
    assert.equal(await alertText(), "Your access does not include the Advisor for this site.");
    assert.deepEqual([await resultText(), bridgePosts.length], ["", before]);
    refusal(await bridge({ question: asked, site_id: primary, policy: policy() }), 404,
      { detail: "The selected site, asset or finding was not found" }, "withdrawn grant");
    assert.deepEqual(await entryFor(responderCookie, `/ai-masking?site=${primary}`), { status: 307, location: "/" });
    await responderGrant(admin, "restore");
    await backendSignOut(admin);
    await runPreview();
    assert.equal(await alertText(), "", "The restored grant previews again.");

    // A revoked session: ended through the backend's own sign-out route. The page refuses without asking the backend,
    // the bridge passes on the expiry, and reloading returns to sign-in.
    const csrf = await sessionCsrf();
    await backendSignOut({ cookie: responderCookie, csrf });
    before = bridgePosts.length;
    await runPreview();
    assert.equal(await alertText(), "Your operator session has ended. Sign in again to preview masking.");
    assert.deepEqual([await resultText(), bridgePosts.length], ["", before]);
    refusal(await bridge({ question: asked, site_id: primary, policy: policy() }, { csrf }), 401,
      { detail: "Sign in to preview masking", code: "session_expired" }, "revoked session");
    await call("Page.navigate", { url: pageUrl(primary) });
    await waitFor(async () => (await evaluate('document.querySelector("main.operator-entry")?.innerText ?? ""'))
      .includes("Your operator session expired. Sign in again."), "revoked-session notice");
    assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(result)}))`), false, "No preview survives the revocation.");

    // The seed's expired responder session, adopted as the browser cookie: refused alike, and nothing is prepared.
    await call("Network.clearBrowserCookies");
    const adopted = await call("Network.setCookie", { name: sessionCookie, value: credentials.expired.session_token, url: origin + "/",
      path: "/", secure: true, httpOnly: true, sameSite: "Strict" });
    assert.equal(adopted.success, true, "The expired session cookie was adopted.");
    await call("Page.navigate", { url: pageUrl(primary) });
    await waitFor(async () => (await evaluate('document.querySelector("main.operator-entry")?.innerText ?? ""'))
      .includes("Your operator session expired. Sign in again."), "expired-session notice");
    assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(form)}))`), false, "No preview form for an expired session.");
    refusal(await outsideBridge(`${sessionCookie}=${credentials.expired.session_token}`, "expired-session",
      { question: asked, site_id: primary, policy: policy() }), 401, { detail: "Sign in to preview masking", code: "session_expired" }, "expired session");
    await capture("expired-1280");
    await call("Network.clearBrowserCookies");

    // Every exchange was real, private and unstored, and nothing asked the Advisor.
    assert.equal(intercepted, 0, "No browser request was intercepted or fulfilled synthetically.");
    assert.deepEqual(unexpected, []);
    assert.deepEqual(failures, [], "The page threw no exception.");
    assert.deepEqual(advisorRequests, [], "Nothing was asked of the Advisor.");
    const bridgeAnswers = exchanges.filter(entry => entry.pathname === "/ai-masking/bridge");
    assert.deepEqual(bridgeAnswers.filter(entry => entry.cache !== "no-store"), [], "Every bridge answer is no-store.");
    assert.deepEqual([...new Set(bridgeAnswers.map(entry => entry.status))].sort(), [200, 401, 404]);
    const documents = exchanges.filter(entry => entry.pathname === "/ai-masking" && entry.type === "Document");
    assert.ok(documents.length > 0);
    assert.deepEqual(documents.filter(entry => !/\bno-store\b/.test(entry.cache)), [], "The masking preview document is not stored.");
    const operatorAnswers = exchanges.filter(entry => entry.pathname.startsWith("/api/operator/"));
    assert.ok(operatorAnswers.length > 0);
    assert.deepEqual(operatorAnswers.filter(entry => !/\bno-store\b/.test(entry.cache)).map(entry => entry.pathname), [],
      "Every operator session answer is no-store.");
    const tally = {};
    for (const entry of exchanges) {
      const name = `${entry.method} ${entry.pathname} ${entry.status}`;
      tally[name] = (tally[name] ?? 0) + 1;
    }
    const receipt = JSON.stringify({ result: "PASS", mode: "real-api", contract: manifest.contract, api, frontend: origin, sites: manifest.sites,
      roles: ["responder", "viewer (backend session)", "administrator (backend session)", "responder (seeded expired session)"], viewports,
      overflow, intercepted, exchanges: tally,
      setup: "the seed's expired responder session adopted as the browser cookie; the administrator withdrew and restored one grant and "
        + "a responder session was ended through the backend's own routes; no request was intercepted",
      notVerified: "a model answer (none is configured or contacted); masking of Advisor answers (not applied yet)" });
    await new Promise(resolve => process.stdout.write(receipt + "\n", resolve));
    console.log(`PASS AI data masking preview real-API acceptance (EXPERIMENTAL; seeded laboratory backend; real sign-in); `
      + `horizontal overflow px at 1280/390: ${overflow[1280]}/${overflow[390]}`);
  } finally {
    ws?.close();
    chrome?.kill();
    next?.kill();
    await delay(700);
    const resolved = await realpath(profile).catch(() => profile);
    assert.equal(dirname(resolved), tempRoot);
    assert.ok(resolved.startsWith(join(tempRoot, "oaw-w-real-browser-")));
    await rm(resolved, { recursive: true, force: true, maxRetries: 3, retryDelay: 500 });
  }
}

if (wRealApi) {
  await runWRealApi();
  process.exit(0);
}

const reservation = createServer();
// Each real-API backend trusts exactly one frontend origin, so those checks serve on their fixed port.
reservation.listen(realSeed?.port ?? 0, "127.0.0.1");
await once(reservation, "listening");
const port = reservation.address().port;
await new Promise(resolve => reservation.close(resolve));
const origin = `http://127.0.0.1:${port}`;
const tempRoot = await realpath(tmpdir());
const profile = await mkdtemp(join(tempRoot, "oaw-workspace-browser-"));
const failures = [];
const unexpectedBrowserRequests = [];
const ownerBridgeBrowserRequests = [];
const ownerBridgeBrowserResponses = [];
const licenseResponses = [];
let licenseVerified = false;
// A browser password confirmation is expected only inside the fixture license policy check; anywhere else, including
// every ownership mode, it counts as an unexpected request.
let licenseReauthenticationExpected = false;
// Real-API suppression check bookkeeping: every same-origin bridge exchange the page made, any request leaving
// 127.0.0.1, and (counted below with every other mode) each intercepted request: Fetch is never enabled in that mode, so it stays zero.
const lBridge = new Map();
const externalRequests = [];
let chrome, next, ws, fixtureApi;
try {
  if (useFixtures) fixtureApi = await startFixtureApi();
  const api = fixtureApi ? `http://127.0.0.1:${fixtureApi.address().port}` : realSeed?.api ?? process.env.OAW_API_ORIGIN ?? "http://127.0.0.1:8000";
  let scoped = [], expected = [];
  if (!realSeed) {
    const agentsResponse = await fetch(new URL("/api/v1/agents", api));
    assert.equal(agentsResponse.status, 200, "Run against the validation API or explicitly select fixture mode.");
    const { agents } = await agentsResponse.json();
    scoped = agents.filter(row => row.site_id === site);
    assert.ok(scoped.length, "The validation site must have collector records.");
    expected = [...new Set(scoped.map(row => row.display_name || row.agent_id))];
  }

  const env = { ...process.env, OAW_API_ORIGIN: api };
  delete env.OPENASSETWATCH_ADMIN_TOKEN;
  next = spawn(process.execPath, [join(frontend, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", String(port)],
    { cwd: frontend, env, stdio: "ignore", windowsHide: true });
  await waitFor(async () => {
    if (next.exitCode !== null) throw new Error("Production frontend exited.");
    // The seeded backend refuses anonymous reads, so that check waits for the frontend's readiness of the backend.
    try { return (await fetch(origin + (realSeed ? "/api/ready" : "/api/dashboard/sites"))).ok; } catch { return false; }
  }, "production frontend");
  if (useFixtures || realSeed) {
    const readiness = await fetch(origin + "/api/ready");
    assert.equal(readiness.status, 200);
    assert.deepEqual(await readiness.json(), { status: "ready" });
  }
  if (!realSeed) {
    const projected = await (await fetch(`${origin}/api/dashboard/workspace-collectors?${new URLSearchParams({ site })}`)).json();
    assert.ok(projected.agents.every(row => row.site_id === site));
    assert.deepEqual(projected.agents.map(row => row.agent_id).sort(), scoped.map(row => row.agent_id).sort());
  }
  const restricted = await fetch(`${origin}/api/dashboard/findings-list?${new URLSearchParams({ site, status: "active", severity: "high" })}`);
  assert.ok([401, 403].includes(restricted.status), "Protected findings must deny requests without an operator session in the validation lab.");
  chrome = spawn(chromePath, ["--headless=new", "--disable-gpu", "--disable-background-networking",
    "--no-first-run", "--no-default-browser-check", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"],
  { stdio: "ignore", windowsHide: true });
  const chromePort = await waitFor(async () => {
    try { return Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]); } catch { return false; }
  }, "Chrome");
  const targets = await (await fetch(`http://127.0.0.1:${chromePort}/json/list`)).json();
  const target = targets.find(item => item.type === "page");
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await once(ws, "open");
  let nextId = 0;
  const pending = new Map();
  const fixtureQueries = [];
  // Every request paused for interception is counted; the real-API ownership check requires zero.
  let interceptedRequests = 0;
  let savedViewFixtureActive = false;
  let bridgeCatalogActive = false;
  // While the monitoring page is under test, the browser may contact only the frontend origin: no watched URL,
  // script host or other external target is ever requested.
  let monitoringBrowserActive = false;
  const externalMonitoringRequests = [];
  // Real-API web monitoring: every bridge exchange (method, header names, status, cache policy) and any request the
  // page sends to an origin other than the frontend. No header value, cookie or body is recorded.
  const xBridgeTraffic = [];
  const xExternalRequests = [];
  if (xSeed) ws.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.method !== "Network.requestWillBeSent" && message.method !== "Network.responseReceived") return;
    const exchange = message.params.request ?? message.params.response;
    let url;
    try { url = new URL(exchange.url); } catch { return; }
    if (message.method === "Network.requestWillBeSent" && /^(https?|wss?):$/.test(url.protocol) && url.origin !== origin) {
      xExternalRequests.push(url.host);
    }
    if (url.origin !== origin || url.pathname !== "/web-monitoring/bridge") return;
    const headers = Object.fromEntries(Object.entries(exchange.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]));
    if (message.method === "Network.requestWillBeSent") {
      xBridgeTraffic.push({ kind: "request", method: exchange.method, watch: url.searchParams.has("watch_id"),
        site: url.searchParams.get("site_id"), headerNames: Object.keys(headers) });
    } else {
      xBridgeTraffic.push({ kind: "response", status: exchange.status, cacheControl: headers["cache-control"] ?? "",
        nosniff: headers["x-content-type-options"], cached: Boolean(exchange.fromDiskCache || exchange.fromPrefetchCache || exchange.fromServiceWorker) });
    }
  });
  ws.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) {
      const request = pending.get(message.id);
      if (!request) return;
      pending.delete(message.id);
      if (message.error) request.reject(new Error(message.error.message));
      else request.resolve(message.result);
    } else if (message.method === "Runtime.exceptionThrown"
      || (message.method === "Runtime.consoleAPICalled" && message.params.type === "error")) {
      failures.push(message.method);
    } else if (message.method === "Network.requestWillBeSent") {
      const request = message.params.request;
      if (request.url.startsWith(origin) && new URL(request.url).pathname === "/asset-owners/bridge") {
        ownerBridgeBrowserRequests.push({ method: request.method, headers: Object.keys(request.headers).map(name => name.toLowerCase()).sort(),
          view: new URL(request.url).searchParams.get("view"), site: new URL(request.url).searchParams.get("site_id") });
      }
      if (monitoringBrowserActive && /^(https?|wss?):/i.test(request.url) && !request.url.startsWith(origin + "/")) {
        externalMonitoringRequests.push(new URL(request.url).host);
      }
      const approvedFixturePost = request.method === "POST" && (/^\/api\/operator\/(login|password|logout)$/.test(new URL(request.url).pathname)
        || (licenseReauthenticationExpected && new URL(request.url).pathname === "/api/operator/reauthenticate"));
      if (request.url.startsWith(origin) && request.url.includes("/api/") &&
        ((request.method !== "GET" && !approvedFixturePost) || Object.keys(request.headers).some(key => /^(authorization|x-openassetwatch-.*token)$/i.test(key)))) {
        unexpectedBrowserRequests.push(request.method);
      }
      const target = new URL(request.url);
      if (/^(https?|wss?):$/.test(target.protocol) && target.hostname !== "127.0.0.1") externalRequests.push(target.protocol);
      if (target.origin === origin && target.pathname === "/suppression-review/bridge") {
        let siteId = target.searchParams.get("site_id");
        if (request.method === "POST") {
          try { siteId = JSON.parse(request.postData ?? "{}").site_id ?? null; } catch { siteId = null; }
        }
        lBridge.set(message.params.requestId, { method: request.method, site: siteId, status: undefined, cache: undefined });
      }
    } else if (message.method === "Network.responseReceived") {
      const exchange = lBridge.get(message.params.requestId);
      if (exchange) {
        exchange.status = message.params.response.status;
        exchange.cache = Object.entries(message.params.response.headers).find(([name]) => name.toLowerCase() === "cache-control")?.[1] ?? "";
      }
      const { response } = message.params;
      if (response.url.startsWith(origin) && new URL(response.url).pathname === "/asset-owners/bridge") {
        const headers = Object.fromEntries(Object.entries(response.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]));
        ownerBridgeBrowserResponses.push({ status: response.status, cacheControl: headers["cache-control"] ?? "", nosniff: headers["x-content-type-options"],
          cached: Boolean(response.fromDiskCache || response.fromPrefetchCache || response.fromServiceWorker) });
      }
      const { url, status, headers } = response;
      const { pathname } = new URL(url);
      if (url.startsWith(origin) && (pathname === "/license-policy" || pathname === "/license-policy/bridge" || pathname === "/api/operator/reauthenticate")) {
        const cache = Object.entries(headers).find(([name]) => name.toLowerCase() === "cache-control")?.[1] ?? "";
        licenseResponses.push({ pathname, status, cache, type: message.params.type });
      }
    } else if (message.method === "Fetch.requestPaused") {
      interceptedRequests += 1;
      const { requestId, request } = message.params;
      const { pathname, searchParams } = new URL(request.url);
      const source = pathname.split("/").at(-1);
      let body;
      if (source === "findings-list") {
        fixtureQueries.push(Object.fromEntries(searchParams));
        body = findingsFixture(searchParams);
      } else if (source === "vulnerabilities") {
        if (!savedViewFixtureActive) {
          void call("Fetch.continueRequest", { requestId }).catch(() => failures.push("Could not continue operator fixture request"));
          return;
        }
        const match = searchParams.get("match_status") ?? "all";
        body = { items: [{ match_id: "fixture-match", advisory_id: `Fixture ${match} matches`,
          site_id: searchParams.get("site"), match_status: match }], total: 1 };
      } else if (source === "metric-catalog") {
        if (bridgeCatalogActive) {
          void call("Fetch.continueRequest", { requestId }).catch(() => failures.push("Could not continue bridge catalog request"));
          return;
        }
        body = { metrics: [{ metric_id: "work.verified", display_name: "Browser metric fixture", time_semantics: "window" }] };
      } else if (source === "unverified") {
        body = { total: 1, items: [{ finding_id: "Verification fixture", site_id: site, verification_state: "evidence-stale",
          collection_completeness: "partial", ruleset_version: "oaw.verification.rules.v1",
          reasons: [{ code: "EVIDENCE_STALE", explanation: "Follow-up evidence is outside the accepted time window." }],
          before_evidence_references: [{ evidence_ref: "fixture:baseline", evidence_type: "component", freshness: "fresh" }],
          after_evidence_references: [{ evidence_ref: "fixture:follow-up", evidence_type: "component", freshness: "stale" }] }] };
      } else {
        body = metricFixture(searchParams);
      }
      void call("Fetch.fulfillRequest", {
        requestId, responseCode: 200, responseHeaders: [{ name: "Content-Type", value: "application/json" }],
        body: Buffer.from(JSON.stringify(body)).toString("base64"),
      }).catch(() => failures.push("Could not fulfill workspace browser fixture"));
    }
  });
  // Browser side of the My Work bridge: header names the page sends and the cache headers of every reply.
  const myWorkBridge = "/my-work/bridge";
  const myWorkBridgeTraffic = [];
  ws.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.method !== "Network.requestWillBeSent" && message.method !== "Network.responseReceived") return;
    const exchange = message.params.request ?? message.params.response;
    let url;
    try { url = new URL(exchange.url); } catch { return; }
    if (url.origin !== origin || url.pathname !== myWorkBridge) return;
    const headers = Object.fromEntries(Object.entries(exchange.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]));
    if (message.method === "Network.requestWillBeSent") {
      myWorkBridgeTraffic.push({ kind: "request", method: exchange.method, headerNames: Object.keys(headers) });
    } else {
      myWorkBridgeTraffic.push({ kind: "response", status: exchange.status, cacheControl: headers["cache-control"] ?? "",
        nosniff: headers["x-content-type-options"], cached: Boolean(exchange.fromDiskCache || exchange.fromPrefetchCache || exchange.fromServiceWorker) });
    }
  });
  // Browser side of the module bridges: header names the page sends and the cache headers of every reply.
  const moduleBridges = new Set(["/asset-duplicates/api", "/remediation/retests/api", "/remediation/notifications/bridge"]);
  const bridgeTraffic = [];
  ws.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.method !== "Network.requestWillBeSent" && message.method !== "Network.responseReceived") return;
    const exchange = message.params.request ?? message.params.response;
    let url;
    try { url = new URL(exchange.url); } catch { return; }
    if (url.origin !== origin || !moduleBridges.has(url.pathname)) return;
    const headers = Object.fromEntries(Object.entries(exchange.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]));
    if (message.method === "Network.requestWillBeSent") {
      bridgeTraffic.push({ kind: "request", path: url.pathname, method: exchange.method, headerNames: Object.keys(headers) });
    } else {
      bridgeTraffic.push({ kind: "response", path: url.pathname, status: exchange.status, cacheControl: headers["cache-control"] ?? "",
        nosniff: headers["x-content-type-options"], cached: Boolean(exchange.fromDiskCache || exchange.fromPrefetchCache || exchange.fromServiceWorker) });
    }
  });
  // Browser side of the source retirement bridge: header names the page sends and the cache headers of every reply.
  const retirementBridgeResponses = [];
  const retirementBridgeRequests = [];
  ws.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.method === "Network.requestWillBeSent") {
      const request = message.params.request;
      if (request.url.startsWith(origin) && new URL(request.url).pathname === "/source-retirement/bridge") {
        retirementBridgeRequests.push({ method: request.method, headerNames: Object.keys(request.headers).map(name => name.toLowerCase()) });
      }
    } else if (message.method === "Network.responseReceived"
      && new URL(message.params.response.url).pathname === "/source-retirement/bridge") {
      const headers = Object.fromEntries(Object.entries(message.params.response.headers).map(([name, value]) => [name.toLowerCase(), value]));
      retirementBridgeResponses.push({ status: message.params.response.status, cacheControl: headers["cache-control"] ?? "",
        cached: Boolean(message.params.response.fromDiskCache || message.params.response.fromPrefetchCache) });
    }
  });
  const call = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++nextId;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async expression => {
    const result = await call("Runtime.evaluate", { expression, returnByValue: true });
    assert.ok(!result.exceptionDetails, "Browser expression failed.");
    return result.result.value;
  };
  const key = async (name, code) => {
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: name, code: name, windowsVirtualKeyCode: code, ...(name === "Enter" ? { text: "\r" } : {}) });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: name, code: name, windowsVirtualKeyCode: code });
  };
  const activate = async selector => {
    await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)})?.getClientRects().length)`), selector);
    await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
    await key("Enter", 13);
  };
  const capture = async (name, width) => {
    if (!screenshots) return;
    await mkdir(screenshots, { recursive: true });
    const { data } = await call("Page.captureScreenshot", { format: "png" });
    await writeFile(join(screenshots, `${name}-${width}.png`), Buffer.from(data, "base64"));
  };
  const atEntry = () => evaluate('Boolean(document.querySelector("main.operator-entry"))');
  const assertNoShell = async label => assert.equal(
    await evaluate('Boolean(document.querySelector(".sidebar, .account-control, .workspace-navigation-desktop, .workspace-site, .workspace-table"))'),
    false, `The standalone entry renders no workspace shell, site or data ${label}.`);
  const entrySubmit = 'main.operator-entry form button[type="submit"]';
  const entryFill = async (name, value) => {
    const selector = `main.operator-entry input[name="${name}"]`;
    await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)}))`), `${name} entry field`);
    await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
    await call("Input.insertText", { text: value });
  };
  // Signs in through the standalone entry; a temporary password is replaced there before the workspace opens.
  const enterWorkspace = async (username, password, newPassword) => {
    await waitFor(() => evaluate('document.querySelector("main.operator-entry h1")?.textContent === "Operator sign-in"'), "standalone sign-in");
    await assertNoShell("before sign-in");
    await entryFill("username", username);
    await entryFill("password", password);
    await activate(entrySubmit);
    if (newPassword) {
      await waitFor(() => evaluate('document.querySelector("main.operator-entry h1")?.textContent === "Change password"'), "required password change");
      await waitFor(() => evaluate(`!document.querySelector(${JSON.stringify(entrySubmit)}).disabled`), "password form ready");
      await entryFill("current_password", password);
      await entryFill("new_password", newPassword);
      await activate(entrySubmit);
    }
    await waitFor(async () => !await atEntry() && await evaluate('Boolean(document.querySelector(".account-control"))'), "workspace after sign-in");
  };
  for (const command of ["Page.enable", "Runtime.enable", "Network.enable"]) await call(command);
  await call("Browser.grantPermissions", { origin, permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"] });
  // The real-API checks intercept nothing: every page, bridge and backend answer is real.
  if (!realSeed) {
    await call("Fetch.enable", { patterns: ["findings-list", "metric-catalog", "metric-result", "unverified",
      ...(useFixtures ? ["vulnerabilities"] : [])].map(
      source => ({ urlPattern: `${origin}/api/dashboard/${source}*` }),
    ) });
  }
  await call("Page.bringToFront");
  await call("Page.navigate", { url: `${origin}/` });
  if (useFixtures) {
    await enterWorkspace("fixture-operator", initialFixturePassword, changedFixturePassword);
  } else if (!realSeed) {
    const username = process.env.OAW_TEST_OPERATOR_USERNAME;
    const password = process.env.OAW_TEST_OPERATOR_PASSWORD;
    assert.ok(username && password, "Set OAW_TEST_OPERATOR_USERNAME and OAW_TEST_OPERATOR_PASSWORD for the validation API.");
    await enterWorkspace(username, password);
  }
  const completed = [];
  // A real-API check runs only its own block below; the generic walkthrough relies on intercepted fixtures.
  for (const width of realSeed ? [] : [1280, 390]) {
    await call("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: false });
    const asOf = new Date().toISOString();
    const scope = new URLSearchParams({ site, range: "7d", asOf });
    await call("Page.navigate", { url: `${origin}/?${scope}` });
    const sections = width === 390 ? ".workspace-navigation-drawer" : ".workspace-navigation-desktop";
    if (width === 1280) {
      await waitFor(() => evaluate('document.querySelectorAll(".workspace-navigation-desktop button").length === 7'), "seven direct sections");
      assert.equal(await evaluate(`Array.from(document.querySelectorAll(".workspace-navigation-desktop button"))
        .every(button => button.getBoundingClientRect().bottom <= document.querySelector(".sidebar").getBoundingClientRect().bottom)`), true,
      "Every collapsed desktop section should fit in the first sidebar viewport.");
    }
    if (width === 390) {
      await activate('button[aria-label="Open navigation"]');
      assert.equal(await evaluate('document.activeElement.getAttribute("aria-label")'), "Close navigation");
      await key("Escape", 27);
      assert.equal(await evaluate('document.activeElement.getAttribute("aria-label")'), "Open navigation");
      await activate('button[aria-label="Open navigation"]');
    }
    const inventoryToggle = `${sections} button[title="Inventory"]`;
    const inventoryLink = `${sections} a[href*="tab=collectors"]`;
    assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(inventoryLink)})?.getClientRects().length)`), false);
    await activate(inventoryToggle);
    assert.equal(await evaluate(`document.querySelector(${JSON.stringify(inventoryToggle)}).getAttribute("aria-expanded")`), "true");
    assert.equal(await evaluate(`Boolean(document.querySelector('${sections} a[title="Asset overview"]')?.getClientRects().length)`), true);
    await capture("expanded-sidebar", width);
    await activate(inventoryLink);
    await waitFor(() => evaluate('document.querySelector("h1")?.textContent === "Inventory" && !!document.querySelector(".workspace-table tbody tr")'), "live collector inventory");
    const current = new URL(await evaluate("location.href"));
    assert.equal(current.searchParams.get("site"), site);
    assert.equal(current.searchParams.get("range"), "7d");
    assert.equal(current.searchParams.get("asOf"), asOf);
    assert.equal(await evaluate('document.title.includes("OpenAssetWatch")'), true);
    if (width === 1280) {
      assert.equal(await evaluate('Boolean(document.querySelector(".workspace-navigation-desktop a[aria-current=page][href*=collectors]")?.getClientRects().length)'), true);
      await activate('button[aria-label="Compact sidebar"]');
      assert.equal(await evaluate('Boolean(document.querySelector(".workspace-navigation-desktop")?.getClientRects().length)'), false);
      await activate('button[aria-label="Open navigation"]');
      assert.equal(await evaluate('Boolean(document.querySelector(".workspace-navigation-drawer a[aria-current=page][href*=collectors]")?.getClientRects().length)'), true);
      await key("Escape", 27);
      await activate('button[aria-label="Compact sidebar"]');
    }
    assert.ok(await evaluate('document.querySelector("main").textContent.includes("This table shows current records for the selected site scope.")'));
    const rendered = await evaluate('[...document.querySelectorAll(".workspace-record-link")].map(node => node.textContent)');
    assert.deepEqual(rendered.sort(), expected.sort());
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true, "Workspace should fit its viewport.");
    await capture("collector-inventory", width);

    const search = '.workspace-controls input[type="search"]';
    await evaluate(`document.querySelector(${JSON.stringify(search)}).focus()`);
    await call("Input.insertText", { text: "oaw-browser-fixture-no-match-5985" });
    await waitFor(() => evaluate('document.querySelector(".workspace-records")?.textContent.includes("No records match this filter.")'), "empty search state");
    await activate(".workspace-controls button:last-child");
    await waitFor(() => evaluate('Boolean(document.querySelector(".workspace-record-link"))'), "reset search");
    await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").click()');
    assert.ok(await evaluate('document.querySelector(".workspace-actions").textContent.includes("Export selection")'));

    await activate(".workspace-record-link");
    await waitFor(() => evaluate('Boolean(document.querySelector("dialog.drawer[open]"))'), "record drawer");
    assert.equal(await evaluate('document.activeElement.getAttribute("aria-label")'), "Close details");
    assert.ok(await evaluate('document.querySelector("dialog.drawer").textContent.includes("Last seen")'));
    await key("Escape", 27);
    await waitFor(() => evaluate('!document.querySelector("dialog.drawer")'), "Escape dismissal");
    assert.equal(await evaluate('document.activeElement.matches(".workspace-record-link")'), true);
    assert.equal(await evaluate("Boolean(document.querySelector('[data-nextjs-dialog]'))"), false);
    if (useFixtures) {
      const inventory = new URL(`/workspaces/inventory?${scope}&tab=assets`, origin);
      await call("Page.navigate", { url: inventory.href });
      await activate(".workspace-record-link");
      await waitFor(() => evaluate('document.querySelector("dialog.drawer h2")?.textContent === "Fixture inventory asset"'), "Inventory asset detail");
      const detail = new URL(await evaluate("location.href"));
      assert.equal(detail.searchParams.get("asset"), assetKey, "Opening a scoped asset should put its identity in the URL.");
      assert.equal(detail.searchParams.get("site"), site);
      assert.equal(detail.searchParams.get("range"), "7d");
      assert.equal(detail.searchParams.get("asOf"), asOf);
      assert.ok(await evaluate('document.querySelector("dialog.drawer").textContent.includes("Last seen")'));
      assert.equal(await evaluate('document.querySelector("dialog.drawer").textContent.includes("Other site asset")'), false);
      const assetLink = 'dialog.drawer button[data-copy-asset-link]';
      await activate(assetLink);
      await waitFor(() => evaluate('document.querySelector("dialog.drawer [role=status]")?.textContent === "Asset link copied."'), "asset link copy");
      const clipboard = await call("Runtime.evaluate", { expression: "navigator.clipboard.readText()", awaitPromise: true, returnByValue: true });
      assert.equal(clipboard.result.value, detail.href);
      await evaluate("history.back()");
      await waitFor(() => evaluate('!document.querySelector("dialog.drawer")'), "Back to asset list");
      assert.equal(await evaluate('document.activeElement.matches(".workspace-record-link")'), true);
      await evaluate("history.forward()");
      await waitFor(() => evaluate('document.querySelector("dialog.drawer h2")?.textContent === "Fixture inventory asset"'), "Forward to asset detail");
      await call("Page.reload");
      await waitFor(() => evaluate('document.querySelector("dialog.drawer h2")?.textContent === "Fixture inventory asset"'), "reload asset detail");
      assert.equal(await evaluate('document.querySelector("dialog.drawer").getBoundingClientRect().width <= innerWidth'), true);
      await capture("asset-details", width);
      await activate('dialog.drawer a[data-return-to-inventory]');
      await waitFor(() => evaluate('!document.querySelector("dialog.drawer") && !new URL(location.href).searchParams.has("asset")'), "asset detail return link");
      assert.equal(await evaluate("location.href"), inventory.href);
      const missing = new URL(detail);
      missing.searchParams.set("asset", "not-in-inventory");
      const unscoped = new URL(detail);
      unscoped.searchParams.delete("site");
      const ambiguous = new URL(detail);
      ambiguous.searchParams.append("site", "another-fixture-site");
      for (const invalid of [missing, unscoped, ambiguous]) {
        await call("Page.navigate", { url: invalid.href });
        if (invalid === ambiguous) {
          // More than one explicit site is not an authorized target: the entry falls back to the Overview.
          await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), "ambiguous site falls back to Overview");
          assert.equal(await evaluate('Boolean(document.querySelector("dialog.drawer"))'), false);
          continue;
        }
        await waitFor(() => evaluate('document.querySelector(".workspace-records")?.textContent.includes("Asset details are unavailable for this site.")'), "unavailable asset detail");
        assert.equal(await evaluate('Boolean(document.querySelector("dialog.drawer"))'), false);
        if (invalid !== missing) assert.equal(await evaluate('Boolean(document.querySelector(".workspace-table"))'), false);
      }
      denyFixtureAssetRead = true;
      try {
        await call("Page.navigate", { url: detail.href });
        await waitFor(() => evaluate('document.querySelector(".workspace-records")?.textContent.includes("Access denied for this operation.")'), "asset detail denial");
        assert.equal(await evaluate('Boolean(document.querySelector("dialog.drawer"))'), false);
        assert.equal(await evaluate('document.querySelector("a[data-return-to-inventory]")?.href'), inventory.href,
          "A denied direct asset link should let the operator return to the same Inventory scope.");
      } finally {
        denyFixtureAssetRead = false;
      }

      // Inventory typed filters: completion for each, and a chosen value filters the list on the server.
      valueRequests.length = 0;
      assetQueries.length = 0;
      await call("Page.navigate", { url: inventory.href });
      const completion = ".workspace-controls .workspace-filter-completion";
      await waitFor(() => evaluate(`document.querySelectorAll(${JSON.stringify(completion)}).length === 4`), "inventory value completion");
      assert.deepEqual(await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${completion} label`)})].map(label => label.textContent)`),
        ["Find platform", "Find operating system", "Find observation source", "Find delivery state"]);
      assert.deepEqual(await evaluate(`[...document.querySelectorAll('.workspace-controls select[name="delivery_state"] option')].map(option => option.value)`),
        ["", "live", "cached-retry"]);
      assert.deepEqual(await evaluate(`[...document.querySelectorAll('.workspace-controls select[name="platform"] option')].map(option => option.value)`),
        [""], "A free-text filter offers no invented values.");
      await waitFor(() => assetQueries.length > 0, "inventory list request");
      assert.deepEqual(assetQueries.at(-1), { site_id: site }, "The list asks the server for the selected site only.");
      assert.deepEqual(valueRequests, [], "Completion asks only when opened.");
      await evaluate(`document.querySelectorAll(${JSON.stringify(`${completion} input`)})[0].focus()`);
      const platformOptions = `document.querySelectorAll(${JSON.stringify(completion)})[0].querySelectorAll("[role=option]")`;
      await waitFor(() => evaluate(`${platformOptions}.length === 1`), "platform values");
      assert.deepEqual(await evaluate(`[...${platformOptions}].map(option => option.getAttribute("aria-label"))`), ["Linux (1)"]);
      assert.deepEqual(valueRequests, [{ params: { entity: "inventory", field: "platform", limit: "10", site_id: site },
        cookieNames: ["__Host-oaw_session"], extraHeaders: [] }], "The values bridge presents exactly the session cookie and the list's site.");
      await key("ArrowDown", 40);
      await key("Enter", 13);
      await waitFor(() => assetQueries.at(-1)?.platform === "Linux", "platform selection request");
      assert.deepEqual(assetQueries.at(-1), { site_id: site, platform: "Linux" });
      assert.equal(new URL(await evaluate("location.href")).searchParams.get("platform"), "Linux");
      assert.equal(await evaluate(`document.querySelector('.workspace-controls select[name="platform"]').value`), "Linux");
      await waitFor(() => evaluate('document.querySelector(".workspace-record-link")?.textContent === "Fixture inventory asset"'),
        "filtered inventory record");
      // The other completions now count inside the chosen platform.
      await evaluate(`document.querySelectorAll(${JSON.stringify(`${completion} input`)})[1].focus()`);
      await waitFor(() => valueRequests.length === 2, "operating system values");
      assert.deepEqual(valueRequests.at(-1).params, { entity: "inventory", field: "os", limit: "10", platform: "Linux", site_id: site });
      // No stored value: nothing is offered and the box says so.
      await waitFor(() => evaluate(`document.querySelectorAll(${JSON.stringify(completion)})[1].textContent
        .includes("No matching values in the sites you can read.")`), "empty operating system values");
      assert.equal(await evaluate(`document.querySelectorAll(${JSON.stringify(completion)})[1].querySelectorAll("[role=option]").length`), 0);
      assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true, "Inventory completion should fit its viewport.");
      await capture("inventory-value-completion", width);
      // Any clears the free-text filter: the list asks again without it.
      await evaluate(`(() => { const select = document.querySelector('.workspace-controls select[name="platform"]');
        select.value = ""; select.dispatchEvent(new Event("change", { bubbles: true })); })()`);
      await waitFor(async () => assetQueries.at(-1)?.platform === undefined
        && await evaluate('!new URL(location.href).searchParams.has("platform")'), "platform cleared");
      assert.deepEqual(assetQueries.at(-1), { site_id: site });
    }
    await call("Page.navigate", { url: `${origin}/workspaces/insights?${new URLSearchParams({ site, tab: "reports" })}` });
    await activate(".workspace-draft summary");
    await activate('.workspace-draft button[type="submit"]');
    assert.equal(await evaluate('document.querySelector(".workspace-draft [role=alert]").textContent'), "Enter Start date.");
    assert.equal(await evaluate('document.querySelector(".workspace-draft .workspace-unavailable button").disabled'), true);
    await activate('.workspace-draft .workspace-controls button[type="button"]');
    assert.equal(await evaluate('Boolean(document.querySelector(".workspace-draft [role=alert]"))'), false);

    fixtureQueries.length = 0;
    await call("Page.navigate", { url: `${origin}/workspaces/findings?${new URLSearchParams({ site })}` });
    const hasRecord = name => waitFor(() => evaluate(`document.querySelector(".workspace-record-link")?.textContent === ${JSON.stringify(name)}`), name);
    await hasRecord("Browser fixture active 0");
    await activate(".workspace-pagination button:last-child");
    await hasRecord("Browser fixture active 50");
    await evaluate(`(() => {
      const select = document.querySelector('.workspace-controls select[name="status"]');
      select.value = "resolved";
      select.dispatchEvent(new Event("change", { bubbles: true }));
    })()`);
    await hasRecord("Browser fixture resolved 0");
    assert.deepEqual(fixtureQueries.at(-1), { site, offset: "0", status: "resolved" });
    assert.equal(new URL(await evaluate("location.href")).searchParams.get("status"), "resolved");
    assert.equal(await evaluate('document.querySelector(".workspace-quick-views [aria-current]").textContent'), "Resolved");
    await activate('.workspace-quick-views a[href*="status=active"]');
    await hasRecord("Browser fixture active 0");
    assert.deepEqual(fixtureQueries.at(-1), { site, offset: "0", status: "active" });
    await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").click()');
    await waitFor(() => evaluate('document.querySelector(".workspace-actions").textContent.includes("Export selection")'), "selected row");
    await evaluate("history.back()");
    await hasRecord("Browser fixture resolved 0");
    assert.equal(await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").checked'), false);
    assert.ok(await evaluate('document.querySelector(".workspace-actions").textContent.includes("Export shown")'));
    await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").click()');
    await waitFor(() => evaluate('document.querySelector(".workspace-actions").textContent.includes("Export selection")'), "selected row before Forward");
    await evaluate("history.forward()");
    await hasRecord("Browser fixture active 0");
    assert.equal(await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").checked'), false);
    await evaluate("history.back()");
    await hasRecord("Browser fixture resolved 0");
    await activate(".workspace-controls button:nth-last-child(3)");
    await waitFor(() => evaluate('document.querySelector(".workspace-records").textContent.includes("Filtered view link copied.")'), "clipboard confirmation");
    const clipboard = await call("Runtime.evaluate", { expression: "navigator.clipboard.readText()", awaitPromise: true, returnByValue: true });
    const copied = new URL(clipboard.result.value);
    assert.equal(copied.searchParams.get("status"), "resolved");
    assert.equal(copied.searchParams.get("site"), site);
    await capture("findings-quick-view", width);
    await activate(".workspace-record-link");
    await waitFor(() => evaluate('Boolean(document.querySelector("dialog.drawer[open]"))'), "protected record drawer");
    await evaluate(`history.pushState(null, "", ${JSON.stringify(`/workspaces/findings?${new URLSearchParams({ site, status: "active" })}`)})`);
    await hasRecord("Browser fixture active 0");
    assert.equal(await evaluate('Boolean(document.querySelector("dialog.drawer[open]"))'), false);
    await activate(".workspace-controls button:last-child");
    await waitFor(() => fixtureQueries.at(-1)?.status === undefined && fixtureQueries.at(-1)?.offset === "0", "unfiltered reset request");
    await hasRecord("Browser fixture active 0");
    assert.deepEqual(fixtureQueries.at(-1), { site, offset: "0" });
    if (useFixtures) {
      // Typed filter value completion: counts come from the values bridge, and a selection becomes canonical filter state.
      valueRequests.length = 0;
      const completion = ".workspace-controls .workspace-filter-completion";
      const options = index => `document.querySelectorAll(${JSON.stringify(completion)})[${index}].querySelectorAll("[role=option]")`;
      const openCompletion = index => evaluate(`document.querySelectorAll(${JSON.stringify(`${completion} input`)})[${index}].focus()`);
      await waitFor(() => evaluate(`document.querySelectorAll(${JSON.stringify(completion)}).length === 2`), "value completion");
      assert.deepEqual(await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${completion} label`)})].map(label => label.textContent)`),
        ["Find severity", "Find status"]);
      assert.equal(await evaluate(`document.querySelectorAll(${JSON.stringify(`${completion} [role=option]`)}).length`), 0);
      assert.deepEqual(valueRequests, [], "Completion asks only when opened.");
      await openCompletion(0);
      await waitFor(() => evaluate(`${options(0)}.length === 2`), "severity values");
      assert.deepEqual(await evaluate(`[...${options(0)}].map(option => option.getAttribute("aria-label"))`), ["high (7)", "low (2)"]);
      assert.deepEqual(valueRequests, [{ params: { entity: "findings", field: "severity", limit: "10", site_id: site },
        cookieNames: ["__Host-oaw_session"], extraHeaders: [] }], "The values bridge presents exactly the session cookie and the list's site.");
      await key("ArrowDown", 40);
      await key("Enter", 13);
      await waitFor(() => fixtureQueries.at(-1)?.severity === "high", "severity selection request");
      assert.deepEqual(fixtureQueries.at(-1), { site, offset: "0", severity: "high" });
      assert.equal(new URL(await evaluate("location.href")).searchParams.get("severity"), "high");
      assert.equal(await evaluate(`document.querySelector('.workspace-controls select[name="severity"]').value`), "high");
      // The status completion counts inside the selected severity.
      await openCompletion(1);
      await waitFor(() => evaluate(`${options(1)}.length === 2`), "status values");
      assert.deepEqual(valueRequests.at(-1).params, { entity: "findings", field: "status", limit: "10", severity: "high", site_id: site });
      assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true, "Value completion should fit its viewport.");
      await capture("findings-value-completion", width);
      // A refused value read offers nothing and says so.
      denyFixtureValues = true;
      await openCompletion(0);
      await waitFor(() => evaluate(`document.querySelectorAll(${JSON.stringify(completion)})[0].textContent.includes("You cannot see values for this filter.")`),
        "refused values");
      assert.equal(await evaluate(`${options(0)}.length`), 0);
      denyFixtureValues = false;
      await activate(".workspace-controls button:last-child");
      await waitFor(() => fixtureQueries.at(-1)?.severity === undefined && fixtureQueries.at(-1)?.offset === "0", "reset after completion");
      assert.deepEqual(fixtureQueries.at(-1), { site, offset: "0" });
      // A7b: once the session guard detects a revoked session, value completion starts no further request and paints
      // nothing. The browser's own network log orders the guard's session read against every value request.
      const seen = [];
      const watch = ({ data }) => {
        const message = JSON.parse(data);
        const url = message.method === "Network.requestWillBeSent" ? message.params.request.url
          : message.method === "Network.responseReceived" ? message.params.response.url : undefined;
        if (!url?.startsWith(origin + "/")) return;
        const { pathname } = new URL(url);
        if (pathname === "/scoped-query-values/values" && message.method === "Network.requestWillBeSent") seen.push({ kind: "values" });
        if (pathname === "/api/operator/session" && message.method === "Network.responseReceived") {
          seen.push({ kind: "session", status: message.params.response.status });
        }
      };
      ws.addEventListener("message", watch);
      try {
        await openCompletion(0);
        // The box still holds the chosen "high" as its prefix; any painted value shows completion is open and answered.
        await waitFor(() => evaluate(`${options(0)}.length > 0`), "severity values before the revocation");
        const signalled = seen.length;
        fixtureSessionRevoked = true;
        await evaluate('new BroadcastChannel("openassetwatch.operator-session").postMessage("session-changed")');
        await waitFor(() => seen.slice(signalled).some(entry => entry.kind === "session" && entry.status === 401), "the guard's session read");
        await waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent'
          + '.includes("Sign in to open the OpenAssetWatch workspace.") ?? false').catch(() => false), "revoked session entry after completion");
        await delay(1000);
        const detected = seen.findIndex((entry, index) => index >= signalled && entry.kind === "session" && entry.status === 401);
        assert.deepEqual(seen.slice(detected + 1).filter(entry => entry.kind === "values"), [],
          "No value request starts once the revocation is detected.");
        assert.equal(await evaluate('document.querySelectorAll("[role=option]").length'), 0, "No value is painted after the revocation.");
        await assertNoShell("after a revocation during value completion");
      } finally {
        ws.removeEventListener("message", watch);
      }
      await enterWorkspace("fixture-operator", fixturePassword);
    }

    await call("Page.navigate", { url: `${origin}/workspaces/work?${new URLSearchParams({ site, tab: "verification" })}` });
    await hasRecord("Verification fixture");
    await activate(".workspace-record-link");
    await activate(".workspace-review summary");
    assert.ok(await evaluate('document.querySelector(\'.workspace-review [aria-label="Recorded reasons"]\').innerText.includes("EVIDENCE_STALE")'));
    assert.ok(await evaluate('document.querySelector(\'.workspace-review [aria-label="Before the report"]\').innerText.includes("fixture:baseline")'));
    assert.ok(await evaluate('document.querySelector(\'.workspace-review [aria-label="After the report"]\').innerText.includes("stale")'));
    await evaluate('document.querySelector(".workspace-review").scrollIntoView({ block: "start" })');
    await capture("verification-evidence", width);

    await call("Page.navigate", { url: `${origin}/workspaces/insights?${scope}` });
    await hasRecord("Browser metric fixture");
    await activate(".workspace-record-link");
    await waitFor(() => evaluate('document.querySelector(".workspace-reading")?.textContent.includes("0 findings")'), "measured zero in metric drawer");
    assert.deepEqual(await evaluate('[...document.querySelectorAll(".workspace-reading time")].map(time => time.dateTime)'),
      [new Date(Date.parse(asOf) - 7 * 24 * 60 * 60 * 1000).toISOString(), asOf, asOf]);
    await capture("metric-details", width);

    await call("Page.navigate", { url: `${origin}/?${scope}` });
    await activate(".account-control");
    await activate('#header-account a[href*="tab=account"]');
    await waitFor(() => evaluate('document.querySelector(".operator-settings h2")?.textContent === "Operator account"'), "operator account settings");
    await waitFor(() => evaluate('Boolean(document.querySelector(".operator-settings dl"))'), "signed-in operator identity");
    assert.equal(await evaluate('Boolean(document.querySelector(".operator-settings input, main.operator-entry"))'), false,
      "Settings holds no second sign-in form.");
    assert.equal(new URL(await evaluate("location.href")).searchParams.get("site"), site);
    await activate('.operator-settings a[href*="tab=access"]');
    await waitFor(() => evaluate('document.querySelector(".operator-settings h2")?.textContent === "Site access"'), "site access settings");
    assert.equal(await evaluate('document.querySelector(".operator-settings button").disabled'), true);
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);

    if (useFixtures) {
      // Protected reads stay authorized by the backend: a refused read inside the workspace still explains itself.
      await call("Page.navigate", { url: `${origin}/workspaces/findings?${new URLSearchParams({ site, tab: "vulnerabilities" })}` });
      await waitFor(() => evaluate('document.querySelector(".workspace-access-message")?.textContent.includes("An operator session is required.")'), "401 sign-in guidance");
      assert.ok(await evaluate('document.querySelector(".workspace-access-message a").href.includes("tab=account")'));
      await call("Page.navigate", { url: `${origin}/workspaces/work?${new URLSearchParams({ site, tab: "work-items" })}` });
      await waitFor(() => evaluate('document.querySelector(".workspace-access-message")?.textContent.includes("Access denied for this operation.")'), "403 permission guidance");
      assert.ok(await evaluate('document.querySelector(".workspace-access-message a").href.includes("tab=access")'));

      const browserRoute = () => evaluate("location.pathname + location.search + location.hash");
      const fill = async (name, value) => {
        const selector = `.operator-settings input[name="${name}"]`;
        await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)}))`), `${name} field`);
        await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
        await call("Input.insertText", { text: value });
      };
      const submitCredentials = () => activate('.operator-settings form button[type="submit"]');
      const savePassword = async (currentPassword, newPassword) => {
        await fill("current_password", currentPassword);
        await fill("new_password", newPassword);
        await submitCredentials();
      };
      const passwordChanged = label => waitFor(() => evaluate('document.querySelector(".operator-notice")?.textContent === "Password changed."'), label);
      const scopedRoute = `/workspaces/findings?${new URLSearchParams({ site, tab: "vulnerabilities",
        status: "affected", range: "7d", asOf })}#scope`;

      // Sign-out leaves for the standalone entry; a direct deep link then shows the entry in place.
      await call("Page.navigate", { url: `${origin}/workspaces/settings?${new URLSearchParams({ site, tab: "account" })}` });
      await waitFor(() => evaluate('document.querySelector(".operator-settings")?.textContent.includes("Fixture operator")'), "active fixture session");
      await activate('.operator-settings .workspace-controls button:last-of-type:not(:disabled)');
      await activate('dialog .workspace-controls button:first-child');
      await waitFor(async () => await evaluate("location.pathname") === "/" && await atEntry(), "standalone entry after sign-out");
      await assertNoShell("after sign-out");
      await call("Page.navigate", { url: origin + scopedRoute });
      await waitFor(atEntry, "standalone entry at a direct Findings link");
      await assertNoShell("at a direct Findings link");
      assert.equal(await browserRoute(), scopedRoute, "The entry renders at the requested route.");
      assert.equal(await evaluate('new URL(location.href).searchParams.has("returnTo")'), false);
      await enterWorkspace("fixture-operator", fixturePassword);
      await waitFor(async () => await browserRoute() === scopedRoute, "exact scoped path, query and fragment after sign-in");
      assert.equal(await evaluate('document.cookie.includes("__Host-oaw_session")'), false, "Session cookie remains HttpOnly.");

      const accountWithReturn = `/workspaces/settings?${new URLSearchParams({ site, tab: "account", returnTo: scopedRoute })}`;
      await call("Page.navigate", { url: origin + accountWithReturn });
      const voluntaryButton = '.operator-settings .workspace-controls button:first-of-type:not(:last-of-type):not(:disabled)';
      await waitFor(() => evaluate(`document.querySelector(${JSON.stringify(voluntaryButton)})?.textContent === "Change password"`), "voluntary password control");
      await activate(voluntaryButton);
      await savePassword(changedFixturePassword, initialFixturePassword);
      await passwordChanged("voluntary password change on Account");
      assert.equal(await browserRoute(), accountWithReturn);
      await activate('.operator-settings a[href*="tab=access"]');
      await waitFor(() => evaluate('document.querySelector(".operator-grants")?.textContent.includes("inventory.read")'), "authorized site grants");
      assert.equal(await evaluate('document.querySelector(".operator-grants").textContent.includes("Other fixture site")'), false);

      // Expiry returns the requested route to the entry; a temporary password is changed there before entering.
      operatorFixtureExpired = true;
      temporaryPassword = true;
      await call("Page.navigate", { url: origin + scopedRoute });
      await waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent.includes("Your operator session expired.")'), "expired-session entry");
      await assertNoShell("after expiry");
      assert.equal(await browserRoute(), scopedRoute);
      await entryFill("username", "fixture-operator");
      await entryFill("password", "incorrect-password");
      await activate(entrySubmit);
      await waitFor(() => evaluate('document.querySelector("main.operator-entry .operator-notice")?.textContent.includes("The username or password was incorrect.")'), "invalid credentials");
      rejectNextFixtureLogin = true;
      await entryFill("password", initialFixturePassword);
      await activate(entrySubmit);
      await waitFor(() => evaluate('document.querySelector("main.operator-entry .operator-notice")?.textContent.includes("The authorization request could not be verified.")'), "CSRF rejection");
      assert.equal(await browserRoute(), scopedRoute);
      await entryFill("password", initialFixturePassword);
      await activate(entrySubmit);
      await waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent.includes("You must change your temporary password before using protected features.")'), "required password form after expired-session sign-in");
      assert.equal(await browserRoute(), scopedRoute);
      assert.equal(await evaluate('Boolean(document.querySelector("main.operator-entry input[name=username]"))'), false);
      await assertNoShell("during the required password change");
      await waitFor(() => evaluate(`!document.querySelector(${JSON.stringify(entrySubmit)}).disabled`), "password form ready");
      await entryFill("current_password", initialFixturePassword);
      await entryFill("new_password", changedFixturePassword);
      await activate(entrySubmit);
      await waitFor(async () => await browserRoute() === scopedRoute && !await atEntry(), "exact scoped path, query and fragment after required password change");
      assert.equal(await evaluate('document.cookie.includes("__Host-oaw_session")'), false);

      bridgeCatalogActive = true;
      try {
        const insights = target => `${origin}/workspaces/insights?${new URLSearchParams({ ...(target ? { site: target } : {}), range: "7d", asOf })}`;
        const catalogShown = () => evaluate('[...document.querySelectorAll(".workspace-record-link")].some(link => link.textContent === "Bridge catalog fixture")');
        const chooseSite = target => evaluate(`(() => {
          const select = document.querySelector(".workspace-site select");
          Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, ${JSON.stringify(target)});
          select.dispatchEvent(new Event("change", { bubbles: true }));
        })()`);
        bridgeCatalogRequests.length = 0;
        await call("Page.navigate", { url: insights(site) });
        await waitFor(catalogShown, "signed-in metric catalog through the dashboard bridge");
        assert.deepEqual(bridgeCatalogRequests.at(-1), { sites: [site], cookieNames: ["__Host-oaw_session"], extraHeaders: [] },
          "The bridge presents exactly the session cookie and the one selected site.");
        await activate(".workspace-record-link");
        await waitFor(() => evaluate('document.querySelector(".workspace-reading")?.textContent.includes("0 findings")'), "bridge catalog drilldown");
        const drilled = new URL(await evaluate("location.href")).searchParams;
        assert.deepEqual([drilled.get("site"), drilled.get("range"), drilled.get("asOf")], [site, "7d", asOf]);

        // An explicit site without a grant never reaches the workspace: the entry falls back to the authorized Overview.
        await call("Page.navigate", { url: insights(site) });
        await waitFor(catalogShown, "granted site before choosing a foreign site");
        const before = bridgeCatalogRequests.length;
        await chooseSite("another-fixture-site");
        await waitFor(async () => await evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), "Overview fallback for an ungranted site");
        assert.equal(await catalogShown(), false, "A preceding success leaves no rows for a denied site.");
        assert.equal(bridgeCatalogRequests.slice(before).some(request => request.sites.includes("another-fixture-site")), false,
          "No protected read starts for an ungranted site.");
        await call("Page.navigate", { url: insights("another-fixture-site") });
        await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), "direct ungranted site falls back");
        assert.equal(bridgeCatalogRequests.slice(before).some(request => request.sites.includes("another-fixture-site")), false);

        await call("Page.navigate", { url: insights("") });
        await waitFor(async () => bridgeCatalogRequests.at(-1)?.sites.length === 0
          && await evaluate('Boolean(document.querySelector(".workspace-access-message"))'), "missing site refusal");
        assert.equal(await catalogShown(), false, "No site is chosen silently.");

        for (const [label, revoke, status] of [
          ["revoked", () => { fixtureSessionRevoked = true; }, "Sign in to open the OpenAssetWatch workspace."],
          ["expired", () => { operatorFixtureExpired = true; }, "Your operator session expired."],
        ]) {
          revoke();
          const count = bridgeCatalogRequests.length;
          await call("Page.navigate", { url: insights(site) });
          await waitFor(() => evaluate(`document.querySelector("main.operator-entry [role=status]")?.textContent.includes(${JSON.stringify(status)}) ?? false`), `${label} session entry`);
          await assertNoShell(`for a ${label} session`);
          assert.equal(await catalogShown(), false);
          assert.equal(bridgeCatalogRequests.length, count, `A ${label} session starts no protected read.`);
          await enterWorkspace("fixture-operator", fixturePassword);
          await waitFor(catalogShown, `catalog after signing in again (${label})`);
        }
        assert.ok(bridgeCatalogRequests.every(request => request.extraHeaders.length === 0
          && request.cookieNames.every(name => name === "__Host-oaw_session")));
      } finally {
        bridgeCatalogActive = false;
        fixtureSessionRevoked = false;
        operatorFixtureExpired = false;
      }
    }
    if (useFixtures) {
      // Asset ownership through the real page, bridge and entry gate. The backend fixture authorizes every read and
      // change; the page only explains what the session's grant allows.
      resetOwnerFixture();
      ownerBridgeBrowserRequests.length = 0;
      const owners = 'main[aria-label="Asset owners"]';
      const assetSection = `${owners} section[aria-label^="Owners of"]`;
      const addForm = `${assetSection} > form`;
      const route = () => evaluate("location.pathname + location.search");
      const ownersRoute = (siteId, asset) => `/asset-owners?${new URLSearchParams(asset ? { site: siteId, asset_id: asset } : { site: siteId })}`;
      const element = selector => `document.querySelector(${JSON.stringify(selector)})`;
      const rowOf = owner => `[...document.querySelectorAll(${JSON.stringify(`${assetSection} tbody tr`)})].find(row => row.cells[0].textContent === ${JSON.stringify(owner)})`;
      const ownersText = () => evaluate(`${element(owners)}?.textContent ?? ""`);
      const ownersStatus = text => waitFor(() => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${owners} [role=status]`)})]
        .some(node => node.textContent === ${JSON.stringify(text)})`), text);
      const ownerRows = () => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${assetSection} tbody tr`)})]
        .map(row => [row.cells[0].textContent, row.cells[1].textContent])`);
      const rowsShown = (expected, label) => waitFor(async () => JSON.stringify(await ownerRows()) === JSON.stringify(expected), label);
      const buttonTexts = () => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${owners} button`)})].map(button => button.textContent)`);
      const setSelect = async (select, value) => {
        await waitFor(() => evaluate(`Boolean(${select})`), `${value} option`);
        await evaluate(`(() => {
          const select = ${select};
          Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, ${JSON.stringify(value)});
          select.dispatchEvent(new Event("change", { bubbles: true }));
        })()`);
      };
      const typeInto = async (input, text) => {
        await waitFor(() => evaluate(`Boolean(${input})`), "reason field");
        await evaluate(`${input}.focus()`);
        await call("Input.insertText", { text });
      };
      // Activates, by keyboard, the enabled button with exactly this text inside the given element.
      const press = async (root, text) => {
        const button = `[...((${root})?.querySelectorAll("button") ?? [])].find(button => button.textContent === ${JSON.stringify(text)} && !button.disabled)`;
        await waitFor(() => evaluate(`Boolean(${button})`), `${text} button`);
        await evaluate(`${button}.focus()`);
        await key("Enter", 13);
      };
      let forgedCount = 0;
      const bridgeCall = async (method, target, payload) => (await call("Runtime.evaluate", { expression: `fetch(${JSON.stringify(target)}, ${method === "GET"
        ? "{ cache: \"no-store\" }"
        : `{ method: "POST", headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": "session-csrf-fixture",
          "Idempotency-Key": "aok-browser-forged-${++forgedCount}-0000" }, body: ${JSON.stringify(JSON.stringify(payload))} }`})
        .then(async reply => [reply.status, (await reply.json()).code ?? null])`, awaitPromise: true, returnByValue: true })).result.value;
      const writes = () => ownerRequests.filter(entry => entry.method === "POST");
      const revisionOf = (siteId, asset) => ownerRecords.get(ownerKey(siteId, asset)).revision;
      const signInAt = async (target, label) => {
        await waitFor(atEntry, `standalone entry ${label}`);
        await assertNoShell(label);
        assert.equal(await evaluate(`Boolean(${element(owners)})`), false, `No ownership markup renders ${label}.`);
        assert.equal(await route(), target, `The entry keeps the requested ownership route ${label}.`);
        await entryFill("username", "fixture-operator");
        await entryFill("password", fixturePassword);
        await activate(entrySubmit);
        await waitFor(async () => !await atEntry() && await route() === target && await evaluate(`Boolean(${element(owners)})`), `ownership route after sign-in ${label}`);
      };
      try {
        // Navigation: Inventory lists Asset owners, keeping only the selected site.
        await call("Page.navigate", { url: `${origin}/?${scope}` });
        const ownerSections = width === 390 ? ".workspace-navigation-drawer" : ".workspace-navigation-desktop";
        if (width === 390) await activate('button[aria-label="Open navigation"]');
        await activate(`${ownerSections} button[title="Inventory"]`);
        const ownersLink = `${ownerSections} a[title="Asset owners"]`;
        await waitFor(() => evaluate(`Boolean(${element(ownersLink)}?.getClientRects().length)`), "Asset owners navigation link");
        assert.equal(await evaluate(`${element(ownersLink)}.getAttribute("href")`), ownersRoute(site), "The ownership link keeps only the selected site.");
        await activate(ownersLink);
        await waitFor(async () => await route() === ownersRoute(site) && await evaluate(`${element(`${owners} h2`)}?.textContent === "Asset owners"`),
          "Asset owners page from navigation");

        // Viewer: the site's owner links only, read-only, with no candidate list requested.
        await waitFor(() => evaluate(`Boolean(${element(`${owners} table a`)})`), "site owner links");
        assert.deepEqual(await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${owners} tbody tr`)})].map(row => [...row.cells].map(cell => cell.textContent))`),
          [[ownedAsset, "Fixture responder", "responsible", "Has site access"]]);
        assert.equal((await ownersText()).includes(secondSiteAsset), false, "Another site's owner links never appear.");
        const listed = ownerRequests.at(-1);
        assert.deepEqual([listed.method, listed.site, listed.operation, listed.query], ["GET", site, "", { limit: "100" }]);
        await activate(`${owners} table a[href=${JSON.stringify(ownersRoute(site, ownedAsset))}]`);
        await rowsShown([["Fixture responder", "responsible"]], "viewer asset owners");
        assert.equal(await route(), ownersRoute(site, ownedAsset));
        assert.ok((await ownersText()).includes("Owners are assigned, but no one is accountable."));
        assert.ok((await ownersText()).includes("Your access is read-only for ownership on this site."));
        assert.ok((await ownersText()).includes("Fixture responder as responsible by Fixture administrator (administrator)"), "History names the recorded actor.");
        assert.deepEqual(await buttonTexts(), [], "A viewer sees no ownership controls.");
        assert.equal(await evaluate(`Boolean(${element(addForm)})`), false);
        assert.equal(ownerRequests.some(entry => entry.operation === "candidates"), false, "A viewer never requests the candidate list.");
        // The backend refuses a viewer's change even when the page is bypassed; a body naming an actor never leaves the bridge.
        const assign = { action: "assign", site_id: site, asset_id: ownedAsset, owner_id: fixtureOperators.peer.operator_id, role: "informed",
          reason: "Synthetic forged change", expected_revision: revisionOf(site, ownedAsset) };
        assert.deepEqual(await bridgeCall("POST", "/asset-owners/bridge", assign), [403, "permission_denied"]);
        const beforeActor = ownerRequests.length;
        assert.deepEqual(await bridgeCall("POST", "/asset-owners/bridge", { ...assign, actor: fixtureOperators.admin.operator_id }), [400, null]);
        assert.equal(ownerRequests.length, beforeActor, "A request carrying an actor is refused before the backend.");
        assert.deepEqual(await bridgeCall("GET", `/asset-owners/bridge?${new URLSearchParams({ view: "list", site_id: foreignSite })}`), [404, null]);
        assert.equal(revisionOf(site, ownedAsset), 1, "No refused request changed the owners.");

        // List filters are enforced on the rows returned, not only on the request: a same-site answer carrying a link
        // outside the requested owner, asset or role, or a removed link when only active links were asked for, is never
        // shown, and the rows shown for the previous filter are withdrawn.
        const listTable = `${owners} section[aria-label="Owner links on this site"] table`;
        const listRows = () => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${listTable} tbody tr`)})].map(row => [...row.cells].map(cell => cell.textContent))`);
        const listRowsShown = (expected, label) => waitFor(async () => JSON.stringify(await listRows()) === JSON.stringify(expected), label);
        const listSelect = element(`${owners} section[aria-label="Owner links on this site"] select`);
        const listCheckbox = element(`${owners} section[aria-label="Owner links on this site"] input[type=checkbox]`);
        const bridgeList = async params => (await call("Runtime.evaluate", { expression: `fetch(${JSON.stringify(`/asset-owners/bridge?${new URLSearchParams({ view: "list", site_id: site, ...params })}`)}, { cache: "no-store" })
          .then(async reply => [reply.status, reply.headers.get("cache-control"), await reply.json()])`, awaitPromise: true, returnByValue: true })).result.value;
        const unavailableShown = async label => {
          await ownersStatus("Asset ownership is unavailable. Try again.");
          assert.equal(await evaluate(`Boolean(${element(listTable)})`), false, `No owner links remain shown ${label}.`);
        };
        const viewerWrites = writes().length;
        await call("Page.navigate", { url: origin + ownersRoute(site) });
        await listRowsShown([[ownedAsset, "Fixture responder", "responsible", "Has site access"]], "unfiltered list before stray answers");
        // Role filter: the matching answer is shown, then an answer with another role is refused and the rows withdrawn.
        await setSelect(listSelect, "responsible");
        await listRowsShown([[ownedAsset, "Fixture responder", "responsible", "Has site access"]], "role-filtered list");
        assert.deepEqual(ownerRequests.at(-1).query, { role: "responsible", limit: "100" }, "The role filter reaches the backend; removed links are not asked for.");
        ownerListStray = "role";
        await setSelect(listSelect, "accountable");
        await unavailableShown("after a stray role");
        assert.deepEqual(ownerRequests.at(-1).query, { role: "accountable", limit: "100" });
        // Owner filter: an answer naming another owner is refused.
        ownerListStray = null;
        await setSelect(listSelect, "");
        await listRowsShown([[ownedAsset, "Fixture responder", "responsible", "Has site access"]], "list with any role again");
        ownerListStray = "owner";
        await evaluate(`${listCheckbox}.click()`);
        await waitFor(async () => JSON.stringify(ownerRequests.at(-1).query) === JSON.stringify({ owner_id: fixtureOperators.me.operator_id, limit: "100" }), "owner-filtered read");
        await unavailableShown("after a stray owner");
        // Default active-only: a removed link in the answer is refused by the page.
        ownerListStray = "removed";
        await call("Page.navigate", { url: origin + ownersRoute(site) });
        await unavailableShown("after a removed link without include_removed");
        assert.deepEqual(ownerRequests.at(-1).query, { limit: "100" });
        // The bridge enforces the same filters itself, answering 502 without the stray rows, and never caches.
        for (const [stray, params] of [["role", { role: "accountable" }], ["owner", { owner_id: fixtureOperators.me.operator_id }],
          ["asset", { asset_id: ownedAsset }], ["removed", {}], ["removed", { include_removed: "false" }]]) {
          ownerListStray = stray;
          const [status, cache, body] = await bridgeList(params);
          assert.deepEqual([status, cache, body], [502, "no-store", { detail: "Asset ownership is unavailable", code: "ownership_unavailable" }], `Bridge refuses a stray ${stray} link.`);
        }
        // Removed links are accepted only when explicitly asked for, and the request says so upstream.
        ownerListStray = "removed";
        const [removedStatus, removedCache, removedBody] = await bridgeList({ include_removed: "true" });
        assert.deepEqual([removedStatus, removedCache], [200, "no-store"]);
        assert.deepEqual(ownerRequests.at(-1).query, { include_removed: "true", limit: "100" });
        assert.deepEqual(removedBody.items.map(link => [link.asset_id, link.state]), [[ownedAsset, "active"], [ownedAsset, "removed"]]);
        // The normal answer for each filter is shown again, through the bridge and the page.
        ownerListStray = null;
        for (const params of [{ role: "responsible" }, { owner_id: fixtureOperators.responder.operator_id }, { asset_id: ownedAsset }, {}]) {
          const [status, cache, body] = await bridgeList(params);
          assert.deepEqual([status, cache, body.items.map(link => [link.asset_id, link.owner.operator_id, link.role, link.state])],
            [200, "no-store", [[ownedAsset, fixtureOperators.responder.operator_id, "responsible", "active"]]], `Normal list for ${JSON.stringify(params)}.`);
        }
        await call("Page.navigate", { url: origin + ownersRoute(site) });
        await listRowsShown([[ownedAsset, "Fixture responder", "responsible", "Has site access"]], "unfiltered list after stray answers");
        await setSelect(listSelect, "accountable");
        await waitFor(() => evaluate(`${element(`${owners} section[aria-label="Owner links on this site"] p.muted`)}?.textContent === "No matching owner links on this site."`), "empty accountable list");
        assert.equal(writes().length, viewerWrites, "Filtering the list as a viewer sends no ownership change.");

        // Expiry while the page is open: the next read explains it, and the entry returns to the exact route.
        await call("Page.navigate", { url: origin + ownersRoute(site) });
        await waitFor(() => evaluate(`Boolean(${element(`${owners} table a`)})`), "site owner links before expiry");
        operatorFixtureExpired = true;
        await evaluate(`${element(`${owners} input[type=checkbox]`)}.click()`);
        await ownersStatus("Your operator session expired. Sign in again.");
        assert.equal(await evaluate(`Boolean(${element(`${owners} table`)})`), false, "An expired read shows no owner links.");
        assert.deepEqual(ownerRequests.at(-1).query, { owner_id: fixtureOperators.me.operator_id, limit: "100" });
        let count = ownerRequests.length;
        await call("Page.navigate", { url: origin + ownersRoute(site, ownedAsset) });
        await waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent.includes("Your operator session expired.") ?? false'),
          "expired session at an ownership link");
        assert.equal(ownerRequests.length, count, "An expired session starts no ownership read.");
        await signInAt(ownersRoute(site, ownedAsset), "after ownership expiry");
        await rowsShown([["Fixture responder", "responsible"]], "owners after signing in again");

        // Reviewer on the site: assign, a stale revision, a changed role and a safely retried removal.
        ownerFixtureGrants = "reviewer";
        // A reviewer filtering the site list reads only; a stray answer is refused the same way and nothing is cached.
        const reviewerWrites = writes().length;
        await call("Page.navigate", { url: origin + ownersRoute(site) });
        await listRowsShown([[ownedAsset, "Fixture responder", "responsible", "Has site access"]], "reviewer site list");
        ownerListStray = "role";
        await setSelect(listSelect, "responsible");
        await unavailableShown("for a reviewer after a stray role");
        ownerListStray = null;
        await setSelect(listSelect, "");
        await listRowsShown([[ownedAsset, "Fixture responder", "responsible", "Has site access"]], "reviewer site list after a stray role");
        assert.deepEqual((await bridgeList({ role: "responsible" })).slice(0, 2), [200, "no-store"]);
        assert.equal(writes().length, reviewerWrites, "Filtering the list as a reviewer sends no ownership change.");
        await call("Page.navigate", { url: origin + ownersRoute(site, ownedAsset) });
        await rowsShown([["Fixture responder", "responsible"]], "reviewer asset owners");
        await waitFor(() => evaluate(`${element(`${addForm} select`)}?.options.length === 2`), "eligible candidates");
        assert.deepEqual(await evaluate(`[...${element(`${addForm} select`)}.options].map(option => option.textContent)`),
          ["Choose an operator with access to this site", "Fixture peer (viewer)"], "An existing owner is not offered again.");
        assert.ok(ownerRequests.some(entry => entry.operation === "candidates" && entry.site === site));
        await setSelect(element(`${addForm} label:nth-of-type(1) select`), fixtureOperators.peer.operator_id);
        await setSelect(element(`${addForm} label:nth-of-type(2) select`), "accountable");
        await typeInto(element(`${addForm} input`), "Synthetic accountable owner");
        await press(element(addForm), "Add owner");
        await ownersStatus("Owners saved.");
        await rowsShown([["Fixture responder", "responsible"], ["Fixture peer", "accountable"]], "assigned accountable owner");
        assert.ok((await ownersText()).includes("An accountable owner is assigned."));
        assert.ok((await ownersText()).includes("Fixture peer as accountable by Fixture operator (reviewer)"), "The actor is the signed-in reviewer.");
        assert.ok((await ownersText()).includes("Every operator with access to this site already owns this asset."));
        const assigned = writes().at(-1);
        assert.deepEqual({ ...assigned, idempotencyKey: undefined }, { method: "POST", site, operation: "assign", query: {},
          cookieNames: ["__Host-oaw_session"], extraHeaders: [], csrf: true, origin: true, idempotencyKey: undefined,
          bodyKeys: ["asset_id", "expected_revision", "owner_id", "reason", "role"] });
        assert.match(assigned.idempotencyKey, /^aok-[0-9a-f-]{36}$/);
        await capture("asset-owners", width);

        ownerExternalRoleChange();
        await press(rowOf("Fixture peer"), "Change role");
        await setSelect(`${rowOf("Fixture peer")}?.querySelector("select")`, "responsible");
        await typeInto(`${rowOf("Fixture peer")}?.querySelector("input")`, "Synthetic role change");
        await press(rowOf("Fixture peer"), "Confirm role change");
        await ownersStatus("The owners changed since you loaded them. The current owners are shown; review them and try again.");
        await rowsShown([["Fixture responder", "stakeholder"], ["Fixture peer", "accountable"]], "current owners after a stale revision");
        const stale = writes().at(-1);
        await press(rowOf("Fixture peer"), "Confirm role change");
        await ownersStatus("Owners saved.");
        await rowsShown([["Fixture responder", "stakeholder"], ["Fixture peer", "responsible"]], "changed role");
        assert.notEqual(writes().at(-1).idempotencyKey, stale.idempotencyKey, "A change against a new revision is a new intent.");
        assert.match(writes().at(-1).operation, /^aol_[0-9]{32}\/role$/);

        // A lost answer: the change was applied, and pressing the same button again replays its receipt.
        ownerFailNextWrite = true;
        await press(rowOf("Fixture peer"), "Remove");
        await typeInto(`${rowOf("Fixture peer")}?.querySelector("input")`, "Synthetic removal");
        await press(rowOf("Fixture peer"), "Confirm removal");
        await ownersStatus("Asset ownership is unavailable. Try again.");
        const lost = writes().at(-1);
        await press(rowOf("Fixture peer"), "Confirm removal");
        await ownersStatus("Owners saved.");
        await rowsShown([["Fixture responder", "stakeholder"]], "removed owner");
        assert.equal(writes().at(-1).idempotencyKey, lost.idempotencyKey, "Retrying an unknown outcome reuses its key.");
        assert.equal(ownerRecords.get(ownerKey(site, ownedAsset)).events.filter(event => event.action === "removed").length, 1,
          "The retried removal was applied once.");

        // Reviewer on a site granted only as viewer: read-only, and the backend refuses a bypassing change.
        await call("Page.navigate", { url: origin + ownersRoute(secondSite, secondSiteAsset) });
        await rowsShown([["Fixture peer", "accountable"]], "second-site owners");
        assert.ok((await ownersText()).includes("Your access is read-only for ownership on this site."));
        assert.deepEqual(await buttonTexts(), []);
        assert.equal(ownerRequests.some(entry => entry.operation === "candidates" && entry.site === secondSite), false);
        assert.deepEqual(await bridgeCall("POST", "/asset-owners/bridge", { action: "assign", site_id: secondSite, asset_id: secondSiteAsset,
          owner_id: fixtureOperators.peer.operator_id, role: "informed", reason: "Synthetic cross-grant change", expected_revision: 1 }), [403, "permission_denied"]);
        assert.equal(revisionOf(secondSite, secondSiteAsset), 1);

        // An ungranted site or a non-canonical link never renders: the gate falls back to Overview without a read.
        count = ownerRequests.length;
        for (const target of [ownersRoute(foreignSite, foreignAsset), `/asset-owners?${new URLSearchParams({ asset_id: ownedAsset, site })}`]) {
          await call("Page.navigate", { url: origin + target });
          await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), `Overview fallback for ${target}`);
          assert.equal(await evaluate(`Boolean(${element(owners)})`), false);
        }
        assert.equal(ownerRequests.length, count, "No ownership read starts for an ungranted site or non-canonical link.");
        assert.deepEqual(await bridgeCall("GET", `/asset-owners/bridge?${new URLSearchParams({ view: "asset", site_id: foreignSite, asset_id: foreignAsset })}`), [404, null]);

        // An answer for another site is never shown.
        ownerForeignAnswer = true;
        await call("Page.navigate", { url: origin + ownersRoute(site) });
        await ownersStatus("Asset ownership is unavailable. Try again.");
        assert.equal(await evaluate(`Boolean(${element(`${owners} table`)})`), false);
        ownerForeignAnswer = false;

        // A reviewer's session expiring before a change: no change is sent and the owners are withdrawn.
        await call("Page.navigate", { url: origin + ownersRoute(site, ownedAsset) });
        await rowsShown([["Fixture responder", "stakeholder"]], "owners before a change after expiry");
        await setSelect(element(`${addForm} label:nth-of-type(1) select`), fixtureOperators.peer.operator_id);
        await typeInto(element(`${addForm} input`), "Synthetic change after expiry");
        const writesBefore = writes().length;
        operatorFixtureExpired = true;
        await press(element(addForm), "Add owner");
        await ownersStatus("Your session changed. Reload to check access before changing owners.");
        assert.deepEqual(await ownerRows(), [], "Owners are withdrawn once the session changed.");
        assert.equal(writes().length, writesBefore, "An expired session sends no ownership change.");
        await call("Page.reload");
        await signInAt(ownersRoute(site, ownedAsset), "after expiry before a change");
        await rowsShown([["Fixture responder", "stakeholder"]], "reviewer owners after signing in again");
        assert.equal(writes().length, writesBefore);

        // Administrator: any known site, with changes recorded under the administrator's own role.
        ownerFixtureGrants = "administrator";
        await call("Page.navigate", { url: origin + ownersRoute(foreignSite, foreignAsset) });
        await waitFor(async () => (await ownersText()).includes("No owners are assigned.") && await evaluate(`${element(`${addForm} select`)}?.options.length === 2`),
          "administrator owners on another site");
        await setSelect(element(`${addForm} label:nth-of-type(1) select`), fixtureOperators.responder.operator_id);
        await setSelect(element(`${addForm} label:nth-of-type(2) select`), "accountable");
        await typeInto(element(`${addForm} input`), "Synthetic administrator assignment");
        await press(element(addForm), "Add owner");
        await ownersStatus("Owners saved.");
        await rowsShown([["Fixture responder", "accountable"]], "administrator assignment");
        assert.ok((await ownersText()).includes("Fixture responder as accountable by Fixture operator (administrator)"));
        assert.equal(writes().at(-1).site, foreignSite);

        // Every ownership call carried only the session cookie; the browser sent CSRF and a key only with changes.
        assert.ok(ownerRequests.every(entry => entry.extraHeaders.length === 0 && JSON.stringify(entry.cookieNames) === '["__Host-oaw_session"]'));
        assert.ok(ownerRequests.every(entry => entry.method === "POST" ? entry.csrf && entry.origin : !entry.csrf));
        assert.ok(ownerBridgeBrowserRequests.length > 0);
        for (const request of ownerBridgeBrowserRequests) {
          assert.equal(request.headers.some(name => name === "authorization" || /^x-openassetwatch-.*token$/.test(name)), false);
          if (request.method === "POST") assert.ok(["content-type", "idempotency-key", "x-openassetwatch-csrf"].every(name => request.headers.includes(name)));
          else assert.equal(request.headers.some(name => name === "idempotency-key" || name === "x-openassetwatch-csrf"), false);
        }
      } finally {
        ownerFixtureGrants = "viewer";
        operatorFixtureExpired = false;
        ownerFailNextWrite = false;
        ownerForeignAnswer = false;
        ownerListStray = null;
      }
    }
    if (useFixtures) {
      const views = ".workspace-saved-views";
      savedViewFixtureActive = true;
      const scopedInventory = `/workspaces/inventory?${new URLSearchParams({ site, range: "7d", asOf, tab: "software" })}`;
      const inventoryUrl = suffix => `${origin}${scopedInventory}${suffix}`;
      const notices = message => waitFor(() => evaluate(
        `document.querySelector("${views} [role=status]")?.textContent === ${JSON.stringify(message)}`), message);
      const editName = async name => {
        await evaluate(`document.querySelector("${views} input").select()`);
        await call("Input.insertText", { text: name });
      };
      await call("Page.navigate", { url: inventoryUrl("&component_type=application") });
      await hasRecord("Fixture application software");
      await activate(`${views} summary`);
      await editName("Applications");
      await activate(`${views} button[type=submit]`);
      await notices("View saved.");
      await activate(`${views} button[type=submit]`);
      await notices("A view with that name already exists.");
      const storageKey = `openassetwatch:inventory-views:v1:${JSON.stringify([site, "software"])}`;
      assert.deepEqual(await evaluate(`JSON.parse(localStorage.getItem(${JSON.stringify(storageKey)}))`),
        [{ name: "Applications", filters: "component_type=application" }]);
      await editName("Installed applications");
      await activate(`${views} form button[type=button]`);
      await notices("View renamed.");
      await call("Page.navigate", { url: inventoryUrl("") });
      await hasRecord("Fixture unfiltered software");
      await activate(`${views} summary`);
      await waitFor(() => evaluate(`document.querySelector("${views} select").options.length === 2`), "saved view after navigation");
      await evaluate(`(() => {
        const select = document.querySelector("${views} select");
        select.value = "Installed applications";
        select.dispatchEvent(new Event("change", { bubbles: true }));
      })()`);
      await activate(`${views} .workspace-controls > button:first-of-type`);
      await hasRecord("Fixture application software");
      assert.equal(await evaluate("location.pathname + location.search"), `${scopedInventory}&component_type=application`);
      await capture("inventory-saved-views", width);
      const otherSite = new URL(inventoryUrl(""));
      otherSite.searchParams.set("site", secondSite);
      await call("Page.navigate", { url: otherSite.href });
      await hasRecord("Fixture unfiltered software");
      await activate(`${views} summary`);
      await waitFor(() => evaluate(`document.querySelector("${views}").textContent.includes("No saved views for this site scope.")`),
        "other site has no saved views");
      await call("Page.navigate", { url: inventoryUrl("") });
      await hasRecord("Fixture unfiltered software");
      await activate(`${views} summary`);
      await waitFor(() => evaluate(`document.querySelector("${views} select").options.length === 2`), "original site's view survives");
      await evaluate(`(() => {
        const select = document.querySelector("${views} select");
        select.value = "Installed applications";
        select.dispatchEvent(new Event("change", { bubbles: true }));
      })()`);
      await activate(`${views} .workspace-controls > button:nth-of-type(2)`);
      await notices("View removed.");
      await evaluate(`localStorage.setItem(${JSON.stringify(storageKey)}, "{")`);
      await call("Page.reload");
      await hasRecord("Fixture unfiltered software");
      await activate(`${views} summary`);
      await waitFor(() => evaluate(`document.querySelector("${views}").textContent.includes("No saved views for this site scope.")`),
        "invalid storage shows an empty list");
      for (const [tab, filter, filtered, unfiltered] of [
        ["findings", "status=resolved", "Browser fixture resolved 0", "Browser fixture active 0"],
        ["vulnerabilities", "match_status=affected", "Fixture affected matches", "Fixture all matches"],
      ]) {
        const url = `${origin}/workspaces/findings?${new URLSearchParams({ site, range: "7d", asOf, tab })}`;
        await call("Page.navigate", { url: `${url}&${filter}` });
        await hasRecord(filtered);
        await activate(`${views} summary`);
        await waitFor(() => evaluate(`document.querySelector("${views}").textContent.includes("No saved views for this site scope.")`),
          "saved views are isolated by source");
        await editName("Review");
        await activate(`${views} button[type=submit]`);
        await notices("View saved.");
        await editName("Priority review");
        await activate(`${views} form button[type=button]`);
        await notices("View renamed.");
        await call("Page.navigate", { url });
        await hasRecord(unfiltered);
        await activate(`${views} summary`);
        await waitFor(() => evaluate(`document.querySelector("${views} select").options.length === 2`), "view available after navigation");
        await evaluate(`(() => {
          const select = document.querySelector("${views} select");
          select.value = "Priority review";
          select.dispatchEvent(new Event("change", { bubbles: true }));
        })()`);
        await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").click()');
        await waitFor(() => evaluate('document.querySelector(".workspace-actions").textContent.includes("Export selection")'),
          "selected overlapping row before saved view restore");
        await activate(`${views} .workspace-controls > button:first-of-type`);
        await hasRecord(filtered);
        assert.equal(await evaluate("location.href"), `${url}&${filter}`);
        assert.equal(await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").checked'), false);
        await activate(`${views} .workspace-controls > button:nth-of-type(2)`);
        await notices("View removed.");
      }
      savedViewFixtureActive = false;
    }
    if (useFixtures) {
      // Web page monitoring (EXPERIMENTAL) through the mounted page and its same-origin bridge, against the synthetic
      // backend above. Captures are imported metadata recorded API-side; nothing here fetches a watched URL.
      resetMonitoringFixture();
      const watched = monitoredWatch(1);
      const watchedUrl = "https://www.example.com/login";
      const otherSiteUrl = "https://status.example.org/health";
      const at = hours => new Date(Date.now() - hours * 3600_000).toISOString();
      const baseline = { source_record_id: "fixture-rec-1", captured_at: at(3), body: "a", scripts: ["https://www.example.com/app.js"] };
      const changed = { source_record_id: "fixture-rec-2", captured_at: at(2), body: "b",
        scripts: ["https://www.example.com/app.js", "https://cdn.vendor.example/x.js"] };
      assert.deepEqual(ingestMonitoringCapture(watched, baseline), { status: 201, replayed: false });
      assert.deepEqual(ingestMonitoringCapture(watched, changed), { status: 201, replayed: false });
      monitoringGrants[site] = "reviewer";
      assert.equal(monitoringSiteGrant(site, "Fixture site").role, "reviewer");
      assert.ok(monitoringSiteGrant(site, "Fixture site").permissions.includes("exposure.manage"));
      monitoringGrants[secondSite] = "viewer";
      assert.equal(monitoringSiteGrant(secondSite, "Second fixture site").role, "viewer");
      assert.ok(!monitoringSiteGrant(secondSite, "Second fixture site").permissions.includes("exposure.manage"));
      monitoringBrowserActive = true;
      const panel = '[aria-label="Web monitoring"]';
      const detail = '[aria-label="Watch detail"]';
      const evaluateAsync = async expression => {
        const result = await call("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
        assert.ok(!result.exceptionDetails, "Browser expression failed.");
        return result.result.value;
      };
      const shown = (selector, text) => waitFor(() => evaluate(
        `document.querySelector(${JSON.stringify(selector)})?.textContent.includes(${JSON.stringify(text)}) ?? false`), text);
      const status = text => shown("main.shell-main section [role=status]", text);
      const listed = () => evaluate(`[...document.querySelectorAll('[aria-label="Watched pages"] button')].map(button => button.textContent)`);
      const fact = term => evaluate(`[...document.querySelectorAll('${detail} .workspace-detail')]
        .find(row => row.querySelector("dt")?.textContent === ${JSON.stringify(term)})?.querySelector("dd").textContent ?? null`);
      const captureTimes = () => evaluate(`[...document.querySelectorAll('${detail} tbody time')].map(time => time.dateTime)`);
      const hasForm = () => evaluate(`Boolean(document.querySelector('${detail} form'))`);
      const detailReads = () => monitoringRequests.filter(entry => entry.method === "GET" && entry.watch !== null).length;
      const posts = () => monitoringRequests.filter(entry => entry.method === "POST");
      const clickWatch = url => evaluate(`[...document.querySelectorAll('[aria-label="Watched pages"] button')]
        .find(button => button.textContent === ${JSON.stringify(url)}).click()`);
      // Each open is a fresh detail read: the shown history is the backend's current answer, not a cached one.
      const openWatch = async url => {
        await waitFor(async () => (await listed()).includes(url), `listed ${url}`);
        const reads = detailReads();
        await clickWatch(url);
        await waitFor(async () => detailReads() > reads
          && await evaluate(`document.querySelector('${detail} h3')?.textContent === ${JSON.stringify(url)}`), `detail of ${url}`);
      };
      const toggleWatch = async (reason, label) => {
        await waitFor(() => evaluate(`Boolean(document.querySelector('${detail} form input:not(:disabled)'))`), "reason field");
        await evaluate(`document.querySelector('${detail} form input').select()`);
        await call("Input.insertText", { text: reason });
        await waitFor(() => evaluate(`document.querySelector('${detail} form button')?.textContent === ${JSON.stringify(label)}
          && !document.querySelector('${detail} form button').disabled`), `${label} ready`);
        await activate(`${detail} form button`);
      };
      const chooseMonitoringSite = target => evaluate(`(() => {
        const select = document.querySelector('${panel} select');
        Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, ${JSON.stringify(target)});
        select.dispatchEvent(new Event("change", { bubbles: true }));
      })()`);
      // Same-origin bridge probes from the page: status, cache policy and the refusal code only.
      const bridge = (query = "", init = {}) => evaluateAsync(`fetch("/web-monitoring/bridge${query}", ${JSON.stringify({ cache: "no-store", ...init })})
        .then(async response => [response.status, response.headers.get("cache-control"), (await response.json()).code ?? null])`);
      const bridgeWrite = payload => bridge("", { method: "POST",
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": "session-csrf-fixture" }, body: JSON.stringify(payload) });
      try {
        // The Exposure navigation section opens the page for the selected site.
        await call("Page.navigate", { url: `${origin}/?${new URLSearchParams({ site })}` });
        await waitFor(() => evaluate('Boolean(document.querySelector(".account-control"))'), "Overview before web monitoring");
        // The sidebar settles after hydration: choose its form only once the same visible control is seen twice.
        const visibleNavigation = () => evaluate(`document.querySelector(".workspace-navigation-desktop")?.getClientRects().length ? ".workspace-navigation-desktop"
          : document.querySelector('button[aria-label="Open navigation"]')?.getClientRects().length ? ".workspace-navigation-drawer" : ""`);
        const navigation = await waitFor(async () => {
          const first = await visibleNavigation();
          await delay(150);
          return first && first === await visibleNavigation() ? first : false;
        }, "settled workspace navigation");
        if (navigation === ".workspace-navigation-drawer") await activate('button[aria-label="Open navigation"]');
        const exposureToggle = `${navigation} button[title="Scoping & prioritization"]`;
        await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(exposureToggle)})?.getClientRects().length)`), "Exposure section");
        if (await evaluate(`document.querySelector(${JSON.stringify(exposureToggle)}).getAttribute("aria-expanded")`) !== "true") await activate(exposureToggle);
        const monitoringLink = `${navigation} a[title="Web monitoring (experimental)"]`;
        assert.equal(await evaluate(`document.querySelector(${JSON.stringify(monitoringLink)}).getAttribute("href")`), `/web-monitoring?site=${site}`);
        await activate(monitoringLink);
        await waitFor(async () => await evaluate("location.pathname + location.search") === `/web-monitoring?site=${site}`, "web monitoring page");

        // Authenticated, site-scoped listing through the bridge with the session cookie only.
        await waitFor(async () => (await listed()).length === 2, "selected site's watches");
        assert.deepEqual(await listed(), [watchedUrl, "https://portal.example.com/"]);
        assert.deepEqual(await evaluate(`[...document.querySelectorAll('${panel} select option')].map(option => option.value)`), [site, secondSite]);
        assert.ok(monitoringRequests.length && monitoringRequests.every(entry => entry.method === "GET" && entry.site === site
          && entry.query === "limit=200" && entry.extraHeaders.length === 0 && !entry.csrf
          && JSON.stringify(entry.cookieNames) === '["__Host-oaw_session"]'), "The list read carries exactly the session cookie for the selected site.");
        await capture("web-monitoring-list", width);

        // Capture history: a baseline, then a change that added an unattributed script host. Untrusted URLs stay text.
        await openWatch(watchedUrl);
        assert.equal(await fact("State"), "Changed since the previous capture");
        assert.equal(await fact("Unattributed script hosts"), "cdn.vendor.example");
        assert.equal(await fact("Watch"), "Active · revision 3");
        assert.deepEqual(await captureTimes(), [changed.captured_at, baseline.captured_at]);
        await shown(`${detail} ul`, "high: new unattributed script host: cdn.vendor.example; 1 script(s) added; body digest changed");
        assert.equal(await evaluate(`document.querySelectorAll('${panel} a').length`), 1, "Only Back to Overview is a link; no captured URL is.");

        // A duplicate import of the same source record returns the original, so the reread history is unchanged; the
        // same record with different content is refused.
        assert.deepEqual(ingestMonitoringCapture(watched, { ...changed }), { status: 200, replayed: true });
        assert.deepEqual(ingestMonitoringCapture(watched, { ...changed, body: "c" }), { status: 409, code: "replay_mismatch" });
        await openWatch(watchedUrl);
        assert.deepEqual(await captureTimes(), [changed.captured_at, baseline.captured_at]);
        // A new capture extends the history and keeps every earlier capture and change as evidence.
        const repeat = { source_record_id: "fixture-rec-3", captured_at: at(1), body: "b", scripts: changed.scripts };
        assert.deepEqual(ingestMonitoringCapture(watched, repeat), { status: 201, replayed: false });
        await openWatch(watchedUrl);
        assert.equal(await fact("State"), "Unchanged since the previous capture");
        assert.deepEqual(await captureTimes(), [repeat.captured_at, changed.captured_at, baseline.captured_at]);
        await shown(`${detail} ul`, "high: new unattributed script host: cdn.vendor.example");
        assert.equal(await evaluate(`document.querySelectorAll('${detail} ul li').length`), 1);
        await capture("web-monitoring-history", width);

        // An authorized write: the bridge sends the session cookie, CSRF token and origin, and a body without an actor.
        const writes = posts().length;
        await toggleWatch("Synthetic maintenance window", "Pause watch");
        await status("Watch paused.");
        assert.equal(await fact("Watch"), "Paused · revision 4");
        assert.deepEqual(posts().slice(writes).map(entry => ({ site: entry.site, watch: entry.watch, action: entry.action, cookieNames: entry.cookieNames,
          extraHeaders: entry.extraHeaders, csrf: entry.csrf, origin: entry.origin, bodyKeys: entry.bodyKeys, body: entry.body })),
        [{ site, watch: watched, action: "pause", cookieNames: ["__Host-oaw_session"], extraHeaders: [], csrf: true, origin: true,
          bodyKeys: ["expected_revision", "reason"], body: { expected_revision: 3, reason: "Synthetic maintenance window" } }]);
        // Another session changed the watch: the stale revision is refused and the latest state is shown.
        monitoringWatches.find(item => item.watch_id === watched).revision += 1;
        await toggleWatch("Synthetic resume", "Resume watch");
        await status("This watch changed in another session.");
        assert.equal(await fact("Watch"), "Paused · revision 5");
        await toggleWatch("Synthetic resume", "Resume watch");
        await status("Watch resumed.");
        assert.equal(await fact("Watch"), "Active · revision 6");
        assert.deepEqual(posts().slice(writes).map(entry => [entry.action, entry.body.expected_revision]), [["pause", 3], ["resume", 4], ["resume", 5]]);
        // The bridge rebuilds writes from an allowlist: no capture recording and no caller-chosen actor reach the backend.
        const allowed = posts().length;
        assert.deepEqual(await bridgeWrite({ action: "capture", site_id: site, watch_id: watched, expected_revision: 6, reason: "Synthetic" }), [400, "no-store", null]);
        assert.deepEqual(await bridgeWrite({ action: "pause", site_id: site, watch_id: watched, expected_revision: 6, reason: "Synthetic",
          actor_id: monitoringOperator }), [400, "no-store", null]);
        assert.equal(posts().length, allowed, "Refused bridge writes never reach the backend.");

        // Another granted site lists only its own watches; read-only access there shows no change form.
        await chooseMonitoringSite(secondSite);
        await waitFor(async () => JSON.stringify(await listed()) === JSON.stringify([otherSiteUrl]), "second site's watches only");
        await openWatch(otherSiteUrl);
        assert.equal(await fact("State"), "No captures yet");
        assert.equal(await hasForm(), false, "Read-only access shows no change form.");
        // The backend stays the authority: a viewer write, a watch of another site and an ungranted site are refused.
        assert.deepEqual(await bridgeWrite({ action: "pause", site_id: secondSite, watch_id: monitoredWatch(3), expected_revision: 3,
          reason: "Synthetic" }), [403, "no-store", "permission_denied"]);
        assert.deepEqual(await bridge(`?${new URLSearchParams({ site_id: secondSite, watch_id: watched })}`), [404, "no-store", null]);
        assert.deepEqual(await bridge(`?${new URLSearchParams({ site_id: "another-fixture-site" })}`), [404, "no-store", null]);
        assert.deepEqual(await bridge(`?${new URLSearchParams({ site_id: secondSite })}`), [200, "no-store", null]);
        assert.equal(monitoringWatches.find(item => item.watch_id === monitoredWatch(3)).revision, 3, "The refused viewer write changed nothing.");
        // An ungranted site in the link never reaches the page: the entry falls back to the authorized Overview.
        const foreign = monitoringRequests.length;
        await call("Page.navigate", { url: `${origin}/web-monitoring?site=another-fixture-site` });
        await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), "Overview fallback for an ungranted monitoring site");
        assert.equal(monitoringRequests.length, foreign, "No monitoring read starts for an ungranted site.");
        // A granted site in the link is preselected.
        await call("Page.navigate", { url: `${origin}/web-monitoring?site=${secondSite}` });
        await waitFor(async () => JSON.stringify(await listed()) === JSON.stringify([otherSiteUrl]), "linked second site preselected");
        assert.equal(await evaluate(`document.querySelector('${panel} select').value`), secondSite);

        // A grant withdrawn after the view loaded: the change re-reads the session and sends nothing.
        await call("Page.navigate", { url: `${origin}/web-monitoring?site=${site}` });
        await openWatch(watchedUrl);
        await waitFor(hasForm, "change form for a manager");
        monitoringGrants[site] = "viewer";
        assert.equal(monitoringSiteGrant(site, "Fixture site").role, "viewer");
        assert.ok(!monitoringSiteGrant(site, "Fixture site").permissions.includes("exposure.manage"));
        const guarded = posts().length;
        await toggleWatch("Synthetic stale grant", "Pause watch");
        await status("Your session changed. Reload to check access before changing a watch.");
        assert.equal(posts().length, guarded, "A changed grant sends no write.");
        assert.equal(await evaluate(`Boolean(document.querySelector('${detail}'))`), false, "No evidence stays shown under the old grant.");
        // Reloaded as a viewer: the history is readable and no change form is offered.
        await call("Page.navigate", { url: `${origin}/web-monitoring?site=${site}` });
        await openWatch(watchedUrl);
        assert.deepEqual(await captureTimes(), [repeat.captured_at, changed.captured_at, baseline.captured_at]);
        assert.equal(await hasForm(), false);

        // An expired scope approval withholds every capture and change.
        monitoringScopeExpired = true;
        await openWatch(watchedUrl);
        assert.equal(await fact("Scope"), "Not current (SCOPE_EXPIRED)");
        assert.equal(await fact("Withheld"), "3 capture(s) recorded outside the current scope approval are not shown.");
        assert.deepEqual(await captureTimes(), []);
        await shown(detail, "No captures are shown.");
        await shown(detail, "No changes.");
        monitoringScopeExpired = false;

        // An expired session: the next read is refused and nothing stays shown; the entry then returns to this page.
        operatorFixtureExpired = true;
        await clickWatch(watchedUrl);
        await status("Your operator session expired. Sign in again to view web monitoring.");
        assert.equal(await evaluate(`Boolean(document.querySelector('${detail}'))`), false);
        assert.deepEqual(await bridge(`?${new URLSearchParams({ site_id: site })}`), [401, "no-store", "session_expired"]);
        await call("Page.navigate", { url: `${origin}/web-monitoring?site=${site}` });
        await waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent.includes("Your operator session expired.") ?? false'), "expired monitoring entry");
        await assertNoShell("for an expired monitoring session");
        assert.equal(await evaluate(`Boolean(document.querySelector('${panel}'))`), false);
        await entryFill("username", "fixture-operator");
        await entryFill("password", fixturePassword);
        await activate(entrySubmit);
        await waitFor(async () => !await atEntry() && await evaluate("location.pathname + location.search") === `/web-monitoring?site=${site}`
          && (await listed()).length === 2, "web monitoring after signing in again");

        // Without a session, and from another site, the bridge refuses before any backend call, without caching.
        const reached = monitoringRequests.length;
        const anonymous = await fetch(`${origin}/web-monitoring/bridge?${new URLSearchParams({ site_id: site })}`);
        assert.deepEqual([anonymous.status, anonymous.headers.get("cache-control"), (await anonymous.json()).code], [401, "no-store", "authentication_required"]);
        const forged = await fetch(`${origin}/web-monitoring/bridge`, { method: "POST", body: JSON.stringify({ action: "pause", site_id: site,
          watch_id: watched, expected_revision: 6, reason: "Synthetic" }), headers: { Cookie: "__Host-oaw_session=operator-fixture",
          "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": "session-csrf-fixture", Origin: "https://foreign.invalid", "Sec-Fetch-Site": "cross-site" } });
        assert.deepEqual([forged.status, forged.headers.get("cache-control"), (await forged.json()).code], [403, "no-store", "csrf_failed"]);
        assert.equal(monitoringRequests.length, reached);

        assert.deepEqual(externalMonitoringRequests, [], "The monitoring page contacts only the frontend origin.");
        assert.ok(monitoringRequests.every(entry => entry.extraHeaders.length === 0 && entry.action !== "captures"
          && entry.cookieNames.every(name => name === "__Host-oaw_session")));
        assert.equal(monitoringRequests.filter(entry => entry.site === "another-fixture-site").length, 1,
          "Only the explicit bridge probe reached an ungranted site, and it was refused.");
      } finally {
        monitoringBrowserActive = false;
        operatorFixtureExpired = false;
        resetMonitoringFixture();
      }
    }
    if (useFixtures) {
      // EXPERIMENTAL source retirement, entered from Operations for the selected site, against the synthetic API.
      const panel = 'section[aria-label="Sources you stopped using"]';
      const lookup = `${panel} > form:nth-of-type(1)`;
      const confirmForm = `${panel} form[aria-label="What happens"]`;
      const confirmButton = `${confirmForm} > button`;
      const retirementPage = target => `${origin}/source-retirement?${new URLSearchParams({ site: target })}`;
      const pageTitle = target => waitFor(() => evaluate(`document.querySelector("main h1")?.textContent === ${JSON.stringify(`Source retirement in ${target}`)}`),
        `source retirement page for ${target}`);
      const statusText = () => evaluate(`[...document.querySelectorAll('${panel} [role=status]')].map(node => node.textContent).join(" | ")`);
      const statusShows = (text, label) => waitFor(async () => (await statusText()).includes(text), label);
      const detail = label => evaluate(`[...document.querySelectorAll('${confirmForm} .workspace-detail')]
        .find(row => row.querySelector("dt").textContent === ${JSON.stringify(label)})?.querySelector("dd").textContent ?? null`);
      const detailIs = (label, value) => waitFor(async () => await detail(label) === value, `${label} ${value}`);
      const history = () => evaluate(`[...document.querySelectorAll('${confirmForm} ol li')].map(item => item.textContent)`);
      const fillText = async (selector, value) => {
        await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)}))`), selector);
        await evaluate(`(() => { const field = document.querySelector(${JSON.stringify(selector)}); field.focus(); field.select(); })()`);
        await call("Input.insertText", { text: value });
      };
      const chooseOption = (index, value) => evaluate(`(() => {
        const select = document.querySelectorAll('${lookup} select')[${index}];
        Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, ${JSON.stringify(value)});
        select.dispatchEvent(new Event("change", { bubbles: true }));
      })()`);
      const previewShown = key => waitFor(() => evaluate(`document.querySelector('${confirmForm} h4')?.textContent === ${JSON.stringify(key)}`), `preview of ${key}`);
      const openListed = async listed => {
        await waitFor(() => evaluate(`[...document.querySelectorAll('${panel} ul button')].some(button => button.textContent === ${JSON.stringify(listed)})`), `listed ${listed}`);
        await evaluate(`[...document.querySelectorAll('${panel} ul button')].find(button => button.textContent === ${JSON.stringify(listed)}).focus()`);
        await key("Enter", 13);
      };
      const confirmChange = async reason => {
        await fillText(`${confirmForm} textarea`, reason);
        await waitFor(() => evaluate(`!document.querySelector(${JSON.stringify(confirmButton)}).disabled`), "confirm enabled");
        await activate(confirmButton);
      };
      const shape = request => ({ method: request.method, operation: request.operation, site: request.site, cookieNames: request.cookieNames,
        extraHeaders: request.extraHeaders, bodyKeys: request.bodyKeys });
      const forwarded = (method, operation, target, bodyKeys) => ({ method, operation, site: target, cookieNames: ["__Host-oaw_session"], extraHeaders: [], bodyKeys });
      const connectorKey = "connector:fixture-scanner:zap";

      // The entry sits under Operations and carries exactly the selected site.
      await call("Page.navigate", { url: `${origin}/?${scope}` });
      if (width === 390) await activate('button[aria-label="Open navigation"]');
      await activate(`${sections} button[title="Operations"]`);
      const retirementLink = `${sections} a[title="Source retirement"]`;
      await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(retirementLink)})?.getClientRects().length)`), "source retirement navigation entry");
      assert.equal(await evaluate(`document.querySelector(${JSON.stringify(retirementLink)}).getAttribute("href")`), `/source-retirement?${new URLSearchParams({ site })}`);
      const beforeViewer = retirementRequests.length;
      await activate(retirementLink);
      await pageTitle(site);
      // A viewer is refused on the page itself and starts no source retirement read or write.
      await statusShows("Only an administrator can stop using a source.", "viewer refused");
      assert.equal(await evaluate(`Boolean(document.querySelector('${panel} form'))`), false);
      assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true, "Source retirement should fit its viewport.");
      assert.equal(retirementRequests.length, beforeViewer, "A viewer starts no source retirement request.");
      await capture("source-retirement-viewer", width);

      if (width === 1280) {
        try {
          fixtureRole = "reviewer";
          await call("Page.reload");
          await pageTitle(site);
          await statusShows("Only an administrator can stop using a source.", "reviewer refused");
          assert.equal(await evaluate(`Boolean(document.querySelector('${panel} form'))`), false);
          // An ungranted site never renders: the entry gate falls back to the Overview.
          await call("Page.navigate", { url: retirementPage("another-fixture-site") });
          await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), "ungranted retirement site falls back");
          assert.equal(retirementRequests.length, beforeViewer, "A reviewer starts no source retirement request.");

          fixtureRole = "administrator";
          fixtureAuthenticatedAt = new Date().toISOString();
          await call("Page.navigate", { url: retirementPage(site) });
          await pageTitle(site);
          await waitFor(() => evaluate(`document.querySelector('${panel}')?.textContent.includes("None in this site.")`), "empty retirement list");
          assert.deepEqual(shape(retirementRequests.at(-1)), forwarded("GET", "list", site, []));

          // Preview first: the decision shows what is kept and that the connector's admission is enforced.
          await fillText(`${lookup} input`, "fixture-scanner");
          await chooseOption(1, "zap");
          await activate(`${lookup} button`);
          await previewShown(connectorKey);
          assert.deepEqual(shape(retirementRequests.at(-1)), forwarded("POST", "preview", site, ["source"]));
          assert.equal(await detail("State"), "In use (revision 0)");
          assert.equal(await detail("Recorded connector evidence kept"), "3");
          assert.equal(await detail("Refused submissions"), "0");
          assert.equal(await evaluate(`Boolean(document.querySelector('${confirmForm} [role=note]'))`), false);
          assert.ok(await evaluate(`document.querySelector('${confirmForm} ul').textContent.includes("New data from this source will be refused, and each refusal recorded.")`));
          assert.equal(await evaluate(`document.querySelector(${JSON.stringify(confirmButton)}).disabled`), true, "No change without a reason.");
          await capture("source-retirement-preview", width);

          // The reply to a recorded change is lost; confirming again replays the same request instead of acting twice.
          retirementState.failNextChangeAfterCommit = true;
          await confirmChange("Scanner replaced by the new fixture deployment.");
          await statusShows("Source retirement is unavailable. Try again shortly.", "lost change reply");
          await waitFor(() => evaluate(`!document.querySelector(${JSON.stringify(confirmButton)}).disabled`), "confirm ready after a lost reply");
          await activate(confirmButton);
          await statusShows("This change was already recorded.", "replayed change");
          const firstChanges = retirementRequests.filter(request => request.operation === "change");
          assert.equal(firstChanges.length, 2);
          assert.deepEqual(firstChanges.map(shape), [1, 2].map(() => forwarded("POST", "change", site, ["action", "expected_revision", "reason", "request_id", "source"])));
          assert.equal(firstChanges[0].requestId, firstChanges[1].requestId, "A retried change keeps its request identifier.");
          assert.deepEqual(firstChanges.map(request => request.expectedRevision), [0, 0]);
          assert.equal(retirementEvents(`${site}|${connectorKey}`).length, 1, "The replay recorded nothing new.");
          await detailIs("State", "Stopped (revision 1)");
          assert.equal(await detail("Recorded connector evidence kept"), "3");
          assert.deepEqual((await history()).map(entry => entry.startsWith(`Stopped by ${fixtureOperatorId}`)), [true]);
          await waitFor(() => evaluate(`document.querySelector('${panel} > ul')?.textContent.includes("Stopped, 0 refused")`), "retired source listed");

          // A refusal journaled by an authenticated admission is shown; the evidence count is unchanged.
          recordRetirementRefusal(site, connectorKey);
          await openListed(connectorKey);
          await detailIs("Refused submissions", "1");
          assert.equal(await detail("Recorded connector evidence kept"), "3");

          // Re-enable from the shown revision; history and the refusal journal are kept.
          assert.equal(await evaluate(`document.querySelector(${JSON.stringify(confirmButton)}).textContent`), "Use this source again");
          await confirmChange("Scanner returned to service after the fixture review.");
          await statusShows("This source is marked as in use again.", "re-enabled");
          await detailIs("State", "In use (revision 2)");
          assert.equal(await detail("Recorded connector evidence kept"), "3");
          assert.equal(await detail("Refused submissions"), "1");
          assert.deepEqual((await history()).map(entry => entry.split(" by ")[0]), ["Stopped", "Used again"]);

          // Another administrator changed the source: the stale revision is refused and the latest state shown.
          recordRetirementEvent(site, connectorKey, "retired", "fixture-other-admin-0001");
          await confirmChange("Scanner retired again after the fixture audit.");
          await statusShows("This source changed in another session.", "revision conflict");
          await detailIs("State", "Stopped (revision 3)");
          assert.equal(retirementRequests.filter(request => request.operation === "change").at(-1).expectedRevision, 2);
          assert.equal(retirementEvents(`${site}|${connectorKey}`).length, 3, "The conflicting change recorded nothing.");
          assert.deepEqual((await history()).map(entry => entry.split(" by ")[0]), ["Stopped", "Used again", "Stopped"]);

          // A bound-credential source is enforced; a legacy source's claimed identity is not, and the page says so.
          await chooseOption(0, "ingestion");
          await fillText(`${lookup} input`, enforcedIngestion);
          await activate(`${lookup} button`);
          await previewShown(`ingestion:${enforcedIngestion}`);
          assert.equal(await detail("Recorded collections kept"), "4");
          assert.equal(await evaluate(`Boolean(document.querySelector('${confirmForm} [role=note]'))`), false);
          await fillText(`${lookup} input`, legacyIngestion);
          await activate(`${lookup} button`);
          await previewShown(`ingestion:${legacyIngestion}`);
          await waitFor(() => evaluate(`document.querySelector('${confirmForm} [role=note]')?.textContent.includes("Admission enforcement is not active yet.")`), "not-wired notice");
          assert.ok(await evaluate(`document.querySelector('${confirmForm} ul').textContent.includes("Where enforcement is enabled, new data from this source will be refused")`));
          await capture("source-retirement-not-wired", width);
          await confirmChange("Legacy collector decommissioned in the fixture lab.");
          await statusShows("The decision is recorded. Admission enforcement is not active yet, so new data is not refused.", "not-wired retirement");
          await detailIs("State", "Stopped (revision 1)");
          assert.equal(await detail("Recorded collections kept"), "2");

          // Another site has its own sources and list: the first site's connector is not found there.
          await call("Page.navigate", { url: retirementPage(secondSite) });
          await pageTitle(secondSite);
          await waitFor(() => evaluate(`document.querySelector('${panel}')?.textContent.includes("None in this site.")`), "second site list");
          await fillText(`${lookup} input`, "fixture-scanner");
          await chooseOption(1, "zap");
          await activate(`${lookup} button`);
          await statusShows("This source is not recorded in the selected site.", "connector absent from the second site");
          assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(confirmForm)}))`), false);
          assert.deepEqual(shape(retirementRequests.at(-1)), forwarded("POST", "preview", secondSite, ["source"]));

          // A change needs a recent sign-in: an older one is refused and nothing is recorded.
          fixtureAuthenticatedAt = new Date(Date.now() - 10 * 60_000).toISOString();
          await call("Page.navigate", { url: retirementPage(site) });
          await pageTitle(site);
          await openListed(`ingestion:${legacyIngestion}`);
          await detailIs("State", "Stopped (revision 1)");
          await confirmChange("Legacy collector needed again for the fixture lab.");
          await statusShows("Confirm your password, then try again.", "step-up required");
          assert.equal(retirementEvents(`${site}|ingestion:${legacyIngestion}`).length, 1);
          fixtureAuthenticatedAt = new Date().toISOString();

          // An expired session shows the sign-in entry in place and starts no request; signing in returns here.
          const beforeExpiry = retirementRequests.length;
          operatorFixtureExpired = true;
          await call("Page.navigate", { url: retirementPage(site) });
          await waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent.includes("Your operator session expired.") ?? false'), "expired retirement entry");
          await assertNoShell("for an expired session at source retirement");
          assert.equal(await evaluate(`Boolean(document.querySelector('${panel}'))`), false);
          assert.equal(retirementRequests.length, beforeExpiry, "An expired session starts no source retirement request.");
          await entryFill("username", "fixture-operator");
          await entryFill("password", fixturePassword);
          await activate(entrySubmit);
          await pageTitle(site);
          await waitFor(() => evaluate(`document.querySelector('${panel} > ul')?.textContent.includes(${JSON.stringify(connectorKey)}) ?? false`), "list after signing in again");

          // The bridge refuses before any upstream call: no session, cross-site, unknown fields, missing origin.
          const bridge = `${origin}/source-retirement/bridge`;
          const sessionCookie = "__Host-oaw_session=operator-fixture";
          const preview = JSON.stringify({ operation: "preview", site_id: site, source: { kind: "connector", connector_id: "fixture-scanner", tool: "zap" } });
          const writeHeaders = { Cookie: sessionCookie, "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": "session-csrf-fixture" };
          const beforeProbes = retirementRequests.length;
          for (const [label, query, init, status] of [
            ["no session", `?site_id=${site}`, {}, 401],
            ["cross-site read", `?site_id=${site}`, { headers: { Cookie: sessionCookie, "Sec-Fetch-Site": "cross-site" } }, 403],
            ["extra read parameter", `?site_id=${site}&actor_id=${fixtureOperatorId}`, { headers: { Cookie: sessionCookie } }, 400],
            ["dot-only site", "?site_id=..", { headers: { Cookie: sessionCookie } }, 400],
            ["write without origin", "", { method: "POST", headers: writeHeaders, body: preview }, 403],
            ["cross-site write", "", { method: "POST", headers: { ...writeHeaders, Origin: origin, "Sec-Fetch-Site": "cross-site" }, body: preview }, 403],
            ["claimed actor", "", { method: "POST", headers: { ...writeHeaders, Origin: origin },
              body: JSON.stringify({ ...JSON.parse(preview), actor_id: fixtureOperatorId }) }, 400],
          ]) {
            const response = await fetch(bridge + query, { ...init, redirect: "manual" });
            assert.equal(response.status, status, `bridge ${label}`);
            assert.equal(response.headers.get("cache-control"), "no-store", `bridge ${label} is not cached`);
            await response.body?.cancel();
          }
          assert.equal(retirementRequests.length, beforeProbes, "Refused bridge requests reach no upstream route.");
          const page = await fetch(retirementPage(site), { headers: { Cookie: sessionCookie }, redirect: "manual" });
          assert.equal(page.status, 200);
          assert.match(page.headers.get("cache-control") ?? "", /no-store/, "The signed-in page is not cached.");
          await page.body?.cancel();

          assert.ok(retirementBridgeResponses.length >= 15, "The browser exercised the bridge.");
          assert.deepEqual(retirementBridgeResponses.filter(response => response.cacheControl !== "no-store"), [],
            "Every bridge answer the browser saw is no-store.");
          assert.ok(retirementRequests.every(request => request.cookieNames.join() === "__Host-oaw_session" && request.extraHeaders.length === 0),
            "Upstream retirement requests carry only the session cookie.");
        } finally {
          fixtureRole = "viewer";
          operatorFixtureExpired = false;
          retirementState.failNextChangeAfterCommit = false;
          fixtureAuthenticatedAt = new Date().toISOString();
        }
      }
    }
    completed.push(width);
  }
  let fReceipt;
  if (fSeed) {
    // Real-API asset ownership acceptance: the seeded synthetic backend, a real session per role, and the real page,
    // bridge and backend answers. Nothing is intercepted or fulfilled synthetically.
    const { manifest, credentials } = fSeed;
    const primary = manifest.sites.primary;
    const foreign = manifest.sites.foreign;
    const unknownSite = "f-browser-unknown";
    const assetId = name => manifest.assets[name].asset_id;
    const operatorId = role => manifest.operators[role].operator_id;
    const nameOf = role => manifest.operators[role].display_name;
    const foreignLink = manifest.links.at(-1).link_id;
    const ownersRoute = (siteId, asset) => `/asset-owners?${new URLSearchParams(asset ? { site: siteId, asset_id: asset } : { site: siteId })}`;
    const owners = 'main[aria-label="Asset owners"]';
    const listSection = `${owners} section[aria-label="Owner links on this site"]`;
    const assetSection = `${owners} section[aria-label^="Owners of"]`;
    const addForm = `${assetSection} > form`;
    const element = selector => `document.querySelector(${JSON.stringify(selector)})`;
    const route = () => evaluate("location.pathname + location.search");
    const sorted = rows => [...rows].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
    const navigateFresh = async url => {
      await evaluate("window.__oawPreviousDocument = true");
      await call("Page.navigate", { url });
      await waitFor(() => evaluate("!window.__oawPreviousDocument && document.readyState !== 'loading'").catch(() => false), `fresh document for ${url}`);
    };
    const inPage = async expression => {
      const result = await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression });
      assert.ok(!result.exceptionDetails, "Browser request failed.");
      return result.result.value;
    };
    // The page's own same-origin bridge, called as the page calls it: reads carry only the session cookie; writes add the
    // session's CSRF token and an Idempotency-Key, and never an actor.
    const bridgeRead = params => inPage(`fetch(${JSON.stringify(`/asset-owners/bridge?${new URLSearchParams(params)}`)}, { cache: "no-store", redirect: "error" })
      .then(async reply => ({ status: reply.status, cache: reply.headers.get("Cache-Control") ?? "", body: await reply.json().catch(() => null) }))`);
    const bridgeWrite = (payload, key) => inPage(`(async () => {
      const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
      const reply = await fetch("/asset-owners/bridge", { method: "POST", cache: "no-store", redirect: "error", body: ${JSON.stringify(JSON.stringify(payload))},
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": session.csrf_token, "Idempotency-Key": ${JSON.stringify(key)} } });
      return { status: reply.status, cache: reply.headers.get("Cache-Control") ?? "", body: await reply.json().catch(() => null) };
    })()`);
    let refusals = 0;
    const refused = (reply, status, code, label) => {
      assert.deepEqual([reply.status, reply.body?.code ?? null], [status, code], label);
      assert.equal(reply.cache, "no-store", `${label}: the refusal is no-store`);
      refusals += 1;
    };
    // A site the operator cannot see is answered exactly like one that does not exist.
    const sameRefusal = (left, right, label) => {
      refused(left, 404, null, label);
      assert.deepEqual([left.status, left.cache, left.body], [right.status, right.cache, right.body], `${label} matches the unknown answer`);
    };
    const sessionView = () => inPage(`(async () => {
      const response = await fetch("/api/operator/session", { cache: "no-store" });
      const view = response.ok ? await response.json() : null;
      return { status: response.status, operator: view?.account.operator_id, administrator: view?.administrator,
        sites: view?.sites.map(grant => [grant.site_id, grant.role, grant.permissions?.includes("ownership.manage") ?? null]) };
    })()`);
    const signIn = async role => {
      await navigateFresh(origin + "/");
      await enterWorkspace(credentials[role].username, credentials[role].password);
      const view = await sessionView();
      assert.equal(view.status, 200);
      assert.equal(view.operator, operatorId(role), `The ${role} session belongs to the seeded account.`);
      assert.equal(await evaluate('document.cookie.includes("__Host-oaw_session")'), false, "The session cookie remains HttpOnly.");
      return view;
    };
    const signOut = async () => {
      const status = await inPage(`(async () => {
        const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
        return (await fetch("/api/operator/logout", { method: "POST", cache: "no-store", redirect: "error",
          headers: { "X-OpenAssetWatch-CSRF": session.csrf_token } })).status;
      })()`);
      assert.equal(status, 204);
      await navigateFresh(origin + "/");
      await waitFor(atEntry, "standalone entry after sign-out");
    };
    const listRows = () => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${listSection} tbody tr`)})].map(row => [...row.cells].map(cell => cell.textContent))`);
    const listShown = (expected, label) => waitFor(async () => JSON.stringify(sorted(await listRows())) === JSON.stringify(sorted(expected))
      && (expected.length > 0 || await evaluate(`${element(`${listSection} p.muted`)}?.textContent === "No matching owner links on this site."`)), label);
    const ownerRows = () => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${assetSection} tbody tr`)})].map(row => [row.cells[0].textContent, row.cells[1].textContent])`);
    const ownersText = () => evaluate(`${element(owners)}?.textContent ?? ""`);
    const ownersStatus = text => waitFor(() => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${owners} [role=status]`)})]
      .some(node => node.textContent === ${JSON.stringify(text)})`), text);
    const buttonTexts = () => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${owners} button`)})].map(button => button.textContent)`);
    const rowOf = owner => `[...document.querySelectorAll(${JSON.stringify(`${assetSection} tbody tr`)})].find(row => row.cells[0].textContent === ${JSON.stringify(owner)})`;
    const setSelect = async (select, value) => {
      await waitFor(() => evaluate(`Boolean(${select})`), `${value} option`);
      await evaluate(`(() => {
        const select = ${select};
        Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, ${JSON.stringify(value)});
        select.dispatchEvent(new Event("change", { bubbles: true }));
      })()`);
    };
    const typeInto = async (input, text) => {
      await waitFor(() => evaluate(`Boolean(${input})`), "reason field");
      await evaluate(`${input}.focus()`);
      await call("Input.insertText", { text });
    };
    const press = async (root, text) => {
      const button = `[...((${root})?.querySelectorAll("button") ?? [])].find(button => button.textContent === ${JSON.stringify(text)} && !button.disabled)`;
      await waitFor(() => evaluate(`Boolean(${button})`), `${text} button`);
      await evaluate(`${button}.focus()`);
      await key("Enter", 13);
    };
    const openList = async (target, expected) => {
      await navigateFresh(origin + ownersRoute(target));
      await listShown(expected, `owner links for ${target}`);
    };
    const openAsset = async (name, expected) => {
      await navigateFresh(origin + ownersRoute(primary, assetId(name)));
      await waitFor(() => evaluate(`Boolean(${element(`${assetSection} [role=note]`)})`), `owners of ${name}`);
      await waitFor(async () => JSON.stringify(sorted(await ownerRows())) === JSON.stringify(sorted(expected)), `owner rows of ${name}`);
    };
    const linkRow = (asset, ownerRole, role) => [assetId(asset), nameOf(ownerRole), role, "Has site access"];
    const seededRows = [linkRow("owned", "responder", "responsible"), linkRow("owned", "viewer", "informed"), linkRow("second", "viewer", "accountable")];
    const ownedRows = [[nameOf("responder"), "responsible"], [nameOf("viewer"), "informed"]];
    const listedRows = items => sorted(items.map(link => [link.asset_id, link.owner.display_name, link.role,
      link.eligibility === "eligible" ? "Has site access" : "No longer has site access"]));
    const actorText = (ownerRole, role) => `${nameOf(ownerRole)} as ${role} by ${nameOf("reviewer")} (reviewer)`;
    const assignOpen = { action: "assign", site_id: primary, asset_id: assetId("open"), owner_id: operatorId("responder"), role: "accountable",
      reason: "Synthetic refused change", expected_revision: 0 };
    // Read-only roles: the page offers no change and the real backend refuses every bypassing change.
    const readOnly = async role => {
      const mark = ownerBridgeBrowserRequests.length;
      await openAsset("owned", ownedRows);
      const text = await ownersText();
      assert.ok(text.includes("Owners are assigned, but no one is accountable."));
      assert.ok(text.includes("Your access is read-only for ownership on this site."), `${role} is told the page is read-only.`);
      assert.ok(text.includes(actorText("viewer", "informed")) && text.includes(actorText("responder", "responsible")), "History names the recorded actor.");
      assert.deepEqual(await buttonTexts(), [], `A ${role} sees no ownership controls.`);
      assert.equal(await evaluate(`Boolean(${element(addForm)})`), false);
      assert.ok(ownerBridgeBrowserRequests.slice(mark).some(entry => entry.view === "asset"), `The ${role}'s page read the asset.`);
      assert.equal(ownerBridgeBrowserRequests.slice(mark).some(entry => entry.view === "candidates"), false, `The page never asks for candidates for a ${role}.`);
      refused(await bridgeWrite(assignOpen, `f-browser-${role}-0001`), 403, "permission_denied", `${role} assignment`);
      refused(await bridgeWrite({ action: "remove", site_id: primary, link_id: manifest.links[0].link_id, reason: "Synthetic refused removal",
        expected_revision: manifest.revisions.owned }, `f-browser-${role}-0002`), 403, "permission_denied", `${role} removal`);
      refused(await bridgeWrite({ action: "role", site_id: primary, link_id: manifest.links[0].link_id, role: "stakeholder", reason: "Synthetic refused role",
        expected_revision: manifest.revisions.owned }, `f-browser-${role}-0003`), 403, "permission_denied", `${role} role change`);
      refused(await bridgeRead({ view: "candidates", site_id: primary }), 403, "permission_denied", `${role} candidates`);
    };
    // Another site: no ownership page renders and no ownership request starts; every bridge answer equals an unknown site's.
    const crossSite = async role => {
      const before = ownerBridgeBrowserRequests.length;
      for (const target of [ownersRoute(foreign), ownersRoute(foreign, assetId("foreign"))]) {
        await navigateFresh(origin + target);
        await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), `${role}: Overview fallback for ${target}`);
        assert.equal(await evaluate(`Boolean(${element(owners)})`), false);
      }
      assert.equal(ownerBridgeBrowserRequests.length, before, "No ownership request starts for an ungranted site.");
      for (const [view, extra] of [["list", {}], ["asset", { asset_id: assetId("foreign") }], ["history", { asset_id: assetId("foreign") }], ["candidates", {}]]) {
        sameRefusal(await bridgeRead({ view, site_id: foreign, ...extra }), await bridgeRead({ view, site_id: unknownSite, ...extra }), `${role} ${view} on another site`);
      }
      sameRefusal(await bridgeRead({ view: "asset", site_id: primary, asset_id: assetId("foreign") }),
        await bridgeRead({ view: "asset", site_id: primary, asset_id: "f-asset-unknown" }), `${role} reads another site's asset`);
      const assignForeign = { ...assignOpen, asset_id: assetId("foreign"), reason: "Synthetic cross-site change" };
      sameRefusal(await bridgeWrite({ ...assignForeign, site_id: foreign }, `f-browser-${role}-cross-01`),
        await bridgeWrite({ ...assignForeign, site_id: unknownSite }, `f-browser-${role}-cross-02`), `${role} assigns on another site`);
      const removeForeign = { action: "remove", link_id: foreignLink, reason: "Synthetic cross-site removal", expected_revision: manifest.revisions.foreign };
      sameRefusal(await bridgeWrite({ ...removeForeign, site_id: foreign }, `f-browser-${role}-cross-03`),
        await bridgeWrite({ ...removeForeign, site_id: unknownSite }, `f-browser-${role}-cross-04`), `${role} removes on another site`);
    };
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 844, deviceScaleFactor: 1, mobile: false });

    // Binding before any change: the seeded administrator, a catalog of only the synthetic sites, every asset at its seeded revision.
    const binding = await signIn("administrator");
    assert.equal(binding.administrator, true);
    assert.deepEqual(binding.sites.map(([id]) => id).sort(), [primary, foreign], "The backend holds only the synthetic seeded sites.");
    for (const [name, revision] of Object.entries(manifest.revisions)) {
      const reply = await bridgeRead({ view: "asset", site_id: manifest.assets[name].site_id, asset_id: assetId(name) });
      assert.deepEqual([reply.status, reply.cache, reply.body?.revision], [200, "no-store", revision], `${name} is at its seeded revision.`);
    }
    await signOut();

    // Viewer: navigation, the site's links with real filters, the seeded history, and read-only refusals.
    const viewer = await signIn("viewer");
    assert.deepEqual(viewer.sites, [[primary, "viewer", false]]);
    await navigateFresh(`${origin}/workspaces/inventory?${new URLSearchParams({ site: primary, tab: "assets" })}`);
    const ownersLink = '.workspace-navigation-desktop a[title="Asset owners"]';
    const linkShown = () => evaluate(`Boolean(${element(ownersLink)}?.getClientRects().length)`);
    await waitFor(() => evaluate('Boolean(document.querySelector(".workspace-navigation-desktop button[title=\\"Inventory\\"]"))'), "Inventory section");
    if (!await linkShown()) await activate('.workspace-navigation-desktop button[title="Inventory"]');
    await waitFor(linkShown, "Asset owners navigation link");
    assert.equal(await evaluate(`${element(ownersLink)}.getAttribute("href")`), ownersRoute(primary), "The ownership link keeps only the granted site.");
    await activate(ownersLink);
    await waitFor(async () => await route() === ownersRoute(primary), "Asset owners page from navigation");
    await listShown(seededRows, "viewer site owner links");
    assert.equal((await ownersText()).includes(assetId("foreign")), false, "Another site's links never appear.");
    const listSelect = element(`${listSection} select`);
    const listCheckbox = element(`${listSection} input[type=checkbox]`);
    await setSelect(listSelect, "responsible");
    await listShown([seededRows[0]], "role filter");
    await setSelect(listSelect, "accountable");
    await listShown([seededRows[2]], "accountable filter");
    await setSelect(listSelect, "stakeholder");
    await listShown([], "no stakeholder links");
    await setSelect(listSelect, "");
    await listShown(seededRows, "any role again");
    await evaluate(`${listCheckbox}.click()`);
    await listShown(seededRows.slice(1), "only the viewer's own links");
    await evaluate(`${listCheckbox}.click()`);
    await listShown(seededRows, "every link again");
    for (const [params, expected] of [[{}, seededRows], [{ role: "responsible" }, [seededRows[0]]], [{ owner_id: operatorId("viewer") }, seededRows.slice(1)],
      [{ asset_id: assetId("second") }, [seededRows[2]]], [{ owner_id: operatorId("foreign") }, []], [{ include_removed: "true" }, seededRows]]) {
      const reply = await bridgeRead({ view: "list", site_id: primary, ...params });
      assert.deepEqual([reply.status, reply.cache, reply.body.site_id], [200, "no-store", primary], `bridge list ${JSON.stringify(params)}`);
      assert.deepEqual(listedRows(reply.body.items), sorted(expected), `bridge list rows for ${JSON.stringify(params)}`);
      assert.ok(reply.body.items.every(link => link.site_id === primary && link.state === "active"));
    }
    const ownedHistory = await bridgeRead({ view: "history", site_id: primary, asset_id: assetId("owned") });
    assert.deepEqual([ownedHistory.status, ownedHistory.cache], [200, "no-store"]);
    assert.deepEqual(ownedHistory.body.items.map(e => [e.action, e.revision, e.owner.operator_id, e.role, e.actor.operator_id, e.actor_role]), [
      ["assigned", 2, operatorId("viewer"), "informed", operatorId("reviewer"), "reviewer"],
      ["assigned", 1, operatorId("responder"), "responsible", operatorId("reviewer"), "reviewer"]]);
    await readOnly("viewer");
    refused(await bridgeWrite({ ...assignOpen, actor: operatorId("reviewer") }, "f-browser-viewer-actor"), 400, null, "a body naming an actor");
    await crossSite("viewer");
    await signOut();

    // Responder: the same links, read-only, and the same cross-site answers.
    const responder = await signIn("responder");
    assert.deepEqual(responder.sites, [[primary, "responder", false]]);
    await openList(primary, seededRows);
    await readOnly("responder");
    await crossSite("responder");
    await signOut();

    // Reviewer: nothing was written by the refusals; an assignment and removal through the page; an idempotent bridge replay.
    const reviewer = await signIn("reviewer");
    assert.deepEqual(reviewer.sites, [[primary, "reviewer", true]]);
    await openList(primary, seededRows);
    for (const name of ["open", "replay"]) {
      assert.equal((await bridgeRead({ view: "asset", site_id: primary, asset_id: assetId(name) })).body.revision, 0, `${name} is unchanged by refusals.`);
    }
    await openAsset("open", []);
    assert.ok((await ownersText()).includes("No owners are assigned."));
    await waitFor(() => evaluate(`${element(`${addForm} select`)}?.options.length === 4`), "eligible candidates");
    assert.deepEqual(await evaluate(`[...${element(`${addForm} select`)}.options].map(option => option.textContent)`),
      ["Choose an operator with access to this site", `${nameOf("responder")} (responder)`, `${nameOf("reviewer")} (reviewer)`, `${nameOf("viewer")} (viewer)`],
      "Only operators granted on this site are offered.");
    await setSelect(element(`${addForm} label:nth-of-type(1) select`), operatorId("responder"));
    await setSelect(element(`${addForm} label:nth-of-type(2) select`), "accountable");
    await typeInto(element(`${addForm} input`), "Synthetic browser accountable owner");
    await press(element(addForm), "Add owner");
    await ownersStatus("Owners saved.");
    await waitFor(async () => JSON.stringify(await ownerRows()) === JSON.stringify([[nameOf("responder"), "accountable"]]), "assigned accountable owner");
    assert.ok((await ownersText()).includes("An accountable owner is assigned."));
    assert.ok((await ownersText()).includes(actorText("responder", "accountable")), "The actor is the signed-in reviewer.");
    const pageWrite = ownerBridgeBrowserRequests.filter(entry => entry.method === "POST").at(-1);
    assert.ok(["content-type", "idempotency-key", "x-openassetwatch-csrf"].every(name => pageWrite.headers.includes(name)));
    const assigned = await bridgeRead({ view: "asset", site_id: primary, asset_id: assetId("open") });
    assert.deepEqual([assigned.body.revision, assigned.body.owners.map(o => [o.owner.operator_id, o.role, o.assigned_by.operator_id])],
      [1, [[operatorId("responder"), "accountable", operatorId("reviewer")]]]);
    const uiLink = assigned.body.owners[0].link_id;
    await press(rowOf(nameOf("responder")), "Remove");
    await typeInto(`${rowOf(nameOf("responder"))}?.querySelector("input")`, "Synthetic browser removal");
    await press(rowOf(nameOf("responder")), "Confirm removal");
    await ownersStatus("Owners saved.");
    await waitFor(async () => (await ownersText()).includes("No owners are assigned.") && (await ownerRows()).length === 0, "removed owner");
    assert.ok((await ownersText()).includes(`removed ${actorText("responder", "accountable")}`), "History records the removal by the reviewer.");
    const kept = await bridgeRead({ view: "list", site_id: primary, asset_id: assetId("open"), include_removed: "true" });
    assert.deepEqual(kept.body.items.map(link => [link.link_id, link.state, link.removed_by?.operator_id]), [[uiLink, "removed", operatorId("reviewer")]]);
    const openHistory = await bridgeRead({ view: "history", site_id: primary, asset_id: assetId("open") });
    assert.deepEqual(openHistory.body.items.map(e => [e.action, e.revision, e.actor.operator_id, e.actor_role]),
      [["removed", 2, operatorId("reviewer"), "reviewer"], ["assigned", 1, operatorId("reviewer"), "reviewer"]]);
    // One key, one change: an identical retry replays the original receipt, and a different request with the key is refused.
    const replayWrite = { action: "assign", site_id: primary, asset_id: assetId("replay"), owner_id: operatorId("viewer"), role: "informed",
      reason: "Synthetic browser replay", expected_revision: 0 };
    const created = await bridgeWrite(replayWrite, "f-browser-replay-0001");
    assert.deepEqual([created.status, created.cache, created.body.replayed, created.body.asset.revision], [200, "no-store", false, 1]);
    const [replayLink] = created.body.asset.owners;
    assert.deepEqual([replayLink.owner.operator_id, replayLink.assigned_by.operator_id], [operatorId("viewer"), operatorId("reviewer")]);
    const replayed = await bridgeWrite(replayWrite, "f-browser-replay-0001");
    assert.deepEqual([replayed.status, replayed.cache, replayed.body.replayed, replayed.body.asset.revision, replayed.body.asset.owners.map(o => o.link_id)],
      [200, "no-store", true, 1, [replayLink.link_id]], "A replayed key returns the recorded change instead of making another.");
    refused(await bridgeWrite({ ...replayWrite, reason: "Synthetic different change" }, "f-browser-replay-0001"), 409, "idempotency_key_reused", "reused key");
    const replayHistory = await bridgeRead({ view: "history", site_id: primary, asset_id: assetId("replay") });
    assert.deepEqual([replayHistory.body.total, replayHistory.body.items[0].actor.operator_id], [1, operatorId("reviewer")], "The replay recorded one change.");
    refused(await bridgeWrite({ ...replayWrite, asset_id: assetId("second"), actor_id: operatorId("viewer") }, "f-browser-reviewer-actor"), 400, null,
      "a reviewer body naming an actor");
    await crossSite("reviewer");
    // On the granted site, another site's link is answered exactly like a link that does not exist.
    const removeOnPrimary = { action: "remove", site_id: primary, reason: "Synthetic cross-site link", expected_revision: 0 };
    sameRefusal(await bridgeWrite({ ...removeOnPrimary, link_id: foreignLink }, "f-browser-reviewer-link-01"),
      await bridgeWrite({ ...removeOnPrimary, link_id: `aol_${"0".repeat(32)}` }, "f-browser-reviewer-link-02"), "reviewer removes another site's link");
    // The final state, read back through the page and at the narrow width.
    const finalRows = [...seededRows, linkRow("replay", "viewer", "informed")];
    await openList(primary, finalRows);
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
    await openList(primary, finalRows);
    await capture("asset-owners-real", 390);
    await openAsset("owned", ownedRows);
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 844, deviceScaleFactor: 1, mobile: false });
    await signOut();

    assert.equal(interceptedRequests, 0, "No browser request was intercepted or fulfilled synthetically.");
    assert.ok(ownerBridgeBrowserResponses.length > 0 && ownerBridgeBrowserRequests.length > 0);
    assert.deepEqual(ownerBridgeBrowserResponses.filter(entry => entry.cacheControl !== "no-store" || entry.nosniff !== "nosniff" || entry.cached), [],
      "Every ownership bridge reply is no-store and nosniff, and none is served from a cache.");
    for (const request of ownerBridgeBrowserRequests) {
      assert.equal(request.headers.some(name => name === "authorization" || /^x-openassetwatch-.*token$/.test(name)), false);
      if (request.method === "POST") assert.ok(["content-type", "idempotency-key", "x-openassetwatch-csrf"].every(name => request.headers.includes(name)));
      else assert.equal(request.headers.some(name => name === "idempotency-key" || name === "x-openassetwatch-csrf"), false);
    }
    fReceipt = { ui_link: uiLink, replay_link: replayLink.link_id, refusals, bridge_requests: ownerBridgeBrowserRequests.length,
      bridge_responses: ownerBridgeBrowserResponses.length, intercepted: interceptedRequests };
  }
  let nReceipt;
  const nVerified = [];
  if (nSeed) {
    // Real-API My Work acceptance: the seeded synthetic backend under the product role mapping (nobody holds
    // work.assign), real sessions per role, the real page and same-origin bridge, and real backend answers.
    const { manifest, credentials } = nSeed;
    const primary = manifest.sites.primary;
    const foreign = manifest.sites.foreign;
    const work = key => manifest.work[key];
    const operatorId = role => manifest.operators[role].operator_id;
    const displayName = role => manifest.operators[role].display_name;
    const me = operatorId("responder");
    const runId = randomUUID().replaceAll("-", "").slice(0, 16);
    let keys = 0;
    const nextKey = () => `n-browser-${runId}-${String(++keys).padStart(4, "0")}`;
    const myWorkRoute = target => `/my-work?${new URLSearchParams({ site_id: target })}`;
    const panel = 'main[aria-label="My Work"]';
    const mineSection = 'section[aria-labelledby="assigned-to-me"]';
    const queueSection = 'section[aria-labelledby="site-queue"]';
    const routeNow = () => evaluate("location.pathname + location.search");
    const navigateFresh = async url => {
      await evaluate("window.__oawPreviousDocument = true");
      await call("Page.navigate", { url });
      await waitFor(() => evaluate("!window.__oawPreviousDocument && document.readyState !== 'loading'").catch(() => false), `fresh document for ${url}`);
    };
    const inPage = async expression => {
      const result = await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression });
      assert.ok(!result.exceptionDetails, "Browser request failed.");
      return result.result.value;
    };
    // The page's own same-origin bridge, called as the page calls it: the CSRF token and a key only on writes, never an actor.
    const bridgeRead = params => inPage(`(async () => {
      const response = await fetch(${JSON.stringify(`${myWorkBridge}?${new URLSearchParams(params)}`)}, { cache: "no-store", redirect: "error" });
      return { status: response.status, cache: response.headers.get("Cache-Control") ?? "", body: await response.json().catch(() => null) };
    })()`);
    const bridgeWrite = (payload, key) => inPage(`(async () => {
      const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
      const response = await fetch(${JSON.stringify(myWorkBridge)}, { method: "POST", cache: "no-store", redirect: "error",
        body: ${JSON.stringify(JSON.stringify(payload))},
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": session.csrf_token, "Idempotency-Key": ${JSON.stringify(key)} } });
      return { status: response.status, cache: response.headers.get("Cache-Control") ?? "", body: await response.json().catch(() => null) };
    })()`);
    const accepted = (reply, label) => {
      assert.equal(reply.status, 200, `${label}: accepted (${reply.status})`);
      assert.match(reply.cache, /\bno-store\b/, `${label}: answer is no-store`);
      return reply.body;
    };
    const refused = (reply, status, code, label) => {
      assert.equal(reply.status, status, `${label}: refused with ${status} (${reply.status})`);
      assert.equal(reply.body?.code, code, `${label}: refusal code`);
      assert.match(reply.cache, /\bno-store\b/, `${label}: refusal is no-store`);
    };
    const sessionView = () => inPage(`(async () => {
      const response = await fetch("/api/operator/session", { cache: "no-store" });
      const view = response.ok ? await response.json() : null;
      return { status: response.status, operator: view?.account.operator_id, administrator: view?.administrator,
        global: view?.global_permissions, sites: view?.sites.map(grant => [grant.site_id, grant.role, grant.permissions]) };
    })()`);
    const signIn = async role => {
      await navigateFresh(origin + "/");
      await enterWorkspace(credentials[role].username, credentials[role].password);
      const view = await sessionView();
      assert.equal(view.status, 200);
      assert.equal(view.operator, operatorId(role), `The ${role} session belongs to the seeded account.`);
      assert.equal(await evaluate('document.cookie.includes("__Host-oaw_session")'), false, "Session cookie remains HttpOnly.");
      const held = view.administrator ? view.global : view.sites.flatMap(([, , permissions]) => permissions);
      assert.equal(held.includes("work.assign"), false, `The product mapping grants the ${role} no work.assign.`);
      return view;
    };
    const signOut = async () => {
      const status = await inPage(`(async () => {
        const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
        return (await fetch("/api/operator/logout", { method: "POST", cache: "no-store", redirect: "error",
          headers: { "X-OpenAssetWatch-CSRF": session.csrf_token } })).status;
      })()`);
      assert.equal(status, 204);
      await navigateFresh(origin + "/");
      await waitFor(atEntry, "standalone entry after sign-out");
    };
    const heading = () => evaluate('document.querySelector("#assigned-to-me")?.textContent ?? ""');
    const activeCount = count => waitFor(async () => await heading() === `Assigned to me (${count} active)`, `${count} active assigned work`);
    // Rendered rows without the actions column.
    const rows = section => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${section} tbody tr`)})]
      .map(row => [...row.cells].slice(0, -1).map(cell => cell.textContent))`);
    const markRow = (section, title) => evaluate(`(() => {
      document.querySelectorAll("[data-n-row]").forEach(node => node.removeAttribute("data-n-row"));
      const row = [...document.querySelectorAll(${JSON.stringify(`${section} tbody tr`)})].find(item => item.cells[1]?.textContent === ${JSON.stringify(title)});
      row?.setAttribute("data-n-row", "");
      return Boolean(row);
    })()`);
    const rowButtons = () => evaluate('[...document.querySelectorAll("[data-n-row] button")].map(button => button.textContent.trim())');
    const pressButton = async label => {
      await waitFor(() => evaluate(`(() => {
        const button = [...document.querySelectorAll("[data-n-row] button")].find(item => item.textContent.trim() === ${JSON.stringify(label)} && !item.disabled);
        button?.setAttribute("data-browser-target", "");
        return Boolean(button);
      })()`), `${label} button`);
      await activate("[data-browser-target]");
      await evaluate('document.querySelector("[data-browser-target]")?.removeAttribute("data-browser-target")');
    };
    const typeReason = async text => {
      const input = '[data-n-row] form[aria-label="Change assignment"] input';
      await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(input)}))`), "reason field");
      await evaluate(`document.querySelector(${JSON.stringify(input)}).focus()`);
      await call("Input.insertText", { text });
    };
    const alertText = () => evaluate(`document.querySelector(${JSON.stringify(`${panel} [role=alert]`)})?.textContent ?? ""`);
    const openMyWork = async (target, count) => {
      await navigateFresh(origin + myWorkRoute(target));
      await activeCount(count);
      await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(queueSection)}))`), "site work queue");
    };
    const inQueue = title => waitFor(() => markRow(queueSection, title), `${title} in the site work queue`);
    const chooseQueueFilter = value => evaluate(`(() => {
      const select = document.querySelector(${JSON.stringify(`${queueSection} select`)});
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, ${JSON.stringify(value)});
      select.dispatchEvent(new Event("change", { bubbles: true }));
    })()`);
    // The site's finding and work state as the bridge reports it: an assignment never changes any of these columns.
    const findingState = async label => accepted(await bridgeRead({ view: "queue", site_id: primary, assignment: "any", state: "all" }), label)
      .items.map(item => [item.work_item_id, item.finding_id, item.work_status, item.finding_status, item.severity, item.title]).sort();
    const take = work("take").work_item_id;
    const held = work("held").work_item_id;
    const foreignWork = work("foreign").work_item_id;
    const unassignedRow = ["High", work("take").title, "Open", "active", "Unassigned"];
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 844, deviceScaleFactor: 1, mobile: false });

    // Responder: the actual signed-in My Work read, reached from the grant-scoped sidebar.
    const responder = await signIn("responder");
    assert.deepEqual(responder.sites.map(([siteId, role]) => [siteId, role]), [[primary, "responder"]]);
    await navigateFresh(`${origin}/?${new URLSearchParams({ site: primary })}`);
    const workToggle = '.workspace-navigation-desktop button[title="Remediation & validation"]';
    await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(workToggle)}))`), "remediation section");
    if (await evaluate(`document.querySelector(${JSON.stringify(workToggle)}).getAttribute("aria-expanded")`) !== "true") await activate(workToggle);
    await activate('.workspace-navigation-desktop a[title="My Work"]');
    await waitFor(async () => await routeNow() === myWorkRoute(primary), "My Work for the selected site from the sidebar");
    await activeCount(1);
    assert.deepEqual(await rows(mineSection), [["Critical", work("held").title, "N browser site A", "Open", "active", displayName("responder")]]);
    assert.deepEqual(await evaluate('[...document.querySelectorAll(\'nav[aria-label="Site work queues"] a\')].map(link => [link.textContent, link.getAttribute("href")])'),
      [["N browser site A", myWorkRoute(primary)]], "Only the granted site offers a work queue.");
    await waitFor(async () => JSON.stringify(await rows(queueSection)) === JSON.stringify([unassignedRow]), "unassigned site work");
    assert.equal(await alertText(), "");
    const mine = accepted(await bridgeRead({ view: "mine" }), "my work");
    assert.deepEqual(mine.items.map(item => [item.work_item_id, item.site_id, item.assignee?.operator_id, item.revision]), [[held, primary, me, 1]]);
    const summary = accepted(await bridgeRead({ view: "summary" }), "my work summary");
    assert.deepEqual([summary.total_active, summary.sites], [1, [{ site_id: primary, active: 1 }]]);
    const before = await findingState("site state before");
    assert.deepEqual(before.map(([id, , workStatus, findingStatus]) => [id, workStatus, findingStatus]).sort(),
      [[held, "open", "active"], [take, "open", "active"]].sort());
    await capture("n-real-my-work", 1280);
    nVerified.push("signed-in scoped read");

    // Responder self-take and release through the page.
    await inQueue(work("take").title);
    await typeReason("Browser acceptance take");
    await pressButton("Take");
    await activeCount(2);
    assert.equal(await alertText(), "");
    await waitFor(async () => (await rows(mineSection)).some(row => row[1] === work("take").title && row[5] === displayName("responder")), "taken work in Assigned to me");
    await waitFor(async () => !(await rows(queueSection)).some(row => row[1] === work("take").title), "taken work leaves the unassigned queue");
    await waitFor(() => markRow(mineSection, work("take").title), "taken work row");
    await typeReason("Browser acceptance release");
    await pressButton("Release");
    await activeCount(1);
    assert.equal(await alertText(), "");
    await inQueue(work("take").title);
    await pressButton("History");
    const historyItems = '[data-n-row] ol[aria-label="Assignment history"] li';
    await waitFor(() => evaluate(`document.querySelectorAll(${JSON.stringify(historyItems)}).length === 2`), "assignment history");
    const lines = await evaluate(`[...document.querySelectorAll(${JSON.stringify(historyItems)})].map(item => item.textContent)`);
    const responderName = displayName("responder");
    assert.ok(lines[0].includes(`assigned to ${responderName} by ${responderName} - Browser acceptance take`), "History records the self-take.");
    assert.ok(lines[1].includes(`released from ${responderName} by ${responderName} - Browser acceptance release`), "History records the release.");
    const history = accepted(await bridgeRead({ view: "history", site_id: primary, work_item_id: take }), "assignment history");
    assert.deepEqual(history.items.map(event => [event.revision, event.action, event.actor.operator_id, event.actor_authority, event.work_status, event.finding_status]),
      [[1, "assigned", me, "self", "open", "active"], [2, "released", me, "self", "open", "active"]]);
    await capture("n-real-history", 1280);
    nVerified.push("responder self-take and release", "assignment history");

    // Replay and conflicts through the bridge: one key replays its receipt, a reused key or stale revision is refused.
    const takeWrite = { action: "assign", site_id: primary, work_item_id: take, assignee_operator_id: me, expected_revision: 2, reason: "Browser bridge take" };
    const replayKey = nextKey();
    const first = accepted(await bridgeWrite(takeWrite, replayKey), "bridge self-take");
    assert.deepEqual([first.replayed, first.event.revision, first.event.action, first.event.actor_authority, first.item.assignee?.operator_id],
      [false, 3, "assigned", "self", me]);
    const replay = accepted(await bridgeWrite(takeWrite, replayKey), "bridge replay");
    assert.deepEqual([replay.replayed, replay.event.event_id, replay.item.revision], [true, first.event.event_id, 3]);
    refused(await bridgeWrite({ ...takeWrite, reason: "A different request" }, replayKey), 409, "idempotency_key_reused", "reused key");
    refused(await bridgeWrite(takeWrite, nextKey()), 409, "revision_conflict", "stale revision");
    const releaseWrite = { action: "release", site_id: primary, work_item_id: take, expected_revision: 3, reason: "Browser bridge release" };
    const back = accepted(await bridgeWrite(releaseWrite, nextKey()), "bridge release");
    assert.deepEqual([back.replayed, back.event.revision, back.event.action, back.item.assignee], [false, 4, "released", null]);
    refused(await bridgeWrite({ ...releaseWrite, expected_revision: 4 }, nextKey()), 409, "not_assigned", "release of unassigned work");
    refused(await bridgeWrite({ ...takeWrite, expected_revision: 4, actor_operator_id: operatorId("reviewer") }, nextKey()), 400, undefined, "an actor in the body");
    nVerified.push("replay and conflicts");

    // The foreign site is refused for reads, writes and the page alike.
    for (const params of [{ view: "mine", site_id: foreign }, { view: "queue", site_id: foreign },
      { view: "history", site_id: foreign, work_item_id: foreignWork }]) {
      refused(await bridgeRead(params), 404, undefined, `foreign ${params.view} read`);
    }
    for (const target of [foreign, primary]) {
      refused(await bridgeWrite({ action: "assign", site_id: target, work_item_id: foreignWork, assignee_operator_id: me, expected_revision: 0,
        reason: "Foreign work" }, nextKey()), 404, undefined, `foreign work through ${target}`);
    }
    await navigateFresh(origin + myWorkRoute(foreign));
    await waitFor(() => evaluate(`location.pathname === "/" && !document.querySelector(${JSON.stringify(panel)})`), "ungranted site falls back to Overview");
    nVerified.push("foreign site refused");
    await signOut();

    // Viewer: reads the site's queue, holds no work and is refused a self-take.
    await signIn("viewer");
    await openMyWork(primary, 0);
    await inQueue(work("take").title);
    assert.deepEqual(await rows(queueSection), [unassignedRow]);
    assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(`${panel} form[aria-label="Change assignment"]`)}))`), false,
      "A viewer is offered no assignment change.");
    assert.deepEqual(await rowButtons(), ["History"]);
    refused(await bridgeWrite({ action: "assign", site_id: primary, work_item_id: take, assignee_operator_id: operatorId("viewer"), expected_revision: 4,
      reason: "Viewer take" }, nextKey()), 403, "permission_denied", "viewer self-take");
    nVerified.push("viewer refusal");
    await signOut();

    // Reviewer and administrator: under the product mapping neither assigns, displaces nor lists candidates.
    await signIn("reviewer");
    await openMyWork(primary, 0);
    await inQueue(work("take").title);
    assert.deepEqual(await rowButtons(), ["Take", "History"], "A reviewer may take unassigned work but not assign it.");
    assert.equal(await evaluate(`document.querySelectorAll(${JSON.stringify(`${panel} form[aria-label="Change assignment"] select`)}).length`), 0);
    await chooseQueueFilter("assigned");
    await waitFor(() => markRow(queueSection, work("held").title), "held work in the assigned queue");
    assert.equal((await rows(queueSection)).find(row => row[1] === work("held").title)?.[4], displayName("responder"));
    assert.deepEqual(await rowButtons(), ["History"], "Another operator's work offers no release.");
    for (const role of ["reviewer", "administrator"]) {
      if (role === "administrator") {
        await signOut();
        await signIn("administrator");
      }
      refused(await bridgeWrite({ action: "assign", site_id: primary, work_item_id: take, assignee_operator_id: me, expected_revision: 4,
        reason: "Manager assignment" }, nextKey()), 403, "permission_denied", `${role} assigns another operator`);
      refused(await bridgeWrite({ action: "release", site_id: primary, work_item_id: held, expected_revision: 1, reason: "Manager release" }, nextKey()),
        403, "permission_denied", `${role} displaces the holder`);
      refused(await bridgeRead({ view: "candidates", site_id: primary }), 403, "permission_denied", `${role} lists candidates`);
    }
    nVerified.push("no manager writes");

    // Nothing changed a finding or its work: only the assignment of the take work moved, and it ends unassigned.
    assert.deepEqual(await findingState("site state after"), before, "Finding and work status are unchanged.");
    const final = accepted(await bridgeRead({ view: "queue", site_id: primary, assignment: "any", state: "all" }), "final assignments");
    assert.deepEqual(final.items.map(item => [item.work_item_id, item.assignee?.operator_id ?? null, item.revision]).sort(),
      [[held, me, 1], [take, null, 4]].sort());
    const finalHistory = accepted(await bridgeRead({ view: "history", site_id: primary, work_item_id: take }), "final history");
    assert.deepEqual(finalHistory.items.map(event => [event.revision, event.action, event.work_status, event.finding_status]),
      [[1, "assigned", "open", "active"], [2, "released", "open", "active"], [3, "assigned", "open", "active"], [4, "released", "open", "active"]]);
    nVerified.push("finding status unchanged");
    await signOut();

    const bridgeRequests = myWorkBridgeTraffic.filter(entry => entry.kind === "request");
    const bridgeResponses = myWorkBridgeTraffic.filter(entry => entry.kind === "response");
    assert.ok(bridgeResponses.length > 0, "The My Work bridge was exercised.");
    assert.deepEqual(bridgeResponses.filter(entry => !/\bno-store\b/.test(entry.cacheControl) || entry.nosniff !== "nosniff" || entry.cached), [],
      "Every My Work bridge reply is no-store and nosniff, and none is served from a cache.");
    assert.deepEqual(bridgeRequests.filter(entry => entry.headerNames.some(name => /^(authorization|x-openassetwatch-.*token)$/.test(name))), []);
    assert.deepEqual(bridgeRequests.filter(entry => entry.method === "POST"
      && !(entry.headerNames.includes("x-openassetwatch-csrf") && entry.headerNames.includes("idempotency-key"))), []);
    assert.equal(interceptedRequests, 0, "No browser request was intercepted or fulfilled synthetically.");
    nReceipt = { take_work_item_id: take, held_work_item_id: held, bridge_take_event_id: first.event.event_id, final_take_revision: 4,
      bridge_exchanges: bridgeResponses.length };
    // Every step ran: a skipped branch can never report acceptance.
    assert.deepEqual(nVerified, ["signed-in scoped read", "responder self-take and release", "assignment history", "replay and conflicts",
      "foreign site refused", "viewer refusal", "no manager writes", "finding status unchanged"]);
  }
  if (useFixtures) {
    // Duplicate review, the retest queue and remediation notifications through their real pages and same-origin bridges.
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 844, deviceScaleFactor: 1, mobile: false });
    const routeNow = () => evaluate("location.pathname + location.search + location.hash");
    const siteQuery = target => "?" + new URLSearchParams({ site: target });
    const navigateFresh = async url => {
      await evaluate("window.__oawPreviousDocument = true");
      await call("Page.navigate", { url });
      await waitFor(() => evaluate("!window.__oawPreviousDocument && document.readyState !== 'loading'").catch(() => false), `fresh document for ${url}`);
    };
    const overviewFallback = label => waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), label);
    const statusText = scope => evaluate(`document.querySelector(${JSON.stringify(`${scope} [role=status]`)})?.textContent ?? ""`);
    const expiredEntry = label => waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent.includes("Your operator session expired.") ?? false'), label);
    const pressButton = async (label, scope = "main") => {
      await waitFor(() => evaluate(`(() => {
        const button = [...document.querySelectorAll(${JSON.stringify(`${scope} button`)})].find(item => item.textContent.trim() === ${JSON.stringify(label)} && !item.disabled);
        button?.setAttribute("data-browser-target", "");
        return Boolean(button);
      })()`), `${label} button`);
      await activate("[data-browser-target]");
      await evaluate('document.querySelector("[data-browser-target]")?.removeAttribute("data-browser-target")');
    };
    const hasButton = (label, scope = "main") => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${scope} button`)})].some(item => item.textContent.trim() === ${JSON.stringify(label)})`);
    // Signs in on the standalone entry shown in place of a module page, then waits for that exact module route.
    const signInAt = async (route, ready, label) => {
      await entryFill("username", "fixture-operator");
      await entryFill("password", fixturePassword);
      await activate(entrySubmit);
      await waitFor(async () => !await atEntry() && await routeNow() === route && await evaluate(ready), label);
    };
    const duplicatesRoute = "/asset-duplicates" + siteQuery(site);
    const retestRoute = "/remediation/retests" + siteQuery(site);
    const notificationsRoute = "/remediation/notifications" + siteQuery(site);
    const retestPanel = 'section[aria-label="Remediation retest queue"]';
    const selectedRetest = 'section[aria-label="Selected retest"]';
    const requestForm = 'form[aria-label="Request a retest"]';
    const candidateRows = 'table[aria-label="Duplicate candidates"] tbody tr';
    const duplicatesReady = 'document.querySelector("main h1")?.textContent === "Duplicate assets"';
    const retestReady = `Boolean(document.querySelector(${JSON.stringify(`${retestPanel} caption`)}))`;
    const notificationsReady = 'Boolean(document.querySelector("#rn-outbox"))';

    // Remediation work on the primary site only. A new sign-in carries the new grants.
    fixtureGrantMode = "remediation";
    operatorFixtureExpired = true;
    const workRoute = `/workspaces/work?${new URLSearchParams({ site, tab: "work-items" })}`;
    await navigateFresh(origin + workRoute);
    await expiredEntry("expired entry before module grants");
    await enterWorkspace("fixture-operator", fixturePassword);
    await waitFor(async () => await routeNow() === workRoute, "work route after signing in with module grants");

    // Navigation links each module only for a site whose grant admits it.
    const moduleLinksShown = () => evaluate(`[...document.querySelectorAll(".workspace-navigation-desktop a")]
      .map(link => [link.textContent, link.getAttribute("href")]).filter(([, href]) => /^\\/(asset-duplicates|remediation\\/)/.test(href))`);
    await waitFor(async () => (await moduleLinksShown()).length === 3, "module links for the granted site");
    assert.deepEqual(await moduleLinksShown(), [["Duplicate review", duplicatesRoute], ["Retest queue", retestRoute],
      ["Remediation notifications", notificationsRoute]]);
    const secondWork = `/workspaces/work?${new URLSearchParams({ site: secondSite, tab: "work-items" })}`;
    await navigateFresh(origin + secondWork);
    await waitFor(async () => await routeNow() === secondWork && (await moduleLinksShown()).length === 1, "module links for an inventory-only site");
    assert.deepEqual(await moduleLinksShown(), [["Duplicate review", "/asset-duplicates" + siteQuery(secondSite)]],
      "Work modules are not linked for a site without work.read.");

    // Retest queue, entered from navigation.
    await navigateFresh(origin + workRoute);
    await waitFor(async () => (await moduleLinksShown()).length === 3, "module links before opening the retest queue");
    await activate(`.workspace-navigation-desktop a[href="${retestRoute}"]`);
    await waitFor(async () => await routeNow() === retestRoute
      && await evaluate(`document.querySelector(${JSON.stringify(`${retestPanel} caption`)})?.textContent === "0 retests"`), "retest queue opened from navigation");
    const retestText = () => evaluate(`document.querySelector(${JSON.stringify(retestPanel)})?.innerText ?? ""`);
    const requestRetest = async () => {
      // The form stays disabled until the previous change has reloaded the queue.
      await waitFor(() => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${requestForm} input, ${requestForm} button`)})]
        .every(control => !control.disabled) && document.querySelector(${JSON.stringify(`${requestForm} input`)}).value === ""`), "retest request form ready");
      await evaluate(`document.querySelector(${JSON.stringify(`${requestForm} input`)}).focus()`);
      await call("Input.insertText", { text: fixtureFinding });
      await activate(`${requestForm} button`);
    };
    let before = moduleRequests.length;
    await requestRetest();
    await waitFor(async () => (await retestText()).includes("Retest requested.")
      && await evaluate(`document.querySelector(${JSON.stringify(`${retestPanel} caption`)})?.textContent === "1 retest"`), "retest requested through the bridge");
    await waitFor(() => evaluate(`document.querySelector(${JSON.stringify(`${selectedRetest} h3`)})?.textContent === "Retest rrt_${"a".repeat(32)}"`), "requested retest opened");
    assert.match(await evaluate(`document.querySelector(${JSON.stringify(selectedRetest)}).innerText`), /requested\s+queued by opr_4{32}/);
    const guard = moduleRequests.slice(before).find(entry => entry.route === "finding");
    const created = moduleRequests.slice(before).find(entry => entry.route === "remediation/retests");
    assert.deepEqual(guard && [guard.method, guard.csrf, guard.origin], ["GET", "none", "none"], "The finding guard is a plain read.");
    assert.deepEqual(created && [created.method, created.site, created.csrf, created.origin, created.bodyKeys],
      ["POST", site, "session", "frontend", ["expected_finding_status", "expected_finding_updated_at", "finding_id", "idempotency_key", "method"]],
      "The create carries the session CSRF and frontend origin, and an actor-free allowlisted body.");
    assert.equal(fixtureRetests.length, 1);
    await requestRetest();
    await waitFor(async () => (await retestText()).includes("This finding already has an active retest."), "second request for an active retest refused");
    assert.equal(fixtureRetests.length, 1, "A second request never creates a second active retest.");

    // The bridge replays a recorded idempotency key, and refuses a foreign site and a smuggled actor.
    const bridgeCreate = async payload => (await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression: `(async () => {
      const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
      const response = await fetch("/remediation/retests/api", { method: "POST", cache: "no-store", redirect: "error",
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": session.csrf_token }, body: ${JSON.stringify(JSON.stringify(payload))} });
      return { status: response.status, cache: response.headers.get("Cache-Control"), body: await response.json() };
    })()` })).result.value;
    const replayBody = { action: "create", site_id: site, finding_id: fixtureFinding, idempotency_key: fixtureRetests[0].key, method: "manual-check",
      expected_finding_status: "active", expected_finding_updated_at: fixtureFindingUpdatedAt };
    const replay = await bridgeCreate(replayBody);
    assert.equal(replay.status, 200);
    assert.deepEqual([replay.body.replayed, replay.body.request.request_id], [true, fixtureRetests[0].request.request_id]);
    assert.match(replay.cache, /no-store/);
    assert.equal(fixtureRetests.length, 1, "A replayed key returns the recorded retest instead of creating another.");
    before = moduleRequests.length;
    const foreign = await bridgeCreate({ ...replayBody, site_id: secondSite, idempotency_key: "ui-foreign-site-fixture" });
    assert.deepEqual([foreign.status, foreign.body], [403, { detail: "Access denied for this retest request", code: "forbidden" }],
      "A write for a site without work.update is refused by the backend; its refusal text is not passed on.");
    const smuggled = await bridgeCreate({ ...replayBody, idempotency_key: "ui-actor-fixture", actor_id: fixtureOperator });
    assert.equal(smuggled.status, 400);
    assert.deepEqual(moduleRequests.slice(before).map(entry => entry.site), [secondSite], "An actor field is refused at the bridge, before the backend.");
    assert.equal(fixtureRetests.length, 1);

    // A module route for a site without its grant never renders and starts no module read.
    before = moduleRequests.length;
    for (const target of ["/remediation/retests" + siteQuery(secondSite), "/remediation/notifications" + siteQuery(secondSite),
      "/remediation/retests" + siteQuery("another-fixture-site"), "/asset-duplicates" + siteQuery("another-fixture-site")]) {
      await navigateFresh(origin + target);
      await overviewFallback(`${target} falls back to Overview`);
    }
    assert.deepEqual(moduleRequests.slice(before), [], "No module read starts for an ungranted site.");

    // An admitted page still defers to the backend: a refused read shows a fixed explanation and no data.
    denyModuleSite = true;
    try {
      await navigateFresh(origin + notificationsRoute);
      await waitFor(async () => await statusText("main") === "Your access does not include this notification action for the selected site.", "backend refusal in notifications");
      assert.equal(await evaluate(notificationsReady), false);
      assert.equal((await evaluate('document.querySelector("main").innerText')).includes("Fixture upstream refusal text"), false);
    } finally {
      denyModuleSite = false;
    }

    // Notifications for a work reader: one queued delivery, the replay counted once, no administrator controls.
    await navigateFresh(origin + notificationsRoute);
    await waitFor(() => evaluate(notificationsReady), "notification outbox");
    const cells = section => evaluate(`[...document.querySelectorAll(${JSON.stringify(`section[aria-labelledby="${section}"] tbody tr`)})]
      .map(row => [...row.cells].map(cell => cell.textContent))`);
    const outbox = await cells("rn-outbox");
    assert.equal(outbox.length, 1);
    assert.deepEqual(outbox[0].slice(1, 4), ["(administrators only)", "pending", "0 / 5"], "Readers see the queued delivery but not its recipient.");
    const history = await cells("rn-history");
    assert.equal(history.length, 1);
    assert.deepEqual(history[0].slice(1), ["Remediation work opened", `fwi_${"d".repeat(32)} r1`, "queued", "1", "1 pending"]);
    assert.ok((await evaluate('document.querySelector("#rn-settings").parentElement.innerText')).includes("Transport: test transport. External channels: off."));
    assert.equal(await hasButton("Dispatch due (test transport)"), false);
    assert.equal(await evaluate('document.querySelector("section[aria-labelledby=rn-settings] fieldset").disabled'), true);
    await pressButton("Remediation work opened", 'section[aria-labelledby="rn-preview"]');
    await waitFor(async () => await statusText("main") === "Preview ready.", "notification preview");
    assert.ok(await evaluate('document.querySelector("section[aria-labelledby=rn-preview] pre").textContent.includes("<img src=\\"x\\"")'),
      "The rendered HTML is shown as source text.");
    assert.equal(await evaluate('document.querySelectorAll("main img").length'), 0);
    assert.equal(await evaluate("window.__oawPreviewInjected === undefined"), true, "Preview HTML is never inserted as markup.");

    // Duplicate review for an inventory reader: read-only, nothing refreshed or merged.
    let shown = [duplicatesRoute, moduleRequests.length];
    await navigateFresh(origin + duplicatesRoute);
    await waitFor(async () => (await evaluate('document.querySelector("main").innerText')).includes("No duplicate candidates in this state."), "read-only duplicate list");
    assert.ok((await evaluate('document.querySelector("main").innerText')).includes("Your access is read-only. Merging and dismissal need an administrator."));
    assert.equal(await hasButton("Refresh candidates"), false);

    // A module page's ready marker can render before its own reads are sent or answered (the duplicate heading renders
    // first), so a read the signed-in page started could otherwise reach the backend just after the session ends and be
    // counted against the next entry page. Before ending a session, wait until every read the shown page made since it
    // opened was answered, including its authorized reads with 200, and no module request is still open.
    const authorizedReads = new Map([
      [duplicatesRoute, ["GET asset-duplicates", "GET asset-duplicates/merges"]],
      [retestRoute, ["POST remediation/retests/query"]],
      [notificationsRoute, ["GET remediation-notifications/settings", "GET remediation-notifications/events", "GET remediation-notifications/deliveries"]],
    ]);
    const readsAnswered = ([route, since], label) => waitFor(() => {
      const answered = moduleRequests.slice(since).map((entry, offset) => [`${entry.method} ${entry.route}`, moduleReplies[since + offset]]);
      return moduleRequests.every((entry, index) => moduleReplies[index] !== undefined)
        && authorizedReads.get(route).every(read => answered.some(([made, reply]) => made === read && reply === 200));
    }, label);

    // Revoked and expired sessions show the standalone entry in place of every module, with no module read.
    for (const [route, ready] of [[duplicatesRoute, duplicatesReady], [retestRoute, retestReady], [notificationsRoute, notificationsReady]]) {
      for (const [label, end, status] of [
        ["revoked", () => { fixtureSessionRevoked = true; }, "Sign in to open the OpenAssetWatch workspace."],
        ["expired", () => { operatorFixtureExpired = true; }, "Your operator session expired."],
      ]) {
        await readsAnswered(shown, `authorized reads answered at ${shown[0]} before the ${label} session`);
        end();
        const count = moduleRequests.length;
        await navigateFresh(origin + route);
        await waitFor(() => evaluate(`document.querySelector("main.operator-entry [role=status]")?.textContent.includes(${JSON.stringify(status)}) ?? false`), `${label} entry at ${route}`);
        await assertNoShell(`for a ${label} session at ${route}`);
        assert.equal(await evaluate(ready), false);
        assert.equal(await routeNow(), route, "The entry renders at the requested module route.");
        assert.equal(moduleRequests.length, count, `A ${label} session starts no module read.`);
        await signInAt(route, ready, `${route} after signing in again (${label})`);
        shown = [route, count];
        assert.equal(await evaluate('document.cookie.includes("__Host-oaw_session")'), false, "Session cookie remains HttpOnly.");
      }
    }

    // Control for the count above: waiting for the shown page's reads does not hide a later one. A module read sent
    // after revocation reaches the backend, is counted, and is refused without being stored.
    await readsAnswered(shown, "authorized reads answered before the revoked-read control");
    fixtureSessionRevoked = true;
    const revokedCount = moduleRequests.length;
    await navigateFresh(origin + duplicatesRoute);
    await waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent.includes("Sign in to open the OpenAssetWatch workspace.") ?? false'),
      "revoked entry before the revoked-read control");
    assert.equal(moduleRequests.length, revokedCount, "The revoked entry page starts no module read.");
    const revokedRead = (await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression: `(async () => {
      const response = await fetch(${JSON.stringify(`/asset-duplicates/api?${new URLSearchParams({ view: "candidates", site_id: site, state: "open" })}`)}, { cache: "no-store", redirect: "error" });
      return { status: response.status, cache: response.headers.get("Cache-Control") };
    })()` })).result.value;
    assert.equal(revokedRead.status, 401, "A module read after revocation is refused.");
    assert.match(revokedRead.cache, /no-store/);
    await waitFor(() => moduleReplies[revokedCount] !== undefined, "revoked-read control answered");
    assert.deepEqual(moduleRequests.slice(revokedCount).map(entry => [entry.method, entry.route]), [["GET", "asset-duplicates"]],
      "The count observes a module read made after revocation.");
    assert.equal(moduleReplies[revokedCount], 401, "The backend refuses the revoked read.");

    // An identity administrator refreshes candidates from evidence; the refreshed pair is listed for review, not merged.
    fixtureGrantMode = "identity-admin";
    operatorFixtureExpired = true;
    await navigateFresh(origin + duplicatesRoute);
    await expiredEntry("expired entry before identity administration");
    await signInAt(duplicatesRoute, duplicatesReady, "duplicate review as identity administrator");
    before = moduleRequests.length;
    await pressButton("Refresh candidates");
    await waitFor(async () => await statusText("main") === "Candidates refreshed from current evidence.", "candidate refresh");
    const candidates = () => evaluate(`[...document.querySelectorAll(${JSON.stringify(candidateRows)})].map(row => row.innerText)`);
    await waitFor(async () => (await candidates()).some(row => row.includes("fixture-dup-a") && row.includes("fixture-dup-b")), "refreshed candidate listed");
    assert.ok((await candidates())[0].includes("high (90)") && (await candidates())[0].includes("agent-id: fixture-agent"));
    const refreshed = moduleRequests.slice(before);
    const refresh = refreshed.find(entry => entry.route === "asset-duplicates/refresh");
    assert.deepEqual(refresh && [refresh.method, refresh.site, refresh.csrf, refresh.origin, refresh.bodyKeys], ["POST", site, "session", "frontend", []]);
    assert.ok(refreshed.some(entry => entry.route === "asset-duplicates" && entry.method === "GET" && refreshed.indexOf(entry) > refreshed.indexOf(refresh)),
      "The candidate list is read again after the refresh.");
    assert.ok(await hasButton("Review") && await hasButton("Keep separate"));
    assert.ok((await evaluate('document.querySelector("main").innerText')).includes("No merges recorded for this site."), "Refreshing merges nothing.");

    // A reply naming another site is never shown under the selected one.
    leakForeignDuplicates = true;
    try {
      await navigateFresh(origin + duplicatesRoute);
      await waitFor(async () => await statusText("main") === "Duplicate review is unavailable. Try again later.", "foreign-site reply withheld");
      assert.deepEqual(await candidates(), []);
    } finally {
      leakForeignDuplicates = false;
    }

    const bridgeRequests = bridgeTraffic.filter(entry => entry.kind === "request");
    const bridgeResponses = bridgeTraffic.filter(entry => entry.kind === "response");
    for (const path of moduleBridges) assert.ok(bridgeResponses.some(entry => entry.path === path), `${path} was exercised`);
    assert.deepEqual(bridgeResponses.filter(entry => !/\bno-store\b/.test(entry.cacheControl) || entry.nosniff !== "nosniff" || entry.cached), [],
      "Every module bridge reply is no-store and nosniff, and none is served from a cache.");
    assert.deepEqual(bridgeRequests.filter(entry => entry.headerNames.some(name => /^(authorization|x-openassetwatch-.*token)$/.test(name))), []);
    assert.deepEqual(bridgeRequests.filter(entry => entry.method === "POST" && !entry.headerNames.includes("x-openassetwatch-csrf")), []);
    assert.deepEqual(moduleRequests.filter(entry => JSON.stringify(entry.cookieNames) !== '["__Host-oaw_session"]' || entry.extraHeaders.length
      || (entry.method === "GET" ? entry.csrf !== "none" || entry.origin !== "none" : entry.csrf !== "session" || entry.origin !== "frontend")
      || entry.bodyKeys.some(key => /actor|principal|operator|token/.test(key))), [],
    "The bridges forward exactly the session cookie, the CSRF token and origin only on writes, and no actor.");
    assert.deepEqual(moduleRequests.filter(entry => entry.site !== site && !(entry.site === secondSite && entry.route === "remediation/retests")), [],
      "Apart from the deliberate foreign-site write, every module call names the selected site.");
  }
  let bcdReceipt;
  if (bcdSeed) {
    // Real-API B/C/D acceptance: the seeded synthetic backend, real sessions per role, real pages, bridges and answers.
    const { manifest, credentials } = bcdSeed;
    const primary = manifest.sites.primary;
    const foreign = manifest.sites.foreign;
    const findingId = key => manifest.findings[key].finding_id;
    const operatorId = role => manifest.operators[role].operator_id;
    const siteQuery = target => "?" + new URLSearchParams({ site: target });
    const routeNow = () => evaluate("location.pathname + location.search + location.hash");
    const navigateFresh = async url => {
      await evaluate("window.__oawPreviousDocument = true");
      await call("Page.navigate", { url });
      await waitFor(() => evaluate("!window.__oawPreviousDocument && document.readyState !== 'loading'").catch(() => false), `fresh document for ${url}`);
    };
    const statusText = scope => evaluate(`document.querySelector(${JSON.stringify(`${scope} [role=status]`)})?.textContent ?? ""`);
    const mainText = () => evaluate('document.querySelector("main")?.innerText ?? ""');
    const hasButton = (label, scope = "main") => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${scope} button`)})].some(item => item.textContent.trim() === ${JSON.stringify(label)})`);
    const pressButton = async (label, scope = "main") => {
      await waitFor(() => evaluate(`(() => {
        const button = [...document.querySelectorAll(${JSON.stringify(`${scope} button`)})].find(item => item.textContent.trim() === ${JSON.stringify(label)} && !item.disabled);
        button?.setAttribute("data-browser-target", "");
        return Boolean(button);
      })()`), `${label} button`);
      await activate("[data-browser-target]");
      await evaluate('document.querySelector("[data-browser-target]")?.removeAttribute("data-browser-target")');
    };
    const inPage = async expression => {
      const result = await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression });
      assert.ok(!result.exceptionDetails, "Browser request failed.");
      return result.result.value;
    };
    // The page's own same-origin bridge, called as the page calls it: the CSRF token only on writes, never an actor.
    const bridge = (path, payload) => inPage(`(async () => {
      const init = { cache: "no-store", redirect: "error" };
      if (${JSON.stringify(payload !== undefined)}) {
        const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
        Object.assign(init, { method: "POST", body: ${JSON.stringify(JSON.stringify(payload ?? null))},
          headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": session.csrf_token } });
      }
      const response = await fetch(${JSON.stringify(path)}, init);
      return { status: response.status, cache: response.headers.get("Cache-Control") ?? "", body: await response.json().catch(() => null) };
    })()`);
    const refused = (reply, statuses, label) => {
      assert.ok(statuses.includes(reply.status), `${label}: refused (${reply.status})`);
      assert.match(reply.cache, /\bno-store\b/, `${label}: refusal is no-store`);
    };
    const sessionView = () => inPage(`(async () => {
      const response = await fetch("/api/operator/session", { cache: "no-store" });
      const view = response.ok ? await response.json() : null;
      return { status: response.status, operator: view?.account.operator_id, administrator: view?.administrator,
        sites: view?.sites.map(grant => [grant.site_id, grant.role]) };
    })()`);
    const signIn = async role => {
      await navigateFresh(origin + "/");
      await enterWorkspace(credentials[role].username, credentials[role].password);
      const view = await sessionView();
      assert.equal(view.status, 200);
      assert.equal(view.operator, operatorId(role), `The ${role} session belongs to the seeded account.`);
      assert.equal(await evaluate('document.cookie.includes("__Host-oaw_session")'), false, "Session cookie remains HttpOnly.");
      return view;
    };
    const signOut = async () => {
      const status = await inPage(`(async () => {
        const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
        return (await fetch("/api/operator/logout", { method: "POST", cache: "no-store", redirect: "error",
          headers: { "X-OpenAssetWatch-CSRF": session.csrf_token } })).status;
      })()`);
      assert.equal(status, 204);
      await navigateFresh(origin + "/");
      await waitFor(atEntry, "standalone entry after sign-out");
    };
    const duplicatesRoute = site => "/asset-duplicates" + siteQuery(site);
    const retestRoute = site => "/remediation/retests" + siteQuery(site);
    const notificationsRoute = site => "/remediation/notifications" + siteQuery(site);
    const retestPanel = 'section[aria-label="Remediation retest queue"]';
    const requestForm = 'form[aria-label="Request a retest"]';
    const candidateRows = 'table[aria-label="Duplicate candidates"] tbody tr';
    const duplicatesReady = 'document.querySelector("main h1")?.textContent === "Duplicate assets"';
    const notificationsReady = 'Boolean(document.querySelector("#rn-outbox"))';
    const caption = () => evaluate(`document.querySelector(${JSON.stringify(`${retestPanel} caption`)})?.textContent ?? ""`);
    const cells = section => evaluate(`[...document.querySelectorAll(${JSON.stringify(`section[aria-labelledby="${section}"] tbody tr`)})]
      .map(row => [...row.cells].map(cell => cell.textContent))`);
    const candidates = () => evaluate(`[...document.querySelectorAll(${JSON.stringify(candidateRows)})].map(row => row.innerText.trim())`);
    const notice = manifest.notification;
    const historyRow = ["Remediation work opened", `${manifest.work_item_id} r1`, "queued", String(notice.replay_count), "1 pending"];
    const openNotifications = async target => {
      await navigateFresh(origin + notificationsRoute(target));
      await waitFor(() => evaluate(notificationsReady), `notifications for ${target}`);
      await waitFor(async () => (await cells("rn-history")).length > 0, "notification history loaded");
    };
    const openDuplicates = async target => {
      await navigateFresh(origin + duplicatesRoute(target));
      await waitFor(async () => await evaluate(duplicatesReady) && (await evaluate(`document.querySelectorAll(${JSON.stringify(candidateRows)}).length`)) > 0,
        `duplicate review for ${target}`);
    };
    const openRetests = async (target, total) => {
      await navigateFresh(origin + retestRoute(target));
      await waitFor(async () => await caption() === `${total} retest${total === 1 ? "" : "s"}`, `${total} retests for ${target}`);
    };
    const overviewFallback = label => waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), label);
    const moduleLinksShown = () => evaluate(`[...document.querySelectorAll(".workspace-navigation-desktop a")]
      .map(link => [link.textContent, link.getAttribute("href")]).filter(([, href]) => /^\\/(asset-duplicates|remediation\\/)/.test(href))`);
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 844, deviceScaleFactor: 1, mobile: false });

    // Binding before any write: the seeded administrator's server-generated account and a catalog of only the synthetic sites.
    const binding = await signIn("administrator");
    assert.equal(binding.administrator, true);
    assert.deepEqual(binding.sites.map(([id]) => id).sort(), [primary, foreign], "The backend holds only the synthetic seeded sites.");
    await signOut();

    // A site viewer reads all three modules for the granted site only, and every write is refused by the real backend.
    const viewer = await signIn("viewer");
    assert.deepEqual(viewer.sites, [[primary, "viewer"]]);
    const workRoute = `/workspaces/work?${new URLSearchParams({ site: primary, tab: "work-items" })}`;
    await navigateFresh(origin + workRoute);
    await waitFor(async () => (await moduleLinksShown()).length === 3, "module links for the granted site");
    assert.deepEqual(await moduleLinksShown(), [["Duplicate review", duplicatesRoute(primary)], ["Retest queue", retestRoute(primary)],
      ["Remediation notifications", notificationsRoute(primary)]]);
    await openDuplicates(primary);
    assert.deepEqual(await candidates(), ["No duplicate candidates in this state."], "No candidate exists before an administrator refresh.");
    assert.ok((await mainText()).includes("Your access is read-only. Merging and dismissal need an administrator."));
    assert.equal(await hasButton("Refresh candidates"), false);
    await openRetests(primary, 0);
    assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(requestForm)}))`), false);
    assert.ok((await evaluate(`document.querySelector(${JSON.stringify(retestPanel)}).innerText`)).includes("Your access is read-only for this site."));
    await openNotifications(primary);
    assert.deepEqual((await cells("rn-history")).map(row => row.slice(1)), [historyRow], "The seeded work event is recorded once and queued.");
    const readerOutbox = await cells("rn-outbox");
    assert.deepEqual(readerOutbox.map(row => row.slice(1, 4)), [["(administrators only)", "pending", `0 / ${notice.max_attempts}`]],
      "Readers see the queued delivery but not its recipient.");
    const settingsText = await evaluate('document.querySelector("#rn-settings").parentElement.innerText');
    assert.ok(settingsText.includes(`Revision ${notice.settings_revision}. Transport: disabled. External channels: off.`), "No transport is configured.");
    assert.equal(await evaluate('document.querySelector("section[aria-labelledby=rn-settings] fieldset").disabled'), true);
    assert.ok((await mainText()).includes("Only an administrator can change notification settings."));
    assert.equal(await hasButton("Dispatch due (test transport)"), false);
    assert.equal(await evaluate('Boolean(document.querySelector("#rn-recipients, #rn-audit"))'), false);
    const guard = await bridge(`/remediation/retests/api?${new URLSearchParams({ site_id: primary, finding_id: findingId("replay") })}`);
    assert.equal(guard.status, 200);
    assert.deepEqual([guard.body.finding.site_id, guard.body.finding.status], [primary, "active"]);
    const replayRequest = { action: "create", site_id: primary, finding_id: findingId("replay"), idempotency_key: "bcd-browser-replay-0001",
      method: "manual-check", expected_finding_status: guard.body.finding.status, expected_finding_updated_at: guard.body.finding.updated_at };
    refused(await bridge("/remediation/retests/api", replayRequest), [403], "viewer retest request");
    refused(await bridge("/remediation/notifications/bridge", { action: "settings", site_id: primary, enabled: false,
      event_types: ["work_item_created"], expected_revision: notice.settings_revision }), [403], "viewer settings change");
    refused(await bridge("/asset-duplicates/api", { action: "refresh", site_id: primary }), [403], "viewer duplicate refresh");
    // Another site: no module page renders and no module request starts; direct bridge reads are refused by the backend.
    let before = bridgeTraffic.length;
    for (const target of [duplicatesRoute(foreign), retestRoute(foreign), notificationsRoute(foreign)]) {
      await navigateFresh(origin + target);
      await overviewFallback(`${target} falls back to Overview`);
    }
    assert.equal(bridgeTraffic.length, before, "No module request starts for an ungranted site.");
    refused(await bridge(`/remediation/notifications/bridge?${new URLSearchParams({ site_id: foreign, view: "events" })}`), [403, 404], "foreign notification history");
    refused(await bridge(`/asset-duplicates/api?${new URLSearchParams({ view: "candidates", site_id: foreign, state: "all", offset: "0" })}`), [403, 404], "foreign duplicate candidates");
    const foreignGuard = await bridge(`/remediation/retests/api?${new URLSearchParams({ site_id: foreign, finding_id: findingId("foreign") })}`);
    refused(foreignGuard, [403, 404], "foreign finding guard");
    assert.equal(foreignGuard.body?.finding, undefined);
    await signOut();

    // A responder requests a retest through the form, and replays one idempotent write through the real bridge.
    const responder = await signIn("responder");
    assert.deepEqual(responder.sites, [[primary, "responder"]]);
    await openRetests(primary, 0);
    const requestRetest = async finding => {
      await waitFor(() => evaluate(`[...document.querySelectorAll(${JSON.stringify(`${requestForm} input, ${requestForm} button`)})]
        .every(control => !control.disabled) && document.querySelector(${JSON.stringify(`${requestForm} input`)}).value === ""`), "retest request form ready");
      await evaluate(`document.querySelector(${JSON.stringify(`${requestForm} input`)}).focus()`);
      await call("Input.insertText", { text: finding });
      await activate(`${requestForm} button`);
    };
    const retestText = () => evaluate(`document.querySelector(${JSON.stringify(retestPanel)})?.innerText ?? ""`);
    await requestRetest(findingId("ui"));
    await waitFor(async () => (await retestText()).includes("Retest requested.") && await caption() === "1 retest", "retest requested through the form");
    await waitFor(() => evaluate('/^Retest rrt_[0-9a-f]{32}$/.test(document.querySelector("section[aria-label=\\"Selected retest\\"] h3")?.textContent ?? "")'), "requested retest opened");
    const uiRequest = (await evaluate('document.querySelector("section[aria-label=\\"Selected retest\\"] h3").textContent')).slice("Retest ".length);
    assert.match(await evaluate('document.querySelector("section[aria-label=\\"Selected retest\\"]").innerText'),
      new RegExp(`requested\\s+queued by ${operatorId("responder")}`), "The server records the signed-in responder as the actor.");
    await requestRetest(findingId("ui"));
    await waitFor(async () => (await retestText()).includes("This finding already has an active retest."), "second request for an active retest refused");
    assert.equal(await caption(), "1 retest");
    const created = await bridge("/remediation/retests/api", replayRequest);
    assert.equal(created.status, 201);
    assert.match(created.cache, /\bno-store\b/);
    assert.equal(created.body.replayed, false);
    assert.match(created.body.request.request_id, /^rrt_[0-9a-f]{32}$/);
    assert.notEqual(created.body.request.request_id, uiRequest);
    const replayed = await bridge("/remediation/retests/api", replayRequest);
    assert.equal(replayed.status, 200);
    assert.match(replayed.cache, /\bno-store\b/);
    assert.deepEqual([replayed.body.replayed, replayed.body.request.request_id], [true, created.body.request.request_id],
      "A replayed key returns the recorded retest instead of creating another.");
    refused(await bridge("/remediation/retests/api", { ...replayRequest, site_id: foreign, finding_id: findingId("foreign"),
      idempotency_key: "bcd-browser-foreign-0001" }), [403, 404], "foreign-site retest request");
    const smuggled = await bridge("/remediation/retests/api", { ...replayRequest, idempotency_key: "bcd-browser-actor-0001", actor_id: operatorId("viewer") });
    assert.equal(smuggled.status, 400, "An actor field is refused at the bridge.");
    await openRetests(primary, 2);
    // Queuing and replaying retests is not verification: the notification history still holds only the seeded event.
    await openNotifications(primary);
    assert.deepEqual((await cells("rn-history")).map(row => row.slice(1)), [historyRow]);
    assert.equal((await cells("rn-outbox")).length, 1);
    await openDuplicates(primary);
    assert.equal(await hasButton("Refresh candidates"), false);
    await signOut();

    // A site reviewer may request retests but neither refreshes duplicates nor changes notification settings.
    const reviewer = await signIn("reviewer");
    assert.deepEqual(reviewer.sites, [[primary, "reviewer"]]);
    await openRetests(primary, 2);
    assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(requestForm)}))`), true);
    await openDuplicates(primary);
    assert.ok((await mainText()).includes("Your access is read-only. Merging and dismissal need an administrator."));
    assert.equal(await hasButton("Refresh candidates"), false);
    refused(await bridge("/asset-duplicates/api", { action: "refresh", site_id: primary }), [403], "reviewer duplicate refresh");
    await openNotifications(primary);
    assert.equal(await evaluate('document.querySelector("section[aria-labelledby=rn-settings] fieldset").disabled'), true);
    await signOut();

    // The administrator refreshes candidates from the seeded evidence and changes settings; nothing is merged or dispatched.
    await signIn("administrator");
    await openDuplicates(primary);
    await pressButton("Refresh candidates");
    await waitFor(async () => await statusText("main") === "Candidates refreshed from current evidence.", "candidate refresh");
    const [pairA, pairB] = manifest.duplicates.asset_ids;
    await waitFor(async () => (await candidates()).some(row => row.includes(pairA) && row.includes(pairB)), "refreshed candidate listed");
    const listed = await candidates();
    assert.equal(listed.length, 1, "Exactly the seeded pair is a candidate.");
    assert.ok(listed[0].includes(`${manifest.duplicates.confidence} (`) && listed[0].includes(`${manifest.duplicates.signal}:`));
    assert.ok(await hasButton("Review") && await hasButton("Keep separate"));
    assert.ok((await mainText()).includes("No merges recorded for this site."), "Refreshing merges nothing.");
    await openDuplicates(foreign);
    await pressButton("Refresh candidates");
    await waitFor(async () => await statusText("main") === "Candidates refreshed from current evidence.", "foreign-site candidate refresh");
    await waitFor(async () => JSON.stringify(await candidates()) === JSON.stringify(["No duplicate candidates in this state."]), "no cross-site candidate");
    assert.equal((await mainText()).includes(manifest.duplicates.foreign_asset_id), false);
    await openRetests(primary, 2);
    await openNotifications(primary);
    await waitFor(() => evaluate('Boolean(document.querySelector("#rn-recipients"))'), "recipient list for the administrator");
    assert.ok((await evaluate('document.querySelector("section[aria-labelledby=rn-recipients]").innerText')).includes(notice.recipient_operator_id));
    assert.deepEqual((await cells("rn-outbox")).map(row => row.slice(1, 3)), [[notice.recipient_operator_id, "pending"]]);
    assert.equal(await hasButton("Dispatch due (test transport)"), true, "Dispatch is offered to the administrator and deliberately never pressed.");
    await evaluate(`[...document.querySelectorAll("section[aria-labelledby=rn-settings] label")]
      .find(label => label.textContent.trim() === "Verification recorded").querySelector("input").setAttribute("data-browser-target", "")`);
    await evaluate('document.querySelector("[data-browser-target]").click(); document.querySelector("[data-browser-target]").removeAttribute("data-browser-target")');
    await pressButton("Save settings");
    await waitFor(async () => await statusText("main") === "Notification settings saved.", "settings saved by the administrator");
    await waitFor(async () => (await evaluate('document.querySelector("#rn-settings")?.parentElement?.innerText ?? ""')).includes(`Revision ${notice.settings_revision + 1}.`), "settings revision advanced");
    assert.ok((await cells("rn-audit")).some(row => row[2] === operatorId("administrator") && row[3] === String(notice.settings_revision + 1)),
      "The audit records the administrator's change.");
    assert.deepEqual((await cells("rn-history")).map(row => row.slice(1)), [historyRow]);
    assert.deepEqual((await cells("rn-outbox")).map(row => row.slice(2, 4)), [["pending", `0 / ${notice.max_attempts}`]], "Nothing was dispatched.");
    // The narrow layout renders each module page from the same real data.
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
    await openDuplicates(primary);
    await capture("bcd-real-duplicates", 390);
    await openRetests(primary, 2);
    await capture("bcd-real-retests", 390);
    await openNotifications(primary);
    await capture("bcd-real-notifications", 390);
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 844, deviceScaleFactor: 1, mobile: false });
    await signOut();

    const bridgeRequests = bridgeTraffic.filter(entry => entry.kind === "request");
    const bridgeResponses = bridgeTraffic.filter(entry => entry.kind === "response");
    for (const path of moduleBridges) assert.ok(bridgeResponses.some(entry => entry.path === path), `${path} was exercised`);
    assert.deepEqual(bridgeResponses.filter(entry => !/\bno-store\b/.test(entry.cacheControl) || entry.nosniff !== "nosniff" || entry.cached), [],
      "Every module bridge reply is no-store and nosniff, and none is served from a cache.");
    assert.deepEqual(bridgeRequests.filter(entry => entry.headerNames.some(name => /^(authorization|x-openassetwatch-.*token)$/.test(name))), []);
    assert.deepEqual(bridgeRequests.filter(entry => entry.method === "POST" && !entry.headerNames.includes("x-openassetwatch-csrf")), []);
    assert.equal(interceptedRequests, 0, "No browser request was intercepted or fulfilled synthetically.");
    bcdReceipt = { retest_requests: { form: uiRequest, bridge: created.body.request.request_id }, bridge_exchanges: bridgeResponses.length,
      settings_revision: notice.settings_revision + 1, work_item_id: manifest.work_item_id };
  }
  const lSteps = [];
  let lReceipt, lFinal, lRoles, lWidths;
  if (lSeed) {
    // Real-API reviewed suppression acceptance (EXPERIMENTAL): the seeded synthetic backend under the product role
    // mapping, real sessions per role, the real entry gate, page and same-origin bridge, and real backend answers.
    // Nothing is intercepted. The only writes the backend accepts are made through the rendered form and buttons;
    // every bridge call made directly is a refusal control and must change nothing.
    const { manifest, credentials } = lSeed;
    const primary = manifest.sites.primary;
    const foreign = manifest.sites.foreign;
    const target = manifest.findings.primary;
    const foreignFinding = manifest.findings.foreign;
    const unknownFinding = manifest.findings.unknown.finding_id;
    const operatorId = role => manifest.operators[role].operator_id;
    const displayName = role => manifest.operators[role].display_name;
    const runId = randomBytes(4).toString("hex");
    const newKey = () => `l-browser-${runId}-${randomBytes(8).toString("hex")}`;
    const rationale = `L browser acceptance ${runId}: the synthetic build banner is misread on this appliance.`;
    const targetPath = `/suppression-review?${new URLSearchParams({ site: primary, finding_id: target.finding_id })}`;
    const findingRead = { op: "finding", site_id: primary, finding_id: target.finding_id };
    const panel = 'section[aria-label="Suppression review"]';
    const card = `${panel} article[aria-label^="Suppression review srv_"]`;
    const proposalForm = `${panel} form[aria-label="Suppression proposal"]`;
    const exercised = [];
    const widths = [];
    const viewport = async width => {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: false });
      if (!widths.includes(width)) widths.push(width);
    };
    const routeNow = () => evaluate("location.pathname + location.search");
    const navigateFresh = async url => {
      await evaluate("window.__oawPreviousDocument = true");
      await call("Page.navigate", { url });
      await waitFor(() => evaluate("!window.__oawPreviousDocument && document.readyState !== 'loading'").catch(() => false), `fresh document for ${url}`);
    };
    const inPage = async expression => {
      const result = await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression });
      assert.ok(!result.exceptionDetails, "Browser request failed.");
      return result.result.value;
    };
    // The page's own same-origin bridge, called as the page calls it: the session CSRF token only on writes, never an actor.
    const bridgeRead = query => inPage(`(async () => {
      const response = await fetch(${JSON.stringify(`/suppression-review/bridge?${new URLSearchParams(query)}`)}, { cache: "no-store", redirect: "error" });
      return { status: response.status, cache: response.headers.get("Cache-Control") ?? "", body: await response.json().catch(() => null) };
    })()`);
    const bridgeWrite = (body, { csrf = true } = {}) => inPage(`(async () => {
      const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json().catch(() => ({}));
      const headers = { "Content-Type": "application/json" };
      if (${csrf} && typeof session.csrf_token === "string") headers["X-OpenAssetWatch-CSRF"] = session.csrf_token;
      const response = await fetch("/suppression-review/bridge", { method: "POST", cache: "no-store", redirect: "error", headers,
        body: ${JSON.stringify(JSON.stringify(body))} });
      return { status: response.status, cache: response.headers.get("Cache-Control") ?? "", body: await response.json().catch(() => null) };
    })()`);
    const answered = (reply, label) => {
      assert.equal(reply.status, 200, `${label}: answered`);
      assert.match(reply.cache, /\bno-store\b/, `${label}: answer is no-store`);
      return reply.body;
    };
    const refused = (reply, status, code, label, withheld = []) => {
      assert.deepEqual([reply.status, reply.body?.code], [status, code], `${label}: refused`);
      assert.match(reply.cache, /\bno-store\b/, `${label}: refusal is no-store`);
      assert.deepEqual(Object.keys(reply.body ?? {}).filter(name => name !== "detail" && name !== "code"), [], `${label}: only a refusal is returned`);
      const text = JSON.stringify(reply.body);
      for (const value of [target.title, foreignFinding.title, "srv_", "opr_", ...withheld]) assert.equal(text.includes(value), false, `${label}: nothing is disclosed`);
    };
    const proposal = (digest, revision) => ({ action: "propose", site_id: primary, idempotency_key: newKey(), finding_id: target.finding_id,
      expected_subject_digest: digest, expected_revision: revision, rationale, owner_id: operatorId("reviewer"),
      review_by: `${manifest.window.review_by}T23:59:59Z`, expires_at: `${manifest.window.expires_at}T23:59:59Z`,
      citations: [{ evidence_ref: target.evidence[0].evidence_ref, evidence_type: target.evidence[0].evidence_type, source: target.evidence[0].source }] });
    const anyDigest = `sha256:${"0".repeat(64)}`;
    const sessionOperator = () => inPage(`(async () => {
      const response = await fetch("/api/operator/session", { cache: "no-store" });
      return response.ok ? (await response.json()).account?.operator_id : response.status;
    })()`);
    const atSignIn = () => evaluate('document.querySelector("main.operator-entry h1")?.textContent === "Operator sign-in"');
    const assertNothingProtected = async (label, withheld = []) => {
      assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(panel)}))`), false, `${label}: no suppression review markup`);
      const html = await evaluate("document.documentElement.outerHTML");
      for (const value of [target.title, ...target.evidence.map(item => item.evidence_ref), rationale, ...withheld]) {
        assert.equal(html.includes(value), false, `${label}: no protected value in the document`);
      }
    };
    const findButton = (scope, label) => `[...document.querySelectorAll(${JSON.stringify(`${scope} button`)})]
      .find(button => button.textContent.trim() === ${JSON.stringify(label)} && !button.disabled && button.getClientRects().length)`;
    const pressButton = async (scope, label) => {
      await waitFor(() => evaluate(`Boolean(${findButton(scope, label)})`), `${label} button`);
      await evaluate(`${findButton(scope, label)}.focus()`);
      await key("Enter", 13);
    };
    // A real pointer click at the element's centre.
    const click = async expression => {
      const box = await evaluate(`(() => {
        const node = ${expression};
        node.scrollIntoView({ block: "center" });
        const rect = node.getBoundingClientRect();
        return { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 };
      })()`);
      for (const type of ["mousePressed", "mouseReleased"]) await call("Input.dispatchMouseEvent", { type, x: box.x, y: box.y, button: "left", clickCount: 1 });
    };
    const statusText = () => evaluate(`document.querySelector(${JSON.stringify(`${panel} > p[role=status]`)})?.textContent ?? null`);
    const panelState = () => evaluate(`(() => {
      const root = document.querySelector(${JSON.stringify(panel)});
      if (!root) return null;
      const part = label => root.querySelector('section[aria-label="' + label + '"]')?.textContent ?? null;
      return { finding: part("Finding state"), decision: part("Risk decision"), verification: part("Technical verification"),
        disposition: part("Suppression disposition"), text: root.textContent,
        prepare: [...root.querySelectorAll("button")].some(button => button.textContent.trim() === "Prepare a false-positive proposal"),
        cards: [...document.querySelectorAll(${JSON.stringify(card)})].map(node => ({ id: node.getAttribute("aria-label").slice(19),
          status: node.querySelector("h4")?.textContent ?? "", details: node.querySelector("dl")?.textContent ?? "",
          buttons: [...node.querySelectorAll("button")].map(button => button.textContent.trim()) })) };
    })()`);
    const waitForPanel = (disposition, statuses, label) => waitFor(async () => {
      const state = await panelState();
      return state?.disposition?.includes(disposition) && JSON.stringify(state.cards.map(item => item.status)) === JSON.stringify(statuses)
        ? state : false;
    }, label);
    // The finding's own state, its risk decision and its technical verification never change with a suppression, and
    // nothing is presented as verified.
    const authoritativeShown = (state, label) => {
      assert.ok(state.finding.includes(target.title) && state.finding.includes("Status: active"), `${label}: finding state unchanged`);
      assert.ok(state.decision.includes("Band: plan; prioritization included."), `${label}: risk decision unchanged`);
      assert.ok(state.verification.includes("Current technical verification: unknown.") && state.verification.includes("No recorded outcome."),
        `${label}: technical verification unknown`);
      assert.equal(/\bverified\b/i.test(state.text), false, `${label}: nothing is claimed verified`);
    };
    const signIn = async (role, landing = targetPath) => {
      await navigateFresh(origin + targetPath);
      await waitFor(atSignIn, `${role} sign-in entry`);
      await assertNoShell(`before ${role} signs in`);
      await assertNothingProtected(`before ${role} signs in`);
      await entryFill("username", credentials[role].username);
      await entryFill("password", credentials[role].password);
      await activate(entrySubmit);
      await waitFor(async () => !await atEntry() && await routeNow() === landing, `${role} lands on ${landing}`);
      assert.equal(await sessionOperator(), operatorId(role), `The ${role} session belongs to the seeded account.`);
      assert.equal(await evaluate('document.cookie.includes("__Host-oaw_session")'), false, "Session cookie remains HttpOnly.");
      if (!exercised.includes(role)) exercised.push(role);
    };
    // Sign-out through the shared shell: Overview, Account, Operator account, Sign out, Confirm sign-out.
    const signOut = async role => {
      await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 844, deviceScaleFactor: 1, mobile: false });
      await navigateFresh(`${origin}/`);
      await activate("button.account-control");
      await activate('#header-account a[href*="tab=account"]');
      await waitFor(() => evaluate('Boolean(document.querySelector(".operator-settings"))'), `${role} account page`);
      await pressButton(".operator-settings .workspace-controls", "Sign out");
      await pressButton("body", "Confirm sign-out");
      await waitFor(async () => await evaluate("location.pathname") === "/" && await atEntry(), `entry after ${role} signs out`);
      await assertNoShell(`after ${role} signs out`);
      assert.equal(await sessionOperator(), 401, `The ${role} session ended.`);
    };

    // Anonymous: the protected route renders only the entry, and the bridge refuses without a session.
    await viewport(1280);
    await navigateFresh(origin + targetPath);
    await waitFor(atSignIn, "anonymous sign-in entry");
    await assertNoShell("for an anonymous request");
    await assertNothingProtected("for an anonymous request");
    refused(await bridgeRead(findingRead), 401, "authentication_required", "anonymous read");
    refused(await bridgeWrite(proposal(anyDigest, 0)), 401, "authentication_required", "anonymous write");
    lSteps.push("anonymous entry without protected markup");

    // An operator without any grant is returned to Overview and refused like an unknown site.
    await signIn("unentitled", "/");
    await assertNothingProtected("for the unentitled operator");
    refused(await bridgeRead(findingRead), 404, undefined, "unentitled finding");
    refused(await bridgeRead({ op: "preview", site_id: primary, finding_id: target.finding_id }), 404, undefined, "unentitled preview");
    refused(await bridgeRead({ op: "list", site_id: primary }), 404, undefined, "unentitled list");
    refused(await bridgeWrite(proposal(anyDigest, 0)), 404, undefined, "unentitled proposal");
    await navigateFresh(origin + targetPath);
    await waitFor(async () => await routeNow() === "/", "unentitled request returns to Overview");
    await assertNothingProtected("after the unentitled operator asks for the review");
    await signOut("unentitled");
    lSteps.push("unentitled refused without disclosure");

    // Another site's reviewer: the primary site and finding are indistinguishable from unknown ones.
    await signIn("foreign", "/");
    await assertNothingProtected("for the foreign reviewer");
    refused(await bridgeRead(findingRead), 404, undefined, "foreign reviewer on the primary site");
    refused(await bridgeRead({ op: "finding", site_id: foreign, finding_id: target.finding_id }), 404, undefined, "primary finding through the foreign site");
    refused(await bridgeRead({ op: "preview", site_id: foreign, finding_id: target.finding_id }), 404, undefined, "primary preview through the foreign site");
    refused(await bridgeRead({ op: "finding", site_id: foreign, finding_id: unknownFinding }), 404, undefined, "unknown finding");
    refused(await bridgeWrite(proposal(anyDigest, 0)), 404, undefined, "foreign proposal on the primary site");
    const own = answered(await bridgeRead({ op: "finding", site_id: foreign, finding_id: foreignFinding.finding_id }), "foreign reviewer's own finding");
    assert.deepEqual([own.finding.status, own.suppression.state, own.records.length], ["active", "none", 0]);
    await signOut("foreign");
    lSteps.push("foreign reviewer refused without disclosure");

    // Viewer and responder read the separate states and get no review controls; a forced write is refused.
    for (const role of ["viewer", "responder"]) {
      await signIn(role);
      const state = await waitForPanel("No reviewed suppression applies.", [], `${role} view`);
      authoritativeShown(state, `${role} before any review`);
      assert.equal(state.prepare, false, `A ${role} is offered no proposal.`);
      refused(await bridgeRead({ op: "preview", site_id: primary, finding_id: target.finding_id }), 403, "permission_denied", `${role} preview`);
      refused(await bridgeWrite(proposal(anyDigest, 0)), 403, "permission_denied", `${role} proposal`);
      await signOut(role);
    }
    lSteps.push("viewer and responder read-only");

    // The reviewer proposes through the rendered form, citing current evidence with an owner and a future window.
    await signIn("reviewer");
    let state = await waitForPanel("No reviewed suppression applies.", [], "reviewer view");
    authoritativeShown(state, "before the proposal");
    assert.ok(state.prepare, "A reviewer is offered a proposal.");
    const preview = answered(await bridgeRead({ op: "preview", site_id: primary, finding_id: target.finding_id }), "reviewer preview");
    assert.deepEqual([preview.evidence.map(item => item.evidence_ref), preview.subject_revision, preview.proposal_allowed],
      [target.evidence.map(item => item.evidence_ref), 0, true]);
    refused(await bridgeWrite(proposal(preview.subject_digest, preview.subject_revision), { csrf: false }), 403, "csrf_failed", "proposal without the CSRF token");
    assert.equal(answered(await bridgeRead(findingRead), "finding after the refused write").records.length, 0, "A refused write records nothing.");
    await pressButton(panel, "Prepare a false-positive proposal");
    await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(proposalForm)}))`), "proposal form");
    const cited = target.evidence[0].evidence_ref;
    const citation = `[...document.querySelectorAll(${JSON.stringify(`${proposalForm} fieldset label`)})]
      .find(label => label.textContent.trim().startsWith(${JSON.stringify(`${cited} (`)})).querySelector('input[type="checkbox"]')`;
    await click(citation);
    await waitFor(() => evaluate(`${citation}.checked && [...document.querySelectorAll(${JSON.stringify(`${proposalForm} input[type="checkbox"]`)})]
      .filter(input => input.checked).length === 1`), "one cited evidence record");
    await evaluate(`document.querySelector(${JSON.stringify(`${proposalForm} textarea`)}).focus()`);
    await call("Input.insertText", { text: rationale });
    assert.equal(await evaluate(`document.querySelector(${JSON.stringify(`${proposalForm} input[pattern]`)}).value`), operatorId("reviewer"),
      "The owner defaults to the signed-in reviewer.");
    const dateField = label => `[...document.querySelectorAll(${JSON.stringify(`${proposalForm} label`)})]
      .find(node => node.textContent.startsWith(${JSON.stringify(label)})).querySelector('input[type="date"]')`;
    for (const [label, value] of [["Review by", manifest.window.review_by], ["Expires", manifest.window.expires_at]]) {
      await evaluate(`(() => {
        const input = ${dateField(label)};
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, ${JSON.stringify(value)});
        input.dispatchEvent(new Event("input", { bubbles: true }));
      })()`);
      await waitFor(async () => await evaluate(`${dateField(label)}.value`) === value, `${label} date kept`);
    }
    assert.equal(await evaluate(`document.querySelector(${JSON.stringify(`${proposalForm} textarea`)}).value`), rationale);
    await activate(`${proposalForm} button[type="submit"]`);
    await waitFor(async () => await statusText() === "Suppression review saved.", "proposal saved");
    state = await waitForPanel("No reviewed suppression applies.", ["proposed"], "proposed review shown");
    authoritativeShown(state, "after the proposal");
    const reviewId = state.cards[0].id;
    assert.match(reviewId, /^srv_[0-9a-f]{32}$/);
    assert.equal(state.cards[0].buttons.includes("Approve as second reviewer"), false, "The issuer is not offered approval.");
    assert.ok(state.cards[0].details.includes(rationale) && state.cards[0].details.includes(displayName("reviewer")), "The proposal shows its rationale and issuer.");
    const proposed = answered(await bridgeRead({ op: "detail", site_id: primary, review_id: reviewId }), "proposed detail");
    assert.deepEqual([proposed.status, proposed.revision, proposed.issuer.operator_id, proposed.owner.operator_id, proposed.citations.map(item => item.evidence_ref),
      proposed.review_by.slice(0, 10), proposed.expires_at.slice(0, 10)],
    ["proposed", 1, operatorId("reviewer"), operatorId("reviewer"), [cited], manifest.window.review_by, manifest.window.expires_at]);
    const approve = revision => ({ action: "approve", site_id: primary, review_id: reviewId, idempotency_key: newKey(), expected_revision: revision });
    refused(await bridgeWrite(approve(1)), 403, "self_approval", "self-approval", [reviewId]);
    refused(await bridgeWrite(approve(2)), 409, "revision_conflict", "stale revision", [reviewId]);
    assert.deepEqual((({ status, revision }) => [status, revision])(answered(await bridgeRead({ op: "detail", site_id: primary, review_id: reviewId }),
      "detail after refusals")), ["proposed", 1], "Refused approvals change nothing.");
    await signOut("reviewer");
    lSteps.push("reviewer proposal through the form with current evidence", "self-approval and stale revision refused");

    // A second reviewer approves through the rendered button; the immutable history records both actions.
    await signIn("second_reviewer");
    state = await waitForPanel("No reviewed suppression applies.", ["proposed"], "second reviewer sees the proposal");
    assert.ok(state.cards[0].buttons.includes("Approve as second reviewer"), "A second reviewer is offered approval.");
    refused(await bridgeWrite(approve(1), { csrf: false }), 403, "csrf_failed", "approval without the CSRF token", [reviewId]);
    await pressButton(card, "Approve as second reviewer");
    await waitFor(async () => await statusText() === "Suppression review saved.", "approval saved");
    state = await waitForPanel("Reviewed false positive (applies now).", ["effective"], "approved review applies");
    authoritativeShown(state, "after approval");
    assert.ok(state.cards[0].details.includes(displayName("second_reviewer")), "The approver is shown.");
    await pressButton(card, "Show history");
    const historyLines = await waitFor(async () => {
      const lines = await evaluate(`[...document.querySelectorAll(${JSON.stringify(`${card} ol[aria-label="Immutable history"] li`)})]
        .map(item => item.textContent.replace(/ on [^ ]+$/, ""))`);
      return lines.length === 2 ? lines : false;
    }, "immutable history");
    assert.deepEqual(historyLines, [`Revision 2: approved by ${displayName("second_reviewer")} (reviewer)`,
      `Revision 1: proposed by ${displayName("reviewer")} (reviewer)`]);
    refused(await bridgeWrite(approve(1)), 409, "revision_conflict", "replayed approval", [reviewId]);
    await signOut("second_reviewer");
    lSteps.push("second reviewer approval through the button", "immutable history shown");

    // The viewer on a narrow screen sees the effective disposition beside the unchanged states, without controls.
    await viewport(390);
    await signIn("viewer");
    state = await waitForPanel("Reviewed false positive (applies now).", ["effective"], "viewer on a narrow screen");
    authoritativeShown(state, "viewer on a narrow screen");
    assert.deepEqual([state.prepare, state.cards[0].buttons], [false, ["Show history"]], "A viewer gets no review controls.");
    refused(await bridgeWrite({ action: "revoke", site_id: primary, review_id: reviewId, idempotency_key: newKey(), expected_revision: 2,
      reason: "Viewer attempt" }), 403, "permission_denied", "viewer revoke", [reviewId]);
    await signOut("viewer");
    lSteps.push("viewer narrow-screen read without controls");

    // The administrator reads the final state; sign-out then hides every protected value.
    await signIn("administrator");
    state = await waitForPanel("Reviewed false positive (applies now).", ["effective"], "administrator view");
    authoritativeShown(state, "administrator view");
    const view = answered(await bridgeRead(findingRead), "final finding view");
    const detail = answered(await bridgeRead({ op: "detail", site_id: primary, review_id: reviewId }), "final detail");
    const history = answered(await bridgeRead({ op: "history", site_id: primary, review_id: reviewId }), "final history");
    lFinal = {
      review: { status: detail.status, stored_state: detail.stored_state, revision: detail.revision,
        issuer: detail.issuer.operator_id === operatorId("reviewer") ? "reviewer" : "unexpected",
        approver: detail.approver?.operator_id === operatorId("second_reviewer") ? "second_reviewer" : "unexpected",
        citations: detail.citations.map(item => item.evidence_ref) },
      history: history.items.map(item => [item.revision, item.action, item.actor_role]),
      suppression: view.suppression.state,
      finding: view.finding.status,
      decision: { action_band: view.decision.action_band, prioritization_excluded: view.decision.prioritization_excluded },
      verification: { state: view.verification.state, last_recorded: view.verification.last_recorded },
    };
    assert.deepEqual(lFinal, {
      review: { status: "effective", stored_state: "approved", revision: 2, issuer: "reviewer", approver: "second_reviewer", citations: [cited] },
      history: [[2, "approved", "reviewer"], [1, "proposed", "reviewer"]],
      suppression: "reviewed_false_positive", finding: "active", decision: { action_band: "plan", prioritization_excluded: false },
      verification: { state: "unknown", last_recorded: null },
    });
    assert.equal(view.suppression.applicable?.review_id, reviewId);
    await signOut("administrator");
    await navigateFresh(origin + targetPath);
    await waitFor(atSignIn, "entry after sign-out");
    await assertNoShell("after sign-out");
    await assertNothingProtected("after sign-out", [reviewId]);
    refused(await bridgeRead(findingRead), 401, "authentication_required", "read after sign-out", [reviewId]);
    lSteps.push("administrator final read", "sign-out hides state");

    // Every bridge exchange the page made was answered, no-store, and scoped to a seeded site; the only accepted
    // writes are the form proposal and the button approval.
    const exchanges = await waitFor(() => {
      const list = [...lBridge.values()];
      return list.every(item => item.status !== undefined) ? list : false;
    }, "bridge answers");
    for (const exchange of exchanges) {
      assert.match(exchange.cache, /\bno-store\b/, "Every bridge answer is no-store.");
      assert.ok([primary, foreign].includes(exchange.site), "Every bridge exchange names a seeded site.");
    }
    const count = list => list.reduce((counts, item) => ({ ...counts, [item]: (counts[item] ?? 0) + 1 }), {});
    const accepted = exchanges.filter(item => item.method === "POST" && item.status === 200).length;
    assert.equal(accepted, 2, "Exactly the form proposal and the button approval were accepted.");
    lReceipt = {
      bridge: count(exchanges.map(item => item.method)),
      statuses: Object.fromEntries(Object.entries(count(exchanges.map(item => `${item.method} ${item.status}`))).sort(([a], [b]) => a.localeCompare(b))),
      accepted_writes: accepted,
      no_store: exchanges.length,
    };
    lRoles = exercised;
    lWidths = widths;
    assert.deepEqual([...lRoles].sort(), Object.keys(L_ROLES).sort(), "Every seeded role was exercised.");
    assert.deepEqual(lWidths, [1280, 390]);
    assert.deepEqual(lSteps, ["anonymous entry without protected markup", "unentitled refused without disclosure",
      "foreign reviewer refused without disclosure", "viewer and responder read-only", "reviewer proposal through the form with current evidence",
      "self-approval and stale revision refused", "second reviewer approval through the button", "immutable history shown",
      "viewer narrow-screen read without controls", "administrator final read", "sign-out hides state"]);
  }
  if (useFixtures) {
    // License policy through the real page, entry gate and same-origin bridge against the loopback copy of the mounted
    // contracts. Each principal signs in through the standalone entry; no session cookie is set by the harness.
    licenseReauthenticationExpected = true;
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
    const licensePage = target => target ? `/license-policy?${new URLSearchParams({ site: target })}` : "/license-policy";
    const route = () => evaluate("location.pathname + location.search");
    const mainText = () => evaluate('document.querySelector("main")?.textContent ?? ""');
    const licenseMessage = text => waitFor(() => evaluate(`document.querySelector("main .message")?.textContent === ${JSON.stringify(text)}`), text);
    const named = (selector, label) => `[...document.querySelectorAll(${JSON.stringify(selector)})].find(node => node.textContent.trim() === ${JSON.stringify(label)})`;
    const hasNamed = (selector, label) => evaluate(`Boolean(${named(selector, label)})`);
    const press = async (selector, label) => {
      await waitFor(() => evaluate(`(node => Boolean(node) && !node.disabled)(${named(selector, label)})`), `${label} enabled`);
      await evaluate(`${named(selector, label)}.focus()`);
      await key("Enter", 13);
    };
    const typeInto = async (expression, ...lines) => {
      await evaluate(`(${expression}).focus()`);
      for (const [index, line] of lines.entries()) {
        if (index) await key("Enter", 13);
        await call("Input.insertText", { text: line });
      }
    };
    const rowFor = component => `[...document.querySelectorAll("main tbody tr")].find(row => row.cells[1].textContent === ${JSON.stringify(component)})`;
    const rows = () => evaluate('[...document.querySelectorAll("main tbody tr")].map(row => [...row.cells].slice(0, 6).map(cell => cell.textContent)).sort()');
    const licenseLoaded = label => waitFor(async () => {
      const text = await mainText();
      return text.includes("License findings") && (text.includes("No license findings for this site.")
        || await evaluate('Boolean(document.querySelector("main tbody tr"))')) && !await evaluate('Boolean(document.querySelector("main[aria-busy=true]"))');
    }, label).catch(async error => {
      // Diagnostics only: the visible page text and the upstream routes reached, never cookies or tokens.
      console.error(JSON.stringify({ label, page: (await mainText()).slice(0, 600),
        upstream: licenseUpstream.slice(-6).map(entry => [entry.site, entry.rest, entry.status]),
        bridge: licenseResponses.slice(-4) }));
      throw error;
    });
    const signInAt = async (username, target) => {
      await waitFor(atEntry, `entry for ${username}`);
      await assertNoShell(`before ${username} signs in`);
      assert.equal(await evaluate('Boolean(document.querySelector("main .details-list, main table, main textarea"))'), false, "The entry shows no policy data.");
      await entryFill("username", username);
      await entryFill("password", licenseAccounts[username].password);
      await activate(entrySubmit);
      await waitFor(async () => !await atEntry() && await route() === target, `${username} at ${target}`);
    };
    // A new principal: the previous session cookie is dropped and the page itself presents the entry.
    const licenseEnter = async (username, target) => {
      await call("Network.clearBrowserCookies");
      await call("Page.navigate", { url: origin + target });
      await signInAt(username, target);
    };
    const upstreamFor = (siteId, rest) => licenseUpstream.filter(entry => entry.site === siteId && (rest === undefined || entry.rest === rest));
    const sessionsOf = username => [...licenseSessions.values()].filter(entry => entry.username === username);
    // A direct bridge request from the signed-in page with its own CSRF token: what a modified client could send.
    const bridge = async body => (await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression: `(async () => {
      const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
      const reply = await fetch("/license-policy/bridge", { method: "POST", cache: "no-store",
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": session.csrf_token }, body: ${JSON.stringify(JSON.stringify(body))} });
      return { status: reply.status, cache: reply.headers.get("Cache-Control"), body: await reply.json() };
    })()` })).result.value;
    const state = licenseState[site];

    // 1. Administrator, chooser and a write refused for missing recent authentication: nothing is persisted.
    licenseControl.staleLogin = true;
    await licenseEnter("license-admin", licensePage());
    await waitFor(() => evaluate('Boolean(document.querySelector("main nav[aria-label=\'Sites with license policy access\'] a"))'), "administrator site chooser");
    assert.deepEqual(await evaluate('[...document.querySelectorAll("main nav a")].map(link => [link.textContent, link.getAttribute("href")])'),
      [["Fixture site", licensePage(site)], ["Other fixture site", licensePage("another-fixture-site")], ["Second fixture site", licensePage(secondSite)]]);
    await activate(`main nav a[href="${licensePage(site)}"]`);
    await waitFor(async () => await route() === licensePage(site), "chosen site");
    await licenseLoaded("administrator policy page");
    assert.ok((await mainText()).includes("No policy is approved for this site."));
    assert.equal(await hasNamed("main button", "Evaluate current declarations"), false, "Evaluation needs an approved policy.");
    const denyField = 'document.querySelectorAll("main textarea")[0]';
    const allowField = 'document.querySelectorAll("main textarea")[1]';
    await typeInto(denyField, "GPL-3.0-only", "AGPL-3.0-only");
    await typeInto(allowField, "MIT");
    await press("main button", "Submit for review");
    await licenseMessage("Confirm your password, then try again.");
    assert.equal(state.revisions.length, 0, "A refused proposal persists nothing.");
    assert.deepEqual(JSON.parse(upstreamFor(site, "/proposals").at(-1).body),
      { expected_revision: 0, rules: { deny: ["GPL-3.0-only", "AGPL-3.0-only"], allow: ["MIT"] } });
    assert.ok((await mainText()).includes("Approved policy"), "A recoverable refusal keeps the page.");

    // 2. In-place password confirmation, not sign-out and sign-in: a wrong password changes nothing; the right one
    //    rotates the session cookie, CSRF token and authentication time on this page, and nothing is replayed.
    licenseControl.staleLogin = false;
    const tokenOf = entry => [...licenseSessions].find(([, value]) => value === entry)?.[0];
    const [adminSession] = sessionsOf("license-admin").filter(entry => entry.active);
    const [staleToken, staleCsrf, staleAt] = [tokenOf(adminSession), adminSession.csrf, adminSession.authenticatedAt.getTime()];
    const browserSession = async () => (await call("Network.getCookies", { urls: [origin] })).cookies.find(c => c.name === "__Host-oaw_session")?.value;
    assert.equal(await browserSession(), staleToken);
    await evaluate('window.licenseDocumentMarker = "same document"');
    const documentsBefore = licenseResponses.filter(entry => entry.pathname === "/license-policy" && entry.type === "Document").length;
    const proposalsBefore = upstreamFor(site, "/proposals").length;
    const serverRefreshes = () => licenseResponses.filter(entry => entry.pathname === "/license-policy" && entry.type !== "Document").length;
    const refreshesBefore = serverRefreshes();
    const passwordField = '[...document.querySelectorAll("main form")].find(form => form.querySelector("h2")?.textContent === "Confirm your password")?.querySelector("input")';
    await waitFor(() => evaluate(`(${passwordField})?.type === "password"`), "password confirmation offered");
    assert.equal(await evaluate(`(${passwordField}).autocomplete`), "current-password");
    const wrongPassword = "not-the-administrator-password";
    await typeInto(passwordField, wrongPassword);
    await press("main button", "Confirm password");
    await licenseMessage("The password was not correct. Nothing was changed.");
    assert.equal(await evaluate(`(${passwordField}).value`), "", "A refused password is cleared.");
    assert.equal(tokenOf(adminSession), staleToken, "A wrong password rotates nothing.");
    assert.equal(adminSession.csrf, staleCsrf);
    await typeInto(passwordField, licenseAccounts["license-admin"].password);
    await press("main button", "Confirm password");
    await licenseMessage("Password confirmed. Nothing was submitted for you: choose the action again to continue.");
    assert.equal(await evaluate(`Boolean(${passwordField})`), false, "The confirmation closes after success.");
    assert.equal(state.revisions.length, 0, "The refused proposal is not replayed.");
    assert.equal(upstreamFor(site, "/proposals").length, proposalsBefore, "No write is sent by the confirmation.");
    const freshToken = tokenOf(adminSession);
    assert.notEqual(freshToken, staleToken, "The session cookie token rotated.");
    assert.equal(licenseSessions.has(staleToken), false, "The previous cookie no longer names a session.");
    assert.notEqual(adminSession.csrf, staleCsrf, "The CSRF token rotated.");
    assert.ok(adminSession.authenticatedAt.getTime() > staleAt, "The authentication time is renewed.");
    assert.equal(await browserSession(), freshToken, "The rotated cookie reached the browser through the bridge.");
    const sessionCsrf = (await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true,
      expression: 'fetch("/api/operator/session", { cache: "no-store" }).then(reply => reply.json()).then(view => view.csrf_token)' })).result.value;
    assert.equal(sessionCsrf, adminSession.csrf);
    assert.deepEqual(licenseReauthentications.map(entry => [entry.status, entry.token, entry.csrf]),
      [[401, staleToken, staleCsrf], [200, staleToken, staleCsrf]]);
    for (const entry of licenseReauthentications) {
      assert.deepEqual(entry.cookieNames, ["__Host-oaw_session"]);
      assert.deepEqual(entry.keys, ["password"]);
      assert.ok(entry.headers.includes("origin") && entry.headers.includes("x-openassetwatch-csrf"));
      assert.deepEqual(entry.headers.filter(name => /^(authorization|x-openassetwatch-admin-token)$/.test(name)), []);
    }
    const reauthAnswers = licenseResponses.filter(entry => entry.pathname === "/api/operator/reauthenticate");
    assert.deepEqual(reauthAnswers.map(entry => [entry.status, /\bno-store\b/.test(entry.cache)]), [[401, true], [200, true]]);
    assert.equal(await evaluate("window.licenseDocumentMarker"), "same document", "The page was not reloaded or re-entered.");
    assert.equal(licenseResponses.filter(entry => entry.pathname === "/license-policy" && entry.type === "Document").length, documentsBefore);
    // The server entry gate re-renders in place under the rotated session, so the session guard follows it without a reload.
    await waitFor(() => serverRefreshes() > refreshesBefore, "server refresh under the confirmed session");
    assert.equal(await route(), licensePage(site), "The selected site is kept.");
    assert.deepEqual([await evaluate(`${denyField}.value`), await evaluate(`${allowField}.value`)], ["GPL-3.0-only\nAGPL-3.0-only", "MIT"],
      "The administrator's drafts are kept for an explicit retry.");
    const shown = await evaluate("document.documentElement.outerHTML");
    assert.equal(shown.includes(licenseAccounts["license-admin"].password) || shown.includes(wrongPassword), false, "No password is displayed.");

    // Explicit retry under the confirmed session: propose, reject with a reason, propose again, approve.
    await press("main button", "Submit for review");
    await licenseMessage("Proposal recorded. It does not apply until reviewed and approved.");
    assert.equal(await hasNamed("main h2", "Proposal awaiting review (revision 1)"), true);
    assert.ok((await mainText()).includes(state.revisions[0].digest), "The reviewed digest is the stored one.");
    assert.ok((await mainText()).includes("AGPL-3.0-only, GPL-3.0-only"), "Rules are shown as stored (canonical order).");
    await typeInto('[...document.querySelectorAll("main label")].find(label => label.textContent === "Rejection reason").nextElementSibling', "Needs a narrower deny list");
    await press("main button", "Reject");
    await licenseMessage("Proposal rejected.");
    assert.deepEqual(JSON.parse(upstreamFor(site, "/revisions/1/reject").at(-1).body), { digest: state.revisions[0].digest, reason: "Needs a narrower deny list" });
    assert.equal(state.revisions[0].state, "rejected");
    assert.equal(await evaluate('[...document.querySelectorAll("main h2")].some(h => h.textContent.startsWith("Proposal awaiting review"))'), false);
    await press("main button", "Submit for review");
    await licenseMessage("Proposal recorded. It does not apply until reviewed and approved.");
    assert.equal(JSON.parse(upstreamFor(site, "/proposals").at(-1).body).expected_revision, 1, "A new proposal names the latest revision of any state.");
    await press("main button", "Approve these rules");
    await licenseMessage("Policy approved.");
    assert.deepEqual(JSON.parse(upstreamFor(site, "/revisions/2/approve").at(-1).body), { digest: state.revisions[1].digest });
    assert.deepEqual(await evaluate('[...document.querySelector("main .details-list").children].map(node => node.textContent)'),
      ["Revision", "2", "Denied", "AGPL-3.0-only, GPL-3.0-only", "Allowed", "MIT"]);

    // 3. Evaluation opens one finding per asset, component and denied set; current evidence cannot be closed.
    await press("main button", "Evaluate current declarations");
    await licenseMessage("Evaluated 2 declarations under policy revision 2: 2 opened, 0 reopened, 0 updated, 0 no longer in current declarations. "
      + "Components: 2 denied, 0 need a license choice, 1 allowed, 1 not covered, 0 unresolved.");
    assert.equal(upstreamFor(site, "/evaluate").at(-1).body, "", "Evaluation sends no client content.");
    assert.deepEqual(await rows(), [
      ["fixture-asset", "pkg:npm/fixture-copyleft", "GPL-3.0-only", "1.2.0", "open", "In current declarations"],
      ["fixture-asset-2", "pkg:npm/fixture-network", "AGPL-3.0-only", "2.0.0", "open", "In current declarations"]]);
    assert.equal(await evaluate('Boolean(document.querySelector("main tbody form"))'), false, "No closure while current evidence shows the denied set.");

    // 4. A later import drops both components; closure still needs an evaluation of exactly the current declarations.
    const remaining = allLicensePackages.filter(pkg => pkg.license === "MIT" || pkg.license === "BSD-3-Clause");
    state.declarations = licenseDeclarations(2, remaining);
    await press("main button", "Evaluate current declarations");
    await licenseMessage("Evaluated 2 declarations under policy revision 2: 0 opened, 0 reopened, 0 updated, 2 no longer in current declarations. "
      + "Components: 0 denied, 0 need a license choice, 1 allowed, 1 not covered, 0 unresolved.");
    assert.equal(await evaluate('document.querySelectorAll("main tbody form").length'), 2);
    state.declarations = licenseDeclarations(3, remaining);
    await typeInto(`${rowFor("pkg:npm/fixture-copyleft")}.querySelector("input")`, "Component removed from current declarations");
    const closeRow = async component => {
      await evaluate(`${rowFor(component)}.querySelector("button").focus()`);
      await key("Enter", 13);
    };
    await closeRow("pkg:npm/fixture-copyleft");
    await licenseMessage("The policy or declarations changed since the last evaluation. Evaluate again first.");
    assert.equal([...state.findings.values()].every(finding => finding.status === "open"), true);
    await press("main button", "Evaluate current declarations");
    await licenseMessage("Evaluated 2 declarations under policy revision 2: 0 opened, 0 reopened, 0 updated, 0 no longer in current declarations. "
      + "Components: 0 denied, 0 need a license choice, 1 allowed, 1 not covered, 0 unresolved.");
    const copyleft = [...state.findings.values()].find(finding => finding.component === "pkg:npm/fixture-copyleft");
    await closeRow("pkg:npm/fixture-copyleft");
    await licenseMessage("Finding closed.");
    assert.deepEqual(JSON.parse(upstreamFor(site, `/findings/${copyleft.finding_key}/close`).at(-1).body),
      { expected_revision: 2, reason: "Component removed from current declarations" });
    assert.equal(await evaluate(`${rowFor("pkg:npm/fixture-copyleft")}.cells[4].textContent`), "closed: Component removed from current declarations");
    assert.equal(await evaluate(`Boolean(${rowFor("pkg:npm/fixture-copyleft")}.querySelector("form"))`), false);
    await capture("license-policy-administrator", 1280);

    // 5. A revocation during a write: nothing persists, everything shown is removed, and sign-in returns to this site.
    const evaluations = state.evaluations.length;
    licenseControl.revokeOnWrite = true;
    await press("main button", "Evaluate current declarations");
    await waitFor(() => evaluate('document.querySelector("main [role=status]")?.textContent === "Your operator session expired. Sign in again."'), "revoked write ends the page");
    assert.equal(state.evaluations.length, evaluations);
    assert.equal(await evaluate('Boolean(document.querySelector("main table, main .details-list, main textarea, main h2"))'), false, "No policy data remains.");
    const signInLink = new URL(await evaluate('[...document.querySelectorAll("main a")].find(a => a.textContent === "Sign in to continue").href'));
    assert.equal(signInLink.searchParams.get("returnTo"), licensePage(site));
    await activate('main a[href*="returnTo"]');
    await signInAt("license-admin", licensePage(site));
    await licenseLoaded("administrator after signing in again");

    // 6. Reviewer: read and authorized close only. Expiry before a write sends nothing; a forged management write is refused.
    await licenseEnter("license-reviewer", licensePage(site));
    await licenseLoaded("reviewer policy page");
    for (const label of ["Evaluate current declarations", "Approve these rules", "Submit for review"]) assert.equal(await hasNamed("main button", label), false, label);
    assert.equal(await evaluate('Boolean(document.querySelector("main textarea"))'), false);
    assert.equal(await evaluate('document.querySelectorAll("main tbody form").length'), 1, "Only the open finding outside current evidence can be closed.");
    await typeInto(`${rowFor("pkg:npm/fixture-network")}.querySelector("input")`, "Network component retired");
    const network = [...state.findings.values()].find(finding => finding.component === "pkg:npm/fixture-network");
    const closeRequests = upstreamFor(site, `/findings/${network.finding_key}/close`).length;
    for (const entry of sessionsOf("license-reviewer")) Object.assign(entry, { active: false, expired: true });
    await closeRow("pkg:npm/fixture-network");
    await waitFor(() => evaluate('document.querySelector("main [role=status]")?.textContent === "Your operator session has ended. Sign in again."'), "expired session before a write");
    assert.equal(upstreamFor(site, `/findings/${network.finding_key}/close`).length, closeRequests, "An expired session sends no write.");
    assert.equal(await evaluate('Boolean(document.querySelector("main table"))'), false);
    await licenseEnter("license-reviewer", licensePage(site));
    await licenseLoaded("reviewer after signing in again");
    await typeInto(`${rowFor("pkg:npm/fixture-network")}.querySelector("input")`, "Network component retired");
    await closeRow("pkg:npm/fixture-network");
    await licenseMessage("Finding closed.");
    assert.equal(network.status, "closed");
    const revisions = state.revisions.length;
    const forgedProposal = await bridge({ op: "propose", site_id: site, expected_revision: revisions, deny: ["MPL-2.0"], allow: [] });
    assert.deepEqual(forgedProposal, { status: 403, cache: "private, no-store", body: { detail: "License policy request refused", code: "permission_denied" } });
    assert.equal(state.revisions.length, revisions, "A refused management write persists nothing.");

    // 7. Viewer: navigation, read-only view, refused writes, cross-site denial and expiry at the entry gate.
    await licenseEnter("license-viewer", "/");
    await call("Page.navigate", { url: `${origin}/?${new URLSearchParams({ site })}` });
    const findingsToggle = '.workspace-navigation-desktop button[title="Findings"]';
    const licenseLink = '.workspace-navigation-desktop a[title="License policy"]';
    await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(findingsToggle)}))`), "Findings section");
    if (await evaluate(`document.querySelector(${JSON.stringify(findingsToggle)}).getAttribute("aria-expanded")`) !== "true") await activate(findingsToggle);
    assert.equal(await evaluate(`document.querySelector(${JSON.stringify(licenseLink)}).getAttribute("href")`), licensePage(site));
    await activate(licenseLink);
    await waitFor(async () => await route() === licensePage(site), "License policy from the Findings section");
    await licenseLoaded("viewer policy page");
    assert.equal(await evaluate('document.querySelectorAll("main button, main textarea, main input, main form").length'), 0, "A viewer gets no controls.");
    assert.deepEqual(await rows(), [
      ["fixture-asset", "pkg:npm/fixture-copyleft", "GPL-3.0-only", "1.2.0", "closed: Component removed from current declarations", "Not in current declarations"],
      ["fixture-asset-2", "pkg:npm/fixture-network", "AGPL-3.0-only", "2.0.0", "closed: Network component retired", "Not in current declarations"]]);
    for (const write of [{ op: "evaluate", site_id: site },
      { op: "close", site_id: site, finding_key: network.finding_key, expected_revision: network.revision, reason: "Forged closure" }]) {
      assert.deepEqual(await bridge(write), { status: 403, cache: "private, no-store", body: { detail: "License policy request refused", code: "permission_denied" } }, write.op);
    }
    for (const foreign of ["another-fixture-site", secondSite]) {
      assert.deepEqual(await bridge({ op: "findings", site_id: foreign }), { status: 404, cache: "private, no-store", body: { detail: "License policy request refused" } }, foreign);
    }
    const foreignReads = upstreamFor("another-fixture-site").length;
    await call("Page.navigate", { url: origin + licensePage("another-fixture-site") });
    await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), "ungranted site falls back to Overview");
    assert.equal(upstreamFor("another-fixture-site").length, foreignReads, "No license read starts for an ungranted site.");
    await call("Page.navigate", { url: origin + licensePage() });
    await waitFor(() => evaluate('Boolean(document.querySelector("main nav a"))'), "viewer site chooser");
    assert.deepEqual(await evaluate('[...document.querySelectorAll("main nav a")].map(link => [link.textContent, link.getAttribute("href")])'),
      [["Fixture site", licensePage(site)]]);
    const viewerReads = upstreamFor(site).length;
    for (const entry of sessionsOf("license-viewer")) Object.assign(entry, { active: false, expired: true });
    await call("Page.navigate", { url: origin + licensePage(site) });
    await waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent.includes("Your operator session expired.") ?? false'), "expired viewer entry");
    await assertNoShell("for an expired license session");
    assert.equal(await evaluate('Boolean(document.querySelector("main table, main .details-list"))'), false);
    assert.equal(upstreamFor(site).length, viewerReads, "An expired session starts no license read.");
    assert.equal(await route(), licensePage(site));

    // 8. Every answer is no-store; the bridge forwarded only the session cookie, origin and CSRF token and never an actor.
    const bridgeAnswers = licenseResponses.filter(entry => entry.pathname === "/license-policy/bridge");
    assert.deepEqual([...new Set(bridgeAnswers.map(entry => entry.status))].sort(), [200, 401, 403, 404, 409]);
    assert.deepEqual(bridgeAnswers.filter(entry => entry.cache !== "private, no-store"), [], "Every bridge answer is private, no-store.");
    const documents = licenseResponses.filter(entry => entry.pathname === "/license-policy" && entry.type === "Document");
    assert.ok(documents.length > 0);
    assert.deepEqual(documents.filter(entry => !/\bno-store\b/.test(entry.cache)), [], "The license policy document is not stored.");
    assert.ok(licenseUpstream.length > 0);
    for (const entry of licenseUpstream) {
      assert.deepEqual(entry.cookieNames, ["__Host-oaw_session"]);
      assert.deepEqual(entry.headers.filter(name => /^(authorization|x-openassetwatch-admin-token|x-forwarded-for|cookie2)$/.test(name)), []);
      assert.ok(entry.headers.includes("x-openassetwatch-csrf") && entry.headers.includes("origin"));
      assert.equal(/actor|operator|evidence|status/.test(entry.body), false, "Writes carry no actor, evidence or status.");
    }
    licenseReauthenticationExpected = false;
    licenseVerified = true;
  }
  // Real-API web monitoring (EXPERIMENTAL): signed-in roles against the seeded loopback backend, nothing intercepted.
  let xReceipt;
  if (xSeed) {
    const { manifest, credentials } = xSeed;
    const foreignSite = manifest.sites.foreign;
    const { changed, quiet, foreign } = manifest.watches;
    const panel = '[aria-label="Web monitoring"]';
    const detail = '[aria-label="Watch detail"]';
    const evaluateAsync = async expression => {
      const result = await call("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
      assert.ok(!result.exceptionDetails, "Browser expression failed.");
      return result.result.value;
    };
    const shown = (selector, text) => waitFor(() => evaluate(
      `document.querySelector(${JSON.stringify(selector)})?.textContent.includes(${JSON.stringify(text)}) ?? false`), text);
    const status = text => shown("main.shell-main section [role=status]", text);
    const listed = () => evaluate(`[...document.querySelectorAll('[aria-label="Watched pages"] button')].map(button => button.textContent)`);
    const fact = term => evaluate(`[...document.querySelectorAll('${detail} .workspace-detail')]
      .find(row => row.querySelector("dt")?.textContent === ${JSON.stringify(term)})?.querySelector("dd").textContent ?? null`);
    const captureTimes = async () => (await evaluate(`[...document.querySelectorAll('${detail} tbody time')].map(time => time.dateTime)`)).map(Date.parse);
    const seededTimes = changed.captures.map(item => Date.parse(item.captured_at)).sort((a, b) => b - a);
    const hasForm = () => evaluate(`Boolean(document.querySelector('${detail} form'))`);
    const bridgeRequests = method => xBridgeTraffic.filter(entry => entry.kind === "request" && entry.method === method);
    const openWatch = async url => {
      await waitFor(async () => (await listed()).includes(url), `listed ${url}`);
      const reads = bridgeRequests("GET").filter(entry => entry.watch).length;
      await evaluate(`[...document.querySelectorAll('[aria-label="Watched pages"] button')]
        .find(button => button.textContent === ${JSON.stringify(url)}).click()`);
      await waitFor(async () => bridgeRequests("GET").filter(entry => entry.watch).length > reads
        && await evaluate(`document.querySelector('${detail} h3')?.textContent === ${JSON.stringify(url)}`), `detail of ${url}`);
    };
    const toggleWatch = async (reason, label) => {
      await waitFor(() => evaluate(`Boolean(document.querySelector('${detail} form input:not(:disabled)'))`), "reason field");
      await evaluate(`document.querySelector('${detail} form input').select()`);
      await call("Input.insertText", { text: reason });
      await waitFor(() => evaluate(`document.querySelector('${detail} form button')?.textContent === ${JSON.stringify(label)}
        && !document.querySelector('${detail} form button').disabled`), `${label} ready`);
      await activate(`${detail} form button`);
    };
    // Same-origin probes from the signed-in page: status, cache policy and refusal code only, never a body.
    const sessionView = () => evaluateAsync(`fetch("/api/operator/session", { cache: "no-store" }).then(async response => response.ok ? response.json() : null)`);
    const bridge = (query = "", init = {}) => evaluateAsync(`fetch("/web-monitoring/bridge${query}", ${JSON.stringify({ cache: "no-store", ...init })})
      .then(async response => [response.status, response.headers.get("cache-control"), (await response.json()).code ?? null])`);
    const bridgeWrite = payload => evaluateAsync(`fetch("/api/operator/session", { cache: "no-store" }).then(response => response.json())
      .then(session => fetch("/web-monitoring/bridge", { method: "POST", cache: "no-store", headers: { "Content-Type": "application/json",
        "X-OpenAssetWatch-CSRF": session.csrf_token }, body: ${JSON.stringify(JSON.stringify(payload))} }))
      .then(async response => [response.status, response.headers.get("cache-control"), (await response.json()).code ?? null])`);
    const query = values => `?${new URLSearchParams(values)}`;
    const openMonitoring = async (target, count) => {
      await call("Page.navigate", { url: `${origin}/web-monitoring?site=${target}` });
      await waitFor(async () => (await listed()).length === count, `${target} watches`);
    };
    const expectFallback = async target => {
      const reads = bridgeRequests("GET").length;
      await call("Page.navigate", { url: `${origin}/web-monitoring?site=${target}` });
      await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), `Overview fallback for ${target}`);
      await delay(300);
      assert.equal(bridgeRequests("GET").length, reads, "No monitoring read starts for an ungranted site.");
    };
    const signIn = async role => {
      await call("Page.navigate", { url: `${origin}/` });
      await enterWorkspace(credentials[role].username, credentials[role].password);
    };
    const signOut = async () => {
      const ended = await evaluateAsync(`fetch("/api/operator/session", { cache: "no-store" }).then(response => response.json())
        .then(session => fetch("/api/operator/logout", { method: "POST", cache: "no-store", headers: { "X-OpenAssetWatch-CSRF": session.csrf_token } }))
        .then(response => response.status)`);
      assert.ok(ended >= 200 && ended < 300, `Sign-out answered ${ended}.`);
      await call("Page.navigate", { url: `${origin}/` });
      await waitFor(atEntry, "sign-in after sign-out");
    };
    // The backend lists watches by URL.
    const seededList = [quiet.url, changed.url].sort();

    // The administrator binds the run to the seeded backend: both synthetic sites exist and are visible to it alone.
    await signIn("administrator");
    const adminSession = await sessionView();
    assert.equal(adminSession.administrator, true);
    assert.equal(adminSession.account.operator_id, manifest.operators.administrator.operator_id);
    assert.ok([site, foreignSite].every(id => adminSession.sites.some(entry => entry.site_id === id)), "The seeded sites are present.");
    await signOut();

    // A viewer reads the protected list and history, is offered no change, and is refused by the backend on write.
    await signIn("viewer");
    const viewerSession = await sessionView();
    assert.deepEqual(viewerSession.sites.map(entry => [entry.site_id, entry.role]), [[site, "viewer"]]);
    await openMonitoring(site, 2);
    assert.deepEqual(await listed(), seededList);
    await openWatch(changed.url);
    assert.equal(await fact("State"), "Changed since the previous capture");
    assert.equal(await fact("Unattributed script hosts"), manifest.change.new_unattributed_hosts.join(", "));
    assert.equal(await fact("Watch"), `Active · revision ${changed.revision}`);
    assert.deepEqual(await captureTimes(), seededTimes);
    await shown(`${detail} ul`, `high: new unattributed script host: ${manifest.change.new_unattributed_hosts[0]}`);
    assert.equal(await hasForm(), false, "A viewer is offered no change form.");
    assert.equal(await evaluate(`document.querySelectorAll('${panel} a').length`), 1, "Only Back to Overview is a link; no captured URL is.");
    await capture("x-web-monitoring-viewer", 1280);
    const viewerToggle = { action: "pause", site_id: site, watch_id: changed.watch_id, expected_revision: changed.revision, reason: "Synthetic viewer write" };
    assert.deepEqual(await bridgeWrite(viewerToggle), [403, "no-store", "permission_denied"]);
    assert.deepEqual((await bridge(query({ site_id: foreignSite })))[0], 404);
    assert.deepEqual((await bridge(query({ site_id: foreignSite, watch_id: foreign.watch_id })))[0], 404);
    await expectFallback(foreignSite);
    await openMonitoring(site, 2);
    await openWatch(changed.url);
    assert.equal(await fact("Watch"), `Active · revision ${changed.revision}`, "The refused viewer write changed nothing.");
    await signOut();

    // The site reviewer changes the watch under its own authority; a stale revision is refused and the latest shown.
    await signIn("reviewer");
    const reviewerSession = await sessionView();
    assert.deepEqual(reviewerSession.sites.map(entry => [entry.site_id, entry.role]), [[site, "reviewer"]]);
    assert.ok(reviewerSession.sites[0].permissions.includes("exposure.manage"));
    await openMonitoring(site, 2);
    await openWatch(changed.url);
    await waitFor(hasForm, "change form for the reviewer");
    let revision = changed.revision;
    const writes = bridgeRequests("POST").length;
    await toggleWatch("Synthetic maintenance window", "Pause watch");
    await status("Watch paused.");
    assert.equal(await fact("Watch"), `Paused · revision ${++revision}`);
    // Another session: a stale revision is refused by the backend, then a current one resumes the watch.
    const resume = { action: "resume", site_id: site, watch_id: changed.watch_id, reason: "Synthetic other session" };
    assert.deepEqual(await bridgeWrite({ ...resume, expected_revision: revision - 1 }), [409, "no-store", "revision_conflict"]);
    assert.equal((await bridgeWrite({ ...resume, expected_revision: revision }))[0], 200);
    revision += 1;
    // The shown view is now stale: its pause is refused and the latest state is shown.
    await toggleWatch("Synthetic stale resume", "Resume watch");
    await status("This watch changed in another session.");
    assert.equal(await fact("Watch"), `Active · revision ${revision}`);
    await toggleWatch("Synthetic second window", "Pause watch");
    await status("Watch paused.");
    assert.equal(await fact("Watch"), `Paused · revision ${++revision}`);
    await toggleWatch("Synthetic resume", "Resume watch");
    await status("Watch resumed.");
    assert.equal(await fact("Watch"), `Active · revision ${++revision}`);
    assert.equal(bridgeRequests("POST").length - writes, 6, "Exactly the UI and probe writes reached the bridge.");
    // Cross-site writes are refused by the backend: an ungranted site, and another site's watch under the granted one.
    assert.deepEqual((await bridgeWrite({ action: "pause", site_id: foreignSite, watch_id: foreign.watch_id, expected_revision: foreign.revision,
      reason: "Synthetic cross-site write" }))[0], 404);
    assert.deepEqual((await bridgeWrite({ action: "pause", site_id: site, watch_id: foreign.watch_id, expected_revision: foreign.revision,
      reason: "Synthetic crossed watch" }))[0], 404);
    // The bridge rebuilds writes from an allowlist: no caller-chosen actor and no capture recording.
    assert.deepEqual(await bridgeWrite({ ...resume, action: "capture", expected_revision: revision }), [400, "no-store", null]);
    assert.deepEqual(await bridgeWrite({ action: "pause", site_id: site, watch_id: changed.watch_id, expected_revision: revision,
      reason: "Synthetic", actor_id: manifest.operators.administrator.operator_id }), [400, "no-store", null]);
    assert.deepEqual((await bridge(query({ site_id: foreignSite })))[0], 404);
    await expectFallback(foreignSite);
    await openMonitoring(site, 2);
    await openWatch(changed.url);
    assert.equal(await fact("Watch"), `Active · revision ${revision}`, "Refused writes changed nothing.");

    // A grant downgraded while the view is open: the next change re-reads the session, clears the view, sends nothing.
    await waitFor(hasForm, "change form before the downgrade");
    const backend = async (method, path, { cookies = {}, csrf, body } = {}) => {
      const response = await fetch(new URL(`/api/v1${path}`, xSeed.api), { method, redirect: "error", headers: {
        Accept: "application/json", Origin: origin, ...(Object.keys(cookies).length ? { Cookie: Object.entries(cookies).map(pair => pair.join("=")).join("; ") } : {}),
        ...(csrf ? { "X-OpenAssetWatch-CSRF": csrf } : {}), ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined });
      for (const cookie of response.headers.getSetCookie()) {
        const [pair] = cookie.split(";", 1);
        const at = pair.indexOf("=");
        cookies[pair.slice(0, at)] = pair.slice(at + 1);
      }
      return { status: response.status, body: await response.json().catch(() => null) };
    };
    const adminCookies = {};
    const challenge = await backend("GET", "/auth/login-challenge", { cookies: adminCookies });
    assert.equal(challenge.status, 200);
    const admin = await backend("POST", "/auth/login", { cookies: adminCookies, csrf: challenge.body.login_token,
      body: { username: credentials.administrator.username, password: credentials.administrator.password } });
    assert.equal(admin.status, 200, "The administrator signs in to the seeded backend.");
    const reviewerId = manifest.operators.reviewer.operator_id;
    const account = await backend("GET", `/admin/operators/${reviewerId}`, { cookies: adminCookies });
    assert.equal(account.status, 200);
    const downgraded = await backend("POST", `/admin/operators/${reviewerId}/site-grants`, { cookies: adminCookies, csrf: admin.body.csrf_token,
      body: { expected_revision: account.body.revision, site_id: site, role: "viewer" } });
    assert.equal(downgraded.status, 200, "The reviewer's grant is downgraded to viewer.");
    assert.equal((await backend("POST", "/auth/logout", { cookies: adminCookies, csrf: admin.body.csrf_token })).status, 204);
    const guarded = bridgeRequests("POST").length;
    await toggleWatch("Synthetic stale grant", "Pause watch");
    await status("Your session changed. Reload to check access before changing a watch.");
    await delay(300);
    assert.equal(bridgeRequests("POST").length, guarded, "A changed grant sends no write.");
    assert.equal(await evaluate(`Boolean(document.querySelector('${detail}'))`), false, "No evidence stays shown under the old grant.");
    assert.deepEqual(await bridgeWrite({ action: "pause", site_id: site, watch_id: changed.watch_id, expected_revision: revision,
      reason: "Synthetic downgraded write" }), [403, "no-store", "permission_denied"]);
    // Reloaded under the new grant: the history stays readable, no change form is offered and nothing changed.
    await openMonitoring(site, 2);
    await openWatch(changed.url);
    assert.deepEqual(await captureTimes(), seededTimes);
    assert.equal(await hasForm(), false);
    assert.equal(await fact("Watch"), `Active · revision ${revision}`);
    await signOut();

    // Every bridge exchange was real, uncached and no-store; the page contacted only the frontend; nothing was intercepted.
    await delay(300);
    const responses = xBridgeTraffic.filter(entry => entry.kind === "response");
    const requests = xBridgeTraffic.filter(entry => entry.kind === "request");
    assert.ok(responses.length > 0 && responses.length === requests.length, "Every bridge request was answered.");
    assert.ok(responses.every(entry => /\bno-store\b/.test(entry.cacheControl) && entry.nosniff === "nosniff" && !entry.cached),
      "Every bridge reply is no-store, nosniff and uncached.");
    assert.ok(requests.every(entry => entry.method === "POST" || [site, foreignSite].includes(entry.site)), "The bridge was asked only for the seeded sites.");
    assert.deepEqual(xExternalRequests, [], "The page contacted only the frontend origin; no watched page or script host was requested.");
    assert.equal(interceptedRequests, 0, "No request was intercepted or answered synthetically.");
    xReceipt = { contract: manifest.contract, sites: [site, foreignSite], roles: ["administrator", "viewer", "reviewer"],
      bridgeExchanges: requests.length, bridgeWrites: requests.filter(entry => entry.method === "POST").length,
      finalRevision: revision, intercepted: interceptedRequests, externalRequests: xExternalRequests.length };
  }
  assert.ok(!xSeed || xReceipt, "The real-API web monitoring check ran to completion.");
  let rReceipt;
  if (rSeed) {
    // Real-API source retirement acceptance: the seeded synthetic backend, real sessions per role, the real page, bridge
    // and answers. Writes touch only the seeded synthetic connector rows in site A; site B is only read.
    const { manifest, credentials } = rSeed;
    const primary = manifest.sites.primary;
    const foreign = manifest.sites.foreign;
    const sources = manifest.sources;
    const operatorId = role => manifest.operators[role].operator_id;
    const ref = name => ({ kind: "connector", connector_id: sources[name].connector_id, tool: sources[name].tool });
    const activeKey = sources.active.source_key;
    const retiredKey = sources.retired.source_key;
    const panel = 'section[aria-label="Sources you stopped using"]';
    const lookup = `${panel} > form:nth-of-type(1)`;
    const confirmForm = `${panel} form[aria-label="What happens"]`;
    const confirmButton = `${confirmForm} > button`;
    const retirementPage = target => `${origin}/source-retirement?${new URLSearchParams({ site: target })}`;
    const navigateFresh = async url => {
      await evaluate("window.__oawPreviousDocument = true");
      await call("Page.navigate", { url });
      await waitFor(() => evaluate("!window.__oawPreviousDocument && document.readyState !== 'loading'").catch(() => false), `fresh document for ${url}`);
    };
    const pageTitle = target => waitFor(() => evaluate(`document.querySelector("main h1")?.textContent === ${JSON.stringify(`Source retirement in ${target}`)}`),
      `source retirement page for ${target}`);
    const statusText = () => evaluate(`[...document.querySelectorAll('${panel} [role=status]')].map(node => node.textContent).join(" | ")`);
    const statusShows = (text, label) => waitFor(async () => (await statusText()).includes(text), label);
    const detail = label => evaluate(`[...document.querySelectorAll('${confirmForm} .workspace-detail')]
      .find(row => row.querySelector("dt").textContent === ${JSON.stringify(label)})?.querySelector("dd").textContent ?? null`);
    const detailIs = (label, value) => waitFor(async () => await detail(label) === value, `${label} ${value}`);
    const history = () => evaluate(`[...document.querySelectorAll('${confirmForm} ol li')].map(item => item.textContent)`);
    const listed = () => evaluate(`[...document.querySelectorAll('${panel} > ul li')].map(item => item.textContent).sort()`);
    const fillText = async (selector, value) => {
      await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)}))`), selector);
      await evaluate(`(() => { const field = document.querySelector(${JSON.stringify(selector)}); field.focus(); field.select(); })()`);
      await call("Input.insertText", { text: value });
    };
    const chooseOption = (index, value) => evaluate(`(() => {
      const select = document.querySelectorAll('${lookup} select')[${index}];
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, ${JSON.stringify(value)});
      select.dispatchEvent(new Event("change", { bubbles: true }));
    })()`);
    const previewShown = sourceKey => waitFor(() => evaluate(`document.querySelector('${confirmForm} h4')?.textContent === ${JSON.stringify(sourceKey)}`), `preview of ${sourceKey}`);
    const openListed = async sourceKey => {
      await waitFor(() => evaluate(`[...document.querySelectorAll('${panel} ul button')].some(button => button.textContent === ${JSON.stringify(sourceKey)})`), `listed ${sourceKey}`);
      await evaluate(`[...document.querySelectorAll('${panel} ul button')].find(button => button.textContent === ${JSON.stringify(sourceKey)}).focus()`);
      await key("Enter", 13);
      await previewShown(sourceKey);
    };
    // Looks a connector up through the page; waits for the bridge answer rather than a message left from earlier.
    const lookUpConnector = async name => {
      await fillText(`${lookup} input`, sources[name].connector_id);
      await chooseOption(1, sources[name].tool);
      const before = retirementBridgeResponses.length;
      await activate(`${lookup} button`);
      await waitFor(() => retirementBridgeResponses.length > before, `bridge answer for ${name}`);
    };
    const confirmChange = async reason => {
      await fillText(`${confirmForm} textarea`, reason);
      await waitFor(() => evaluate(`!document.querySelector(${JSON.stringify(confirmButton)}).disabled`), "confirm enabled");
      await activate(confirmButton);
    };
    const inPage = async expression => {
      const result = await call("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression });
      assert.ok(!result.exceptionDetails, "Browser request failed.");
      return result.result.value;
    };
    // The page's own same-origin bridge, called as the page calls it: the CSRF token only on writes, never an actor.
    const bridge = (payload, extra = {}) => inPage(`(async () => {
      const init = { cache: "no-store", redirect: "error" };
      let path = "/source-retirement/bridge";
      if (${JSON.stringify(payload === undefined)}) path += "?" + new URLSearchParams({ site_id: ${JSON.stringify(primary)} });
      else {
        const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
        Object.assign(init, { method: "POST", body: ${JSON.stringify(JSON.stringify({ ...payload, ...extra }))},
          headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": session.csrf_token } });
      }
      const response = await fetch(path, init);
      return { status: response.status, cache: response.headers.get("Cache-Control") ?? "", body: await response.json().catch(() => null) };
    })()`);
    const previewOf = (name, target = primary) => bridge({ operation: "preview", site_id: target, source: ref(name) });
    const changeOf = (name, action, expected_revision, reason, request_id) =>
      bridge({ operation: "change", site_id: primary, action, source: ref(name), expected_revision, reason, request_id });
    const refused = (reply, status, label, code) => {
      assert.equal(reply.status, status, `${label}: refused`);
      assert.match(reply.cache, /\bno-store\b/, `${label}: refusal is no-store`);
      if (code) assert.equal(reply.body?.code, code, `${label}: ${code}`);
    };
    const sessionView = () => inPage(`(async () => {
      const response = await fetch("/api/operator/session", { cache: "no-store" });
      const view = response.ok ? await response.json() : null;
      return { status: response.status, operator: view?.account.operator_id, administrator: view?.administrator,
        sites: view?.sites.map(grant => [grant.site_id, grant.role]) };
    })()`);
    const signIn = async role => {
      await navigateFresh(origin + "/");
      await enterWorkspace(credentials[role].username, credentials[role].password);
      const view = await sessionView();
      assert.equal(view.status, 200);
      assert.equal(view.operator, operatorId(role), `The ${role} session belongs to the seeded account.`);
      assert.equal(await evaluate('document.cookie.includes("__Host-oaw_session")'), false, "Session cookie remains HttpOnly.");
      return view;
    };
    const signOut = async () => {
      const status = await inPage(`(async () => {
        const session = await (await fetch("/api/operator/session", { cache: "no-store" })).json();
        return (await fetch("/api/operator/logout", { method: "POST", cache: "no-store", redirect: "error",
          headers: { "X-OpenAssetWatch-CSRF": session.csrf_token } })).status;
      })()`);
      assert.equal(status, 204);
      await navigateFresh(origin + "/");
      await waitFor(atEntry, "standalone entry after sign-out");
    };
    const overviewFallback = label => waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), label);
    const viewport = width => call("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: false });
    await viewport(1280);

    // Binding before any write: the seeded administrator's server-generated account and only the synthetic sites.
    const binding = await signIn("administrator");
    assert.equal(binding.administrator, true);
    assert.deepEqual(binding.sites.map(([id]) => id).sort(), [primary, foreign], "The backend holds only the synthetic seeded sites.");
    await signOut();

    // A site viewer or reviewer is refused on the page itself, and the real backend refuses them behind the bridge.
    const roleRefusals = {};
    for (const role of ["viewer", "reviewer"]) {
      const view = await signIn(role);
      assert.equal(view.administrator, false);
      assert.deepEqual(view.sites, [[primary, role]]);
      const beforePage = retirementBridgeResponses.length;
      for (const width of role === "viewer" ? [1280, 390] : [1280]) {
        await viewport(width);
        await navigateFresh(retirementPage(primary));
        await pageTitle(primary);
        await statusShows("Only an administrator can stop using a source.", `${role} refused at ${width}`);
        assert.equal(await evaluate(`Boolean(document.querySelector('${panel} form'))`), false, `${role} sees no source form.`);
        assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true, "Source retirement should fit its viewport.");
        await capture(`r-real-${role}`, width);
      }
      await viewport(1280);
      assert.equal(retirementBridgeResponses.length, beforePage, `The ${role} page starts no source retirement request.`);
      const list = await bridge();
      refused(list, 404, `${role} list`);
      refused(await previewOf("active"), 403, `${role} preview`);
      const denied = await changeOf("active", "retire", 0, `Refused ${role} attempt from the browser check`, `r-real-${role}-0001`);
      refused(denied, 403, `${role} change`, "permission_denied");
      roleRefusals[role] = { list: list.status, preview: 403, change: denied.status };
      // Site B is not granted: its page never renders and falls back to the Overview.
      await navigateFresh(retirementPage(foreign));
      await overviewFallback(`${role} ungranted site falls back`);
      await signOut();
    }

    // A freshly signed-in administrator manages only the synthetic site A connectors.
    const administrator = await signIn("administrator");
    assert.equal(administrator.administrator, true);
    await navigateFresh(retirementPage(primary));
    await pageTitle(primary);
    await waitFor(async () => (await listed()).length === 1, "seeded retirement listed");
    assert.deepEqual(await listed(), [`${retiredKey} Stopped, 0 refused`], "Only the seed's retirement is listed.");
    // The seed's retirement and its history, recorded through the mounted route.
    await openListed(retiredKey);
    await detailIs("State", "Stopped (revision 1)");
    const seededHistory = await history();
    assert.equal(seededHistory.length, 1);
    assert.ok(seededHistory[0].startsWith(`Stopped by ${operatorId("administrator")}`) && seededHistory[0].endsWith(sources.retired.event.reason),
      "The seeded retirement's actor and reason are shown.");

    // Preview first: the decision shows what is kept and that the connector's admission is enforced.
    await lookUpConnector("active");
    await previewShown(activeKey);
    assert.equal(await detail("State"), "In use (revision 0)");
    assert.equal(await detail("Recorded connector evidence kept"), String(sources.active.evidence_records));
    assert.equal(await detail("Refused submissions"), "0");
    assert.equal(await evaluate(`Boolean(document.querySelector('${confirmForm} [role=note]'))`), false, "Connector admission is enforced.");
    assert.ok(await evaluate(`document.querySelector('${confirmForm} ul').textContent.includes("New data from this source will be refused, and each refusal recorded.")`));
    assert.equal(await evaluate(`document.querySelector(${JSON.stringify(confirmButton)}).disabled`), true, "No change without a reason.");
    await capture("r-real-preview", 1280);

    // Retire through the page.
    const retireReason = "Synthetic scanner stopped by the real browser check";
    await confirmChange(retireReason);
    await statusShows("New data from this source is now refused. Findings and evidence are unchanged.", "retired through the page");
    await detailIs("State", "Stopped (revision 1)");
    assert.equal(await detail("Recorded connector evidence kept"), String(sources.active.evidence_records), "Evidence is kept.");

    // Replaying the page's own request returns the recorded outcome; conflicting and stale attempts record nothing.
    const afterRetire = await previewOf("active");
    assert.equal(afterRetire.status, 200);
    assert.equal(afterRetire.body.result.history.length, 1);
    const [pageEvent] = afterRetire.body.result.history;
    assert.deepEqual([pageEvent.revision, pageEvent.action, pageEvent.reason, pageEvent.actor_id],
      [1, "retired", retireReason, operatorId("administrator")]);
    assert.match(pageEvent.request_id, /^ui-/, "The page generated the request identifier.");
    const replay = await changeOf("active", "retire", 0, retireReason, pageEvent.request_id);
    assert.equal(replay.status, 200);
    assert.match(replay.cache, /\bno-store\b/);
    assert.deepEqual([replay.body.result.replayed, replay.body.result.state, replay.body.result.revision], [true, "retired", 1]);
    assert.deepEqual(replay.body.result.event, pageEvent, "A replay answers with the recorded event.");
    refused(await changeOf("active", "retire", 0, "A different explanation for the same request", pageEvent.request_id),
      409, "reused request identifier", "request_conflict");
    refused(await changeOf("active", "reenable", 0, "Stale revision from the real browser check", "r-real-stale-0001"),
      409, "stale revision", "revision_conflict");
    refused(await changeOf("active", "retire", 1, "Second retirement from the real browser check", "r-real-twice-0001"),
      409, "already retired", "state_conflict");
    refused(await bridge({ operation: "preview", site_id: primary, source: ref("active") }, { actor_id: operatorId("viewer") }),
      400, "claimed actor");
    assert.equal((await previewOf("active")).body.result.history.length, 1, "Replays and refusals recorded nothing new.");

    // Re-enable from the shown revision, after a fresh page; history and evidence are kept.
    await navigateFresh(retirementPage(primary));
    await pageTitle(primary);
    await waitFor(async () => (await listed()).length === 2, "both retirements listed");
    assert.deepEqual(await listed(), [`${activeKey} Stopped, 0 refused`, `${retiredKey} Stopped, 0 refused`].sort());
    await openListed(activeKey);
    await detailIs("State", "Stopped (revision 1)");
    assert.equal(await evaluate(`document.querySelector(${JSON.stringify(confirmButton)}).textContent`), "Use this source again");
    await confirmChange("Synthetic scanner used again after the real browser check");
    await statusShows("This source is marked as in use again.", "re-enabled through the page");
    await detailIs("State", "In use (revision 2)");
    assert.equal(await detail("Recorded connector evidence kept"), String(sources.active.evidence_records));
    assert.deepEqual((await history()).map(entry => entry.split(" by ")[0]), ["Stopped", "Used again"]);
    await waitFor(async () => (await listed()).includes(`${activeKey} In use again, 0 refused`), "re-enabled source listed");

    // The seed's retirement is untouched: same state, same history on the page and through the bridge.
    await openListed(retiredKey);
    await detailIs("State", "Stopped (revision 1)");
    assert.deepEqual(await history(), seededHistory, "The seeded history is preserved.");
    const kept = await previewOf("retired");
    assert.deepEqual([kept.status, kept.body.result.state, kept.body.result.revision], [200, "retired", 1]);
    assert.deepEqual(kept.body.result.history, [sources.retired.event], "The seeded event is unchanged.");

    // From site A, site B's source is indistinguishable from a source recorded nowhere, on the page and the bridge.
    const pageAnswers = {};
    for (const name of ["foreign", "unknown"]) {
      await lookUpConnector(name);
      await statusShows("This source is not recorded in the selected site.", `${name} not recorded in site A`);
      assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(confirmForm)}))`), false);
      pageAnswers[name] = [retirementBridgeResponses.at(-1).status, await statusText()];
    }
    assert.deepEqual(pageAnswers.foreign, pageAnswers.unknown);
    const bridgeAnswers = {};
    for (const name of ["foreign", "unknown"]) {
      const previewed = await previewOf(name);
      const changed = await changeOf(name, "retire", 0, "Cross-site probe from the real browser check", `r-real-${name}-0001`);
      refused(previewed, 404, `${name} preview from site A`, "source_not_found");
      refused(changed, 404, `${name} change from site A`, "source_not_found");
      bridgeAnswers[name] = [previewed, changed];
    }
    assert.deepEqual(bridgeAnswers.foreign, bridgeAnswers.unknown, "Site B's source answers exactly as an unknown source.");
    // Site B's own page shows the source exists there, unchanged; site A's connector is not recorded there.
    await navigateFresh(retirementPage(foreign));
    await pageTitle(foreign);
    await waitFor(() => evaluate(`document.querySelector('${panel}')?.textContent.includes("None in this site.")`), "site B has no retirements");
    await lookUpConnector("foreign");
    await previewShown(sources.foreign.source_key);
    assert.equal(await detail("State"), "In use (revision 0)");
    await lookUpConnector("active");
    await statusShows("This source is not recorded in the selected site.", "site A connector not recorded in site B");
    const foreignView = await previewOf("foreign", foreign);
    assert.deepEqual([foreignView.status, foreignView.body.result.revision, foreignView.body.result.history], [200, 0, []]);

    // Final recorded state through the real backend.
    const finalActive = await previewOf("active");
    assert.deepEqual([finalActive.body.result.state, finalActive.body.result.revision], ["active", 2]);
    assert.deepEqual(finalActive.body.result.history.map(event => [event.revision, event.action, event.actor_id]),
      [[1, "retired", operatorId("administrator")], [2, "reenabled", operatorId("administrator")]]);
    assert.equal(finalActive.body.result.evidence.records, sources.active.evidence_records);
    await signOut();
    refused(await bridge(), 401, "signed-out list");

    // The bridge refuses before any upstream call without a session, cross-site, or without an origin.
    const bridgeUrl = `${origin}/source-retirement/bridge`;
    const probe = JSON.stringify({ operation: "preview", site_id: primary, source: ref("active") });
    for (const [label, query, init, status] of [
      ["no session", `?site_id=${primary}`, {}, 401],
      ["write without session", "", { method: "POST", headers: { "Content-Type": "application/json", Origin: origin }, body: probe }, 401],
      ["dot-only site", "?site_id=..", { headers: { Cookie: "__Host-oaw_session=not-a-session" } }, 400],
    ]) {
      const response = await fetch(bridgeUrl + query, { ...init, redirect: "manual" });
      assert.equal(response.status, status, `bridge ${label}`);
      assert.equal(response.headers.get("cache-control"), "no-store", `bridge ${label} is not cached`);
      await response.body?.cancel();
    }

    assert.deepEqual(retirementBridgeResponses.filter(response => response.cacheControl !== "no-store" || response.cached), [],
      "Every bridge answer the browser saw is no-store and none came from a cache.");
    assert.deepEqual(retirementBridgeRequests.filter(entry => entry.headerNames.some(name => /^(authorization|x-openassetwatch-.*token)$/.test(name))), []);
    assert.deepEqual(retirementBridgeRequests.filter(entry => entry.method === "POST" && !entry.headerNames.includes("x-openassetwatch-csrf")), []);
    assert.equal(interceptedRequests, 0, "No browser request was intercepted or fulfilled synthetically.");
    rReceipt = { active: { state: "active", revision: 2, events: 2, evidence_records: sources.active.evidence_records },
      seeded_retirement: { state: "retired", revision: 1, history_preserved: true }, foreign: { revision: 0, history: 0 },
      replayed: true, refusals: roleRefusals, bridge_exchanges: retirementBridgeResponses.length };
  }
  assert.deepEqual(unexpectedBrowserRequests, []);
  assert.deepEqual(failures, []);
  if (fSeed) {
    assert.ok(fReceipt && fReceipt.refusals > 0 && fReceipt.intercepted === 0, "The real-API ownership check ran to completion.");
    console.log(JSON.stringify({ result: "PASS", check: "real-API asset ownership", api: "seeded synthetic loopback backend", site,
      foreignSite: fSeed.manifest.sites.foreign, widths: [1280, 390], roles: ["administrator", "viewer", "responder", "reviewer"], intercepted: 0, receipt: fReceipt,
      verified: "seed binding, grant-scoped navigation, real list/filter/history reads, viewer and responder read-only with backend refusals, reviewer page assignment and removal under the session actor, idempotent bridge replay and reused-key refusal, actor-bearing body refusal, cross-site answers identical to unknown, ungranted-site fallback, no-store bridge replies" }));
  } else if (nSeed) {
    assert.ok(nReceipt, "The real-API My Work check completed.");
    console.log(JSON.stringify({ result: "PASS", check: "real-API My Work", api: "seeded synthetic loopback backend", site, foreignSite: nSeed.manifest.sites.foreign,
      width: 1280, roles: ["responder", "viewer", "reviewer", "administrator"], intercepted: 0, receipt: nReceipt, verified: nVerified }));
  } else if (bcdSeed) {
    console.log(JSON.stringify({ result: "PASS", check: "real-API B/C/D", api: "seeded synthetic loopback backend", site, foreignSite: bcdSeed.manifest.sites.foreign,
      widths: [1280, 390], roles: ["administrator", "viewer", "responder", "reviewer"], intercepted: 0, receipt: bcdReceipt,
      verified: "seed binding, grant-scoped navigation, ungranted-site fallback, role-appropriate read-only views, backend write refusals, retest form request and active-retest refusal, idempotent bridge create/replay, foreign-site and actor refusal, unchanged notification history, administrator duplicate refresh within one site, settings change with audit, no dispatch, no-store bridge replies" }));
  } else if (lSeed) {
    assert.ok(lReceipt && lFinal, "The real-API suppression review check completed.");
    assert.equal(interceptedRequests, 0, "Nothing was intercepted.");
    assert.deepEqual(externalRequests, [], "No request left 127.0.0.1.");
    const record = { result: "PASS", check: "real-API suppression review (EXPERIMENTAL)", contract: L_CONTRACT,
      api: "seeded synthetic loopback backend", site, foreignSite: lSeed.manifest.sites.foreign, widths: lWidths, roles: lRoles,
      steps: lSteps, exchanges: lReceipt, finalState: lFinal, intercepted: interceptedRequests, external: externalRequests.length };
    // The PASS record's schema is fixed; an independent profile binds to exactly these keys.
    assert.deepEqual(Object.keys(record), ["result", "check", "contract", "api", "site", "foreignSite", "widths", "roles", "steps",
      "exchanges", "finalState", "intercepted", "external"]);
    console.log(JSON.stringify(record));
  } else if (xSeed) {
    console.log(JSON.stringify({ result: "PASS", check: "real-API web monitoring (EXPERIMENTAL)", api: "seeded loopback validation API (real, no interception)",
      site, foreignSite: xSeed.manifest.sites.foreign, roles: ["administrator", "viewer", "reviewer"], intercepted: 0, receipt: xReceipt }));
  } else if (rSeed) {
    console.log(JSON.stringify({ result: "PASS", check: "real-API source retirement", api: "seeded synthetic loopback backend", site,
      foreignSite: rSeed.manifest.sites.foreign, widths: [1280, 390], roles: ["administrator", "viewer", "reviewer"], intercepted: 0, receipt: rReceipt,
      verified: "seed binding, viewer/reviewer page and backend refusal, ungranted-site fallback, real listing, preview with enforced admission, retire through the page, replay of the page's request, request/revision/state conflicts, claimed-actor refusal, re-enable, seeded history preserved, cross-site source indistinguishable from unknown, site B unchanged, no-store bridge replies",
      notVerified: "step-up refusal of an older sign-in (needs a controlled clock; covered by the PostgreSQL suite), refused-submission journal (needs a collector submission)" }));
  } else console.log(JSON.stringify({ result: "PASS", widths: completed, site, api: useFixtures ? "synthetic loopback fixtures" : "live validation API", verified: "expanded sidebar, scoped records, search/reset, selection and history reset, drawer focus, Escape, local drafts, quick views, evidence, metric windows, standalone operator entry, operator account and access", fixtureOnly: useFixtures ? "entry gate, sign-out, expiry, revocation, ungranted-site fallback, auth/denial/readiness, shareable site-scoped Asset details, local Software, Findings and Vulnerabilities views, site-scoped Asset owners (navigation, viewer read-only, reviewer and administrator changes, stale revision, safe retry, cross-site denial, expiry), and experimental web monitoring (site-scoped listing, capture history, duplicate replay, authorized pause/resume and conflict, viewer, cross-site, withdrawn-grant, expired-scope and expired-session denial, no-store, no external requests); source retirement entry, viewer/reviewer/administrator authority, preview, lost-reply replay, refusal journal, re-enable, revision conflict, history, not-wired legacy notice, per-site isolation, step-up, expiry and no-store bridge refusals" : undefined,
    modules: useFixtures ? "duplicate review, retest queue and remediation notifications: grant-scoped navigation, ungranted-site fallback, revoked and expired entry, backend refusal, retest create/duplicate/replay and foreign-site and actor refusal, one queued notification with text-only preview, administrator candidate refresh, foreign-site reply withheld, no-store bridge replies" : undefined,
    licensePolicy: licenseVerified ? "synthetic loopback copy of the mounted contracts through the real bridge: navigation, site chooser, administrator recent-auth refusal, in-place password confirmation with session rotation and explicit retry, propose/reject/approve/evaluate, findings read and authorized close, viewer and reviewer refusals, cross-site denial, revocation and expiry, no-store" : undefined }));
} finally {
  ws?.close();
  chrome?.kill();
  next?.kill();
  fixtureApi?.closeAllConnections();
  fixtureApi?.close();
  await delay(700);
  const resolved = await realpath(profile);
  assert.equal(dirname(resolved), tempRoot);
  assert.ok(resolved.startsWith(join(tempRoot, "oaw-workspace-browser-")));
  await rm(resolved, { recursive: true, force: true, maxRetries: 3, retryDelay: 500 });
}
