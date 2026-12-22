import assert from "node:assert/strict";
import test from "node:test";
import { GET, POST } from "../app/web-monitoring/bridge/route.ts";
import { monitoringEntitlement, monitoringFailure, readMutationWatch, readToggleWrite, readWatchList, readWatchView, sameView,
  severityRank, summarizeChange } from "../lib/web-monitoring.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const operator = "opr_" + "1".repeat(32);
const watchId = "wmw_" + "a".repeat(32);
const captureA = "wmc_" + "b".repeat(32);
const captureB = "wmc_" + "c".repeat(32);
const scope = "scp_" + "d".repeat(32);
const H = "e".repeat(64);
const base = "https://oaw.test/web-monitoring/bridge";

const watch = (site = "site-a", extra = {}) => ({ watch_id: watchId, site_id: site, url: "https://www.example.com/login",
  scheme: "https", host: "www.example.com", port: 443, service_key: "tcp/443", source: "fixture-import", asset_id: null,
  enabled: true, revision: 3, created_by: operator, created_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-02T00:00:00Z", ...extra });
const capture = (id, extra = {}) => ({ capture_id: id, watch_id: watchId, site_id: "site-a", source: "fixture-import",
  source_record_id: "rec-1", request_sha256: H, captured_at: "2026-12-01T01:00:00Z", recorded_at: "2026-12-01T01:01:00Z",
  recorded_by: operator, outcome: "captured", kind: "html", status_code: 200, content_type: "text/html", final_url: null,
  body_sha256: H, body_bytes: 10, truncated: false, script_count: 1, screenshot_sha256: null, content_hash: H, scope_id: scope, scope_revision: 2,
  integrity_state: "consistent", state_at_cutoff: "active", comparison: "baseline", withdrawn_at: null, ...extra });
const script = (extra = {}) => ({ identity: "https://cdn.vendor.example/x.js", src: "https://cdn.vendor.example/x.js",
  host: "cdn.vendor.example", inline: false, sha256: null, host_class: "unattributed", query_removed: true, ...extra });
const change = (extra = {}) => ({ capture_id: captureB, from_capture_id: captureA, detected_at: "2026-12-01T02:00:00Z",
  severity: "high", muted: false, diff: { scripts_added: ["https://cdn.vendor.example/x.js"], scripts_removed: [], scripts_changed: [],
    new_unattributed_hosts: ["cdn.vendor.example"], gone_unattributed_hosts: [], status_from: 200, status_to: 200, bytes_from: 10,
    bytes_to: 12, body_sha256_from: null, body_sha256_to: null, screenshot_changed: false, truncated: false }, ...extra });
const view = (site = "site-a", extra = {}, result = {}) => ({ site_id: site, watch: watch(site), integrity_state: "consistent",
  scope: { scope_id: scope, reason_code: "SCOPE_AUTHORIZED", current: true }, captures_total: 2, exposure_context: null,
  result: { derivation_version: "oaw.web-monitoring.derivation.v1", as_of: "2026-12-03T00:00:00Z", watch_state: "changed",
    reason_codes: ["WEB_CONTENT_CHANGED"], limitations: ["REACHABILITY_NOT_INFERRED", "SCRIPT_HOST_OWNERSHIP_NOT_INFERRED"],
    latest_capture_id: captureB, baseline_capture_id: captureA, content_hash: H, unattributed_script_hosts: ["cdn.vendor.example"],
    latest_scripts: [script()], dynamic: false,
    captures: [capture(captureA, { script_count: 0 }), capture(captureB, { comparison: "changed" })], changes: [change()],
    capture_count: 2, change_count: 1, history_truncated: false, withheld_captures: 0, exposure_inference: "none", ownership_inference: "none", decision_input: "not-used", ...result }, ...extra });
const grant = (role, permissions, extra = {}) => ({ account: { operator_id: operator, username: "u", display_name: "U", must_change_password: false },
  administrator: false, global_permissions: [], sites: [{ site_id: "site-a", name: "A", role, permissions }], csrf_token: "c",
  authenticated_at: "2026-12-01T00:00:00Z", idle_expires_at: "2026-12-01T01:00:00Z", expires_at: "2026-12-01T02:00:00Z", ...extra });
const read = (query) => GET(new Request(`${base}?${new URLSearchParams(query)}`, { headers: { Cookie: session, "Sec-Fetch-Site": "same-origin" } }));
const toggle = { action: "pause", site_id: "site-a", watch_id: watchId, expected_revision: 3, reason: "maintenance window" };
function write({ payload = toggle, cookie = session, csrf = "session-csrf", origin = "https://oaw.test", fetchSite = "same-origin",
  type = "application/json", url = base } = {}) {
  const headers = new Headers();
  for (const [name, value] of [["Cookie", cookie], ["X-OpenAssetWatch-CSRF", csrf], ["Origin", origin], ["Sec-Fetch-Site", fetchSite], ["Content-Type", type]]) {
    if (value !== null) headers.set(name, value);
  }
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}

test("entitlement needs both read permissions and manage needs exposure.manage plus scope.read", () => {
  assert.equal(monitoringEntitlement(grant("viewer", ["exposure.read", "scope.read"]), "site-a"), "read");
  assert.equal(monitoringEntitlement(grant("viewer", ["exposure.read"]), "site-a"), "denied");
  assert.equal(monitoringEntitlement(grant("reviewer", ["exposure.read", "scope.read", "exposure.manage"]), "site-a"), "manage");
  assert.equal(monitoringEntitlement(grant("reviewer", ["exposure.read", "scope.read", "exposure.manage"]), "site-b"), "denied");
  assert.equal(monitoringEntitlement(grant("viewer", [], { administrator: true }), "site-z"), "manage");
  const changing = grant("reviewer", ["exposure.read", "scope.read", "exposure.manage"]);
  changing.account.must_change_password = true;
  assert.equal(monitoringEntitlement(changing, "site-a"), "password-change");
});

test("view parser binds to the requested site and watch and accepts only the closed vocabulary", () => {
  assert.ok(readWatchView(view(), "site-a", watchId));
  assert.equal(readWatchView(view(), "site-b", watchId), undefined);
  assert.equal(readWatchView(view(), "site-a", "wmw_" + "f".repeat(32)), undefined);
  const parsed = readWatchView(view(), "site-a", watchId);
  // Idempotent: the page accepts exactly what the bridge returns.
  assert.deepEqual(readWatchView(parsed, "site-a", watchId), parsed);
  const broken = [
    view("site-a", {}, { watch_state: "safe" }),
    view("site-a", {}, { exposure_inference: "reachable" }),
    view("site-a", {}, { decision_input: "used" }),
    view("site-a", {}, { reason_codes: ["WEB_TRUST_ME"] }),
    view("site-a", {}, { changes: [change({ severity: "critical" })] }),
    view("site-a", {}, { captures: [capture(captureA, { outcome: "exploded" })] }),
    view("site-a", {}, { captures: [capture(captureA, { site_id: "site-b" })] }),
    view("site-a", {}, { captures: [capture(captureA, { source: "unapproved-source" })] }),
    view("site-a", {}, { captures: [capture(captureA, { integrity_state: "inconsistent" })] }),
    view("site-a", {}, { captures: [capture(captureA, { scope_id: "scp_" + "a".repeat(32) })] }),
    view("site-a", { scope: { scope_id: scope, reason_code: "SCOPE_EXPIRED", current: true } }),
    view("site-a", {}, { latest_scripts: [script({ host_class: "owned" })] }),
    view("site-a", {}, { latest_scripts: Array.from({ length: 201 }, (_, n) => script({ identity: `https://cdn.vendor.example/${n}.js` })) }),
    view("site-a", {}, { captures: Array.from({ length: 101 }, () => capture(captureA)) }),
    view("site-a", {}, { changes: Array.from({ length: 51 }, () => change()) }),
    view("site-a", {}, { change_count: -1 }),
    view("site-a", {}, { history_truncated: "no" }),
    view("site-a", {}, { captures: [capture(captureA, { scripts: [script()] })] }),
    view("site-a", { site_id: "site-b" }),
    view("site-a", {}, { withheld_captures: -1 }),
    view("site-a", { integrity_state: "fine" }),
    view("site-a", { scope: { scope_id: scope, reason_code: "SCOPE_AUTHORIZED", current: "yes" } }),
    view("site-a", { watch: watch("site-b") }),
    view("site-a", { exposure_context: { source: "page-capture", asset_id: "a", service_key: "tcp/443", available: true,
      exposure_state: "internet-reachable", reason_codes: [], derivation_version: null } }),
  ];
  for (const value of broken) assert.equal(readWatchView(value, "site-a", watchId), undefined, JSON.stringify(value).slice(0, 80));
  // A view with no captures is still bound to the requested watch through the watch itself.
  const empty = view("site-a", {}, { captures: [], changes: [] });
  assert.ok(readWatchView(empty, "site-a", watchId));
  assert.equal(readWatchView(empty, "site-a", "wmw_" + "f".repeat(32)), undefined);
  assert.equal(readWatchView(view("site-a", {}, { watch_state: "no-content", reason_codes: ["WEB_NO_CONTENT"],
    captures: [capture(captureA, { outcome: "no-content", body_sha256: null, content_hash: null, script_count: 0 })] }),
  "site-a", watchId)?.result.watch_state, "no-content");
});

test("expired or inconsistent scope withholds every evidence field; linked exposure is bound to the watch", () => {
  const denied = { scope: { scope_id: scope, reason_code: "SCOPE_EXPIRED", current: false } };
  const inconsistent = { integrity_state: "inconsistent" };
  const withheld = { watch_state: "unknown", reason_codes: ["WEB_SCOPE_NOT_CURRENT"], latest_capture_id: null,
    baseline_capture_id: null, content_hash: null, unattributed_script_hosts: [], latest_scripts: [], dynamic: false,
    captures: [], changes: [], capture_count: 0, change_count: 0, history_truncated: false, withheld_captures: 2 };
  for (const state of [denied, inconsistent]) {
    const reason_codes = state === denied ? ["WEB_SCOPE_NOT_CURRENT"] : ["WEB_HISTORY_INCONSISTENT"];
    const clean = { ...withheld, reason_codes };
    assert.ok(readWatchView(view("site-a", state, clean), "site-a", watchId));
    assert.equal(readWatchView(view("site-a", state), "site-a", watchId), undefined);
    for (const leak of [{ latest_capture_id: captureA }, { baseline_capture_id: captureB }, { content_hash: H },
      { latest_scripts: [script()] }, { unattributed_script_hosts: ["cdn.vendor.example"] }, { captures: [capture(captureA)] },
      { changes: [change()] }, { capture_count: 1 }, { change_count: 1 }, { history_truncated: true }, { dynamic: true }]) {
      assert.equal(readWatchView(view("site-a", state, { ...clean, ...leak }), "site-a", watchId), undefined);
    }
  }
  const context = { source: "exposure-evidence", asset_id: "asset-linked", service_key: "tcp/443", available: true,
    exposure_state: "internet-reachable", reason_codes: [], derivation_version: "v1" };
  const linked = watch("site-a", { asset_id: "asset-linked" });
  assert.ok(readWatchView(view("site-a", { watch: linked, exposure_context: context }), "site-a", watchId));
  assert.equal(readWatchView(view("site-a", { exposure_context: context }), "site-a", watchId), undefined);
  assert.equal(readWatchView(view("site-a", { watch: linked, exposure_context: { ...context, asset_id: "asset-other" } }), "site-a", watchId), undefined);
  assert.equal(readWatchView(view("site-a", { watch: linked, exposure_context: { ...context, service_key: "tcp/80" } }), "site-a", watchId), undefined);
  assert.equal(readWatchView(view("site-a", { ...denied, watch: linked, exposure_context: context }, withheld), "site-a", watchId), undefined);
});

test("watch URLs are canonical and bind their scheme, exact hostname, port and service across all replies", () => {
  const valid = [
    watch(),
    watch("site-a", { url: "http://www.example.com/", scheme: "http", port: 80, service_key: "tcp/80" }),
    watch("site-a", { url: "https://www.example.com:8443/~user/a%2Fb", port: 8443, service_key: "tcp/8443" }),
    watch("site-a", { url: "https://xn--bcher-kva.example/path", host: "xn--bcher-kva.example" }),
  ];
  const listing = item => ({ items: [item], total: 1, limit: 50, offset: 0, truncated: false });
  const detail = item => view("site-a", { watch: item });
  for (const item of valid) {
    assert.ok(readWatchList(listing(item), "site-a"));
    assert.ok(readWatchView(detail(item), "site-a", watchId));
    assert.ok(readMutationWatch({ watch: item, event: {}, replayed: false }, "site-a", watchId));
  }
  for (const extra of [
    { service_key: "tcp/80" }, { service_key: "tcp/00443" }, { port: 8443 }, { scheme: "http" },
    { host: "other.example.com" }, { url: "https://other.example.com/login" },
    { url: "https://username:password@www.example.com/login" }, { url: "https://user@www.example.com/login" },
    { url: "https://www.example.com/login?secret=token" }, { url: "https://www.example.com/login#token" },
    { url: "https://www.example.com/login;sid=token" }, { url: "https://www.example.com:443/login" },
    { url: "https://www.example.com:0443/login" }, { url: "https://www.example.com:99999/login" },
    { url: "https://www.example.com" }, { url: "https://WWW.example.com/login" },
    { url: "https://www.example.com/a/../login" }, { url: "https://www.example.com/a/%2E%2E/login" },
    { url: "https://www.example.com/%7euser" }, { url: "https://www.example.com/%61" },
    { url: "https://www.example.com/%2f" }, { url: "https://www.example.com/%zz" },
    { url: "https://www.example.com/login\\secret" },
    { url: "https://127.0.0.1/login", host: "127.0.0.1" }, { url: "https://-bad.example/login", host: "-bad.example" },
    { url: "https://www.example.com./login", host: "www.example.com." }
  ]) {
    const item = watch("site-a", extra);
    assert.equal(readWatchList(listing(item), "site-a"), undefined, JSON.stringify(extra));
    assert.equal(readWatchView(detail(item), "site-a", watchId), undefined, JSON.stringify(extra));
    assert.equal(readMutationWatch({ watch: item, event: {}, replayed: false }, "site-a", watchId), undefined, JSON.stringify(extra));
  }
});

test("mutation replies are bound to the requested site and watch", () => {
  const reply = { watch: watch(), event: {}, replayed: false };
  assert.equal(readMutationWatch(reply, "site-a", watchId)?.watch_id, watchId);
  assert.equal(readMutationWatch(reply, "site-a", "wmw_" + "f".repeat(32)), undefined);
  assert.equal(readMutationWatch(reply, "site-b", watchId), undefined);
});

test("list parser keeps only watches of the requested site with sane paging", () => {
  const listing = { items: [watch()], total: 1, limit: 50, offset: 0, truncated: false };
  assert.deepEqual(readWatchList(listing, "site-a"), { items: [watch()], total: 1, truncated: false });
  assert.equal(readWatchList({ ...listing, items: [watch("site-b")] }, "site-a"), undefined);
  assert.equal(readWatchList({ ...listing, total: 0 }, "site-a"), undefined);
  assert.equal(readWatchList({ ...listing, items: [watch("site-a", { revision: 0 })] }, "site-a"), undefined);
  assert.equal(readWatchList({ ...listing, items: [watch("site-a", { url: "javascript:alert(1)" })] }, "site-a"), undefined);
});

test("toggle writes are rebuilt from an allowlist without any actor and with code-point length limits", () => {
  assert.deepEqual(readToggleWrite(toggle), toggle);
  for (const bad of [{ ...toggle, actor: "someone" }, { ...toggle, action: "delete" }, { ...toggle, expected_revision: "3" },
    { ...toggle, expected_revision: 0 }, { ...toggle, watch_id: "wmw_x" }, { ...toggle, site_id: "site a" }, { ...toggle, reason: "" },
    { ...toggle, reason: "x".repeat(501) }, { ...toggle, reason: "line\u0001" }]) assert.equal(readToggleWrite(bad), undefined);
  assert.ok(readToggleWrite({ ...toggle, reason: "😀".repeat(500) }));
  assert.equal(readToggleWrite({ ...toggle, reason: "😀".repeat(501) }), undefined);
});

test("failures map codes and statuses", () => {
  assert.equal(monitoringFailure(401, { code: "session_expired" }), "expired");
  assert.equal(monitoringFailure(401, {}), "anonymous");
  assert.equal(monitoringFailure(403, { code: "csrf_failed" }), "csrf");
  assert.equal(monitoringFailure(403, {}), "denied");
  assert.equal(monitoringFailure(404, {}), "not-found");
  assert.equal(monitoringFailure(409, { code: "revision_conflict" }), "conflict");
  assert.equal(monitoringFailure(409, { code: "history_inconsistent" }), "inconsistent");
  assert.equal(monitoringFailure(503, { code: "web_monitoring_unavailable" }), "unavailable");
});

test("change summaries and severity order are explicit and muted changes are labelled", () => {
  assert.deepEqual(["info", "high", "low", "medium"].sort((a, b) => severityRank(b) - severityRank(a)), ["high", "medium", "low", "info"]);
  assert.match(summarizeChange(change()), /new unattributed script host: cdn\.vendor\.example/);
  assert.match(summarizeChange(change({ muted: true, severity: "info", diff: { ...change().diff, new_unattributed_hosts: [] } })), /muted/);
});

test("views are compared by watch and site so a stale reply is never shown for another selection", () => {
  assert.ok(sameView({ site: "site-a", watch: watchId, generation: 2 }, { site: "site-a", watch: watchId, generation: 2 }));
  assert.ok(!sameView({ site: "site-a", watch: watchId, generation: 2 }, { site: "site-a", watch: watchId, generation: 3 }));
  assert.ok(!sameView({ site: "site-a", watch: watchId, generation: 2 }, { site: "site-b", watch: watchId, generation: 2 }));
});

test("bridge read: session cookie only, strict query, site-bound reply, list and detail", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async url => Response.json(String(url).includes("/watches/") ? view()
    : { items: [watch()], total: 1, limit: 50, offset: 0, truncated: false }));
  const listing = await read({ site_id: "site-a" });
  assert.equal(listing.status, 200);
  assert.equal(listing.headers.get("Cache-Control"), "no-store");
  assert.deepEqual((await listing.json()).items, [watch()]);
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(String(url), "http://127.0.0.1:8000/api/v1/sites/site-a/web-monitoring/watches?limit=200");
  assert.deepEqual(Object.fromEntries(new Headers(options.headers)), { accept: "application/json", cookie: session });
  assert.equal(options.redirect, "error");
  const detail = await read({ site_id: "site-a", watch_id: watchId });
  assert.equal(detail.status, 200);
  assert.equal((await detail.json()).watch.watch_id, watchId);
  assert.match(String(upstream.mock.calls[1].arguments[0]), /\/web-monitoring\/watches\/wmw_a{32}$/);
  for (const query of [{ site_id: "site a" }, { site_id: "site-a", watch_id: "x" }, { site_id: "site-a", extra: "1" }, {},
    [["site_id", "site-a"], ["site_id", "site-a"]]]) {
    assert.equal((await read(query)).status, 400, JSON.stringify(query));
  }
  assert.equal(upstream.mock.callCount(), 2);
});

test("bridge refuses an upstream response disclosing evidence outside scope", async t => {
  const malformed = view("site-a", { scope: { scope_id: scope, reason_code: "SCOPE_EXPIRED", current: false } });
  t.mock.method(globalThis, "fetch", async () => Response.json(malformed));
  const reply = await read({ site_id: "site-a", watch_id: watchId });
  assert.equal(reply.status, 502);
  assert.doesNotMatch(await reply.text(), /cdn.vendor.example/);
});

test("bridge read refuses foreign-site replies, hides upstream detail and needs a same-origin session", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json(view("site-b")));
  assert.equal((await read({ site_id: "site-a", watch_id: watchId })).status, 502);
  t.mock.restoreAll();
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "secret internals", code: "permission_denied" }, { status: 403 }));
  const denied = await read({ site_id: "site-a" });
  assert.equal(denied.status, 403);
  assert.doesNotMatch(await denied.text(), /secret internals/);
  t.mock.restoreAll();
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(view()));
  const anonymous = await GET(new Request(`${base}?site_id=site-a`, { headers: { "Sec-Fetch-Site": "same-origin" } }));
  assert.equal(anonymous.status, 401);
  const crossSite = await GET(new Request(`${base}?site_id=site-a`, { headers: { Cookie: session, "Sec-Fetch-Site": "cross-site" } }));
  assert.equal(crossSite.status, 403);
  assert.equal(upstream.mock.callCount(), 0);
});

test("bridge write forwards cookie, origin and CSRF with an allowlisted body to pause or resume", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ watch: watch("site-a", { enabled: false, revision: 4 }),
    event: {}, capture: null, replayed: false }));
  const reply = await write();
  assert.equal(reply.status, 200);
  assert.deepEqual((await reply.json()).watch.enabled, false);
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(String(url), `http://127.0.0.1:8000/api/v1/sites/site-a/web-monitoring/watches/${watchId}/pause`);
  assert.deepEqual(JSON.parse(options.body), { expected_revision: 3, reason: "maintenance window" });
  const headers = new Headers(options.headers);
  assert.equal(headers.get("X-OpenAssetWatch-CSRF"), "session-csrf");
  assert.equal(headers.get("Origin"), "https://oaw.test");
  assert.equal(headers.get("Cookie"), session);
  await write({ payload: { ...toggle, action: "resume" } });
  assert.match(String(upstream.mock.calls[1].arguments[0]), /\/resume$/);
});

test("bridge write refusals happen before any upstream call", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({}));
  assert.equal((await write({ cookie: null })).status, 401);
  assert.equal((await write({ csrf: null })).status, 403);
  assert.equal((await write({ csrf: "has space" })).status, 403);
  assert.equal((await write({ origin: null })).status, 403);
  assert.equal((await write({ fetchSite: "cross-site" })).status, 403);
  assert.equal((await write({ type: "text/plain" })).status, 415);
  assert.equal((await write({ payload: "{" })).status, 400);
  assert.equal((await write({ payload: { ...toggle, actor: "x" } })).status, 400);
  assert.equal((await write({ payload: "x".repeat(5000) })).status, 413);
  assert.equal((await write({ url: base + "?x=1" })).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
});

test("bridge rejects dot-only site path segments before upstream while preserving ordinary dotted site IDs", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async (url, options) => {
    if (!String(url).includes("/sites/a.b/")) return Response.json({});
    if (options.method === "POST") return Response.json({ watch: watch("a.b", { revision: 4 }) });
    return Response.json({ items: [watch("a.b")], total: 1, limit: 200, offset: 0, truncated: false });
  });
  for (const site_id of [".", ".."]) {
    for (const [label, request] of [["list", () => read({ site_id })], ["detail", () => read({ site_id, watch_id: watchId })],
      ...["pause", "resume"].map(action => [action, () => write({ payload: { ...toggle, site_id, action } })])]) {
      const response = await request();
      assert.equal(response.status, 400, `${label}: ${site_id}`);
      assert.equal(response.headers.get("Cache-Control"), "no-store");
      assert.equal(upstream.mock.callCount(), 0, `${label}: ${site_id} must not reach upstream`);
    }
  }
  const listing = await read({ site_id: "a.b" });
  assert.equal(listing.status, 200);
  assert.equal(listing.headers.get("Cache-Control"), "no-store");
  assert.deepEqual((await listing.json()).items, [watch("a.b")]);
  for (const action of ["pause", "resume"]) {
    const response = await write({ payload: { ...toggle, site_id: "a.b", action } });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    assert.equal((await response.json()).watch.site_id, "a.b");
  }
  assert.deepEqual(upstream.mock.calls.map(call => String(call.arguments[0])), [
    "http://127.0.0.1:8000/api/v1/sites/a.b/web-monitoring/watches?limit=200",
    `http://127.0.0.1:8000/api/v1/sites/a.b/web-monitoring/watches/${watchId}/pause`,
    `http://127.0.0.1:8000/api/v1/sites/a.b/web-monitoring/watches/${watchId}/resume`,
  ]);
});

test("bridge write keeps conflict codes and refuses replies for another watch", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "x", code: "revision_conflict" }, { status: 409 }));
  const conflict = await write();
  assert.deepEqual([conflict.status, (await conflict.json()).code], [409, "revision_conflict"]);
  t.mock.restoreAll();
  t.mock.method(globalThis, "fetch", async () => Response.json({ watch: watch("site-b"), event: {}, capture: null, replayed: false }));
  assert.equal((await write()).status, 502);
});


test("sanitized reference URLs and script identities cannot disclose malformed upstream data", () => {
  const badUrls = [
    "https://fixture:synthetic@cdn.vendor.example/x.js?secret=synthetic",
    "https://cdn.vendor.example/x.js?", "https://cdn.vendor.example/x.js#fragment",
    "https://cdn.vendor.example/x.js;session=synthetic", "https://cdn.vendor.example:443/x.js",
    "https://cdn.vendor.example/%78.js", "https://cdn.vendor.example/a/../x.js",
    "https://cdn.vendor.example/x.js%2f", "https://cdn.vendor.example/x.js\\evil",
  ];
  for (const url of badUrls) {
    assert.equal(readWatchView(view("site-a", {}, { latest_scripts: [script({ identity: url, src: url })] }), "site-a", watchId), undefined, url);
    assert.equal(readWatchView(view("site-a", {}, { captures: [capture(captureA, { final_url: url })] }), "site-a", watchId), undefined, url);
    const badChange = change();
    for (const key of ["scripts_added", "scripts_removed", "scripts_changed"]) {
      assert.equal(readWatchView(view("site-a", {}, { changes: [change({ diff: { ...badChange.diff, [key]: [url] } })] }), "site-a", watchId), undefined, `${key}: ${url}`);
    }
  }
  for (const invalid of [
    script({ host: "other.example" }), script({ host_class: "same-host" }),
    script({ identity: "https://cdn.vendor.example/other.js" }), script({ inline: true }),
    script({ identity: `inline:${H}`, src: null, host: null, inline: true, sha256: "f".repeat(64), host_class: null, query_removed: false }),
    script({ identity: `inline:${H}`, src: null, host: null, inline: true, sha256: H, host_class: null, query_removed: true }),
  ]) assert.equal(readWatchView(view("site-a", {}, { latest_scripts: [invalid] }), "site-a", watchId), undefined);
  for (const [url, host, host_class] of [
    ["https://cdn.vendor.example/x%2Fz.js", "cdn.vendor.example", "unattributed"],
    ["https://www.example.com/js", "www.example.com", "same-host"],
    ["http://93.184.216.34:8080/x.js", "93.184.216.34", "unattributed"],
    ["https://[2606:4700:4700::1111]/x.js", "2606:4700:4700::1111", "unattributed"],
  ]) {
    const valid = view("site-a", {}, { latest_scripts: [script({ identity: url, src: url, host, host_class })],
      captures: [capture(captureA, { final_url: url })] });
    assert.ok(readWatchView(valid, "site-a", watchId), url);
  }
  assert.ok(readWatchView(view("site-a", {}, { latest_scripts: [script({ identity: `inline:${H}`, src: null,
    host: null, inline: true, sha256: H, host_class: null, query_removed: false })] }), "site-a", watchId));
});


test("literal reference hosts must satisfy the backend public address boundary", () => {
  for (const [raw, host] of [
    ["127.0.0.1", "127.0.0.1"], ["10.0.0.1", "10.0.0.1"], ["100.64.0.1", "100.64.0.1"],
    ["169.254.0.1", "169.254.0.1"], ["192.0.2.1", "192.0.2.1"], ["224.1.1.1", "224.1.1.1"],
    ["[::1]", "::1"], ["[::]", "::"], ["[fc00::1]", "fc00::1"], ["[fe80::1]", "fe80::1"],
    ["[2001:db8::1]", "2001:db8::1"], ["[ff02::1]", "ff02::1"], ["[::ffff:7f00:1]", "::ffff:7f00:1"],
  ]) {
    const url = `https://${raw}/x.js`;
    assert.equal(readWatchView(view("site-a", {}, { latest_scripts: [script({ identity: url, src: url, host })] }), "site-a", watchId), undefined, raw);
    assert.equal(readWatchView(view("site-a", {}, { captures: [capture(captureA, { final_url: url })] }), "site-a", watchId), undefined, raw);
  }
  for (const [raw, host] of [["192.0.0.9", "192.0.0.9"], ["[2001:3::1]", "2001:3::1"], ["[::ffff:5db8:d822]", "::ffff:5db8:d822"]]) {
    const url = `https://${raw}/x.js`;
    assert.ok(readWatchView(view("site-a", {}, { latest_scripts: [script({ identity: url, src: url, host })] }), "site-a", watchId), raw);
  }
});

// ------------------------------------------------------------ application entry, return path and navigation

const entrySession = (overrides = {}) => grant("viewer", ["exposure.read", "scope.read"], {
  idle_expires_at: new Date(Date.now() + 30 * 60_000).toISOString(), expires_at: new Date(Date.now() + 480 * 60_000).toISOString(),
  ...overrides });

test("the entry gate renders and returns to exactly /web-monitoring with an optional site", async () => {
  const { operatorEntryTarget } = await import("../lib/operator-entry.ts");
  assert.equal(operatorEntryTarget("/web-monitoring", ""), "/web-monitoring");
  assert.equal(operatorEntryTarget("/web-monitoring", "?site=site-a"), "/web-monitoring?site=site-a");
  // Only the exact page: its bridge, a trailing slash, a longer name or a traversal falls back to the Overview.
  for (const path of ["/web-monitoring/bridge", "/web-monitoring/", "/web-monitoringx", "/web-monitoring/../workspaces/findings",
    "/Web-Monitoring"]) assert.equal(operatorEntryTarget(path, ""), "/", path);
  // Its query is checked like every other protected route.
  assert.equal(operatorEntryTarget("/web-monitoring", "?site=a%00b"), "/web-monitoring?site=a%00b");
  assert.equal(operatorEntryTarget("/web-monitoring", "?site=a b"), "/");
  assert.equal(operatorEntryTarget("/web-monitoring", "?site=a\b"), "/");
});

test("the entry gate admits /web-monitoring only for a site the session holds", async () => {
  const { authorizedOperatorTarget, operatorEntry } = await import("../lib/operator-entry.ts");
  const granted = entrySession();
  assert.equal(authorizedOperatorTarget("/web-monitoring", granted), "/web-monitoring");
  assert.equal(authorizedOperatorTarget("/web-monitoring?site=site-a", granted), "/web-monitoring?site=site-a");
  for (const refused of ["/web-monitoring?site=site-b", "/web-monitoring?site=site-a&site=site-b", "/web-monitoring/bridge?site=site-a"]) {
    assert.equal(authorizedOperatorTarget(refused, granted), "/", refused);
  }
  const read = async () => Response.json(entrySession());
  const cookie = session;
  assert.equal((await operatorEntry({ cookie, path: "/web-monitoring", search: "", fetch: read })).kind, "workspace");
  assert.equal((await operatorEntry({ cookie, path: "/web-monitoring", search: "?site=site-a", fetch: read })).kind, "workspace");
  assert.deepEqual(await operatorEntry({ cookie, path: "/web-monitoring", search: "?site=site-b", fetch: read }), { kind: "redirect", target: "/" });
  assert.deepEqual(await operatorEntry({ cookie: null, path: "/web-monitoring", search: "?site=site-a", fetch: read }),
    { kind: "signin", reason: "anonymous", target: "/web-monitoring?site=site-a" });
});

test("the workspace starts on the requested site only when it is one the session may monitor", async () => {
  const { initialMonitoringSite, webMonitoringHref } = await import("../lib/web-monitoring.ts");
  assert.equal(initialMonitoringSite(["site-a", "site-b"], "site-b"), "site-b");
  assert.equal(initialMonitoringSite(["site-a", "site-b"], "site-c"), "site-a");
  assert.equal(initialMonitoringSite(["site-a", "site-b"], undefined), "site-a");
  assert.equal(initialMonitoringSite(["site-a"], "site-a/../site-b"), "site-a");
  assert.equal(webMonitoringHref(""), "/web-monitoring");
  assert.equal(webMonitoringHref("site-a"), "/web-monitoring?site=site-a");
  assert.equal(webMonitoringHref("site a"), "/web-monitoring");
});

test("navigation links the monitoring page from Exposure and the page passes only a single valid site", async () => {
  const { readFile } = await import("node:fs/promises");
  const navigation = await readFile(new URL("../app/workspace-navigation.tsx", import.meta.url), "utf8");
  assert.match(navigation, /webMonitoringHref\(scope\.site\)/);
  assert.equal(navigation.match(/webMonitoringHref\(/g)?.length, 1);
  assert.match(navigation, /section\.id === "exposure"/);
  const page = await readFile(new URL("../app/web-monitoring/page.tsx", import.meta.url), "utf8");
  assert.match(page, /operatorRoute\("\/web-monitoring", params\)/);
  assert.match(page, /<MonitoringWorkspace requestedSite=\{requestedSite\(params\)\} \/>/);
  assert.doesNotMatch(page, /Until WORK registers/);
  const workspace = await readFile(new URL("../app/web-monitoring/monitoring-workspace.tsx", import.meta.url), "utf8");
  assert.match(workspace, /chooseSite\(initialMonitoringSite\(sites, requestedSite\)\)/);
  // Stale-read guards stay: every reply is checked against the current selection before it is shown.
  assert.ok((workspace.match(/sameView\(key, current\.current\)/g)?.length ?? 0) >= 8);
});
