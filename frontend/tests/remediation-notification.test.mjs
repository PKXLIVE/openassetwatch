import assert from "node:assert/strict";
import test from "node:test";
import { GET, POST } from "../app/remediation/notifications/bridge/route.ts";
import { notificationEntitlement, notificationFailure, notificationReadPath, notificationUpstream, readDeliveries, readEvents,
  readNotificationRead, readNotificationWrite, readPreview, readSettings } from "../lib/remediation-notification.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const operator = "opr_" + "1".repeat(32);
const base = "https://oaw.test/remediation/notifications/bridge";
const settings = (site = "site-a", extra = {}) => ({ site_id: site, enabled: false, event_types: [], revision: 0, updated_at: null,
  available_event_types: [], channels: ["in_app"], transport: "disabled", external_channels: "off", status: "experimental", ...extra });
const delivery = (site = "site-a", extra = {}) => ({ delivery_id: "rnd_" + "d".repeat(32), site_id: site, event_id: "rne_" + "e".repeat(32),
  recipient_id: "rnr_" + "f".repeat(32), operator_id: operator, channel: "in_app", status: "dead", attempts: 5, max_attempts: 5,
  manual_retries: 0, next_attempt_at: null, lease_expires_at: null, last_error_code: "timeout", outcome_reason: "retries_exhausted",
  created_at: "2026-12-15T12:00:00+00:00", updated_at: "2026-12-15T13:00:00+00:00", delivered_at: null,
  history: [{ attempt_number: 1, outcome: "failed", error_code: "timeout", started_at: "2026-12-15T12:00:00+00:00", finished_at: "2026-12-15T12:00:01+00:00" }],
  ...extra });
const page = (items, site = "site-a") => ({ site_id: site, items, total: items.length, limit: 50, offset: 0, truncated: false });
const grant = (role, permissions, extra = {}) => ({ account: { operator_id: operator, username: "u", display_name: "U", must_change_password: false },
  administrator: false, global_permissions: [], sites: [{ site_id: "site-a", name: "A", role, permissions }], csrf_token: "c",
  authenticated_at: "2026-12-01T00:00:00Z", idle_expires_at: "2026-12-01T01:00:00Z", expires_at: "2026-12-01T02:00:00Z", ...extra });

function read(query, { cookie = session, fetchSite = "same-origin" } = {}) {
  const headers = new Headers();
  if (cookie) headers.set("Cookie", cookie);
  if (fetchSite) headers.set("Sec-Fetch-Site", fetchSite);
  return GET(new Request(`${base}?${new URLSearchParams(query)}`, { headers }));
}
function write(payload, { cookie = session, csrf = "session-csrf", origin = "https://oaw.test", fetchSite = "same-origin", type = "application/json",
  url = base, extra = {} } = {}) {
  const headers = new Headers(extra);
  for (const [name, value] of [["Cookie", cookie], ["X-OpenAssetWatch-CSRF", csrf], ["Origin", origin], ["Sec-Fetch-Site", fetchSite], ["Content-Type", type]]) {
    if (value !== null) headers.set(name, value);
  }
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}

test("managing needs the administrator policy permission; reading needs work.read on the site", () => {
  assert.equal(notificationEntitlement(grant("viewer", ["work.read"]), "site-a"), "read");
  assert.equal(notificationEntitlement(grant("viewer", ["work.read"]), "site-b"), "denied");
  assert.equal(notificationEntitlement(grant("reviewer", ["work.read", "scope.manage"]), "site-a"), "read");
  assert.equal(notificationEntitlement(grant("viewer", [], { administrator: true, global_permissions: ["policies.manage", "work.read"] }), "site-z"), "manage");
  const changing = grant("viewer", ["work.read"]);
  changing.account.must_change_password = true;
  assert.equal(notificationEntitlement(changing, "site-a"), "password-change");
});

test("replies from another site or with unexpected shapes are rejected", () => {
  assert.ok(readSettings(settings(), "site-a"));
  assert.equal(readSettings(settings("site-b"), "site-a"), undefined);
  assert.equal(readSettings(settings("site-a", { external_channels: "on" }), "site-a"), undefined);
  assert.equal(readSettings(settings("site-a", { event_types: ["password_reset"] }), "site-a"), undefined);
  assert.ok(readDeliveries(page([delivery()]), "site-a"));
  assert.equal(readDeliveries(page([delivery("site-b")]), "site-a"), undefined);
  assert.equal(readDeliveries(page([delivery("site-a", { operator_id: null, recipient_id: null })]), "site-a").items[0].operator_id, null);
  assert.equal(readDeliveries(page([delivery("site-a", { operator_id: null })]), "site-a"), undefined);
  assert.equal(readDeliveries(page([delivery("site-a", { channel: "email" })]), "site-a"), undefined);
  assert.equal(readDeliveries(page([delivery("site-a", { last_error_code: "smtp said user@example.test" })]), "site-a"), undefined);
  assert.equal(readEvents(page([{ event_id: "bad" }]), "site-a"), undefined);
  const event = (site) => ({ event_id: "rne_" + "e".repeat(32), site_id: site, event_type: "work_status_changed", source_id: "fwi_" + "b".repeat(32),
    source_revision: 2, disposition: "queued", occurred_at: "2026-12-15T12:00:00+00:00", recorded_at: "2026-12-15T12:00:01+00:00",
    replay_count: 0, redactions: [], deliveries: { pending: 1, delivering: 0, delivered: 0, dead: 0, cancelled: 0 } });
  assert.equal(readEvents(page([event("site-a")]), "site-a").items.length, 1);
  assert.equal(readEvents(page([event("site-b")]), "site-a"), undefined);
});

test("previews keep rendered HTML as data", () => {
  const preview = readPreview({ site_id: "site-a", event_type: "work_owner_changed", source: "recorded", subject: "s",
    text: "owned by <img src=x>", html: "<p>owned by &lt;img src=x&gt;</p>", template_version: "oaw.remediation-notification.v1",
    redactions: [{ field: "owner_label", kinds: ["email"] }], eligible_recipients: 1 }, "site-a");
  assert.equal(preview.html, "<p>owned by &lt;img src=x&gt;</p>");
  assert.deepEqual(preview.redactions, [{ field: "owner_label", kinds: ["email"] }]);
});

test("reads accept only known views and bounded parameters", () => {
  assert.deepEqual(readNotificationRead(new URLSearchParams({ site_id: "site-a", view: "deliveries", status: "dead", offset: "50" })),
    { site_id: "site-a", view: "deliveries", status: "dead", offset: 50 });
  for (const query of [{ site_id: "site-a", view: "operators" }, { site_id: "../x", view: "events" }, { site_id: "site-a", view: "events", status: "dead" },
    { site_id: "site-a", view: "settings", offset: "1" }, { site_id: "site-a", view: "events", offset: "-1" }, { site_id: "site-a", view: "events", extra: "1" },
    { site_id: "site-a", view: "events", offset: "99999" }]) {
    assert.equal(readNotificationRead(new URLSearchParams(query)), undefined, JSON.stringify(query));
  }
  assert.equal(notificationReadPath({ site_id: "site-a", view: "deliveries", status: "dead", offset: 50 }),
    "/api/v1/sites/site-a/remediation-notifications/deliveries?limit=50&offset=50&status=dead");
});

test("writes are rebuilt from an allowlist without actor, channel or address", () => {
  assert.equal(readNotificationWrite({ action: "add-recipient", site_id: "site-a", operator_id: operator, expected_revision: 1, channel: "email" }), undefined);
  assert.equal(readNotificationWrite({ action: "add-recipient", site_id: "site-a", operator_id: "ops@example.test", expected_revision: 1 }), undefined);
  assert.equal(readNotificationWrite({ action: "settings", site_id: "site-a", enabled: true, event_types: ["work_status_changed"], expected_revision: 1, actor: "x" }), undefined);
  assert.equal(readNotificationWrite({ action: "settings", site_id: "site-a", enabled: true, event_types: ["work_status_changed", "work_status_changed"], expected_revision: 1 }), undefined);
  assert.equal(readNotificationWrite({ action: "preview", site_id: "site-a" }), undefined);
  assert.equal(readNotificationWrite({ action: "dispatch", site_id: "site-a", limit: 500 }), undefined);
  assert.equal(readNotificationWrite({ action: "deliver-now", site_id: "site-a" }), undefined);
  const retry = readNotificationWrite({ action: "retry", site_id: "site-a", delivery_id: "rnd_" + "d".repeat(32), expected_attempts: 5 });
  assert.deepEqual(notificationUpstream(retry), { path: `/api/v1/sites/site-a/remediation-notifications/deliveries/rnd_${"d".repeat(32)}/retry`,
    payload: { expected_attempts: 5 } });
});

test("failures map to bounded states", () => {
  assert.equal(notificationFailure(401, { code: "session_expired" }), "expired");
  assert.equal(notificationFailure(403, { code: "csrf_failed" }), "csrf");
  assert.equal(notificationFailure(403, { code: "recent_authentication_required" }), "reauthenticate");
  assert.equal(notificationFailure(409, { code: "stale_revision" }), "stale");
  assert.equal(notificationFailure(409, { code: "transport_disabled" }), "disabled");
  assert.equal(notificationFailure(502, {}), "unavailable");
});

test("a read forwards only the session cookie and returns checked site data without caching", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(page([delivery()])));
  const response = await read({ site_id: "site-a", view: "deliveries" });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(url, "http://127.0.0.1:8000/api/v1/sites/site-a/remediation-notifications/deliveries?limit=50&offset=0");
  assert.equal(options.redirect, "error");
  assert.deepEqual(Object.keys(options.headers).sort(), ["Accept", "Cookie"]);
  assert.equal((await response.json()).items[0].status, "dead");
});

test("a read of another site's data is withheld", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json(page([delivery("site-b")])));
  const response = await read({ site_id: "site-a", view: "deliveries" });
  assert.equal(response.status, 502);
  assert.doesNotMatch(await response.text(), /site-b/);
});

test("reads are refused without a session, across sites or with unknown parameters", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(settings()));
  assert.equal((await read({ site_id: "site-a", view: "settings" }, { cookie: null })).status, 401);
  assert.equal((await read({ site_id: "site-a", view: "settings" }, { fetchSite: "cross-site" })).status, 403);
  assert.equal((await read({ site_id: "site-a", view: "settings", returnTo: "https://evil" })).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
});

test("a write forwards session, origin and CSRF with the allowlisted body only", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(settings("site-a", { enabled: true, event_types: ["work_status_changed"], revision: 1 })));
  const response = await write({ action: "settings", site_id: "site-a", enabled: true, event_types: ["work_status_changed"], expected_revision: 0 },
    { extra: { "X-OpenAssetWatch-Admin-Token": "synthetic", Authorization: "Bearer x" } });
  assert.equal(response.status, 200);
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(url, "http://127.0.0.1:8000/api/v1/sites/site-a/remediation-notifications/settings");
  assert.deepEqual(JSON.parse(options.body), { enabled: true, event_types: ["work_status_changed"], expected_revision: 0 });
  assert.deepEqual(Object.keys(options.headers).sort(), ["Accept", "Content-Type", "Cookie", "Origin", "X-OpenAssetWatch-CSRF"]);
  assert.equal(options.headers["X-OpenAssetWatch-CSRF"], "session-csrf");
});

test("writes without CSRF, origin or JSON, or with extra fields, never reach the backend", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({}));
  const body = { action: "dispatch", site_id: "site-a", limit: 5 };
  assert.equal((await write(body, { csrf: null })).status, 403);
  assert.equal((await write(body, { origin: null })).status, 403);
  assert.equal((await write(body, { fetchSite: "cross-site" })).status, 403);
  assert.equal((await write(body, { type: "text/plain" })).status, 415);
  assert.equal((await write({ ...body, transport: "smtp" })).status, 400);
  assert.equal((await write("x".repeat(5000))).status, 413);
  assert.equal((await write(body, { url: base + "?site_id=site-b" })).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
});

test("backend refusals are relayed by status and code without detail", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "private grant detail", code: "stale_revision" }, { status: 409 }));
  const response = await write({ action: "dispatch", site_id: "site-a", limit: 5 });
  assert.equal(response.status, 409);
  const body = await response.json();
  assert.equal(body.code, "stale_revision");
  assert.doesNotMatch(JSON.stringify(body), /private/);
});

test("dot-only site identifiers are refused on every read and write before any upstream call; dotted identifiers stay valid", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(settings("a.b")));
  for (const site of [".", ".."]) {
    for (const view of ["settings", "recipients", "events", "deliveries", "audit"]) {
      assert.ok(readNotificationRead(new URLSearchParams({ site_id: "a.b", view })), view);
      assert.equal(readNotificationRead(new URLSearchParams({ site_id: site, view })), undefined, `${site} ${view}`);
      assert.equal((await read({ site_id: site, view })).status, 400, `${site} ${view}`);
    }
    for (const payload of [{ action: "dispatch", site_id: site, limit: 5 },
      { action: "settings", site_id: site, enabled: false, event_types: [], expected_revision: 0 },
      { action: "retry", site_id: site, delivery_id: "rnd_" + "d".repeat(32), expected_attempts: 5 }]) {
      assert.ok(readNotificationWrite({ ...payload, site_id: "a.b" }), JSON.stringify(payload));
      assert.equal(readNotificationWrite(payload), undefined, JSON.stringify(payload));
      assert.equal((await write(payload)).status, 400, JSON.stringify(payload));
    }
  }
  assert.equal(upstream.mock.callCount(), 0);
  assert.equal(notificationUpstream(readNotificationWrite({ action: "dispatch", site_id: "a.b", limit: 5 })).path,
    "/api/v1/sites/a.b/remediation-notifications/dispatch");
  assert.equal((await read({ site_id: "a.b", view: "settings" })).status, 200);
  assert.equal(upstream.mock.calls[0].arguments[0], "http://127.0.0.1:8000/api/v1/sites/a.b/remediation-notifications/settings");
});
