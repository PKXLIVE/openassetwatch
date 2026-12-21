import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { GET, POST } from "../app/asset-owners/bridge/route.ts";
import { newIdempotencyKey, ownerEntitlement, ownerFailure, ownerUpstream, readCandidates, readOwnerDetail, readOwnerHistory,
  readOwnerList, readOwnerWrite, responsibilityText } from "../lib/asset-owners.ts";
import { authorizedOperatorTarget, operatorEntry, operatorEntryTarget } from "../lib/operator-entry.ts";
import { assetOwnersHref, operatorReturnPath, operatorSignInHref, sectionRoutes, workspacePages, workspaceSections } from "../lib/workspaces.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const vera = "opr_" + "1".repeat(32);
const rita = "opr_" + "2".repeat(32);
const linkId = "aol_" + "a".repeat(32);
const base = "https://oaw.test/asset-owners/bridge";
const key = "owner-key-0000000000000001";

const link = (site = "site-a", extra = {}) => ({ link_id: linkId, site_id: site, asset_id: "asset/a1", role: "accountable", state: "active",
  eligibility: "eligible", source: "operator", reason: "On call", owner: { operator_id: vera, display_name: "Vera" },
  assigned_by: { operator_id: rita, display_name: "Rita" }, assigned_at: "2026-12-15T00:00:00+00:00", removed_by: null, removed_at: null, ...extra });
const detail = (site = "site-a", extra = {}) => ({ site_id: site, asset_id: "asset/a1", revision: 1, responsibility: "accountable",
  owners: [link(site)], ...extra });
const event = (site = "site-a") => ({ event_id: 1, site_id: site, asset_id: "asset/a1", link_id: linkId, revision: 1, action: "assigned",
  role: "accountable", previous_role: null, reason: "On call", owner: { operator_id: vera, display_name: "Vera" },
  actor: { operator_id: rita, display_name: null }, actor_role: "administrator", occurred_at: "2026-12-15T00:00:00+00:00" });
const assign = { action: "assign", site_id: "site-a", asset_id: "asset/a1", owner_id: vera, role: "accountable", reason: "On call", expected_revision: 0 };

function write({ payload = assign, cookie = session, csrf = "session-csrf", origin = "https://oaw.test", fetchSite = "same-origin",
  type = "application/json", url = base, idem = key, extra = {} } = {}) {
  const headers = new Headers(extra);
  for (const [name, value] of [["Cookie", cookie], ["X-OpenAssetWatch-CSRF", csrf], ["Origin", origin], ["Sec-Fetch-Site", fetchSite],
    ["Content-Type", type], ["Idempotency-Key", idem]]) if (value !== null) headers.set(name, value);
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}
const read = (params, headers = {}) => GET(new Request(`${base}?${new URLSearchParams(params)}`,
  { headers: { Cookie: session, "Sec-Fetch-Site": "same-origin", ...headers } }));
const grant = (role, permissions, extra = {}) => ({ account: { operator_id: vera, username: "u", display_name: "U", must_change_password: false },
  administrator: false, global_permissions: [], sites: [{ site_id: "site-a", name: "A", role, permissions }], csrf_token: "c",
  authenticated_at: "2026-12-01T00:00:00Z", idle_expires_at: "2026-12-01T01:00:00Z", expires_at: "2026-12-01T02:00:00Z", ...extra });

test("entitlement mirrors the backend grant: inventory readers read, only ownership.manage manages", () => {
  assert.equal(ownerEntitlement(grant("viewer", ["inventory.read"]), "site-a"), "read");
  assert.equal(ownerEntitlement(grant("reviewer", ["inventory.read", "importance.manage"]), "site-a"), "read");
  assert.equal(ownerEntitlement(grant("reviewer", ["inventory.read", "ownership.manage"]), "site-a"), "manage");
  assert.equal(ownerEntitlement(grant("reviewer", ["inventory.read", "ownership.manage"]), "site-b"), "denied");
  assert.equal(ownerEntitlement(grant("viewer", []), "site-a"), "denied");
  assert.equal(ownerEntitlement(grant("viewer", [], { administrator: true, global_permissions: ["inventory.read"] }), "site-z"), "read");
  assert.equal(ownerEntitlement(grant("viewer", [], { administrator: true, global_permissions: ["inventory.read", "ownership.manage"] }), "site-z"), "manage");
  const changing = grant("viewer", ["inventory.read"]);
  changing.account.must_change_password = true;
  assert.equal(ownerEntitlement(changing, "site-a"), "password-change");
});

test("readers accept only the requested site and asset, and keep redacted identities redacted", () => {
  assert.equal(readOwnerDetail(detail(), "site-a", "asset/a1").owners[0].owner.display_name, "Vera");
  assert.equal(readOwnerDetail(detail("site-b"), "site-a", "asset/a1"), undefined);
  assert.equal(readOwnerDetail(detail("site-a", { asset_id: "other" }), "site-a", "asset/a1"), undefined);
  assert.equal(readOwnerDetail(detail("site-a", { owners: [link("site-b")] }), "site-a", "asset/a1"), undefined);
  assert.equal(readOwnerDetail(detail("site-a", { responsibility: "owned" }), "site-a", "asset/a1"), undefined);
  assert.equal(readOwnerDetail(detail("site-a", { owners: [link("site-a", { owner: { operator_id: vera, display_name: "Vera", username: "vera" } })] }),
    "site-a", "asset/a1"), undefined, "Unexpected identity fields are refused, not passed on.");
  const hidden = readOwnerDetail(detail("site-a", { owners: [link("site-a", { eligibility: "ineligible", owner: { operator_id: vera, display_name: null } })] }), "site-a", "asset/a1");
  assert.equal(hidden.owners[0].owner.display_name, null);
  assert.equal(readOwnerList({ site_id: "site-a", items: [link()], total: 1, limit: 50, offset: 0 }, "site-a").items.length, 1);
  assert.equal(readOwnerList({ site_id: "site-a", items: [link("site-b")], total: 1, limit: 50, offset: 0 }, "site-a"), undefined);
  assert.equal(readOwnerHistory({ site_id: "site-a", asset_id: "asset/a1", items: [event()], total: 1, limit: 50, offset: 0 }, "site-a", "asset/a1").items[0].actor.display_name, null);
  assert.equal(readOwnerHistory({ site_id: "site-a", asset_id: "asset/a1", items: [event("site-b")], total: 1, limit: 50, offset: 0 }, "site-a", "asset/a1"), undefined);
  assert.deepEqual(readCandidates({ site_id: "site-a", items: [{ operator_id: vera, display_name: "Vera", site_role: "viewer" }] }, "site-a"),
    { site_id: "site-a", items: [{ operator_id: vera, display_name: "Vera", site_role: "viewer" }] });
  assert.equal(readCandidates({ site_id: "site-a", items: [{ operator_id: vera, display_name: "Vera", site_role: "viewer", username: "v" }] }, "site-a"), undefined);
  assert.match(responsibilityText("accountable_ineligible"), /no longer/i);
  assert.equal(readOwnerHistory({ site_id: "site-a", asset_id: "asset/a1", items: [{ ...event(), username: "v" }], total: 1, limit: 50, offset: 0 },
    "site-a", "asset/a1"), undefined);
});

test("lengths count code points like the backend, and reasons refuse control and format characters", () => {
  const emoji = "\u{1F600}".repeat(100);
  const named = readOwnerDetail(detail("site-a", { owners: [link("site-a", { owner: { operator_id: vera, display_name: emoji } })] }), "site-a", "asset/a1");
  assert.equal(named.owners[0].owner.display_name, emoji, "100 code points fit the 120-character name limit.");
  assert.ok(readOwnerWrite({ ...assign, asset_id: "\u{1F600}".repeat(160) }));
  assert.equal(readOwnerWrite({ ...assign, asset_id: "\u{1F600}".repeat(161) }), undefined);
  for (const reason of ["right‮left", "zero​width", "c1\u0085control"]) assert.equal(readOwnerWrite({ ...assign, reason }), undefined, reason);
});

test("writes are allowlisted, carry no actor, and reach fixed site-scoped operations", () => {
  assert.deepEqual(ownerUpstream(readOwnerWrite(assign)), { path: "/api/v1/sites/site-a/asset-owners/assign",
    payload: { asset_id: "asset/a1", owner_id: vera, role: "accountable", reason: "On call", expected_revision: 0 } });
  const role = readOwnerWrite({ action: "role", site_id: "site-a", link_id: linkId, role: "informed", reason: " Rotation ", expected_revision: 2 });
  assert.deepEqual(ownerUpstream(role), { path: `/api/v1/sites/site-a/asset-owners/${linkId}/role`, payload: { role: "informed", reason: "Rotation", expected_revision: 2 } });
  const remove = readOwnerWrite({ action: "remove", site_id: "site-a", link_id: linkId, reason: "Left team", expected_revision: 3 });
  assert.deepEqual(ownerUpstream(remove), { path: `/api/v1/sites/site-a/asset-owners/${linkId}/remove`, payload: { reason: "Left team", expected_revision: 3 } });
  for (const bad of [{ ...assign, actor_id: rita }, { ...assign, assigned_by: rita }, { ...assign, role: "owner" }, { ...assign, owner_id: "someone" },
    { ...assign, expected_revision: "0" }, { ...assign, expected_revision: -1 }, { ...assign, reason: "" }, { ...assign, reason: "x".repeat(501) },
    { ...assign, site_id: "../x" }, { ...assign, asset_id: "" }, { ...assign, asset_id: "a\u0000" }, { ...assign, link_id: linkId },
    { action: "remove", site_id: "site-a", link_id: "aol_x", reason: "r", expected_revision: 1 }, { action: "close", site_id: "site-a" }]) {
    assert.equal(readOwnerWrite(bad), undefined, JSON.stringify(bad));
  }
  assert.match(newIdempotencyKey(), /^[A-Za-z0-9_-]{16,128}$/);
  assert.notEqual(newIdempotencyKey(), newIdempotencyKey());
});

test("dot site segments fail closed for reads and writes before upstream normalization, preserving dotted identifiers", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async (url, options) => options.method === "POST"
    ? Response.json({ replayed: false, event: event("a.b"), asset: detail("a.b") }) : Response.json(detail("a.b")));
  for (const site_id of [".", ".."]) {
    for (const query of [{ view: "asset", asset_id: "asset/a1" }, { view: "history", asset_id: "asset/a1" },
      { view: "list" }, { view: "candidates" }]) {
      const response = await read({ ...query, site_id });
      assert.equal(response.status, 400);
      assert.equal(response.headers.get("cache-control"), "no-store");
    }
    for (const payload of [{ ...assign, site_id }, { action: "role", site_id, link_id: linkId, role: "informed", reason: "Rotation", expected_revision: 2 },
      { action: "remove", site_id, link_id: linkId, reason: "Left team", expected_revision: 3 }]) {
      const response = await write({ payload });
      assert.equal(response.status, 400);
      assert.equal(response.headers.get("cache-control"), "no-store");
      assert.equal(readOwnerWrite(payload), undefined);
      assert.throws(() => ownerUpstream(payload), /invalid site/i);
    }
  }
  assert.equal(upstream.mock.callCount(), 0);
  const allowedRead = await read({ view: "asset", site_id: "a.b", asset_id: "asset/a1" });
  assert.equal(allowedRead.status, 200);
  assert.equal(allowedRead.headers.get("cache-control"), "no-store");
  const allowedWrite = await write({ payload: { ...assign, site_id: "a.b" } });
  assert.equal(allowedWrite.status, 200);
  assert.equal(allowedWrite.headers.get("cache-control"), "no-store");
  assert.equal(upstream.mock.callCount(), 2);
  assert.equal(upstream.mock.calls[0].arguments[0], "http://127.0.0.1:8000/api/v1/sites/a.b/asset-owners/asset?asset_id=asset%2Fa1");
  assert.equal(upstream.mock.calls[1].arguments[0], "http://127.0.0.1:8000/api/v1/sites/a.b/asset-owners/assign");
});
test("a write forwards only session, origin, CSRF and idempotency key with an actor-free body", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ replayed: false, event: event(), asset: detail() }));
  const response = await write({ extra: { "X-OpenAssetWatch-Admin-Token": "synthetic", Authorization: "Bearer x" } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(url, "http://127.0.0.1:8000/api/v1/sites/site-a/asset-owners/assign");
  assert.equal(options.redirect, "error");
  assert.deepEqual([...new Headers(options.headers).keys()].sort(), ["accept", "content-type", "cookie", "idempotency-key", "origin", "x-openassetwatch-csrf"]);
  assert.equal(new Headers(options.headers).get("Idempotency-Key"), key);
  assert.deepEqual(JSON.parse(options.body), { asset_id: "asset/a1", owner_id: vera, role: "accountable", reason: "On call", expected_revision: 0 });
  assert.equal((await response.json()).asset.revision, 1);
});

test("missing session, CSRF, origin, idempotency key or same-origin metadata is refused before any upstream call", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(detail()));
  assert.equal((await write({ cookie: null })).status, 401);
  for (const options of [{ csrf: null }, { origin: null }, { fetchSite: "cross-site" }, { fetchSite: "same-site" }]) {
    const response = await write(options);
    assert.equal(response.status, 403, JSON.stringify(options));
    assert.equal((await response.json()).code, "csrf_failed");
  }
  for (const idem of [null, "short", "has spaces in the key!!"]) {
    const response = await write({ idem });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).code, "idempotency_key_required");
  }
  assert.equal((await write({ type: "text/plain" })).status, 415);
  assert.equal((await write({ payload: { ...assign, actor_id: rita } })).status, 400);
  assert.equal((await write({ payload: "x".repeat(5000) })).status, 413);
  assert.equal((await write({ url: base + "?site_id=site-b" })).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
});

test("refusals are relayed by status and code without server detail; conflicts ask for a reload", async t => {
  const replies = [[403, "permission_denied"], [409, "revision_conflict"], [409, "owner_ineligible"], [404, undefined]];
  t.mock.method(globalThis, "fetch", async () => {
    const [status, code] = replies.shift();
    return Response.json({ detail: "private server text", ...(code ? { code } : {}) }, { status });
  });
  for (const [status, failure] of [[403, "denied"], [409, "conflict"], [409, "ineligible"], [404, "not-found"]]) {
    const response = await write();
    const body = await response.json();
    assert.equal(response.status, status);
    assert.equal(ownerFailure(status, body), failure);
    assert.doesNotMatch(JSON.stringify(body), /private/);
  }
  assert.equal(ownerFailure(401, { code: "session_expired" }), "expired");
  assert.equal(ownerFailure(500, {}), "unavailable");
});

test("a write answered for another site is never applied", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ replayed: false, event: event("site-b"), asset: detail("site-b") }));
  assert.equal((await write()).status, 502);
});

test("reads map to fixed backend views and refuse widened or foreign answers", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async (url) => {
    if (url.includes("/history")) return Response.json({ site_id: "site-a", asset_id: "asset/a1", items: [event()], total: 1, limit: 50, offset: 0 });
    if (url.includes("/candidates")) return Response.json({ site_id: "site-a", items: [] });
    if (url.includes("/asset?")) return Response.json(detail());
    return Response.json({ site_id: "site-a", items: [link()], total: 1, limit: 50, offset: 0 });
  });
  const shown = await (await read({ site_id: "site-a", view: "asset", asset_id: "asset/a1" })).json();
  assert.equal(shown.owners[0].owner.display_name, "Vera");
  assert.equal(upstream.mock.calls[0].arguments[0], "http://127.0.0.1:8000/api/v1/sites/site-a/asset-owners/asset?asset_id=asset%2Fa1");
  await read({ site_id: "site-a", view: "list", owner_id: vera });
  assert.equal(upstream.mock.calls[1].arguments[0], `http://127.0.0.1:8000/api/v1/sites/site-a/asset-owners?owner_id=${vera}&limit=100`);
  assert.equal((await read({ site_id: "site-a", view: "history", asset_id: "asset/a1" })).status, 200);
  assert.equal((await read({ site_id: "site-a", view: "candidates" })).status, 200);
  assert.deepEqual([...new Headers(upstream.mock.calls[0].arguments[1].headers).keys()].sort(), ["accept", "cookie"]);
  const before = upstream.mock.callCount();
  for (const params of [{ site_id: "site-a", view: "asset" }, { site_id: "site-a", view: "everything" }, { site_id: "../x", view: "list" },
    { site_id: "site-a", view: "list", owner_id: "x" }, { site_id: "site-a", view: "list", limit: "1000" }]) {
    assert.equal((await read(params)).status, 400, JSON.stringify(params));
  }
  assert.equal((await read({ site_id: "site-a", view: "list" }, { "Sec-Fetch-Site": "cross-site" })).status, 403);
  assert.equal(upstream.mock.callCount(), before);
  t.mock.method(globalThis, "fetch", async () => Response.json(detail("site-b")));
  assert.equal((await read({ site_id: "site-a", view: "asset", asset_id: "asset/a1" })).status, 502);
});

test("the page reads the actual bridge answer with the same strict reader, bound to the requested site", async t => {
  // Backend-shaped answers for each view. The bridge must emit one validated wire shape that the page's reader accepts
  // unchanged, and that is still refused for any other site, asset or with any added field.
  const upstreamBodies = {
    list: { site_id: "site-a", items: [link()], total: 3, limit: 100, offset: 0 },
    history: { site_id: "site-a", asset_id: "asset/a1", items: [event()], total: 1, limit: 50, offset: 0 },
    candidates: { site_id: "site-a", items: [{ operator_id: vera, display_name: "Vera", site_role: "reviewer" }] },
    asset: detail(),
  };
  let serve = upstreamBodies;
  t.mock.method(globalThis, "fetch", async (url) => {
    const view = url.includes("/history") ? "history" : url.includes("/candidates") ? "candidates" : url.includes("/asset?") ? "asset" : "list";
    return Response.json(serve[view]);
  });
  const views = [
    ["list", { view: "list", site_id: "site-a" }, (body, site = "site-a") => readOwnerList(body, site)],
    ["history", { view: "history", site_id: "site-a", asset_id: "asset/a1" }, (body, site = "site-a", asset = "asset/a1") => readOwnerHistory(body, site, asset)],
    ["candidates", { view: "candidates", site_id: "site-a" }, (body, site = "site-a") => readCandidates(body, site)],
    ["asset", { view: "asset", site_id: "site-a", asset_id: "asset/a1" }, (body, site = "site-a", asset = "asset/a1") => readOwnerDetail(body, site, asset)],
  ];
  for (const [name, params, reader] of views) {
    const response = await read(params);
    assert.equal(response.status, 200, name);
    assert.equal(response.headers.get("Cache-Control"), "no-store", name);
    const wire = await response.json();
    const shown = reader(wire);
    assert.ok(shown, `${name}: the page accepts the bridge answer`);
    assert.deepEqual(shown, wire, `${name}: the bridge emits exactly the reader's projection`);
    assert.deepEqual(shown, reader(upstreamBodies[name]), `${name}: nothing is lost or added between backend and page`);
    assert.equal(wire.site_id, "site-a", `${name}: the answer stays bound to its site`);
    assert.equal(reader(wire, "site-b"), undefined, `${name}: another site's page never accepts it`);
    if (name === "history" || name === "asset") assert.equal(reader(wire, "site-a", "asset/a2"), undefined, `${name}: another asset never accepts it`);
    assert.equal(reader({ ...wire, debug: "x" }), undefined, `${name}: an added top-level field is refused`);
    if (wire.items?.length) assert.equal(reader({ ...wire, items: [{ ...wire.items[0], username: "v" }] }), undefined, `${name}: an added item field is refused`);
  }
  assert.equal(readCandidates([{ operator_id: vera, display_name: "Vera", site_role: "viewer" }], "site-a"), undefined, "A bare array carries no site.");
  assert.equal(readOwnerList({ items: [link()], total: 1, limit: 100, offset: 0 }, "site-a"), undefined, "A page without its site is refused.");
  // The bridge itself refuses foreign or widened backend answers rather than passing them on.
  for (const [name, params] of views) {
    for (const bad of [{ ...upstreamBodies[name], site_id: "site-b" }, { ...upstreamBodies[name], extra: true }]) {
      serve = { ...upstreamBodies, [name]: bad };
      assert.equal((await read(params)).status, 502, `${name}: ${JSON.stringify(bad).slice(0, 60)}`);
    }
  }
});

test("ownership lists refuse rows outside their requested filters", async t => {
  let row = link();
  t.mock.method(globalThis, "fetch", async () => Response.json({ site_id: "site-a", items: [row], total: 1, limit: 100, offset: 0 }));
  const filters = { view: "list", site_id: "site-a", asset_id: "asset/a1", owner_id: vera, role: "accountable" };
  assert.equal((await read(filters)).status, 200);
  for (const wrong of [
    link("site-a", { asset_id: "asset/a2" }),
    link("site-a", { owner: { operator_id: rita, display_name: "Rita" } }),
    link("site-a", { role: "responsible" }),
    link("site-a", { state: "removed", removed_at: "2026-12-01T00:00:00Z", removed_by: { operator_id: rita, display_name: "Rita" } }),
  ]) {
    row = wrong;
    const result = await read(filters);
    assert.equal(result.status, 502);
    assert.equal(result.headers.get("Cache-Control"), "no-store");
  }
  assert.equal((await read({ ...filters, include_removed: "true" })).status, 200);
  assert.equal(readOwnerList({ site_id: "site-a", items: [row], total: 1, limit: 100, offset: 0 }, "site-a"), undefined);
});

// ----- integration: entry route, return path and site-scoped navigation -----

const future = (minutes) => new Date(Date.now() + minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
const live = (extra = {}) => grant("viewer", ["inventory.read"], { authenticated_at: future(-1), idle_expires_at: future(30),
  expires_at: future(60), ...extra });

test("only the exact asset-owners entry is admitted as a protected route, and existing routes are unchanged", () => {
  for (const admitted of ["/asset-owners", "/asset-owners?site=site-a", "/asset-owners?site=site-a&asset_id=asset%2Fa1",
    assetOwnersHref("site-a", "\u{1F600} host")]) {
    assert.equal(operatorReturnPath(admitted), admitted, admitted);
  }
  for (const refused of ["/asset-owners/", "/asset-owners/bridge", "/asset-owners/bridge?view=list&site_id=site-a", "/asset-ownersx",
    "/asset-owners?", "/asset-owners?site_id=site-a", "/asset-owners?site=site-a&site=site-b", "/asset-owners?asset_id=asset-a1",
    "/asset-owners?site=../x", "/asset-owners?site=", "/asset-owners?site=site-a&asset_id=", "/asset-owners?site=site-a&view=list",
    "/asset-owners?asset_id=asset-a1&site=site-a", "/asset-owners?site=site-a#owners", "/asset-owners#x", "/asset-owners?site=site%2Da",
    "/asset-owners?site=site-a&asset_id=a%00b", "//asset-owners", "/ASSET-OWNERS"]) {
    assert.equal(operatorReturnPath(refused), undefined, refused);
  }
  // Existing protected routes keep their exact behaviour.
  assert.equal(operatorReturnPath("/"), "/");
  assert.equal(operatorReturnPath("/workspaces/inventory?tab=assets"), "/workspaces/inventory?tab=assets");
  assert.equal(operatorReturnPath("/workspaces/settings"), undefined);
  assert.equal(operatorReturnPath("/workspaces/unknown"), undefined);
  assert.equal(workspacePages("asset-owners"), undefined, "Ownership is a route of its own, not a workspace section.");
  assert.ok(!workspaceSections.some(({ id }) => id === "asset-owners"));
});

test("the entry gate keeps the asset-owners route on granted sites and returns there after sign-in", async () => {
  const session = live();
  assert.equal(authorizedOperatorTarget("/asset-owners?site=site-a&asset_id=asset-a1", session), "/asset-owners?site=site-a&asset_id=asset-a1");
  assert.equal(authorizedOperatorTarget("/asset-owners", session), "/asset-owners");
  assert.equal(authorizedOperatorTarget("/asset-owners?site=site-b", session), "/", "An ungranted site never renders.");
  assert.equal(authorizedOperatorTarget("/asset-owners?site=site-b", live({ administrator: true, global_permissions: ["inventory.read"] })),
    "/asset-owners?site=site-b");
  assert.equal(operatorEntryTarget("/asset-owners", "?site=site-a&asset_id=asset-a1"), "/asset-owners?site=site-a&asset_id=asset-a1");
  assert.equal(operatorEntryTarget("/asset-owners", "?site_id=site-a"), "/");
  assert.equal(operatorSignInHref("/workspaces/settings?tab=account", "/asset-owners?site=site-a", true),
    "/workspaces/settings?tab=account&returnTo=%2Fasset-owners%3Fsite%3Dsite-a");

  const reply = (body) => async () => Response.json(body);
  const cookie = "__Host-oaw_session=" + "s".repeat(43);
  assert.deepEqual(await operatorEntry({ cookie: null, path: "/asset-owners", search: "?site=site-a", fetch: reply(session) }),
    { kind: "signin", reason: "anonymous", target: "/asset-owners?site=site-a" });
  assert.deepEqual(await operatorEntry({ cookie, path: "/asset-owners", search: "?site=site-b", fetch: reply(session) }),
    { kind: "redirect", target: "/" });
  assert.deepEqual(await operatorEntry({ cookie, path: "/asset-owners", search: "?site_id=site-a", fetch: reply(session) }),
    { kind: "redirect", target: "/" });
  assert.equal((await operatorEntry({ cookie, path: "/asset-owners", search: "?site=site-a", fetch: reply(session) })).kind, "workspace");
});

test("navigation lists asset owners under inventory for the selected site only", () => {
  assert.deepEqual(sectionRoutes("inventory", { site: "site-a" }), [{ id: "asset-owners", label: "Asset owners", href: "/asset-owners?site=site-a" }]);
  assert.deepEqual(sectionRoutes("inventory", { site: "" }), [{ id: "asset-owners", label: "Asset owners", href: "/asset-owners" }]);
  assert.equal(sectionRoutes("inventory", { site: "../x" })[0].href, "/asset-owners", "An invalid site is dropped, not forwarded.");
  for (const { id } of workspaceSections) if (id !== "inventory") assert.deepEqual(sectionRoutes(id, { site: "site-a" }), [], id);
  for (const site of ["", "site-a", "../x"]) {
    const { href } = sectionRoutes("inventory", { site })[0];
    assert.equal(operatorReturnPath(href), href, "Every navigation link is an admitted entry route.");
  }
  assert.equal(assetOwnersHref("site-a", "asset/a1"), "/asset-owners?site=site-a&asset_id=asset%2Fa1");
  assert.equal(assetOwnersHref(null, "asset-a1"), "/asset-owners", "An asset is never shown without its site.");
  assert.equal(assetOwnersHref("site-a", "a\u0000b"), "/asset-owners?site=site-a");
});

test("the page, panel and navigation use only admitted asset-owners links", () => {
  const source = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
  const page = source("../app/asset-owners/page.tsx");
  const panel = source("../app/asset-owners/asset-owners-panel.tsx");
  const navigation = source("../app/workspace-navigation.tsx");
  assert.match(page, /operatorRoute\("\/asset-owners", params\)/);
  assert.match(page, /params\.site\b/);
  assert.doesNotMatch(page, /params\.site_id/);
  assert.doesNotMatch(panel, /href=\{`\/asset-owners/, "Links are built only by assetOwnersHref.");
  assert.match(panel, /assetOwnersHref\(/);
  assert.match(navigation, /sectionRoutes\(section\.id, scope\)/);
});
