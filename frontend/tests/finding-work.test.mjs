import assert from "node:assert/strict";
import test from "node:test";
import { GET, POST } from "../app/api/operator/finding-work/route.ts";
import { readWorkEvents, readWorkItem, readWorkWrite, workEntitlement, workFailure } from "../lib/finding-work.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const finding = "fnd_" + "a".repeat(32);
const operator = "opr_" + "1".repeat(32);
const base = "https://oaw.test/api/operator/finding-work";
const item = (site = "site-a", extra = {}) => ({ work_item_id: "fwi_" + "b".repeat(32), finding_id: finding, site_id: site,
  work_status: "open", owner: null, revision: 3, finding_status: "active", created_principal: operator,
  created_actor_label: "Server Operator", actor_verification: "unverified", created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-02T00:00:00Z", references: [], ...extra });
const event = (site = "site-a") => ({ event_id: 1, work_item_id: "fwi_" + "b".repeat(32), finding_id: finding, site_id: site, revision: 1,
  event_type: "created", from_status: null, to_status: "open", owner_kind: null, owner_label: null, reference_id: null, note: null,
  finding_status: "active", principal: operator, actor_label: "Server Operator", actor_verification: "unverified",
  occurred_at: "2026-12-01T00:00:00Z" });
const status = { action: "status", site_id: "site-a", finding_id: finding, expected_revision: 3, status: "in_progress" };

function write({ payload = status, cookie = session, csrf = "session-csrf", origin = "https://oaw.test", fetchSite = "same-origin",
  type = "application/json", url = base, extra = {} } = {}) {
  const headers = new Headers(extra);
  for (const [name, value] of [["Cookie", cookie], ["X-OpenAssetWatch-CSRF", csrf], ["Origin", origin], ["Sec-Fetch-Site", fetchSite], ["Content-Type", type]]) {
    if (value !== null) headers.set(name, value);
  }
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}
const read = (site = "site-a") => GET(new Request(`${base}?${new URLSearchParams({ site_id: site, finding_id: finding })}`,
  { headers: { Cookie: session, "Sec-Fetch-Site": "same-origin" } }));
const grant = (role, permissions) => ({ account: { operator_id: operator, username: "u", display_name: "U", must_change_password: false },
  administrator: false, global_permissions: [], sites: [{ site_id: "site-a", name: "A", role, permissions }], csrf_token: "c",
  authenticated_at: "2026-12-01T00:00:00Z", idle_expires_at: "2026-12-01T01:00:00Z", expires_at: "2026-12-01T02:00:00Z" });

test("viewers are read-only, foreign sites are denied, responders may update", () => {
  assert.equal(workEntitlement(grant("viewer", ["work.read"]), "site-a"), "read");
  assert.equal(workEntitlement(grant("viewer", ["work.read"]), "site-b"), "denied");
  assert.equal(workEntitlement(grant("responder", ["work.read", "work.update"]), "site-a"), "update");
  assert.equal(workEntitlement(grant("responder", ["work.read", "work.update"]), "site-b"), "denied");
  const changing = grant("responder", ["work.update"]);
  changing.account.must_change_password = true;
  assert.equal(workEntitlement(changing, "site-a"), "password-change");
});

test("a viewer's refused write is relayed as denied without server detail", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "private grant", code: "permission_denied" }, { status: 403 }));
  const response = await write();
  assert.equal(response.status, 403);
  const body = await response.json();
  assert.equal(workFailure(response.status, body), "denied");
  assert.doesNotMatch(JSON.stringify(body), /private/);
});

test("a status write forwards only session, origin and CSRF with an actor-free allowlisted body and expected revision", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(item("site-a", { work_status: "in_progress", revision: 4 })));
  const response = await write({ extra: { "X-OpenAssetWatch-Admin-Token": "synthetic", Authorization: "Bearer x" } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(url, `http://127.0.0.1:8000/api/v1/sites/site-a/findings/${finding}/work-item/status`);
  assert.equal(options.redirect, "error");
  assert.deepEqual([...new Headers(options.headers).keys()].sort(), ["accept", "content-type", "cookie", "origin", "x-openassetwatch-csrf"]);
  assert.deepEqual(JSON.parse(options.body), { expected_revision: 3, status: "in_progress" });
  assert.equal((await response.json()).item.revision, 4);
});

test("create and owner writes reach their fixed operations", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(item(), { status: 201 }));
  assert.equal((await write({ payload: { action: "create", site_id: "site-a", finding_id: finding, owner_kind: "team", owner_label: " Ops ", note: "start" } })).status, 201);
  assert.deepEqual(JSON.parse(upstream.mock.calls[0].arguments[1].body), { owner_kind: "team", owner_label: "Ops", note: "start" });
  await write({ payload: { action: "owner", site_id: "site-a", finding_id: finding, expected_revision: 3, owner_kind: null, owner_label: null } });
  assert.match(upstream.mock.calls[1].arguments[0], /\/work-item\/owner$/);
  assert.deepEqual(JSON.parse(upstream.mock.calls[1].arguments[1].body), { expected_revision: 3, owner_kind: null, owner_label: null });
});

test("client-supplied actors, principals, tokens and widened requests are refused before any upstream call", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(item()));
  for (const payload of [{ ...status, actor: "someone else" }, { ...status, principal: operator }, { ...status, admin_token: "x" },
    { ...status, expected_revision: undefined }, { ...status, expected_revision: "3" }, { ...status, status: "resolved" },
    { ...status, site_id: "../x" }, { action: "close", site_id: "site-a", finding_id: finding },
    { action: "owner", site_id: "site-a", finding_id: finding, expected_revision: 3, owner_kind: "team" }]) {
    assert.equal((await write({ payload })).status, 400, JSON.stringify(payload));
    assert.equal(readWorkWrite(payload), undefined);
  }
  assert.equal((await write({ url: base + "?site_id=site-b" })).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
});

test("missing session, CSRF, origin or same-origin fetch metadata is refused before any upstream call", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(item()));
  assert.equal((await write({ cookie: null })).status, 401);
  for (const options of [{ csrf: null }, { origin: null }, { fetchSite: "cross-site" }, { fetchSite: "same-site" }]) {
    const response = await write(options);
    assert.equal(response.status, 403, JSON.stringify(options));
    assert.equal((await response.json()).code, "csrf_failed");
  }
  assert.equal((await write({ type: "text/plain" })).status, 415);
  assert.equal(upstream.mock.callCount(), 0);
});

test("a stale expected revision is relayed as a conflict so the panel refreshes", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "work item revision does not match expected_revision" }, { status: 409 }));
  const response = await write();
  assert.equal(response.status, 409);
  assert.equal(workFailure(409, await response.json()), "conflict");
});

test("work items and history recorded for a foreign site are never shown under the selected site", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(item("site-b")));
  assert.equal((await read("site-a")).status, 404);
  assert.equal(upstream.mock.callCount(), 1, "History is not read for a foreign item.");
  assert.equal((await write()).status, 502, "A write answered for another site is not applied.");
  assert.equal(readWorkItem(item("site-b"), "site-a", finding), undefined);
  assert.equal(readWorkEvents({ items: [event("site-b")] }, "site-a", finding), undefined);
});

test("reads return the server-derived actor and history, and an absent item offers creation", async t => {
  const replies = [Response.json(item()), Response.json({ items: [event()], total: 1, limit: 50, offset: 0, truncated: false })];
  const upstream = t.mock.method(globalThis, "fetch", async () => replies.shift() ?? Response.json({ detail: "work item not found" }, { status: 404 }));
  const body = await (await read()).json();
  assert.equal(body.item.created_actor_label, "Server Operator");
  assert.equal(body.item.created_principal, operator);
  assert.ok(readWorkItem(body.item, "site-a", finding));
  assert.ok(readWorkEvents({ items: body.events }, "site-a", finding));
  assert.equal(body.events[0].actor_label, "Server Operator");
  assert.equal(new Headers(upstream.mock.calls[0].arguments[1].headers).get("Cookie"), session);
  assert.deepEqual(await (await read()).json(), { item: null, events: [] });
  assert.equal(readWorkItem(item("site-a", { actor_verification: "verified" }), "site-a", finding), undefined);
});

test("Findings drawer carries the exact id and site from the protected list", async () => {
  const { inventoryPage, workspacePages } = await import("../lib/workspaces.ts");
  const page = workspacePages("findings").find(p => p.id === "findings");
  const row = inventoryPage({total:1, items:[{finding_id:finding,site_id:"site-a",title:"Example"}]},page,"site-a").rows[0];
  assert.equal(row.cells.finding_id, finding);
  assert.equal(row.cells.site_id, "site-a");
});
