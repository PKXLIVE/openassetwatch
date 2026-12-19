import assert from "node:assert/strict";
import test from "node:test";
import { GET, POST } from "../app/my-work/bridge/route.ts";
import { cleanReason, intentKey, myWorkEntitlement, myWorkFailure, myWorkPageWindow, myWorkRequestScope, myWorkUpstream, newIdempotencyKey, readCandidates, readHistory,
  readMyWorkPage, readMyWorkWrite, readQueue, readReceipt, readBoundReceipt, readSummary } from "../lib/my-work.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const ron = "opr_" + "1".repeat(32);
const rita = "opr_" + "2".repeat(32);
const work = "fwi_" + "a".repeat(32);
const other = "fwi_" + "b".repeat(32);
const base = "https://oaw.test/my-work/bridge";
const key = "my-work-key-000000000001";
const at = "2026-12-16T00:00:00+00:00";

const item = (site = "site-a", extra = {}) => ({ work_item_id: work, finding_id: "fnd_" + "c".repeat(32), site_id: site, work_status: "open",
  finding_status: "active", severity: "critical", title: "Finding A1", revision: 1, assignee: { operator_id: ron, display_name: "Ron" },
  assignee_state: "eligible", updated_by: { operator_id: rita, display_name: null }, updated_at: at, ...extra });
const page = (items = [item()], extra = {}) => ({ state: "active", items, total: items.length, limit: 50, offset: 0, truncated: false, ...extra });
const event = (site = "site-a", extra = {}) => ({ event_id: 1, work_item_id: work, site_id: site, revision: 1, action: "assigned", from: null,
  to: { operator_id: ron, display_name: "Ron" }, actor: { operator_id: rita, display_name: "Rita" }, actor_authority: "manager",
  reason: "Please take this", work_status: "open", finding_status: "active", occurred_at: at, ...extra });
const summary = (extra = {}) => ({ total_active: 2, by_status: { open: 1, in_progress: 1, blocked: 0, done: 3, cancelled: 0 },
  by_severity: { critical: 1, high: 1, medium: 0, low: 0, informational: 0 }, sites: [{ site_id: "site-a", active: 2 }],
  sites_truncated: false, ...extra });
const grant = (role, permissions, extra = {}) => ({ account: { operator_id: ron, username: "ron", display_name: "Ron", must_change_password: false },
  administrator: false, global_permissions: [], sites: [{ site_id: "site-a", name: "A", role, permissions }], csrf_token: "c",
  authenticated_at: "2026-12-01T00:00:00Z", idle_expires_at: "2026-12-01T01:00:00Z", expires_at: "2026-12-01T02:00:00Z", ...extra });
const assign = { action: "assign", site_id: "site-a", work_item_id: work, assignee_operator_id: ron, expected_revision: 0, reason: "Please take this" };

function stub(reply, status = 200) {
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    return new Response(JSON.stringify(reply), { status, headers: { "Content-Type": "application/json" } });
  };
  return calls;
}
const read = (params, headers = {}) => GET(new Request(`${base}?${new URLSearchParams(params)}`,
  { headers: { Cookie: session, "Sec-Fetch-Site": "same-origin", ...headers } }));
function write({ payload = assign, cookie = session, csrf = "session-csrf", origin = "https://oaw.test", fetchSite = "same-origin",
  type = "application/json", url = base, idem = key } = {}) {
  const headers = new Headers();
  for (const [name, value] of [["Cookie", cookie], ["X-OpenAssetWatch-CSRF", csrf], ["Origin", origin], ["Sec-Fetch-Site", fetchSite],
    ["Content-Type", type], ["Idempotency-Key", idem]]) if (value !== null) headers.set(name, value);
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}

test("entitlement mirrors the backend: readers read, work.update takes, only work.assign assigns others", () => {
  assert.equal(myWorkEntitlement(grant("viewer", ["work.read", "findings.read"]), "site-a"), "read");
  assert.equal(myWorkEntitlement(grant("viewer", ["work.read"]), "site-a"), "denied");
  assert.equal(myWorkEntitlement(grant("responder", ["work.read", "findings.read", "work.update"]), "site-a"), "take");
  assert.equal(myWorkEntitlement(grant("reviewer", ["work.read", "findings.read", "work.update"]), "site-a"), "take");
  assert.equal(myWorkEntitlement(grant("reviewer", ["work.read", "findings.read", "work.update", "work.assign"]), "site-a"), "assign");
  assert.equal(myWorkEntitlement(grant("reviewer", ["work.read", "findings.read", "work.update", "work.assign"]), "site-b"), "denied");
  assert.equal(myWorkEntitlement(grant("viewer", [], { administrator: true,
    global_permissions: ["work.read", "findings.read", "work.update", "work.assign"] }), "site-z"), "assign");
  const changing = grant("viewer", ["work.read", "findings.read"]);
  changing.account.must_change_password = true;
  assert.equal(myWorkEntitlement(changing, "site-a"), "password-change");
  assert.equal(myWorkEntitlement(undefined, "site-a"), "denied");
});

test("readers accept exact shapes only and never a record from another site or work item", () => {
  assert.equal(readMyWorkPage(page()).items[0].assignee.display_name, "Ron");
  assert.equal(readMyWorkPage(page([item("site-b")]), "site-a"), undefined, "a site filter must hold for every item");
  assert.equal(readMyWorkPage(page([item("site-a", { severity: "urgent" })])), undefined);
  assert.equal(readMyWorkPage(page([item("site-a", { assignee: { operator_id: ron, display_name: "Ron", username: "ron" } })])), undefined);
  assert.equal(readMyWorkPage(page([item("site-a", { extra: 1 })])), undefined);
  assert.equal(readMyWorkPage(page([item()], { total: 0 })), undefined, "a total below the items shown is inconsistent");
  assert.equal(readMyWorkPage(page([item("site-a", { assignee: null, assignee_state: "eligible" })])), undefined);
  assert.equal(readMyWorkPage(page([item("site-a", { title: "x".repeat(301) })])), undefined);
  const queue = { site_id: "site-a", items: [item()], total: 1, limit: 50, offset: 0, truncated: false };
  assert.equal(readQueue(queue, "site-a").items.length, 1);
  assert.equal(readQueue({ ...queue, state: "active" }, "site-a"), undefined, "unexpected fields are refused");
  assert.equal(readQueue(queue, "site-b"), undefined);
  assert.equal(readQueue({ ...queue, items: [item("site-b")] }, "site-a"), undefined);
  const history = { site_id: "site-a", work_item_id: work, items: [event()], total: 1, limit: 50, offset: 0, truncated: false };
  assert.equal(readHistory(history, "site-a", work).items[0].action, "assigned");
  assert.equal(readHistory(history, "site-a", other), undefined);
  assert.equal(readHistory({ ...history, items: [event("site-a", { action: "assigned", from: { operator_id: rita, display_name: null } })] },
    "site-a", work), undefined, "an assignment has no previous holder");
  assert.equal(readCandidates({ site_id: "site-a", items: [{ operator_id: ron, display_name: "Ron" }] }, "site-a").length, 1);
  assert.equal(readCandidates({ site_id: "site-a", items: [{ operator_id: ron, display_name: null }] }, "site-a"), undefined);
  assert.equal(readReceipt({ replayed: false, item: item(), event: event() }, "site-a", work).event.revision, 1);
  assert.equal(readReceipt({ replayed: false, item: item(), event: event() }, "site-a", other), undefined);
  assert.equal(readReceipt({ replayed: "no", item: item(), event: event() }, "site-a", work), undefined);
});

test("the summary must be internally consistent", () => {
  assert.equal(readSummary(summary()).total_active, 2);
  assert.equal(readSummary(summary({ total_active: 5 })), undefined);
  assert.equal(readSummary(summary({ by_status: { open: 1, in_progress: 1, blocked: 0, done: 0 } })), undefined);
  assert.equal(readSummary(summary({ by_severity: { critical: 2, high: 1, medium: 0, low: 0, informational: 0 } })), undefined);
  assert.equal(readSummary(summary({ sites: [{ site_id: "site-a", active: 3 }] })), undefined);
});

test("writes are rebuilt from an allowlist that has no actor", () => {
  assert.deepEqual(myWorkUpstream(readMyWorkWrite(assign)), { path: `/api/v1/sites/site-a/work-assignments/${work}/assign`,
    payload: { assignee_operator_id: ron, expected_revision: 0, reason: "Please take this" } });
  const release = readMyWorkWrite({ action: "release", site_id: "site-a", work_item_id: work, expected_revision: 2, reason: "Back" });
  assert.deepEqual(myWorkUpstream(release).payload, { expected_revision: 2, reason: "Back" });
  for (const bad of [{ ...assign, actor: rita }, { ...assign, assignee_operator_id: "ron" }, { ...assign, expected_revision: "0" },
    { ...assign, expected_revision: 1.5 }, { ...assign, reason: " " }, { ...assign, reason: "é".repeat(501) }, { ...assign, reason: "a\u0007" },
    { ...assign, site_id: "site/a" }, { ...assign, action: "delete" },
    { action: "release", site_id: "site-a", work_item_id: work, expected_revision: 0, reason: "x" },
    { action: "release", site_id: "site-a", work_item_id: work, expected_revision: 1, reason: "x", assignee_operator_id: ron }]) {
    assert.equal(readMyWorkWrite(bad), undefined, JSON.stringify(bad));
  }
  assert.equal(readMyWorkWrite({ ...assign, reason: "é".repeat(500) }).reason.length, 500);
});

test("failures are named from the status and machine code only", () => {
  assert.equal(myWorkFailure(401, "session_expired"), "expired");
  assert.equal(myWorkFailure(401, "authentication_required"), "anonymous");
  assert.equal(myWorkFailure(403, "csrf_failed"), "csrf");
  assert.equal(myWorkFailure(403, "permission_denied"), "denied");
  assert.equal(myWorkFailure(404), "not-found");
  assert.equal(myWorkFailure(409, "revision_conflict"), "conflict");
  assert.equal(myWorkFailure(409, "assignee_ineligible"), "ineligible");
  assert.equal(myWorkFailure(409, "work_not_assignable"), "not-assignable");
  assert.equal(myWorkFailure(500), "unavailable");
  assert.match(newIdempotencyKey(), /^[A-Za-z0-9_-]{16,128}$/);
  assert.notEqual(newIdempotencyKey(), newIdempotencyKey());
});

test("the read bridge forwards only the session cookie to an allowlisted path and re-reads the answer", async () => {
  let calls = stub(page([item()], { limit: 100 }));
  const mine = await read({ view: "mine", state: "all", severity: "high", site_id: "site-a" });
  assert.equal(mine.status, 200);
  assert.equal(mine.headers.get("Cache-Control"), "no-store");
  assert.match(calls[0].url, /\/api\/v1\/my-work\?/);
  const sent = new URL(calls[0].url).searchParams;
  assert.deepEqual(Object.fromEntries(sent), { site_id: "site-a", state: "all", severity: "high", limit: "100" });
  assert.deepEqual(Object.keys(calls[0].init.headers).sort(), ["Accept", "Cookie"]);
  assert.equal(calls[0].init.headers.Cookie, session);
  assert.equal(calls[0].init.redirect, "error");

  calls = stub(page([item("site-b")]));
  assert.equal((await read({ view: "mine", site_id: "site-a" })).status, 502, "an answer for another site is never shown");

  calls = stub({ site_id: "site-b", items: [], total: 0, limit: 100, offset: 0, truncated: false });
  assert.equal((await read({ view: "queue", site_id: "site-a" })).status, 502);

  calls = stub(summary());
  assert.equal((await read({ view: "summary" })).status, 200);
  assert.match(calls[0].url, /\/api\/v1\/my-work\/summary$/);

  for (const params of [{ view: "mine", operator_id: ron }, { view: "mine", assignee_id: ron }, { view: "summary", site_id: "site-a" },
    { view: "queue" }, { view: "history", site_id: "site-a" }, { view: "everything" }, { view: "mine", state: "closed" },
    { view: "queue", site_id: "site-a", assignment: "mine" }]) {
    calls = stub(page());
    assert.equal((await read(params)).status, 400, JSON.stringify(params));
    assert.equal(calls.length, 0);
  }
  calls = stub(page());
  assert.equal((await GET(new Request(`${base}?view=mine&view=mine`, { headers: { Cookie: session } }))).status, 400);
  assert.equal((await GET(new Request(`${base}?view=mine`))).status, 401);
  assert.equal((await read({ view: "mine" }, { "Sec-Fetch-Site": "cross-site" })).status, 403);
  assert.equal(calls.length, 0);
});

test("upstream refusals are relayed by status and code only", async () => {
  stub({ detail: "internal detail that must not leak", code: "permission_denied" }, 403);
  const reply = await read({ view: "candidates", site_id: "site-a" });
  assert.equal(reply.status, 403);
  const body = await reply.json();
  assert.equal(body.code, "permission_denied");
  assert.doesNotMatch(body.detail, /internal/);
  stub({ detail: "boom" }, 500);
  assert.equal((await read({ view: "summary" })).status, 502);
});

test("the write bridge needs the session, CSRF token, origin, key and JSON, and checks the receipt", async () => {
  let calls = stub({ replayed: false, item: item(), event: event() });
  const ok = await write();
  assert.equal(ok.status, 200, await ok.clone().text());
  assert.equal(calls[0].url.endsWith(`/api/v1/sites/site-a/work-assignments/${work}/assign`), true);
  assert.deepEqual(JSON.parse(calls[0].init.body), { assignee_operator_id: ron, expected_revision: 0, reason: "Please take this" });
  assert.equal(calls[0].init.headers["Idempotency-Key"], key);
  assert.equal(calls[0].init.headers["X-OpenAssetWatch-CSRF"], "session-csrf");
  assert.equal((await ok.json()).event.action, "assigned");

  for (const [options, status] of [[{ cookie: null }, 401], [{ csrf: null }, 403], [{ origin: null }, 403], [{ fetchSite: "cross-site" }, 403],
    [{ idem: "short" }, 400], [{ type: "text/plain" }, 415], [{ payload: "x".repeat(5000) }, 413], [{ payload: "{" }, 400],
    [{ payload: { ...assign, actor: rita } }, 400], [{ url: `${base}?view=mine` }, 400]]) {
    calls = stub({ replayed: false, item: item(), event: event() });
    assert.equal((await write(options)).status, status, JSON.stringify(options));
    assert.equal(calls.length, 0);
  }
  stub({ replayed: false, item: item("site-a", { work_item_id: other }), event: event() });
  assert.equal((await write()).status, 502, "a receipt for another work item is never shown");
  stub({ detail: "the assignment changed", code: "revision_conflict" }, 409);
  const conflict = await write();
  assert.equal(conflict.status, 409);
  assert.equal((await conflict.json()).code, "revision_conflict");
});

test("reasons follow the backend's rules: no control, format, separator, surrogate or private-use characters", () => {
  assert.equal(cleanReason("  Take it  "), "Take it");
  assert.equal(cleanReason("é".repeat(500)), "é".repeat(500));
  for (const bad of ["﻿ok", "ok﻿", "a‮b", "a b", "a b", "lone\ud800", "pua", "bell\u0007", "c1\u0085", " "]) {
    assert.equal(cleanReason(bad), undefined, JSON.stringify(bad));
  }
  assert.equal(readHistory({ site_id: "site-a", work_item_id: work, items: [event("site-a", { reason: "﻿ok" })], total: 1, limit: 50,
    offset: 0, truncated: false }, "site-a", work), undefined);
});

test("a retry of the same change keeps its idempotency key; a different change gets a new one", () => {
  const first = intentKey(undefined, assign);
  assert.match(first.key, /^[A-Za-z0-9_-]{16,128}$/);
  assert.equal(intentKey(first, { ...assign }).key, first.key);
  assert.notEqual(intentKey(first, { ...assign, reason: "Other" }).key, first.key);
});

test("queue and history expose a bounded second page for 101 records and reject an unrelated page", async () => {
  const rows = Array.from({ length: 100 }, (_, i) => item("site-a", { work_item_id: `fwi_${i.toString(16).padStart(32, "0")}` }));
  const last = item("site-a", { work_item_id: `fwi_${(100).toString(16).padStart(32, "0")}` });
  const qp = { site_id: "site-a", items: rows, total: 101, limit: 100, offset: 0, truncated: true };
  stub(qp);
  const first = await read({ view: "queue", site_id: "site-a", offset: "0" });
  assert.equal(first.status, 200);
  assert.equal((await first.json()).items.length, 100);
  let calls = stub({ ...qp, items: [last], offset: 100, truncated: false });
  const second = await read({ view: "queue", site_id: "site-a", offset: "100" });
  assert.equal(second.status, 200);
  assert.equal((await second.json()).items[0].work_item_id, last.work_item_id);
  assert.equal(new URL(calls[0].url).searchParams.get("offset"), "100");
  const hp = { site_id: "site-a", work_item_id: work, items: [event("site-a", { event_id: 101, revision: 101 })], total: 101,
    limit: 100, offset: 100, truncated: false };
  calls = stub(hp);
  assert.equal((await read({ view: "history", site_id: "site-a", work_item_id: work, offset: "100" })).status, 200);
  assert.equal(new URL(calls[0].url).searchParams.get("offset"), "100");
  stub(qp);
  assert.equal((await read({ view: "queue", site_id: "site-a", offset: "100" })).status, 502, "offset from another request is refused");
  stub({ ...qp, items: [last], offset: 100, limit: 50, truncated: false });
  assert.equal((await read({ view: "queue", site_id: "site-a", offset: "100" })).status, 502, "wrong page size is refused");
  assert.equal(readHistory({ ...hp, truncated: true }, "site-a", work), undefined, "history pagination must be consistent");
  for (const offset of ["-1", "10001", "1.5", "1e2", "0100"]) {
    calls = stub(qp);
    assert.equal((await read({ view: "queue", site_id: "site-a", offset })).status, 400);
    assert.equal(calls.length, 0);
  }
});


test("pagination counts the exact window and never exceeds the offset cap", () => {
  assert.deepEqual(myWorkPageWindow({items: Array(100), total: 101, limit: 100, offset: 0, truncated: true}),
    {text: "Showing 1–100 of 101", previous: undefined, next: 100});
  assert.deepEqual(myWorkPageWindow({items: [item()], total: 101, limit: 100, offset: 100, truncated: false}),
    {text: "Showing 101–101 of 101", previous: 0, next: undefined});
  assert.equal(myWorkPageWindow({items: Array(100), total: 10200, limit: 100, offset: 10000, truncated: true}).next, undefined);
  assert.deepEqual(myWorkPageWindow({items: [], total: 2, limit: 100, offset: 100, truncated: false}),
    {text: "Showing 0 of 2", previous: 0, next: undefined});
});

test("filter generations and a shared invalidation cancel stale row actions and all old reads", async () => {
  const root = new AbortController(), mine = myWorkRequestScope(), queue = myWorkRequestScope();
  const stale = mine.begin(root.signal), other = queue.begin(root.signal), actions = myWorkRequestScope();
  const pendingAction = actions.begin(stale.signal);
  assert.equal(pendingAction.isCurrent(), true);
  const next = mine.begin(root.signal);
  assert.equal(stale.isCurrent(), false);
  assert.equal(pendingAction.isCurrent(), false, "a pending action tied to an old filter cannot dispatch");
  assert.equal(next.isCurrent(), true);
  assert.equal(other.isCurrent(), true);
  root.abort();
  assert.equal(next.isCurrent(), false);
  assert.equal(other.isCurrent(), false, "one committed mutation invalidates both panels");
  const newRoot = new AbortController();
  const latest = queue.begin(newRoot.signal);
  queue.invalidate();
  assert.equal(latest.isCurrent(), false);
});

test("the production viewer renders history and its pagination without assignment controls; denial cancels a sibling read", async () => {
  const { registerHooks } = await import("node:module");
  const { readFileSync } = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const { createElement: h } = await import("react");
  const { renderToStaticMarkup } = await import("react-dom/server");
  const ts = (await import("typescript")).default;
  const frontend = new URL("../", import.meta.url).href;
  const panel = new URL("../app/my-work/my-work-panel.tsx", import.meta.url).href;
  const reactPath = JSON.stringify(import.meta.resolve("react"));
  const fixtureKey = "__oawMyWorkRenderFixture";
  const hookSource = `export * from ${reactPath}; import { useState as realUseState } from ${reactPath};
    export function useState(initial) { const fixture = globalThis.${fixtureKey}; const index = fixture.index++;
      return realUseState(index === 2 ? fixture.message : index === 3 ? fixture.history : initial); }`;
  const virtual = `data:text/javascript,${encodeURIComponent(hookSource)}`;
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (context.parentURL === panel && specifier === "react") return { url: virtual, shortCircuit: true };
      if (context.parentURL?.startsWith(frontend) && specifier === "next/link") return next("next/link.js", context);
      if (context.parentURL?.startsWith(frontend) && /^\.\.?\//.test(specifier) && !/\.[a-z]+$/i.test(specifier)) {
        for (const ext of [".ts", ".tsx"]) { const candidate = new URL(specifier + ext, context.parentURL);
          if (ts.sys.fileExists(fileURLToPath(candidate))) return next(candidate.href, context); }
      }
      return next(specifier, context);
    },
    load(url, context, next) {
      if (!url.startsWith(frontend) || !url.endsWith(".tsx")) return next(url, context);
      return { format: "module", shortCircuit: true, source: ts.transpileModule(readFileSync(new URL(url), "utf8"), {
        compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.ESNext },
      }).outputText };
    },
  });
  let component;
  try { component = await import("../app/my-work/my-work-panel.tsx"); } finally { hooks.deregister(); }
  const root = new AbortController();
  const session = grant("viewer", ["work.read", "findings.read"]);
  const history = { site_id: "site-a", work_item_id: work, items: [event("site-a", { event_id: 101, revision: 101 })],
    total: 101, limit: 100, offset: 100, truncated: false };
  globalThis[fixtureKey] = { index: 0, message: "Visible history message", history };
  try {
    const html = renderToStaticMarkup(h(component.WorkActions, { item: item(), access: { session }, scope: root.signal,
      mode: "read", candidates: [], fail() {}, changes: { busy: false, refresh() {}, begin() {} } }));
    assert.match(html, /aria-label="Assignment history"/);
    assert.match(html, /Please take this/);
    assert.match(html, /Showing 101.*of 101/);
    assert.match(html, /Previous/);
    assert.match(html, /Visible history message/);
    assert.doesNotMatch(html, /aria-label="Change assignment"/);
  } finally { delete globalThis[fixtureKey]; }

  // Exercise the actual production protected reader. A denied sibling must not wait for an unresolved request;
  // a malformed response also conceals, whereas a late refusal belonging to an obsolete request does not.
  const scope = myWorkRequestScope();
  const request = scope.begin(root.signal);
  let finishSibling;
  globalThis.fetch = (url) => String(url).includes("summary") ? new Promise(resolve => { finishSibling = resolve; })
    : Promise.resolve(new Response(JSON.stringify({ code: "permission_denied" }), { status: 403 }));
  const failures = [];
  const fail = message => { failures.push(message); root.abort(); };
  const pending = component.protectedRead({ view: "summary" }, readSummary, request, fail);
  assert.equal(await component.protectedRead({ view: "queue", site_id: "site-a" }, body => readQueue(body, "site-a"), request, fail), undefined);
  assert.equal(failures.length, 1);
  assert.equal(request.isCurrent(), false);
  finishSibling(new Response(JSON.stringify(summary()), { status: 200 }));
  assert.equal(await pending, undefined);
  const fresh = scope.begin();
  stub({ wrong: "shape" });
  assert.equal(await component.protectedRead({ view: "mine" }, readMyWorkPage, fresh, fail), undefined);
  assert.equal(failures.length, 2);
  const stale = scope.begin(); scope.invalidate();
  stub({ code: "permission_denied" }, 403);
  assert.equal(await component.protectedRead({ view: "mine" }, readMyWorkPage, stale, fail), undefined);
  assert.equal(failures.length, 2);
});


test("mutation receipts must bind the expected event revision, reason, action, recipient and signed-in actor", async () => {
  const valid = { replayed: false, item: item(), event: event() };
  assert.ok(readBoundReceipt(valid, assign, rita));
  assert.equal(readBoundReceipt(valid, assign, ron), undefined);
  for (const bad of [{ ...valid, event: event("site-a", { revision: 2 }) },
    { ...valid, event: event("site-a", { reason: "Another intent" }) },
    { ...valid, event: event("site-a", { to: { operator_id: rita, display_name: "Rita" } }) },
    { ...valid, item: item("site-a", { revision: 2 }) }]) {
    assert.equal(readBoundReceipt(bad, assign, rita), undefined);
    stub(bad);
    assert.equal((await write()).status, 502);
  }
  assert.ok(readBoundReceipt({ ...valid, replayed: true, item: item("site-a", {revision: 2, assignee: null, assignee_state: "unassigned"}) }, assign, rita));
});

test("same-revision replay and fresh receipt must agree on assignee and updater", async () => {
  const valid = { replayed: false, item: item(), event: event() };
  for (const replayed of [false, true]) {
    const unchanged = { ...valid, replayed };
    assert.ok(readBoundReceipt(unchanged, assign, rita));
    const mismatches = [
      { ...unchanged, item: item("site-a", { assignee: { operator_id: rita, display_name: "Rita" } }) },
      { ...unchanged, item: item("site-a", { updated_by: { operator_id: ron, display_name: "Ron" } }) },
    ];
    for (const mismatch of mismatches) {
      assert.equal(readBoundReceipt(mismatch, assign, rita), undefined);
      stub(mismatch);
      assert.equal((await write()).status, 502);
    }
  }
  assert.ok(readBoundReceipt({ ...valid, replayed: true, item: item("site-a", { revision: 2,
    assignee: { operator_id: rita, display_name: "Rita" }, updated_by: { operator_id: ron, display_name: "Ron" } }) }, assign, rita));
  const release = { action: "release", site_id: "site-a", work_item_id: work, expected_revision: 1, reason: "Back" };
  const released = { replayed: true, item: item("site-a", { revision: 2, assignee: null, assignee_state: "unassigned" }),
    event: event("site-a", { revision: 2, action: "released", from: { operator_id: ron, display_name: "Ron" }, to: null, reason: "Back" }) };
  assert.ok(readBoundReceipt(released, release, rita));
  assert.equal(readBoundReceipt({ ...released, item: item("site-a", { revision: 2 }) }, release, rita), undefined);
  assert.equal(readBoundReceipt({ ...released, item: { ...released.item, updated_by: { operator_id: ron, display_name: "Ron" } } }, release, rita), undefined);
});

test("dot-segment site IDs are rejected before any queue, history, candidate or mutation upstream request", async () => {
  for (const site_id of [".", ".."]) {
    assert.equal(readMyWorkWrite({ ...assign, site_id }), undefined);
    const empty = { items: [], total: 0, offset: 0, limit: 100, truncated: false };
    assert.equal(readMyWorkPage({ ...empty, state: "active" }, site_id), undefined);
    assert.equal(readQueue({ ...empty, site_id }, site_id), undefined);
    assert.equal(readHistory({ ...empty, site_id, work_item_id: work }, site_id, work), undefined);
    assert.equal(readCandidates({ site_id, items: [] }, site_id), undefined);
    for (const params of [{ view: "mine", site_id }, { view: "queue", site_id }, { view: "candidates", site_id }, { view: "history", site_id, work_item_id: work }]) {
      const calls = stub(page());
      assert.equal((await read(params)).status, 400);
      assert.equal(calls.length, 0, "no URL-normalized request may reach the upstream API");
    }
    const calls = stub({ replayed: false, item: item(site_id), event: event(site_id) });
    assert.equal((await write({ payload: { ...assign, site_id } })).status, 400);
    assert.equal(calls.length, 0);
  }
  assert.ok(readMyWorkWrite({ ...assign, site_id: "site.a" }));
});

// ----- authenticated entry and navigation ------------------------------------------------------------------------

const future = minutes => new Date(Date.now() + minutes * 60_000).toISOString();
const entrySession = (sites = [{ site_id: "site-a", name: "A", role: "responder", permissions: ["work.read", "findings.read", "work.update"] }],
  extra = {}) => ({ account: { operator_id: ron, username: "ron", display_name: "Ron", must_change_password: false }, administrator: false,
  global_permissions: [], sites, csrf_token: "c", authenticated_at: future(-1), idle_expires_at: future(30), expires_at: future(480), ...extra });

test("My Work is an exact protected entry route: only its own site filter, and only for a granted site", async () => {
  const { authorizedOperatorTarget, operatorEntry, operatorEntryTarget } = await import("../lib/operator-entry.ts");
  const { operatorSignInHref } = await import("../lib/workspaces.ts");
  assert.equal(operatorEntryTarget("/my-work", ""), "/my-work");
  assert.equal(operatorEntryTarget("/my-work", "?site_id=site-a"), "/my-work?site_id=site-a");
  for (const search of ["?site=site-a", "?site_id=site-a&site_id=site-b", "?site_id=..", "?site_id=.", "?site_id=a%2Fb", "?site_id=",
    "?state=all", "?site_id=site-a&offset=0", "?site_id=" + "a".repeat(129)]) {
    assert.equal(operatorEntryTarget("/my-work", search), "/", search);
  }
  for (const path of ["/my-work/", "/my-workx", "/my-work/bridge", "/My-Work", "//my-work"]) assert.equal(operatorEntryTarget(path, ""), "/", path);

  const responder = entrySession();
  assert.equal(authorizedOperatorTarget("/my-work", responder), "/my-work");
  assert.equal(authorizedOperatorTarget("/my-work?site_id=site-a", responder), "/my-work?site_id=site-a");
  assert.equal(authorizedOperatorTarget("/my-work?site_id=site-b", responder), "/", "an ungranted site never renders");
  const administrator = entrySession([], { administrator: true, global_permissions: ["work.read", "findings.read", "work.update"] });
  assert.equal(authorizedOperatorTarget("/my-work?site_id=site-b", administrator), "/my-work?site_id=site-b");

  const calls = [];
  const read = async (url, init) => {
    calls.push({ url: String(url), cookie: init.headers.get("Cookie") });
    return new Response(JSON.stringify(responder), { status: 200, headers: { "Content-Type": "application/json" } });
  };
  assert.deepEqual(await operatorEntry({ cookie: null, path: "/my-work", search: "?site_id=site-a", fetch: read }),
    { kind: "signin", reason: "anonymous", target: "/my-work?site_id=site-a" });
  assert.equal(calls.length, 0, "no session, no request");
  const admitted = await operatorEntry({ cookie: session, path: "/my-work", search: "?site_id=site-a", fetch: read });
  assert.equal(admitted.kind, "workspace");
  assert.deepEqual(await operatorEntry({ cookie: session, path: "/my-work", search: "?site_id=site-b", fetch: read }), { kind: "redirect", target: "/" });
  assert.deepEqual(await operatorEntry({ cookie: session, path: "/my-work", search: "?assignee_id=" + rita, fetch: read }), { kind: "redirect", target: "/" });
  assert.ok(calls.every(call => call.url.endsWith("/api/v1/auth/session") && call.cookie === session), "only the session cookie is sent");
  // An expired session signs in again and comes back to the same My Work view.
  assert.equal(operatorSignInHref("/workspaces/settings?tab=account", "/my-work?site_id=site-a", true),
    "/workspaces/settings?tab=account&returnTo=%2Fmy-work%3Fsite_id%3Dsite-a");
});

test("navigation offers My Work in the Work section and carries only a valid site filter", async () => {
  const { myWorkHref } = await import("../lib/my-work.ts");
  assert.equal(myWorkHref(""), "/my-work");
  assert.equal(myWorkHref("site-a"), "/my-work?site_id=site-a");
  for (const site of ["..", ".", "a/b", "a b", "a".repeat(129)]) assert.equal(myWorkHref(site), "/my-work", site);
  const { operatorEntryTarget } = await import("../lib/operator-entry.ts");
  assert.equal(operatorEntryTarget("/my-work", "?site_id=site-a"), myWorkHref("site-a"), "every link it offers is admitted");

  const { registerHooks } = await import("node:module");
  const { readFileSync } = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const ts = (await import("typescript")).default;
  const { createElement: h } = await import("react");
  const { renderToStaticMarkup } = await import("react-dom/server");
  const frontend = new URL("../", import.meta.url).href;
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (context.parentURL?.startsWith(frontend) && specifier === "next/link") return next("next/link.js", context);
      if (context.parentURL?.startsWith(frontend) && /^\.\.?\//.test(specifier) && !/\.[a-z]+$/i.test(specifier)) {
        for (const ext of [".ts", ".tsx"]) { const candidate = new URL(specifier + ext, context.parentURL);
          if (ts.sys.fileExists(fileURLToPath(candidate))) return next(candidate.href, context); }
      }
      return next(specifier, context);
    },
    load(url, context, next) {
      if (!url.startsWith(frontend) || !url.endsWith(".tsx")) return next(url, context);
      return { format: "module", shortCircuit: true, source: ts.transpileModule(readFileSync(new URL(url), "utf8"), {
        compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.ESNext },
      }).outputText };
    },
  });
  let navigation, dashboard;
  try {
    navigation = await import("../app/workspace-navigation.tsx");
    dashboard = await import("../lib/dashboard.ts");
  } finally { hooks.deregister(); }
  const render = site => renderToStaticMarkup(h(navigation.WorkspaceNavigation, {
    scope: dashboard.readScope(new URLSearchParams(site ? { site } : {})), view: "overview", className: "test" }));
  const scoped = render("site-a");
  assert.equal(scoped.match(/href="\/my-work[^"]*"/g)?.join(), 'href="/my-work?site_id=site-a"');
  assert.match(scoped, />My Work</);
  assert.equal(render("").match(/href="\/my-work[^"]*"/g)?.join(), 'href="/my-work"');
  const start = scoped.indexOf(">Remediation &amp; validation<");
  const work = scoped.slice(start, scoped.indexOf(">Insights<"));
  assert.ok(start > 0 && work.includes('href="/my-work?site_id=site-a"'), "listed in the Remediation & validation section");
});
