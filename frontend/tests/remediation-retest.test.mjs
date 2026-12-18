import assert from "node:assert/strict";
import test from "node:test";
import { GET, POST } from "../app/remediation/retests/api/route.ts";
import { allowedOutcomes, newClaimId, newIdempotencyKey, readRetest, readRetestEvents, readRetestList, readRetestWrite,
  retestEntitlement, retestFailure, retestUpstream } from "../lib/remediation-retest.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const finding = "fnd_" + "a".repeat(32);
const requestId = "rrt_" + "b".repeat(32);
const operator = "opr_" + "1".repeat(32);
const other = "opr_" + "2".repeat(32);
const base = "https://oaw.test/remediation/retests/api";
const item = (site = "site-a", extra = {}) => ({ request_id: requestId, site_id: site, finding_id: finding, method: "manual-check",
  state: "submitted", revision: 4, attempts: 1, max_attempts: 3, available_at: "2026-12-01T00:00:00Z", assignee_operator_id: null,
  lease_owner: null, lease_claimed_at: null, lease_expires_at: null, last_error_code: null, observation: "condition-absent",
  evidence: { method: "manual-check", observed_at: "2026-12-01T00:05:00Z", summary: "Fixed version shown", references: ["CHG-1"] },
  result_attempt: 1, submitted_by: operator, submitted_at: "2026-12-01T00:06:00Z", review_outcome: null, reviewed_by: null,
  reviewed_at: null, created_by: operator, created_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-01T00:06:00Z",
  finding_status_at_request: "active", finding_updated_at_request: "2026-11-30T00:00:00Z", finding_status: "active",
  finding_last_seen_at: "2026-11-30T00:00:00Z", finding_evidence_observed_at: "2026-11-29T23:59:59.123456+00:00",
  finding_effect: "none", contract_version: "oaw.remediation_retest.v1", ...extra });
// The fields a browser may see. Internal backend fields (lease and result bookkeeping, finding guard times) are discarded.
const projectedKeys = ["assignee_operator_id", "attempts", "available_at", "created_at", "created_by", "evidence", "finding_effect",
  "finding_id", "finding_status", "finding_status_at_request", "last_error_code", "lease_expires_at", "lease_owner", "max_attempts",
  "method", "observation", "request_id", "review_outcome", "reviewed_at", "reviewed_by", "revision", "site_id", "state",
  "submitted_at", "submitted_by", "updated_at"];
const event = (extra = {}) => ({ event_id: 1, request_id: requestId, site_id: "site-a", revision: 1, event_type: "requested",
  from_state: null, to_state: "queued", actor_kind: "operator", actor_id: operator, attempt: 0, detail: { method: "manual-check" },
  occurred_at: "2026-12-01T00:00:00Z", ...extra });
const grant = (role, permissions, site = "site-a") => ({ account: { operator_id: operator, username: "u", display_name: "U", must_change_password: false },
  administrator: false, global_permissions: [], sites: [{ site_id: site, name: "A", role, permissions }], csrf_token: "c",
  authenticated_at: "2026-12-01T00:00:00Z", idle_expires_at: "2026-12-01T01:00:00Z", expires_at: "2026-12-01T02:00:00Z" });

function write({ payload = { action: "query", site_id: "site-a" }, cookie = session, csrf = "session-csrf", origin = "https://oaw.test",
  fetchSite = "same-origin", type = "application/json", url = base } = {}) {
  const headers = new Headers();
  for (const [name, value] of [["Cookie", cookie], ["X-OpenAssetWatch-CSRF", csrf], ["Origin", origin], ["Sec-Fetch-Site", fetchSite], ["Content-Type", type]]) {
    if (value !== null) headers.set(name, value);
  }
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}

test("entitlement: viewers read, responders update, foreign sites and pending password changes are denied", () => {
  assert.equal(retestEntitlement(grant("viewer", ["work.read"]), "site-a"), "read");
  assert.equal(retestEntitlement(grant("responder", ["work.read", "work.update"]), "site-a"), "update");
  assert.equal(retestEntitlement(grant("responder", ["work.read", "work.update"]), "site-b"), "denied");
  const pending = grant("responder", ["work.update"]);
  pending.account.must_change_password = true;
  assert.equal(retestEntitlement(pending, "site-a"), "password-change");
});

test("records are shown only for the selected site and only with no finding effect", () => {
  assert.equal(readRetest(item(), "site-a").request_id, requestId);
  assert.equal(readRetest(item("site-b"), "site-a"), undefined);
  for (const bad of [{ finding_effect: "resolved" }, { state: "closed" }, { method: "active-probe" }, { revision: 0 },
    { observation: "fixed" }, { review_outcome: "resolved" }, { evidence: { summary: "x" } }, { request_id: "rrt_x" },
    { lease_digest: "a".repeat(64) }]) {
    assert.equal(readRetest(item("site-a", bad), "site-a"), undefined, JSON.stringify(bad));
  }
  const list = readRetestList({ site_id: "site-a", items: [item()], total: 1, limit: 50, offset: 0, truncated: false }, "site-a");
  assert.equal(list.items.length, 1);
  assert.equal(readRetestList({ site_id: "site-a", items: [item("site-b")], total: 1, limit: 50, offset: 0, truncated: false }, "site-a"), undefined);
  assert.equal(readRetestEvents([event()], "site-a", requestId).length, 1);
  assert.equal(readRetestEvents([event({ site_id: "site-b" })], "site-a", requestId), undefined);
  assert.equal(readRetestEvents([event({ request_id: "rrt_" + "c".repeat(32) })], "site-a", requestId), undefined);
});

test("the backend's nullable finding evidence time is accepted, checked and never shown; unknown and unsafe fields still fail closed", () => {
  const withoutTime = item();
  delete withoutTime.finding_evidence_observed_at;
  for (const value of [item(), item("site-a", { finding_evidence_observed_at: null }),
    item("site-a", { finding_evidence_observed_at: "2026-11-29T23:59:59Z" }), withoutTime]) {
    const shown = readRetest(value, "site-a");
    assert.ok(shown, JSON.stringify(value.finding_evidence_observed_at));
    assert.deepEqual(Object.keys(shown).sort(), projectedKeys);
    assert.equal(shown.finding_effect, "none");
  }
  const list = readRetestList({ site_id: "site-a", items: [item(), item("site-a", { finding_evidence_observed_at: null })],
    total: 2, limit: 50, offset: 0, truncated: false }, "site-a");
  assert.equal(list.items.length, 2);
  for (const shown of list.items) assert.ok(!Object.hasOwn(shown, "finding_evidence_observed_at"));
  for (const bad of ["not-a-time", "", "   ", 1_764_460_799, true, {}, [], ["2026-11-29T23:59:59Z"]]) {
    assert.equal(readRetest(item("site-a", { finding_evidence_observed_at: bad }), "site-a"), undefined, JSON.stringify(bad));
    assert.equal(readRetestList({ site_id: "site-a", items: [item("site-a", { finding_evidence_observed_at: bad })], total: 1,
      limit: 50, offset: 0, truncated: false }, "site-a"), undefined, JSON.stringify(bad));
  }
  for (const bad of [{ lease_digest: "a".repeat(64) }, { result_digest: "b".repeat(64) }, { evidence_observed_at: "2026-11-29T23:59:59Z" },
    { finding_evidence_observed_at_raw: "2026-11-29T23:59:59Z" }, { finding_evidence: {} }, { claim_id: "a".repeat(32) },
    { actor: operator }, { finding_effect: "resolved" }, { site_id: "site-b" }]) {
    assert.equal(readRetest(item("site-a", bad), "site-a"), undefined, JSON.stringify(bad));
  }
});

test("outcome choices follow the observation and never offer closure", () => {
  assert.deepEqual(allowedOutcomes("condition-absent"), ["confirmed-remediated", "unknown"]);
  assert.deepEqual(allowedOutcomes("condition-present"), ["not-remediated", "unknown"]);
  assert.deepEqual(allowedOutcomes("inconclusive"), ["unknown"]);
  assert.deepEqual(allowedOutcomes("x"), []);
});

test("writes are rebuilt from an allowlist to fixed upstream paths", () => {
  const create = readRetestWrite({ action: "create", site_id: "site-a", finding_id: finding, idempotency_key: "key-00000001",
    method: "manual-check", expected_finding_status: "active", expected_finding_updated_at: "2026-11-30T00:00:00Z", max_attempts: 3, note: " start " });
  assert.deepEqual(retestUpstream(create), { path: "/api/v1/sites/site-a/remediation/retests", payload: {
    finding_id: finding, idempotency_key: "key-00000001", method: "manual-check", expected_finding_status: "active",
    expected_finding_updated_at: "2026-11-30T00:00:00Z", max_attempts: 3, note: "start" } });
  const review = readRetestWrite({ action: "review", site_id: "site-a", request_id: requestId, expected_revision: 4, outcome: "unknown", note: "n" });
  assert.deepEqual(retestUpstream(review), { path: `/api/v1/sites/site-a/remediation/retests/${requestId}/review`,
    payload: { expected_revision: 4, outcome: "unknown", note: "n" } });
  const claim = readRetestWrite({ action: "claim", site_id: "site-a", claim_id: "a".repeat(32), lease_seconds: 300 });
  assert.equal(retestUpstream(claim).path, "/api/v1/sites/site-a/remediation/retests/claim");
  for (const bad of [{ action: "delete", site_id: "site-a" }, { action: "query", site_id: "../x" },
    { action: "review", site_id: "site-a", request_id: requestId, expected_revision: 4, outcome: "resolved", note: "n" },
    { action: "review", site_id: "site-a", request_id: requestId, expected_revision: "4", outcome: "unknown", note: "n" },
    { action: "review", site_id: "site-a", request_id: requestId, expected_revision: 4, outcome: "unknown", note: "n", actor: other },
    { action: "claim", site_id: "site-a", claim_id: "short" }, { action: "query", site_id: "site-a", admin_token: "x" },
    { action: "create", site_id: "site-a", finding_id: finding, idempotency_key: "key-00000001", method: "scan",
      expected_finding_status: "active", expected_finding_updated_at: "2026-11-30T00:00:00Z" },
    { action: "result", site_id: "site-a", request_id: requestId, claim_id: "a".repeat(32), observation: "condition-absent",
      evidence: { method: "manual-check", observed_at: "2026-12-01T00:00:00Z", summary: "x", references: ["https://x.test/a"] } }]) {
    assert.equal(readRetestWrite(bad), undefined, JSON.stringify(bad));
  }
});

test("claim IDs and idempotency keys are fresh and well formed", () => {
  const claims = new Set(Array.from({ length: 20 }, newClaimId));
  assert.equal(claims.size, 20);
  for (const id of claims) assert.match(id, /^[0-9a-f]{32}$/);
  assert.match(newIdempotencyKey(), /^ui-[0-9a-f]{24}$/);
});

test("failures map to operator guidance without leaking upstream text", () => {
  assert.equal(retestFailure(409, { code: "stale_finding" }), "stale");
  assert.equal(retestFailure(409, { code: "retest_already_active" }), "duplicate");
  assert.equal(retestFailure(409, { code: "lease_lost" }), "lease");
  assert.equal(retestFailure(403, { code: "second_reviewer_required" }), "second-reviewer");
  assert.equal(retestFailure(409, { code: "finding_observed_after_evidence" }), "seen-after");
  assert.equal(retestFailure(403, { code: "csrf_failed" }), "csrf");
  assert.equal(retestFailure(401, { code: "session_expired" }), "expired");
  assert.equal(retestFailure(500, {}), "unavailable");
});

test("the proxy refuses missing session, CSRF, origin or cross-site requests before any upstream call", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({}));
  assert.equal((await write({ cookie: null })).status, 401);
  for (const options of [{ csrf: null }, { origin: null }, { fetchSite: "cross-site" }]) {
    const response = await write(options);
    assert.equal(response.status, 403);
    assert.equal((await response.json()).code, "csrf_failed");
  }
  assert.equal((await write({ type: "text/plain" })).status, 415);
  assert.equal((await write({ payload: "x".repeat(20_000) })).status, 413);
  assert.equal((await write({ payload: { action: "query", site_id: "site-a", actor: operator } })).status, 400);
  assert.equal((await write({ url: base + "?site_id=site-b" })).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
});

test("the proxy forwards only session, origin and CSRF, and drops answers for another site", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ request: item() }));
  const response = await write({ payload: { action: "review", site_id: "site-a", request_id: requestId, expected_revision: 4, outcome: "unknown", note: "n" } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(url, `http://127.0.0.1:8000/api/v1/sites/site-a/remediation/retests/${requestId}/review`);
  assert.equal(options.redirect, "error");
  assert.deepEqual([...new Headers(options.headers).keys()].sort(), ["accept", "content-type", "cookie", "origin", "x-openassetwatch-csrf"]);
  upstream.mock.mockImplementation(async () => Response.json({ request: item(), events: [event()], events_total: 250, events_truncated: true }));
  const viewed = await write({ payload: { action: "view", site_id: "site-a", request_id: requestId } });
  assert.equal(viewed.status, 200);
  assert.deepEqual(Object.keys(await viewed.json()).sort(), ["events", "events_total", "events_truncated", "request"]);
  for (const page of [{ events_total: 0, events_truncated: false }, { events_total: 1, events_truncated: "no" }, {}]) {
    upstream.mock.mockImplementation(async () => Response.json({ request: item(), events: [event()], ...page }));
    assert.equal((await write({ payload: { action: "view", site_id: "site-a", request_id: requestId } })).status, 502, JSON.stringify(page));
  }
  upstream.mock.mockImplementation(async () => Response.json({ request: item("site-b") }));
  assert.equal((await write({ payload: { action: "view", site_id: "site-a", request_id: requestId } })).status, 502);
  upstream.mock.mockImplementation(async () => Response.json({ detail: "secret upstream text", code: "lease_lost" }, { status: 409 }));
  const refused = await write({ payload: { action: "heartbeat", site_id: "site-a", request_id: requestId, claim_id: "a".repeat(32), lease_seconds: 60 } });
  assert.equal(refused.status, 409);
  const body = await refused.json();
  assert.equal(body.code, "lease_lost");
  assert.ok(!JSON.stringify(body).includes("secret"));
  upstream.mock.mockImplementation(async () => new Response("<html>", { status: 500 }));
  assert.equal((await write()).status, 502);
});

test("backend-shaped create, query and view answers succeed without exposing the internal finding evidence time", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ request: item("site-a", { state: "queued",
    observation: null, evidence: null, submitted_by: null, submitted_at: null, result_attempt: null }), replayed: false }, { status: 201 }));
  const create = { action: "create", site_id: "site-a", finding_id: finding, idempotency_key: "key-00000001", method: "manual-check",
    expected_finding_status: "active", expected_finding_updated_at: "2026-11-30T00:00:00Z", max_attempts: 3 };
  const created = await write({ payload: create });
  assert.equal(created.status, 201);
  assert.equal(created.headers.get("Cache-Control"), "no-store");
  const createdBody = await created.json();
  assert.deepEqual(Object.keys(createdBody).sort(), ["replayed", "request"]);
  assert.equal(createdBody.replayed, false);
  assert.equal(createdBody.request.request_id, requestId);
  assert.deepEqual(Object.keys(createdBody.request).sort(), projectedKeys);
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(url, "http://127.0.0.1:8000/api/v1/sites/site-a/remediation/retests");
  assert.equal(new Headers(options.headers).get("x-openassetwatch-csrf"), "session-csrf");
  assert.ok(!Object.hasOwn(JSON.parse(options.body), "actor"));

  upstream.mock.mockImplementation(async () => Response.json({ site_id: "site-a", items: [item(),
    item("site-a", { finding_evidence_observed_at: null })], total: 2, limit: 50, offset: 0, truncated: false }));
  const queried = await write({ payload: { action: "query", site_id: "site-a" } });
  assert.equal(queried.status, 200);
  assert.equal(queried.headers.get("Cache-Control"), "no-store");
  const page = await queried.json();
  assert.equal(page.items.length, 2);
  for (const shown of page.items) assert.deepEqual(Object.keys(shown).sort(), projectedKeys);

  upstream.mock.mockImplementation(async () => Response.json({ request: item(), events: [event()], events_total: 1, events_truncated: false }));
  const viewed = await write({ payload: { action: "view", site_id: "site-a", request_id: requestId } });
  assert.equal(viewed.status, 200);
  const view = await viewed.json();
  assert.deepEqual(Object.keys(view.request).sort(), projectedKeys);
  assert.equal(view.events.length, 1);

  for (const bad of [{ finding_evidence_observed_at: "yesterday" }, { finding_evidence_observed_at: 0 }, { lease_digest: "a".repeat(64) },
    { result_digest: "b".repeat(64) }, { unexpected: 1 }]) {
    upstream.mock.mockImplementation(async () => Response.json({ request: item("site-a", bad), replayed: false }, { status: 201 }));
    const refused = await write({ payload: create });
    assert.equal(refused.status, 502, JSON.stringify(bad));
    assert.equal((await refused.json()).code, "retest_unavailable");
    upstream.mock.mockImplementation(async () => Response.json({ site_id: "site-a", items: [item("site-a", bad)], total: 1, limit: 50,
      offset: 0, truncated: false }));
    assert.equal((await write({ payload: { action: "query", site_id: "site-a" } })).status, 502, JSON.stringify(bad));
    upstream.mock.mockImplementation(async () => Response.json({ request: item("site-a", bad), events: [event()], events_total: 1,
      events_truncated: false }));
    assert.equal((await write({ payload: { action: "view", site_id: "site-a", request_id: requestId } })).status, 502, JSON.stringify(bad));
  }
});

test("the finding guard is read for the selected site only", async t => {
  const finding_body = { finding_id: finding, site_id: "site-a", status: "active", updated_at: "2026-11-30T00:00:00Z", title: "Old agent" };
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(finding_body));
  const read = (site, extra = {}) => GET(new Request(`${base}?${new URLSearchParams({ site_id: site, finding_id: finding, ...extra })}`,
    { headers: { Cookie: session, "Sec-Fetch-Site": "same-origin" } }));
  const ok = await read("site-a");
  assert.equal(ok.status, 200);
  assert.deepEqual((await ok.json()).finding, { finding_id: finding, site_id: "site-a", status: "active", updated_at: "2026-11-30T00:00:00Z", title: "Old agent" });
  assert.equal((await read("site-b")).status, 404);
  assert.equal((await read("site-a", { extra: "1" })).status, 400);
  assert.equal(upstream.mock.calls[0].arguments[0], `http://127.0.0.1:8000/api/v1/findings/${finding}`);
});

test("dot-only site identifiers are refused on the finding guard and every write before any upstream call; dotted identifiers stay valid", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({}));
  const guard = site => GET(new Request(`${base}?${new URLSearchParams({ site_id: site, finding_id: finding })}`,
    { headers: { Cookie: session, "Sec-Fetch-Site": "same-origin" } }));
  for (const site of [".", ".."]) {
    assert.equal((await guard(site)).status, 400, site);
    for (const payload of [{ action: "query", site_id: site }, { action: "claim", site_id: site, claim_id: "a".repeat(32) },
      { action: "review", site_id: site, request_id: requestId, expected_revision: 4, outcome: "unknown", note: "n" }]) {
      assert.ok(readRetestWrite({ ...payload, site_id: "a.b" }), JSON.stringify(payload));
      assert.equal(readRetestWrite(payload), undefined, JSON.stringify(payload));
      assert.equal((await write({ payload })).status, 400, JSON.stringify(payload));
    }
  }
  assert.equal(upstream.mock.callCount(), 0);
  assert.equal(retestUpstream(readRetestWrite({ action: "query", site_id: "a.b" })).path, "/api/v1/sites/a.b/remediation/retests/query");
  upstream.mock.mockImplementation(async () => Response.json({ finding_id: finding, site_id: "a.b", status: "active",
    updated_at: "2026-11-30T00:00:00Z", title: "t" }));
  assert.equal((await guard("a.b")).status, 200);
});
