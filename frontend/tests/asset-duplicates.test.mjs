import assert from "node:assert/strict";
import test from "node:test";
import { GET, POST } from "../app/asset-duplicates/api/route.ts";
import {
  candidateActions, duplicateEntitlement, duplicateFailure, duplicateUpstream, mergeReady, newIdempotencyKey, readCandidatePage,
  readDuplicateQuery, readDuplicateWrite, readPreview,
} from "../lib/asset-duplicates.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const cid = "adc_" + "a".repeat(32);
const mid = "adm_" + "b".repeat(32);
const digest = "c".repeat(64);
const base = "https://oaw.test/asset-duplicates/api";
const asset = (id, extra = {}) => ({ asset_id: id, hostname: null, primary_ip: "10.0.0.5", mac: "00:1a:2b:3c:4d:5e", os: null,
  platform: null, source_agent_id: null, last_seen_at: "2026-12-01T00:00:00+00:00", updated_at: "2026-12-01T00:00:00+00:00", ...extra });
const candidate = (site = "site-a", extra = {}) => ({ candidate_id: cid, site_id: site, state: "open", revision: 1,
  detector_version: "oaw.asset-duplicates.v1", confidence: "high", score: 60,
  signals: [{ code: "same-hardware-address", weight: 50, value: "001a2b3c4d5e" }], conflicts: [], blocking: false,
  requires_acknowledgement: false, dismissed_reason: null, assets: [asset("laptop-7", { hostname: "laptop-7" }), asset("mac-001a2b3c4d5e")],
  first_detected_at: "2026-12-01T00:00:00+00:00", last_refreshed_at: "2026-12-01T00:00:00+00:00", updated_at: "2026-12-01T00:00:00+00:00", ...extra });
const page = (site = "site-a", items = [candidate(site)]) => ({ site_id: site, state: "open", total: items.length, offset: 0, items });
const preview = (extra = {}) => ({ site_id: "site-a", candidate_id: cid, candidate_revision: 1, candidate_state: "open",
  survivor_asset_id: "laptop-7", retired_asset_id: "mac-001a2b3c4d5e", survivor: {}, retired: {},
  field_differences: [{ field: "hostname", survivor: "laptop-7", retired: null }],
  reference_counts: { finding: { "same-rule-on-survivor": 1, "unique-to-retired": 1 } },
  references: [{ reference_kind: "finding", reference_id: "fnd_1", disposition: "unique-to-retired", counterpart_id: null, snapshot: {} }],
  references_truncated: false, blocking: [], requires_acknowledgement: false, conflicts: [], effects: ["No row is deleted."],
  preview_digest: digest, ...extra });
const merge = (extra = {}) => ({ merge_id: mid, site_id: "site-a", candidate_id: cid, survivor_asset_id: "laptop-7",
  retired_asset_id: "mac-001a2b3c4d5e", state: "merged", revision: 1, preview_digest: digest, conflicts_acknowledged: false,
  reason: "Same adapter", actor_id: "opr_" + "1".repeat(32), merged_at: "2026-12-01T00:00:00+00:00", reverted_at: null,
  reverted_by: null, revert_reason: null, retired_snapshot: {}, survivor_snapshot: {}, references: [], replayed: false, ...extra });
const mergeWrite = (extra = {}) => ({ action: "merge", site_id: "site-a", candidate_id: cid, expected_revision: 1,
  survivor_asset_id: "laptop-7", preview_digest: digest, idempotency_key: "merge:0123456789abcdef", acknowledge_conflicts: false,
  reason: "Same adapter", ...extra });
const grant = (role, permissions, administrator = false, global_permissions = []) => ({
  account: { operator_id: "opr_" + "1".repeat(32), username: "u", display_name: "U", must_change_password: false },
  administrator, global_permissions, sites: [{ site_id: "site-a", name: "A", role, permissions }], csrf_token: "c",
  authenticated_at: "2026-12-01T00:00:00Z", idle_expires_at: "2026-12-01T01:00:00Z", expires_at: "2026-12-01T02:00:00Z" });

function write({ payload = mergeWrite(), cookie = session, csrf = "session-csrf", origin = "https://oaw.test", fetchSite = "same-origin",
  type = "application/json", url = base, extra = {} } = {}) {
  const headers = new Headers(extra);
  for (const [name, value] of [["Cookie", cookie], ["X-OpenAssetWatch-CSRF", csrf], ["Origin", origin], ["Sec-Fetch-Site", fetchSite], ["Content-Type", type]]) {
    if (value !== null) headers.set(name, value);
  }
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}
const read = (query, { fetchSite = "same-origin", cookie = session } = {}) => GET(new Request(`${base}?${new URLSearchParams(query)}`,
  { headers: { ...(cookie ? { Cookie: cookie } : {}), "Sec-Fetch-Site": fetchSite } }));

test("entitlement mirrors the backend: viewers read, only administrators with identity.manage manage, others are denied", () => {
  assert.equal(duplicateEntitlement(grant("viewer", ["inventory.read"]), "site-a"), "read");
  assert.equal(duplicateEntitlement(grant("reviewer", ["inventory.read", "findings.suppress"]), "site-a"), "read");
  assert.equal(duplicateEntitlement(grant("viewer", ["inventory.read"]), "site-b"), "denied");
  assert.equal(duplicateEntitlement(grant("viewer", [], true, ["identity.manage", "inventory.read"]), "site-b"), "manage");
  const changing = grant("viewer", ["inventory.read"]);
  changing.account.must_change_password = true;
  assert.equal(duplicateEntitlement(changing, "site-a"), "password-change");
});

test("replies for another site, malformed candidates and mismatched previews are rejected", () => {
  assert.equal(readCandidatePage(page("site-a"), "site-a").items.length, 1);
  assert.equal(readCandidatePage(page("site-b"), "site-a"), undefined);
  assert.equal(readCandidatePage(page("site-a", [candidate("site-b")]), "site-a"), undefined);
  assert.equal(readCandidatePage(page("site-a", [candidate("site-a", { assets: [asset("x"), asset("x")] })]), "site-a"), undefined);
  assert.equal(readCandidatePage(page("site-a", [candidate("site-a", { confidence: "certain" })]), "site-a"), undefined);
  assert.ok(readPreview(preview(), "site-a", cid, "laptop-7"));
  assert.equal(readPreview(preview(), "site-a", cid, "mac-001a2b3c4d5e"), undefined);
  assert.equal(readPreview(preview({ preview_digest: "x" }), "site-a", cid, "laptop-7"), undefined);
  assert.equal(readPreview(preview({ site_id: "site-b" }), "site-a", cid, "laptop-7"), undefined);
});

test("writes are allowlisted: actor fields, missing reasons and malformed keys refuse the request", () => {
  assert.deepEqual(readDuplicateWrite(mergeWrite()), mergeWrite());
  assert.equal(readDuplicateWrite(mergeWrite({ actor_id: "opr_x" })), undefined);
  assert.equal(readDuplicateWrite(mergeWrite({ reason: "" })), undefined);
  assert.equal(readDuplicateWrite(mergeWrite({ idempotency_key: "short" })), undefined);
  assert.equal(readDuplicateWrite(mergeWrite({ acknowledge_conflicts: "yes" })), undefined);
  assert.equal(readDuplicateWrite({ action: "dismiss", site_id: "site-a", candidate_id: cid, expected_revision: 1 }), undefined);
  assert.ok(readDuplicateWrite({ action: "restore", site_id: "site-a", candidate_id: cid, expected_revision: 2 }));
  assert.equal(readDuplicateWrite({ action: "revert", site_id: "site-a", merge_id: mid, expected_revision: 3, reason: "x" }), undefined);
  assert.equal(readDuplicateWrite({ action: "refresh", site_id: "../site-a" }), undefined);
  assert.match(newIdempotencyKey(() => "0123456789abcdef"), /^merge:0123456789abcdef$/);
  const { path, payload } = duplicateUpstream(readDuplicateWrite(mergeWrite()));
  assert.equal(path, `/api/v1/sites/site-a/asset-duplicates/${cid}/merge`);
  assert.deepEqual(Object.keys(payload).sort(), ["acknowledge_conflicts", "expected_revision", "idempotency_key", "preview_digest", "reason", "survivor_asset_id"]);
});

test("reads are allowlisted and repeated or unknown parameters refuse the read", () => {
  assert.deepEqual(readDuplicateQuery(new URLSearchParams({ view: "candidates", site_id: "site-a" })),
    { view: "candidates", site_id: "site-a", state: "open", offset: 0 });
  assert.equal(readDuplicateQuery(new URLSearchParams("view=candidates&site_id=site-a&site_id=site-b")), undefined);
  assert.equal(readDuplicateQuery(new URLSearchParams({ view: "candidates", site_id: "site-a", actor: "x" })), undefined);
  assert.equal(readDuplicateQuery(new URLSearchParams({ view: "preview", site_id: "site-a", candidate_id: cid })), undefined);
});

test("a merge is ready only with an explicit survivor, a current unblocked preview, a reason and typed confirmation", () => {
  const c = readCandidatePage(page(), "site-a").items[0];
  const p = readPreview(preview(), "site-a", cid, "laptop-7");
  const ready = { entitlement: "manage", candidate: c, preview: p, survivor: "laptop-7", reason: "Same adapter",
    confirmation: "mac-001a2b3c4d5e", acknowledged: false };
  assert.equal(mergeReady(ready), true);
  assert.equal(mergeReady({ ...ready, survivor: undefined }), false);
  assert.equal(mergeReady({ ...ready, entitlement: "read" }), false);
  assert.equal(mergeReady({ ...ready, confirmation: "laptop-7" }), false);
  assert.equal(mergeReady({ ...ready, reason: " " }), false);
  assert.equal(mergeReady({ ...ready, candidate: { ...c, revision: 2 } }), false);
  assert.equal(mergeReady({ ...ready, preview: { ...p, blocking: ["distinct-endpoint-agent"] } }), false);
  assert.equal(mergeReady({ ...ready, preview: { ...p, requires_acknowledgement: true } }), false);
  assert.equal(mergeReady({ ...ready, preview: { ...p, requires_acknowledgement: true }, acknowledged: true }), true);
  assert.deepEqual(candidateActions(c, "read"), { preview: true, dismiss: false, restore: false });
  assert.deepEqual(candidateActions({ ...c, state: "dismissed" }, "manage"), { preview: false, dismiss: false, restore: true });
});

test("failures map backend codes to operator states", () => {
  assert.equal(duplicateFailure(409, { code: "stale_preview" }), "stale");
  assert.equal(duplicateFailure(409, { code: "unsafe_merge" }), "unsafe");
  assert.equal(duplicateFailure(409, { code: "acknowledgement_required" }), "acknowledge");
  assert.equal(duplicateFailure(403, { code: "recent_authentication_required" }), "recent-auth");
  assert.equal(duplicateFailure(403, { code: "csrf_failed" }), "csrf");
  assert.equal(duplicateFailure(401, { code: "session_expired" }), "expired");
  assert.equal(duplicateFailure(502, {}), "unavailable");
});

test("a merge forwards only session, origin and CSRF with an actor-free allowlisted body", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(merge()));
  const response = await write({ extra: { "X-OpenAssetWatch-Admin-Token": "synthetic", Authorization: "Bearer x" } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(url, `http://127.0.0.1:8000/api/v1/sites/site-a/asset-duplicates/${cid}/merge`);
  assert.equal(options.redirect, "error");
  assert.deepEqual(Object.keys(options.headers).sort(), ["Accept", "Content-Type", "Cookie", "Origin", "X-OpenAssetWatch-CSRF"]);
  assert.equal(JSON.parse(options.body).actor_id, undefined);
  assert.equal((await response.json()).merge_id, mid);
});

test("cross-site, CSRF-less, anonymous, non-JSON and oversized writes are refused before any upstream call", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(merge()));
  assert.equal((await write({ fetchSite: "cross-site" })).status, 403);
  assert.equal((await write({ csrf: null })).status, 403);
  assert.equal((await write({ origin: null })).status, 403);
  assert.equal((await write({ cookie: null })).status, 401);
  assert.equal((await write({ type: "text/plain" })).status, 415);
  assert.equal((await write({ payload: mergeWrite({ reason: "x".repeat(5000) }) })).status, 413);
  assert.equal((await write({ payload: mergeWrite({ actor_id: "opr_x" }) })).status, 400);
  assert.equal((await write({ url: base + "?site_id=site-a" })).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
});

test("refusals relay only allowlisted codes and reasons; a reply for another site is unavailable", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "private detail", code: "unsafe_merge",
    reasons: ["distinct-endpoint-agent", "<script>"] }, { status: 409 }));
  const refused = await write();
  const body = await refused.json();
  assert.equal(refused.status, 409);
  assert.equal(body.code, "unsafe_merge");
  assert.equal(body.reasons, undefined);
  assert.doesNotMatch(JSON.stringify(body), /private/);
  t.mock.restoreAll();
  t.mock.method(globalThis, "fetch", async () => Response.json(merge({ site_id: "site-b" })));
  assert.equal((await write()).status, 502);
});

test("reads re-validate the reply for the requested site and refuse cross-site fetches", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(page("site-a")));
  const ok = await read({ view: "candidates", site_id: "site-a" });
  assert.equal(ok.status, 200);
  assert.equal((await ok.json()).items[0].candidate_id, cid);
  assert.equal(upstream.mock.calls[0].arguments[0], "http://127.0.0.1:8000/api/v1/sites/site-a/asset-duplicates?state=open&offset=0&limit=50");
  assert.equal((await read({ view: "candidates", site_id: "site-a" }, { fetchSite: "cross-site" })).status, 403);
  assert.equal((await read({ view: "candidates", site_id: "site-a" }, { cookie: null })).status, 401);
  t.mock.restoreAll();
  t.mock.method(globalThis, "fetch", async () => Response.json(page("site-b")));
  assert.equal((await read({ view: "candidates", site_id: "site-a" })).status, 502);
});

test("dot-only site identifiers are refused on every read and write before any upstream call; dotted identifiers stay valid", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(page("site-a")));
  for (const site of [".", ".."]) {
    for (const query of [{ view: "candidates", site_id: site }, { view: "merges", site_id: site },
      { view: "preview", site_id: site, candidate_id: cid, survivor_asset_id: "laptop-7" }, { view: "merge", site_id: site, merge_id: mid }]) {
      assert.ok(readDuplicateQuery(new URLSearchParams({ ...query, site_id: "a.b" })), JSON.stringify(query));
      assert.equal(readDuplicateQuery(new URLSearchParams(query)), undefined, JSON.stringify(query));
      assert.equal((await read(query)).status, 400, JSON.stringify(query));
    }
    assert.equal(readDuplicateWrite(mergeWrite({ site_id: site })), undefined, site);
    assert.equal((await write({ payload: mergeWrite({ site_id: site }) })).status, 400, site);
  }
  assert.equal(upstream.mock.callCount(), 0);
  assert.equal(readDuplicateQuery(new URLSearchParams({ view: "candidates", site_id: "a.b" })).site_id, "a.b");
  assert.equal(readDuplicateWrite(mergeWrite({ site_id: "a.b" })).site_id, "a.b");
  upstream.mock.mockImplementation(async () => Response.json(page("a.b")));
  assert.equal((await read({ view: "candidates", site_id: "a.b" })).status, 200);
  assert.equal(upstream.mock.calls[0].arguments[0], "http://127.0.0.1:8000/api/v1/sites/a.b/asset-duplicates?state=open&offset=0&limit=50");
});
