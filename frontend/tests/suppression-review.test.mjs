import assert from "node:assert/strict";
import test from "node:test";
import { GET, POST } from "../app/suppression-review/bridge/route.ts";
import { authorizedOperatorTarget, operatorEntry, operatorEntryTarget } from "../lib/operator-entry.ts";
import { maxWriteBodyBytes, readFindingView, readHistory, readList, readPreview, readRecord, readReviewRead, readReviewWrite, reviewEntitlement,
  reviewFailure, reviewUpstream, statusText, suppressionReviewHref } from "../lib/suppression-review.ts";
import { operatorReturnPath } from "../lib/workspaces.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const finding = "fnd_" + "a".repeat(32);
const review = "srv_" + "b".repeat(32);
const operator = "opr_" + "1".repeat(32);
const other = "opr_" + "2".repeat(32);
const digest = "sha256:" + "c".repeat(64);
const base = "https://oaw.test/suppression-review/bridge";
const who = (id = operator, name = "Rita") => ({ operator_id: id, display_name: name });
const record = (site = "site-a", extra = {}) => ({ review_id: review, site_id: site, finding_id: finding, disposition: "false_positive",
  stored_state: "approved", status: "effective", status_reason: null, review_overdue: false, revision: 2, subject_digest: digest,
  subject: { site_id: site, finding_id: finding, rule_id: "r", rule_version: 1 },
  citations: [{ evidence_ref: "ev-1", evidence_type: "observation", source: "collector", observed_at: "2026-12-01T00:00:00+00:00", present: true, current: true }],
  rationale: "The detector misreads the vendor build string.", owner: who(other, null), issuer: who(), issued_at: "2026-12-01T00:00:00+00:00",
  review_by: "2027-01-01T00:00:00+00:00", expires_at: "2027-03-01T00:00:00+00:00", approver: who(other, "Rob"),
  approved_at: "2026-12-02T00:00:00+00:00", last_reviewed_by: null, last_reviewed_at: null, last_review_note: null, closed_by: null,
  closed_at: null, close_reason: null, evaluated_at: "2026-12-16T00:00:00+00:00", ...extra });
const view = (site = "site-a", extra = {}) => ({ site_id: site, finding_id: finding, evaluated_at: "2026-12-16T00:00:00+00:00",
  finding: { finding_id: finding, status: "active", severity: "high", title: "Vulnerable build", category: "vulnerability",
    subject_type: "asset", asset_id: "asset-a1", sensor_id: null, rule_id: "r", evidence_freshness: "fresh", last_seen_at: "2026-12-16T00:00:00+00:00" },
  decision: { disclosed: true, decision_state: "current", action_band: "plan", urgency: "scheduled", prioritization_excluded: false,
    ruleset_version: "oaw.decision.rules.v1", evaluated_at: "2026-12-16T00:00:00+00:00" },
  verification: { state: "unknown", last_recorded: null },
  suppression: { state: "reviewed_false_positive", applicable: { review_id: review, revision: 2, review_by: "2027-01-01T00:00:00+00:00",
    expires_at: "2027-03-01T00:00:00+00:00", review_overdue: false, approved_at: "2026-12-02T00:00:00+00:00" }, subject_revision: 2 },
  records: [record(site)], ...extra });
const grant = (role, permissions, extra = {}) => ({ account: { operator_id: operator, username: "u", display_name: "U", must_change_password: false },
  administrator: false, global_permissions: [], sites: [{ site_id: "site-a", name: "A", role, permissions }], csrf_token: "c",
  authenticated_at: "2026-12-01T00:00:00Z", idle_expires_at: "2026-12-01T01:00:00Z", expires_at: "2026-12-01T02:00:00Z", ...extra });
const key = "k".repeat(24);

function write(payload, { cookie = session, csrf = "session-csrf", origin = "https://oaw.test", fetchSite = "same-origin",
  type = "application/json", url = base } = {}) {
  const headers = new Headers();
  for (const [name, value] of [["Cookie", cookie], ["X-OpenAssetWatch-CSRF", csrf], ["Origin", origin], ["Sec-Fetch-Site", fetchSite], ["Content-Type", type]]) {
    if (value !== null) headers.set(name, value);
  }
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}
const read = (params, { cookie = session, fetchSite = "same-origin" } = {}) => {
  const headers = new Headers({ "Sec-Fetch-Site": fetchSite });
  if (cookie) headers.set("Cookie", cookie);
  return GET(new Request(`${base}?${new URLSearchParams(params)}`, { headers }));
};

test("entitlement mirrors the grant: reviewers review, readers read, foreign sites are denied", () => {
  assert.equal(reviewEntitlement(grant("reviewer", ["findings.read", "findings.suppress"]), "site-a"), "review");
  assert.equal(reviewEntitlement(grant("viewer", ["findings.read"]), "site-a"), "read");
  assert.equal(reviewEntitlement(grant("reviewer", ["findings.read", "findings.suppress"]), "site-b"), "denied");
  assert.equal(reviewEntitlement(grant("viewer", []), "site-a"), "denied");
  const changing = grant("reviewer", ["findings.suppress"]);
  changing.account.must_change_password = true;
  assert.equal(reviewEntitlement(changing, "site-a"), "password-change");
  assert.equal(reviewEntitlement(grant("viewer", [], { administrator: true, global_permissions: ["findings.read", "findings.suppress"] }), "site-z"), "review");
});

test("records are shown only for the requested site with known statuses and bounded fields", () => {
  assert.equal(readRecord(record(), "site-a")?.status, "effective");
  assert.equal(readRecord(record("site-b"), "site-a"), undefined);
  assert.equal(readRecord(record("site-a", { status: "hidden" }), "site-a"), undefined);
  assert.equal(readRecord(record("site-a", { review_id: "srv_x" }), "site-a"), undefined);
  assert.equal(readRecord(record("site-a", { rationale: "x".repeat(2001) }), "site-a"), undefined);
  assert.equal(readRecord(record("site-a", { owner: { operator_id: "someone", display_name: null } }), "site-a"), undefined);
  assert.equal(readRecord(record("site-a", { citations: [] }), "site-a"), undefined);
  assert.equal(readRecord(record("site-a", { status: "invalidated", status_reason: "subject_changed" }), "site-a")?.status_reason, "subject_changed");
  assert.equal(readRecord(record("site-a", { status_reason: "other" }), "site-a"), undefined);
  assert.equal(readRecord(record("site-a", { status: "invalidated", status_reason: "citation_changed" }), "site-a")?.status_reason, "citation_changed");
  assert.equal(readRecord(record("site-a"), "site-a", "fnd_" + "f".repeat(32)), undefined);
});

test("the finding view keeps finding state, decision, verification and suppression apart", () => {
  const parsed = readFindingView(view(), "site-a", finding);
  assert.equal(parsed?.finding.status, "active");
  assert.equal(parsed?.decision.disclosed && parsed.decision.action_band, "plan");
  assert.equal(parsed?.verification.state, "unknown");
  assert.equal(parsed?.suppression.state, "reviewed_false_positive");
  assert.equal(readFindingView(view("site-b"), "site-a", finding), undefined);
  assert.equal(readFindingView(view("site-a", { records: [record("site-b")] }), "site-a", finding), undefined);
  // An applicable decision must be one of the effective records shown.
  assert.equal(readFindingView(view("site-a", { records: [] }), "site-a", finding), undefined);
  assert.equal(readFindingView(view("site-a", { decision: { disclosed: false } }), "site-a", finding)?.decision.disclosed, false);
  assert.match(statusText("effective"), /does not change/i);
});

test("historical verification never becomes a current verified claim", () => {
  const stale = { state: "unknown", last_recorded: { state: "verified", evaluated_at: "2026-12-01T00:00:00Z" } };
  assert.deepEqual(readFindingView(view("site-a", { verification: stale }), "site-a", finding)?.verification, stale);
  assert.equal(readFindingView(view("site-a", { verification: { state: "verified" } }), "site-a", finding), undefined);
  assert.equal(readFindingView(view("site-a", { verification: { state: "not_disclosed", last_recorded: stale.last_recorded } }), "site-a", finding), undefined);
  assert.equal(readFindingView(view("site-a", { verification: { state: "unknown", last_recorded: { state: "verified", evaluated_at: "nope" } } }), "site-a", finding), undefined);
});

test("preview and history readers are strict", () => {
  const preview = { site_id: "site-a", evaluated_at: "2026-12-16T00:00:00+00:00", finding: view().finding, subject_digest: digest, subject_revision: 0,
    evidence: [{ evidence_ref: "ev-1", evidence_type: "observation", source: "collector", observed_at: null, freshness: "fresh", summary: "Banner" }],
    evidence_truncated: false, live: null, proposal_allowed: true, blocking_reason: null, effects: ["a"], limits: { max_lifetime_days: 365, max_citations: 8 } };
  assert.equal(readPreview(preview, "site-a", finding)?.subject_digest, digest);
  assert.equal(readPreview({ ...preview, subject_digest: "x" }, "site-a", finding), undefined);
  assert.equal(readPreview({ ...preview, finding: { ...preview.finding, finding_id: "fnd_" + "f".repeat(32) } }, "site-a", finding), undefined);
  const event = { event_id: 1, site_id: "site-a", finding_id: finding, review_id: review, revision: 1, action: "proposed", actor: who(),
    actor_role: "reviewer", occurred_at: "2026-12-01T00:00:00+00:00", note: null, snapshot: {} };
  assert.equal(readHistory({ items: [event], total: 1, limit: 50, offset: 0 }, "site-a", review)?.items.length, 1);
  assert.equal(readHistory({ items: [{ ...event, review_id: "srv_" + "c".repeat(32) }], total: 1, limit: 50, offset: 0 }, "site-a", review), undefined);
  assert.equal(readHistory({ items: [{ ...event, action: "deleted" }], total: 1, limit: 50, offset: 0 }, "site-a", review), undefined);
});

test("writes are rebuilt from an allowlist and never carry an actor", () => {
  const approve = readReviewWrite({ action: "approve", site_id: "site-a", review_id: review, idempotency_key: key, expected_revision: 1 });
  assert.deepEqual(reviewUpstream(approve), { path: `/api/v1/sites/site-a/suppression-reviews/${review}/approve`, key, payload: { expected_revision: 1 } });
  for (const bad of [{ action: "approve", site_id: "site-a", review_id: review, idempotency_key: key, expected_revision: 1, approver_id: other },
    { action: "delete", site_id: "site-a", review_id: review, idempotency_key: key, expected_revision: 1 },
    { action: "approve", site_id: "site/a", review_id: review, idempotency_key: key, expected_revision: 1 },
    { action: "approve", site_id: "..", review_id: review, idempotency_key: key, expected_revision: 1 },
    { action: "approve", site_id: "site-a", review_id: review, idempotency_key: "short", expected_revision: 1 },
    { action: "approve", site_id: "site-a", review_id: review, idempotency_key: key, expected_revision: "1" },
    { action: "reject", site_id: "site-a", review_id: review, idempotency_key: key, expected_revision: 1 },
    { action: "propose", site_id: "site-a", idempotency_key: key, finding_id: finding, expected_subject_digest: digest, expected_revision: 0,
      rationale: "Long enough rationale for this one.", owner_id: other, review_by: "2027-01-01T00:00:00Z", expires_at: "2027-02-01T00:00:00Z", citations: [] }]) {
    assert.equal(readReviewWrite(bad), undefined, JSON.stringify(bad));
  }
  const propose = readReviewWrite({ action: "propose", site_id: "site-a", idempotency_key: key, finding_id: finding, expected_subject_digest: digest,
    expected_revision: 0, rationale: "Long enough rationale for this one.", owner_id: other, review_by: "2027-01-01T00:00:00Z",
    expires_at: "2027-02-01T00:00:00Z", citations: [{ evidence_ref: "ev-1", evidence_type: "observation", source: "collector" }] });
  const upstream = reviewUpstream(propose);
  assert.equal(upstream.path, "/api/v1/sites/site-a/suppression-reviews");
  assert.deepEqual(Object.keys(upstream.payload).sort(), ["citations", "expected_revision", "expected_subject_digest", "expires_at", "finding_id",
    "owner_id", "rationale", "review_by"]);
});

test("reads map only to the lane's own upstream paths", () => {
  assert.equal(readReviewRead(new URLSearchParams({ op: "finding", site_id: "site-a", finding_id: finding }))?.path,
    `/api/v1/sites/site-a/suppression-reviews/finding?finding_id=${finding}`);
  assert.equal(readReviewRead(new URLSearchParams({ op: "history", site_id: "site-a", review_id: review }))?.path,
    `/api/v1/sites/site-a/suppression-reviews/${review}/history?limit=50`);
  for (const params of [{ op: "finding", site_id: "site-a" }, { op: "raw", site_id: "site-a" }, { op: "detail", site_id: "site-a", review_id: "../x" },
    { op: "finding", site_id: "site-a", finding_id: finding, extra: "1" }, { op: "list", site_id: ".." }, { op: "list", site_id: "." }]) {
    assert.equal(readReviewRead(new URLSearchParams(params)), undefined, JSON.stringify(params));
  }
});

test("bridge reads need a session and same-origin fetch, forward only the cookie, and refuse foreign answers", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(view()));
  assert.equal((await read({ op: "finding", site_id: "site-a", finding_id: finding }, { cookie: null })).status, 401);
  assert.equal((await read({ op: "finding", site_id: "site-a", finding_id: finding }, { fetchSite: "cross-site" })).status, 403);
  assert.equal((await read({ op: "finding", site_id: "site-a" })).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
  const ok = await read({ op: "finding", site_id: "site-a", finding_id: finding });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("Cache-Control"), "no-store");
  const [url, init] = upstream.mock.calls[0].arguments;
  assert.equal(url, `http://127.0.0.1:8000/api/v1/sites/site-a/suppression-reviews/finding?finding_id=${finding}`);
  assert.deepEqual(Object.keys(init.headers).sort(), ["Accept", "Cookie"]);
  t.mock.method(globalThis, "fetch", async () => Response.json(view("site-b")));
  assert.equal((await read({ op: "finding", site_id: "site-a", finding_id: finding })).status, 502);
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "site not found" }, { status: 404 }));
  const missing = await read({ op: "finding", site_id: "site-a", finding_id: finding });
  assert.equal(missing.status, 404);
  assert.doesNotMatch(JSON.stringify(await missing.json()), /site not found/);
});

test("bridge writes need session, CSRF, origin and same-origin metadata before any upstream call", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ replayed: false, review: record(), event: {} }));
  const body = { action: "approve", site_id: "site-a", review_id: review, idempotency_key: key, expected_revision: 1 };
  for (const options of [{ cookie: null }, { csrf: null }, { origin: null }, { fetchSite: "cross-site" }, { fetchSite: "same-site" }]) {
    assert.ok([401, 403].includes((await write(body, options)).status), JSON.stringify(options));
  }
  assert.equal((await write(body, { type: "text/plain" })).status, 415);
  assert.equal((await write("x".repeat(maxWriteBodyBytes + 1))).status, 413);
  assert.equal((await write({ ...body, approver_id: other })).status, 400);
  assert.equal((await write(body, { url: base + "?x=1" })).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
  const ok = await write(body);
  assert.equal(ok.status, 200);
  const [url, init] = upstream.mock.calls[0].arguments;
  assert.equal(url, `http://127.0.0.1:8000/api/v1/sites/site-a/suppression-reviews/${review}/approve`);
  assert.deepEqual(JSON.parse(init.body), { expected_revision: 1 });
  assert.equal(init.headers["Idempotency-Key"], key);
  assert.equal(init.headers["X-OpenAssetWatch-CSRF"], "session-csrf");
  assert.equal(init.headers.Origin, "https://oaw.test");
});

test("bridge writes pass refusal codes through and hide upstream failures", async t => {
  const body = { action: "approve", site_id: "site-a", review_id: review, idempotency_key: key, expected_revision: 1 };
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "secret detail", code: "self_approval" }, { status: 403 }));
  const refused = await write(body);
  assert.equal(refused.status, 403);
  const reply = await refused.json();
  assert.equal(reply.code, "self_approval");
  assert.doesNotMatch(JSON.stringify(reply), /secret detail/);
  t.mock.method(globalThis, "fetch", async () => new Response("boom", { status: 500 }));
  assert.equal((await write(body)).status, 502);
  t.mock.method(globalThis, "fetch", async () => Response.json({ replayed: false, review: record("site-b"), event: {} }));
  assert.equal((await write(body)).status, 502);
  // A proposal reply must be for the finding that was proposed.
  t.mock.method(globalThis, "fetch", async () => Response.json({ replayed: false, review: record("site-a", { finding_id: "fnd_" + "f".repeat(32) }), event: {} }));
  const propose = { action: "propose", site_id: "site-a", idempotency_key: key, finding_id: finding, expected_subject_digest: digest,
    expected_revision: 0, rationale: "Long enough rationale for this one.", owner_id: other, review_by: "2027-01-01T00:00:00Z",
    expires_at: "2027-02-01T00:00:00Z", citations: [{ evidence_ref: "ev-1", evidence_type: "observation", source: "collector" }] };
  assert.equal((await write(propose)).status, 502);
});

// ----- mounted entry, site isolation and exact request size -----

const future = (minutes) => new Date(Date.now() + minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
const live = (extra = {}) => grant("reviewer", ["findings.read", "findings.suppress"],
  { authenticated_at: future(-1), idle_expires_at: future(30), expires_at: future(480), ...extra });
const entryCookie = session;

test("the page link is one canonical form naming exactly one site and, optionally, one finding", () => {
  assert.equal(suppressionReviewHref("site-a"), "/suppression-review?site=site-a");
  assert.equal(suppressionReviewHref("site-a", finding), `/suppression-review?site=site-a&finding_id=${finding}`);
  for (const [site, item] of [["", undefined], ["..", undefined], [".", undefined], ["site/a", undefined], ["s".repeat(129), undefined],
    ["site-a", "fnd_x"], ["site-a", review]]) {
    assert.equal(suppressionReviewHref(site, item), undefined, JSON.stringify([site, item]));
  }
});

test("the protected entry admits only the exact suppression review link", () => {
  const exact = [suppressionReviewHref("site-a"), suppressionReviewHref("site-a", finding)];
  for (const target of exact) {
    assert.equal(operatorReturnPath(target), target);
    const [path, search] = [target.split("?")[0], "?" + target.split("?")[1]];
    assert.equal(operatorEntryTarget(path, search), target);
  }
  for (const search of ["", "?site_id=site-a", `?finding_id=${finding}&site=site-a`, "?site=site-a&site=site-b", "?site=..",
    "?site=site-a&finding_id=fnd_x", `?site=site-a&finding_id=${finding}&tab=x`, "?site=site%2Fa", "?site=site-a&", "?site=site-a#x",
    `?site=site-a&review_id=${review}`]) {
    assert.equal(operatorEntryTarget("/suppression-review", search), "/", search);
    assert.equal(operatorReturnPath("/suppression-review" + search), undefined, search);
  }
  for (const path of ["/suppression-review/", "/suppression-review/bridge", "/Suppression-review"]) {
    assert.equal(operatorEntryTarget(path, "?site=site-a"), "/", path);
  }
});

test("the entry gate renders the page only for a granted site and keeps every other site out", async () => {
  const read = async () => Response.json(live());
  const cookie = entryCookie;
  assert.equal((await operatorEntry({ cookie, path: "/suppression-review", search: `?site=site-a&finding_id=${finding}`, fetch: read })).kind,
    "workspace");
  assert.deepEqual(await operatorEntry({ cookie, path: "/suppression-review", search: `?site=site-b&finding_id=${finding}`, fetch: read }),
    { kind: "redirect", target: "/" });
  assert.deepEqual(await operatorEntry({ cookie: null, path: "/suppression-review", search: "?site=site-a", fetch: read }),
    { kind: "signin", reason: "anonymous", target: "/suppression-review?site=site-a" });
  assert.equal(authorizedOperatorTarget(suppressionReviewHref("site-b"), live()), "/");
  assert.equal(authorizedOperatorTarget(suppressionReviewHref("site-a", finding), live()), suppressionReviewHref("site-a", finding));
  assert.equal(authorizedOperatorTarget(suppressionReviewHref("site-z"), live({ administrator: true })), suppressionReviewHref("site-z"));
});

test("the bridge admits the largest valid disposition and refuses one byte more before any upstream call", async t => {
  // The same value bounds the backend endpoint (MAX_DISPOSITION_BODY_BYTES); only propose and amend need it.
  assert.equal(maxWriteBodyBytes, 25 * 1024);
  const wide = "\u{1F600}", time = "2027-01-01T00:00:00.123456+00:00", site = "s".repeat(128);
  const largest = { action: "propose", site_id: site, idempotency_key: "k".repeat(128), finding_id: finding, expected_subject_digest: digest,
    expected_revision: 2_000_000_000, rationale: wide.repeat(2000), owner_id: other, review_by: time, expires_at: time,
    citations: Array.from({ length: 8 }, (_, index) => ({ evidence_ref: wide.repeat(255) + index, evidence_type: wide.repeat(128), source: wide.repeat(128) })) };
  const bytes = Buffer.byteLength(JSON.stringify(largest));
  assert.ok(bytes <= maxWriteBodyBytes && maxWriteBodyBytes - bytes < 1024, String(bytes));
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ replayed: false, review: record(site), event: {} }));
  const ok = await write(largest);
  assert.equal(ok.status, 200);
  assert.ok(Buffer.byteLength(upstream.mock.calls[0].arguments[1].body) <= maxWriteBodyBytes);
  const over = JSON.stringify(largest) + " ".repeat(maxWriteBodyBytes + 1 - bytes);
  const refused = await write(over);
  assert.equal(refused.status, 413);
  assert.equal(refused.headers.get("Cache-Control"), "no-store");
  assert.equal(upstream.mock.callCount(), 1);
});

// ----- bridge to page decoder round trips: what the bridge returns, the page's own readers must accept -----

const upstreamPreview = (site = "site-a", extra = {}) => ({ site_id: site, evaluated_at: "2026-12-16T00:00:00+00:00", finding: view(site).finding,
  subject_digest: digest, subject_revision: 3, evidence: [{ evidence_ref: "ev-1", evidence_type: "observation", source: "collector",
    observed_at: "2026-12-01T00:00:00+00:00", freshness: "fresh", summary: "Banner shows build 7.1" }], evidence_truncated: false,
  live: { review_id: review, status: "proposed", revision: 1 }, proposal_allowed: false, blocking_reason: "live_review",
  effects: ["Does not change the finding."], limits: { max_lifetime_days: 90, max_citations: 8 }, ...extra });
const upstreamEvent = (site = "site-a", extra = {}) => ({ event_id: 7, site_id: site, finding_id: finding, review_id: review, revision: 1,
  action: "proposed", actor: who(), actor_role: "reviewer", occurred_at: "2026-12-01T00:00:00+00:00", note: "Initial proposal", snapshot: {}, ...extra });
const upstreamList = (site = "site-a", extra = {}) => ({ site_id: site, items: [record(site)], total: 1, limit: 100, offset: 0, ...extra });
async function bridged(params, reply) {
  const restore = globalThis.fetch;
  globalThis.fetch = async () => typeof reply === "function" ? reply() : Response.json(reply);
  try {
    const response = await read(params);
    return { status: response.status, body: await response.json() };
  } finally {
    globalThis.fetch = restore;
  }
}

test("a bridged preview decodes in the page with its scoped content and nested lifetime limit", async () => {
  const params = { op: "preview", site_id: "site-a", finding_id: finding };
  const { status, body } = await bridged(params, upstreamPreview());
  assert.equal(status, 200);
  assert.deepEqual(body.limits, { max_lifetime_days: 90 });
  assert.equal(body.max_lifetime_days, 90);
  assert.equal(body.site_id, "site-a");
  const decoded = readPreview(body, "site-a", finding);
  assert.ok(decoded, JSON.stringify(body));
  assert.equal(decoded.max_lifetime_days, 90);
  assert.equal(decoded.finding.finding_id, finding);
  assert.equal(decoded.subject_digest, digest);
  assert.equal(decoded.subject_revision, 3);
  assert.deepEqual(decoded.live, { review_id: review, status: "proposed", revision: 1 });
  assert.equal(decoded.evidence[0].summary, "Banner shows build 7.1");
  assert.deepEqual(decoded.effects, ["Does not change the finding."]);
  // Nothing beyond the sanitized shape crosses the bridge.
  assert.equal("blocking_reason" in body || "evaluated_at" in body || "max_citations" in body.limits, false);
  // The page never accepts the bridged preview for another site or finding.
  assert.equal(readPreview(body, "site-b", finding), undefined);
  assert.equal(readPreview(body, "site-a", "fnd_" + "f".repeat(32)), undefined);
  for (const limits of [undefined, null, {}, { max_lifetime_days: 0 }, { max_lifetime_days: 366 }, { max_lifetime_days: 1.5 }, { max_lifetime_days: "90" }]) {
    const missing = await bridged(params, upstreamPreview("site-a", { limits }));
    assert.equal(missing.status, 502, JSON.stringify(limits));
    assert.equal(missing.body.code, "review_unavailable");
  }
  for (const days of [1, 365]) {
    const edge = await bridged(params, upstreamPreview("site-a", { limits: { max_lifetime_days: days } }));
    assert.equal(readPreview(edge.body, "site-a", finding)?.max_lifetime_days, days);
  }
  assert.equal((await bridged(params, upstreamPreview("site-b"))).status, 502);
  assert.equal((await bridged(params, upstreamPreview("site-a", { subject_digest: "x" }))).status, 502);
  assert.equal((await bridged(params, () => new Response("{", { headers: { "Content-Type": "application/json" } }))).status, 502);
});

test("bridged history decodes in the page with every event verified for the requested site and review", async () => {
  const params = { op: "history", site_id: "site-a", review_id: review };
  const { status, body } = await bridged(params, { items: [upstreamEvent(), upstreamEvent("site-a", { event_id: 8, revision: 2,
    action: "approved", actor: who(other, "Rob"), note: null })], total: 2, limit: 50, offset: 0 });
  assert.equal(status, 200);
  assert.ok(body.items.every(item => item.site_id === "site-a" && item.review_id === review), JSON.stringify(body));
  const decoded = readHistory(body, "site-a", review);
  assert.ok(decoded, JSON.stringify(body));
  assert.equal(decoded.total, 2);
  assert.deepEqual(decoded.items.map(item => [item.event_id, item.action, item.actor.operator_id, item.note]),
    [[7, "proposed", operator, "Initial proposal"], [8, "approved", other, null]]);
  assert.equal(body.items.some(item => "snapshot" in item || "finding_id" in item), false);
  assert.equal(readHistory(body, "site-b", review), undefined);
  assert.equal(readHistory(body, "site-a", "srv_" + "c".repeat(32)), undefined);
  const empty = await bridged(params, { items: [], total: 0, limit: 50, offset: 0 });
  assert.deepEqual(readHistory(empty.body, "site-a", review), { items: [], total: 0 });
  for (const items of [[upstreamEvent("site-b")], [upstreamEvent("site-a", { review_id: "srv_" + "c".repeat(32) })], [upstreamEvent("site-a", { action: "deleted" })],
    [{ ...upstreamEvent(), site_id: undefined }]]) {
    assert.equal((await bridged(params, { items, total: items.length, limit: 50, offset: 0 })).status, 502, JSON.stringify(items));
  }
  assert.equal((await bridged(params, { items: [upstreamEvent()], total: 0 })).status, 502);
});

test("a bridged list decodes in the page with the verified site and only that site's records", async () => {
  const params = { op: "list", site_id: "site-a" };
  const { status, body } = await bridged(params, upstreamList());
  assert.equal(status, 200);
  assert.equal(body.site_id, "site-a");
  const decoded = readList(body, "site-a");
  assert.ok(decoded, JSON.stringify(body));
  assert.equal(decoded.total, 1);
  assert.equal(decoded.items[0].review_id, review);
  assert.equal(decoded.items[0].site_id, "site-a");
  assert.equal(decoded.items[0].rationale, "The detector misreads the vendor build string.");
  assert.equal("limit" in body || "offset" in body || "subject" in body.items[0], false);
  assert.equal(readList(body, "site-b"), undefined);
  const empty = await bridged(params, upstreamList("site-a", { items: [], total: 0 }));
  assert.deepEqual(readList(empty.body, "site-a"), { items: [], total: 0 });
  for (const reply of [upstreamList("site-b"), upstreamList("site-a", { items: [record("site-b")] }), upstreamList("site-a", { site_id: undefined }),
    upstreamList("site-a", { items: [record("site-a", { status: "hidden" })] }), upstreamList("site-a", { total: -1 })]) {
    assert.equal((await bridged(params, reply)).status, 502, JSON.stringify(reply));
  }
});

test("failures map to operator messages", () => {
  assert.equal(reviewFailure(401, { code: "session_expired" }), "expired");
  assert.equal(reviewFailure(403, { code: "self_approval" }), "self-approval");
  assert.equal(reviewFailure(403, { code: "recent_authentication_required" }), "reauthenticate");
  assert.equal(reviewFailure(403, { code: "csrf_failed" }), "csrf");
  assert.equal(reviewFailure(409, { code: "subject_changed" }), "stale");
  assert.equal(reviewFailure(409, { code: "overlap_active" }), "overlap");
  assert.equal(reviewFailure(409, { code: "revision_conflict" }), "conflict");
  assert.equal(reviewFailure(404, {}), "not-found");
  assert.equal(reviewFailure(500, {}), "unavailable");
});
