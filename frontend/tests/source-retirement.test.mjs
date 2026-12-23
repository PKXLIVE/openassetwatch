import assert from "node:assert/strict";
import test from "node:test";
import { GET, POST } from "../app/source-retirement/bridge/route.ts";
import {
  newRequestId, readRetirementChange, readRetirementList, readRetirementPreview, readRetirementWrite, retirementEntitlement,
  retirementFailure, retirementUpstream, sourceKeyOf,
} from "../lib/source-retirement.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const base = "https://oaw.test/source-retirement/bridge";
const ingestion = { kind: "ingestion", source_id: "src_" + "a".repeat(32) };
const connector = { kind: "connector", connector_id: "alpha", tool: "zap" };
const operator = "opr_" + "1".repeat(32);
const effect = { new_data: "refused-and-journaled-where-guarded", admission_enforcement: "not-wired", historical_evidence: "preserved", findings: "unchanged",
  finding_attribution: "not-established", credentials: "unchanged", dispatch: "not-enforced" };
const event = (revision = 1, action = "retired") => ({ revision, action, reason: "Reports are wrong here", actor_id: operator,
  recorded_at: "2026-12-16T10:00:00+00:00", request_id: "req-" + "a".repeat(20) });
const preview = (extra = {}) => ({ site_id: "site-a", source: { ...connector, source_key: "connector:alpha:zap", credentials: { active: 1, total: 2 } },
  evidence: { records: 3, first_recorded_at: "2026-12-01T00:00:00+00:00", last_recorded_at: "2026-12-15T00:00:00+00:00" },
  state: "active", revision: 0, effect, history: [], history_total: 0, refusals: [], refusals_total: 0, refusals_capped: false, ...extra });
const changed = (extra = {}) => ({ site_id: "site-a", source_key: "connector:alpha:zap", state: "retired", revision: 1, replayed: false,
  event: event(), ...extra });
const retire = { operation: "change", site_id: "site-a", action: "retire", source: connector, expected_revision: 0,
  reason: "Reports are wrong here", request_id: "req-" + "a".repeat(20) };

function write({ payload = retire, cookie = session, csrf = "session-csrf", origin = "https://oaw.test", fetchSite = "same-origin",
  type = "application/json", url = base, extra = {} } = {}) {
  const headers = new Headers(extra);
  for (const [name, value] of [["Cookie", cookie], ["X-OpenAssetWatch-CSRF", csrf], ["Origin", origin], ["Sec-Fetch-Site", fetchSite], ["Content-Type", type]]) {
    if (value !== null) headers.set(name, value);
  }
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}
const session_ = (administrator, permissions = administrator ? ["ingestion.manage"] : [], must = false) => ({
  account: { operator_id: operator, username: "u", display_name: "U", must_change_password: must }, administrator,
  global_permissions: permissions, sites: [{ site_id: "site-a", name: "A", role: "reviewer", permissions: ["findings.suppress"] }],
  csrf_token: "c", authenticated_at: "2026-12-16T10:00:00Z", idle_expires_at: "2026-12-16T11:00:00Z", expires_at: "2026-12-16T12:00:00Z" });

test("only an administrator holding ingestion.manage may manage sources", () => {
  assert.equal(retirementEntitlement(session_(true)), "manage");
  assert.equal(retirementEntitlement(session_(false)), "denied");
  assert.equal(retirementEntitlement(session_(true, [])), "denied");
  assert.equal(retirementEntitlement(session_(true, ["ingestion.manage"], true)), "password-change");
});

test("writes are rebuilt from an allowlist and carry no actor, site override or closure option", () => {
  assert.deepEqual(readRetirementWrite(retire), retire);
  assert.deepEqual(readRetirementWrite({ operation: "preview", site_id: "site-a", source: ingestion }),
    { operation: "preview", site_id: "site-a", source: ingestion });
  for (const bad of [
    { ...retire, actor_id: operator }, { ...retire, close_findings: true }, { ...retire, action: "archive" },
    { ...retire, expected_revision: -1 }, { ...retire, expected_revision: 1000 }, { ...retire, expected_revision: "0" },
    { ...retire, reason: "short" }, { ...retire, reason: "x".repeat(501) }, { ...retire, reason: "line\nbreak reason" },
    { ...retire, request_id: "short" }, { ...retire, site_id: "site a" }, { ...retire, site_id: ".." }, { ...retire, site_id: "." }, { ...retire, source: { ...connector, tool: "scanner" } },
    { ...retire, source: { ...connector, connector_id: "alpha:zap" } }, { ...retire, source: { ...ingestion, source_id: "src_x" } },
    { ...retire, source: { ...ingestion, extra: 1 } }, { operation: "delete", site_id: "site-a", source: connector },
    { operation: "preview", site_id: "site-a", source: connector, reason: "x".repeat(20) }, null, [], "retire",
  ]) assert.equal(readRetirementWrite(bad), undefined, JSON.stringify(bad));
  assert.deepEqual(retirementUpstream(retire), { path: "/api/v1/sites/site-a/source-retirements",
    payload: { action: "retire", source: connector, expected_revision: 0, reason: "Reports are wrong here", request_id: retire.request_id } });
  assert.deepEqual(retirementUpstream({ operation: "preview", site_id: "site-a", source: ingestion }),
    { path: "/api/v1/sites/site-a/source-retirements/preview", payload: { source: ingestion } });
  // Length is counted in code points, as the server counts it.
  const astral = "\u{1F600}".repeat(500);
  assert.equal(readRetirementWrite({ ...retire, reason: astral })?.reason, astral);
  assert.equal(readRetirementWrite({ ...retire, reason: astral + "x" }), undefined);
  assert.equal(sourceKeyOf(ingestion), "ingestion:src_" + "a".repeat(32));
  assert.match(newRequestId(), /^ui-[0-9a-f-]{36}$/);
  assert.notEqual(newRequestId(), newRequestId());
});

test("replies are shown only for the requested site and source, with the fixed preservation effect", () => {
  assert.deepEqual(readRetirementPreview(preview(), "site-a", "connector:alpha:zap"), preview());
  assert.equal(readRetirementPreview(preview(), "site-b", "connector:alpha:zap"), undefined);
  assert.equal(readRetirementPreview(preview(), "site-a", "connector:beta:zap"), undefined);
  assert.equal(readRetirementPreview(preview({ effect: { ...effect, findings: "closed" } }), "site-a", "connector:alpha:zap"), undefined);
  assert.equal(readRetirementPreview(preview({ state: "archived" }), "site-a", "connector:alpha:zap"), undefined);
  assert.equal(readRetirementPreview(preview({ refusals_capped: "no" }), "site-a", "connector:alpha:zap"), undefined);
  // Enforcement status is relayed exactly as the server reports it, so the panel can stop qualifying its wording.
  assert.equal(readRetirementPreview(preview({ effect: { ...effect, admission_enforcement: "enforced" } }), "site-a",
    "connector:alpha:zap")?.effect.admission_enforcement, "enforced");
  assert.equal(readRetirementPreview(preview({ effect: { ...effect, admission_enforcement: "maybe" } }), "site-a",
    "connector:alpha:zap"), undefined);
  assert.equal(readRetirementPreview(preview({ history: [event(1), { ...event(2, "reenabled"), reason: 5 }] }), "site-a", "connector:alpha:zap"), undefined);
  assert.deepEqual(readRetirementChange(changed(), "site-a", "connector:alpha:zap"), changed());
  assert.equal(readRetirementChange(changed({ site_id: "site-b" }), "site-a", "connector:alpha:zap"), undefined);
  assert.equal(readRetirementChange(changed({ revision: 2 }), "site-a", "connector:alpha:zap"), undefined);
  const list = { site_id: "site-a", truncated: false, items: [{ source_key: "connector:alpha:zap", state: "retired", revision: 1,
    changed_at: "2026-12-16T10:00:00+00:00", refused_submissions: 2, refusals_capped: false }] };
  assert.equal(readRetirementList({ ...list, items: [{ ...list.items[0], refusals_capped: undefined }] }, "site-a"), undefined);
  assert.deepEqual(readRetirementList(list, "site-a"), list);
  assert.equal(readRetirementList({ ...list, site_id: "site-b" }, "site-a"), undefined);
  assert.equal(readRetirementList({ ...list, items: [{ ...list.items[0], source_key: "<script>" }] }, "site-a"), undefined);
});

test("failures map to fixed categories", () => {
  assert.equal(retirementFailure(401, { code: "session_expired" }), "expired");
  assert.equal(retirementFailure(401, {}), "anonymous");
  assert.equal(retirementFailure(403, { code: "recent_authentication_required" }), "step-up");
  assert.equal(retirementFailure(403, { code: "csrf_failed" }), "csrf");
  assert.equal(retirementFailure(403, {}), "denied");
  assert.equal(retirementFailure(404, {}), "not-found");
  assert.equal(retirementFailure(409, { code: "revision_conflict" }), "conflict");
  assert.equal(retirementFailure(409, { code: "state_conflict" }), "conflict");
  assert.equal(retirementFailure(409, { code: "request_conflict" }), "request-conflict");
  assert.equal(retirementFailure(422, {}), "invalid");
  assert.equal(retirementFailure(503, { code: "source_retirement_unavailable" }), "unavailable");
});

test("a retirement forwards only session, origin and CSRF with the allowlisted body", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(changed()));
  const response = await write({ extra: { "X-OpenAssetWatch-Admin-Token": "synthetic", Authorization: "Bearer x" } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.deepEqual(await response.json(), { result: changed() });
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(url, "http://127.0.0.1:8000/api/v1/sites/site-a/source-retirements");
  assert.equal(options.redirect, "error");
  const sent = new Headers(options.headers);
  assert.deepEqual([...sent.keys()].sort(), ["accept", "content-type", "cookie", "origin", "x-openassetwatch-csrf"]);
  assert.equal(sent.get("Cookie"), session);
  assert.deepEqual(JSON.parse(options.body), { action: "retire", source: connector, expected_revision: 0,
    reason: "Reports are wrong here", request_id: retire.request_id });
});

test("the bridge refuses before contacting the server", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(changed()));
  assert.equal((await write({ cookie: null })).status, 401);
  assert.equal((await write({ csrf: null })).status, 403);
  assert.equal((await write({ origin: null })).status, 403);
  assert.equal((await write({ fetchSite: "cross-site" })).status, 403);
  assert.equal((await write({ type: "text/plain" })).status, 415);
  assert.equal((await write({ payload: "x".repeat(5000) })).status, 413);
  assert.equal((await write({ payload: "{" })).status, 400);
  assert.equal((await write({ payload: { ...retire, close_findings: true } })).status, 400);
  assert.equal((await write({ url: base + "?site_id=site-b" })).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
});

test("refusals are relayed without server detail; foreign replies and server errors are unavailable", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "private reason", code: "recent_authentication_required" }, { status: 403 }));
  let response = await write();
  let body = await response.json();
  assert.equal(response.status, 403);
  assert.equal(retirementFailure(response.status, body), "step-up");
  assert.doesNotMatch(JSON.stringify(body), /private/);
  t.mock.restoreAll();
  t.mock.method(globalThis, "fetch", async () => Response.json(changed({ site_id: "site-b" })));
  response = await write();
  assert.equal(response.status, 502);
  t.mock.restoreAll();
  t.mock.method(globalThis, "fetch", async () => new Response("boom", { status: 500 }));
  assert.equal((await write()).status, 502);
});

test("the list read is site-scoped and validated", async t => {
  const list = { site_id: "site-a", truncated: false, items: [] };
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(list));
  const ok = await GET(new Request(base + "?site_id=site-a", { headers: { Cookie: session, "Sec-Fetch-Site": "same-origin" } }));
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("Cache-Control"), "no-store");
  assert.deepEqual(await ok.json(), list);
  assert.equal(upstream.mock.calls[0].arguments[0], "http://127.0.0.1:8000/api/v1/sites/site-a/source-retirements");
  for (const url of [base, base + "?site_id=..", base + "?site_id=site%20a", base + "?site_id=site-a&site_id=site-b", base + "?site_id=site-a&x=1"]) {
    assert.equal((await GET(new Request(url, { headers: { Cookie: session } }))).status, 400, url);
  }
  assert.equal((await GET(new Request(base + "?site_id=site-a"))).status, 401);
  assert.equal((await GET(new Request(base + "?site_id=site-a", { headers: { Cookie: session, "Sec-Fetch-Site": "cross-site" } }))).status, 403);
});

test("the site entry accepts exactly one valid site and nothing else", async () => {
  const { sourceRetirementHref, sourceRetirementSite } = await import("../lib/workspaces.ts");
  assert.equal(sourceRetirementHref("site-a"), "/source-retirement?site=site-a");
  for (const bad of ["", ".", "..", "a/b", "site a", "x".repeat(129)]) assert.equal(sourceRetirementHref(bad), undefined, bad);
  assert.equal(sourceRetirementSite(new URLSearchParams("site=site-a")), "site-a");
  for (const bad of ["", "site=", "site=..", "site=a%2Fb", "site=site-a&site=site-b", "site=site-a&view=findings", "asset=x"])
    assert.equal(sourceRetirementSite(new URLSearchParams(bad)), undefined, bad);
});

test("sign-in returns to the source retirement entry only by its exact path", async () => {
  const { operatorReturnPath } = await import("../lib/workspaces.ts");
  const { authorizedOperatorTarget } = await import("../lib/operator-entry.ts");
  assert.equal(operatorReturnPath("/source-retirement?site=site-a"), "/source-retirement?site=site-a");
  assert.equal(operatorReturnPath("/source-retirement"), "/source-retirement");
  for (const bad of ["/source-retirement/bridge", "/source-retirement/bridge?site_id=site-a", "/source-retirementx",
    "//source-retirement", "/source-retirement/?site=site-a", "/source-retirement?site=site a"])
    assert.equal(operatorReturnPath(bad), undefined, bad);
  const admin = session_(true);
  assert.equal(authorizedOperatorTarget("/source-retirement?site=site-a", admin), "/source-retirement?site=site-a");
  assert.equal(authorizedOperatorTarget("/source-retirement?site=site-x", admin), "/source-retirement?site=site-x");
  const member = session_(false);
  assert.equal(authorizedOperatorTarget("/source-retirement?site=site-a", member), "/source-retirement?site=site-a");
  // A site the session was not granted never renders; the operator falls back to Overview.
  assert.equal(authorizedOperatorTarget("/source-retirement?site=site-b", member), "/");
  assert.equal(authorizedOperatorTarget("/source-retirement?site=site-a&site=site-b", admin), "/");
});

test("navigation and the page use the exact site entry with the existing panel", async () => {
  const { readFile } = await import("node:fs/promises");
  const navigation = await readFile(new URL("../app/workspace-navigation.tsx", import.meta.url), "utf8");
  assert.match(navigation, /sourceRetirementHref\(scope\.site\)/);
  assert.match(navigation, /section\.id === "operations"/);
  const page = await readFile(new URL("../app/source-retirement/page.tsx", import.meta.url), "utf8");
  assert.match(page, /operatorRoute\("\/source-retirement", params\)/);
  assert.match(page, /sourceRetirementSite\(new URLSearchParams\(searchFromParams\(params\)\)\)/);
  assert.match(page, /<SourceRetirementPanel key=\{site\} site=\{site\} \/>/);
  assert.match(page, /entry\.kind === "redirect"/);
  assert.doesNotMatch(page, /fetch\(/);
});
