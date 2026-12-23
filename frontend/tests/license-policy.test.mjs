import assert from "node:assert/strict";
import test from "node:test";
import { POST } from "../app/license-policy/bridge/route.ts";
import { licensePermissions, licenseUpstream, nextExpectedRevision, parseRuleLines, readLicenseEvaluation, readLicenseFinding,
  readLicenseFindings, readLicensePolicy, readLicenseRevision, readLicenseWrite } from "../lib/license-policy.ts";

const hex = c => c.repeat(64);
const revision = (n, state) => ({ site_id: "lab", revision: n, state, rules: { deny: ["gpl-3.0-only"], allow: ["mit"] },
  digest: hex("d"), proposed_at: "2026-12-16T00:00:00+00:00", decided_at: state === "proposed" ? null : "2026-12-16T01:00:00+00:00",
  decision_reason: null });
const finding = (extra = {}) => ({ site_id: "lab", finding_key: hex("f"), asset_id: "ws", component: "pkg:generic/lib-gpl",
  denied_licenses: ["gpl-3.0-only"], status: "open", evidence_state: "current", revision: 1, versions: ["1.0.0"],
  evidence: [{ artifact: hex("a"), digest: hex("b"), generation: 2, purl: "pkg:generic/lib-gpl@1.0.0", version: "1.0.0",
    basis: "declared", expression: "GPL-3.0-only" }],
  first_policy_revision: 1, last_policy_revision: 1, first_seen_at: "2026-12-16T00:00:00+00:00",
  updated_at: "2026-12-16T00:00:00+00:00", closed_at: null, close_reason: null, ...extra });

test("policy replies are bound to the selected site and to known states", () => {
  const ok = { site_id: "lab", latest_revision: 2, approved: revision(1, "approved"), proposed: revision(2, "proposed") };
  assert.equal(readLicensePolicy(ok, "lab").approved.revision, 1);
  assert.equal(readLicensePolicy({ ...ok, approved: null, proposed: null }, "lab").approved, null);
  // A rejected or superseded revision still counts: the next proposal must name the highest revision of any state.
  assert.equal(nextExpectedRevision(readLicensePolicy({ ...ok, latest_revision: 3, proposed: null }, "lab")), 3);
  assert.equal(nextExpectedRevision(readLicensePolicy({ site_id: "lab", latest_revision: 0, approved: null, proposed: null },
    "lab")), 0);
  for (const bad of [{ ...ok, site_id: "other" }, { ...ok, approved: { ...revision(1, "approved"), site_id: "other" } },
    { ...ok, approved: revision(1, "proposed") }, { ...ok, proposed: { ...revision(2, "proposed"), digest: "x" } },
    { ...ok, approved: { ...revision(1, "approved"), rules: { deny: [1], allow: [] } } },
    { ...ok, latest_revision: undefined }, { ...ok, latest_revision: 1 }]) {
    assert.equal(readLicensePolicy(bad, "lab"), undefined);
  }
});

test("finding replies keep closure manual and evidence well formed", () => {
  assert.equal(readLicenseFindings({ site_id: "lab", findings: [finding()], more: false }, "lab").findings.length, 1);
  const closed = finding({ status: "closed", evidence_state: "not_current", closed_at: "2026-12-16T02:00:00+00:00",
    close_reason: "removed" });
  assert.equal(readLicenseFindings({ site_id: "lab", findings: [closed], more: false }, "lab").findings[0].status, "closed");
  for (const bad of [finding({ site_id: "other" }), finding({ status: "closed" }), finding({ status: "resolved" }),
    { ...closed, evidence_state: "current" },
    finding({ finding_key: "abc" }), finding({ revision: 0 }), finding({ evidence: [{ ...finding().evidence[0], basis: "guessed" }] }),
    finding({ denied_licenses: [] })]) {
    assert.equal(readLicenseFindings({ site_id: "lab", findings: [bad], more: false }, "lab"), undefined);
  }
  assert.equal(readLicenseFindings({ site_id: "lab", findings: [finding()] }, "lab"), undefined);
});

test("findings at the backend bounds stay readable", () => {
  // Up to 32 entries of 200 characters joined as one expression, and up to 512 denied identities.
  const long = Array.from({ length: 32 }, (_, i) => `(LicenseRef-${String(i).padStart(2, "0")}${"x".repeat(186)})`).join(" AND ");
  const wide = finding({ denied_licenses: Array.from({ length: 512 }, (_, i) => `l${i}`),
    evidence: [{ ...finding().evidence[0], expression: long }] });
  assert.equal(readLicenseFindings({ site_id: "lab", findings: [wide], more: false }, "lab").findings.length, 1);
});

test("evaluation summaries include every verdict count and are bound to the site", () => {
  const ok = { site_id: "lab", evidence_fingerprint: hex("e"), policy_revision: 1, declarations: 2, opened: 1, reopened: 0,
    updated: 0, not_current: 0, unchanged: 0, verdicts: { denied: 1, review: 0, allowed: 3, "not-covered": 1, unresolved: 2 } };
  assert.deepEqual(readLicenseEvaluation(ok, "lab").verdicts, ok.verdicts);
  for (const bad of [{ ...ok, site_id: "other" }, { ...ok, verdicts: undefined },
    { ...ok, verdicts: { ...ok.verdicts, unresolved: -1 } }, { ...ok, verdicts: { denied: 1 } }]) {
    assert.equal(readLicenseEvaluation(bad, "lab"), undefined);
  }
});

test("writes are rebuilt from an allowlist and never carry an actor", () => {
  const close = readLicenseWrite({ op: "close", site_id: "lab", finding_key: hex("f"), expected_revision: 3, reason: " gone " });
  assert.deepEqual(licenseUpstream(close), { path: `/api/v1/sites/lab/license-policy/findings/${hex("f")}/close`,
    payload: { expected_revision: 3, reason: "gone" } });
  const propose = readLicenseWrite({ op: "propose", site_id: "lab", expected_revision: 0, deny: ["GPL-3.0-only"], allow: [] });
  assert.deepEqual(licenseUpstream(propose), { path: "/api/v1/sites/lab/license-policy/proposals",
    payload: { expected_revision: 0, rules: { deny: ["GPL-3.0-only"], allow: [] } } });
  assert.deepEqual(licenseUpstream(readLicenseWrite({ op: "evaluate", site_id: "lab" })),
    { path: "/api/v1/sites/lab/license-policy/evaluate", payload: undefined });
  assert.deepEqual(licenseUpstream(readLicenseWrite({ op: "approve", site_id: "lab", revision: 2, digest: hex("d") })),
    { path: "/api/v1/sites/lab/license-policy/revisions/2/approve", payload: { digest: hex("d") } });
  for (const bad of [{ op: "close", site_id: "lab", finding_key: hex("f"), expected_revision: 3, reason: "x", actor: "me" },
    { op: "close", site_id: "../x", finding_key: hex("f"), expected_revision: 3, reason: "x" },
    { op: "close", site_id: "lab", finding_key: hex("f"), expected_revision: 3, reason: "" },
    { op: "evaluate", site_id: "lab", declarations: [] }, { op: "approve", site_id: "lab", revision: 0, digest: hex("d") },
    { op: "delete", site_id: "lab" }, { op: "propose", site_id: "lab", expected_revision: 0, deny: [], allow: [] }]) {
    assert.equal(readLicenseWrite(bad), undefined, JSON.stringify(bad));
  }
});

test("reasons match the backend's printable-character rule and count code points", () => {
  const close = reason => readLicenseWrite({ op: "close", site_id: "lab", finding_key: hex("f"), expected_revision: 3, reason });
  for (const reason of ["line break", "zero​width", "bom﻿", "lone\ud800", "tab\there", "x".repeat(501)]) {
    assert.equal(close(reason), undefined, JSON.stringify(reason));
  }
  assert.equal(close("é".repeat(500)).reason.length, 500);
  assert.equal([...close("🙂".repeat(500)).reason].length, 500);
  assert.equal(close("🙂".repeat(501)), undefined);
});

test("rule lines are trimmed, bounded and keep exact identities", () => {
  assert.deepEqual(parseRuleLines(" GPL-3.0-only \n\nAGPL-3.0-only\r\n"), ["GPL-3.0-only", "AGPL-3.0-only"]);
  assert.equal(parseRuleLines(Array.from({ length: 513 }, (_, i) => `L${i}`).join("\n")), undefined);
  assert.equal(parseRuleLines("MIT\u0000"), undefined);
});

test("controls follow site permissions and administration", () => {
  const session = (sites, administrator = false) => ({ administrator, global_permissions: administrator ? ["policies.manage"] : [],
    account: { must_change_password: false }, sites });
  const site = (role, permissions) => ({ site_id: "lab", role, permissions });
  assert.deepEqual(licensePermissions(session([site("viewer", ["findings.read", "inventory.read"])]), "lab"),
    { read: true, close: false, manage: false });
  assert.deepEqual(licensePermissions(session([site("reviewer", ["findings.read", "inventory.read", "findings.suppress"])]), "lab"),
    { read: true, close: true, manage: false });
  assert.deepEqual(licensePermissions(session([site("viewer", ["findings.read", "inventory.read"])]), "other"),
    { read: false, close: false, manage: false });
  assert.deepEqual(licensePermissions(session([], true), "lab"), { read: true, close: true, manage: true });
});

const session = "__Host-oaw_session=" + "s".repeat(43);
const headers = { Cookie: "other=1; " + session, Origin: "https://oaw.test", "X-OpenAssetWatch-CSRF": "token",
  "Content-Type": "application/json", Authorization: "Bearer denied" };
const bridge = (body, extra = {}, search = "") => POST(new Request("https://oaw.test/license-policy/bridge" + search,
  { method: "POST", body: JSON.stringify(body), headers: { ...headers, ...extra } }));

test("bridge requires session, CSRF, same-origin context and an allowlisted body", async t => {
  const upstream = t.mock.method(globalThis, "fetch", () => { throw Error(); });
  for (const [body, extra, search, status] of [
    [{ op: "policy", site_id: "lab" }, { Cookie: "" }, "", 401],
    [{ op: "policy", site_id: "lab" }, { "X-OpenAssetWatch-CSRF": "" }, "", 403],
    [{ op: "policy", site_id: "lab" }, { "Sec-Fetch-Site": "cross-site" }, "", 403],
    [{ op: "policy", site_id: "lab" }, { "Content-Type": "text/plain" }, "", 415],
    [{ op: "policy", site_id: "lab" }, {}, "?site=lab", 400],
    [{ op: "evaluate", site_id: "lab", declarations: [] }, {}, "", 400],
  ]) assert.equal((await bridge(body, extra, search)).status, status);
  assert.equal(upstream.mock.callCount(), 0);
});

test("dot-only site IDs never reach the upstream license path, while ordinary dotted IDs still work", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async (url) => {
    if (url.pathname.endsWith("/proposals")) return Response.json({ ...revision(2, "proposed"), site_id: "a.b" });
    return Response.json({ site_id: "a.b", latest_revision: 0, approved: null, proposed: null });
  });
  const requests = [
    { op: "policy" }, { op: "findings" }, { op: "evaluate" },
    { op: "propose", expected_revision: 0, deny: ["GPL-3.0-only"], allow: [] },
    { op: "approve", revision: 2, digest: hex("d") }, { op: "reject", revision: 2, digest: hex("d"), reason: "too broad" },
    { op: "close", finding_key: hex("f"), expected_revision: 1, reason: "gone" },
  ];
  for (const site_id of [".", ".."]) {
    for (const request of requests) {
      const response = await bridge({ ...request, site_id });
      assert.equal(response.status, 400, `${request.op}: ${site_id}`);
      assert.match(response.headers.get("cache-control"), /no-store/);
      assert.equal(upstream.mock.callCount(), 0);
    }
    assert.throws(() => licenseUpstream({ op: "policy", site_id }), /site/i);
  }
  const read = await bridge({ op: "policy", site_id: "a.b" });
  assert.equal(read.status, 200);
  assert.equal(upstream.mock.calls[0].arguments[0].pathname, "/api/v1/sites/a.b/license-policy");
  const write = await bridge({ op: "propose", site_id: "a.b", expected_revision: 0, deny: ["GPL-3.0-only"], allow: [] });
  assert.equal(write.status, 200);
  assert.equal(upstream.mock.calls[1].arguments[0].pathname, "/api/v1/sites/a.b/license-policy/proposals");
  assert.equal(upstream.mock.callCount(), 2);
});
test("bridge forwards only the session, origin and CSRF token and projects a validated reply", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ site_id: "lab", findings: [{ ...finding(), operator_id: "hidden" }], more: false }));
  const res = await bridge({ op: "findings", site_id: "lab" });
  assert.equal(res.status, 200);
  assert.match(res.headers.get("cache-control"), /no-store/);
  const body = await res.json();
  assert.equal(body.findings[0].operator_id, undefined);
  const [url, init] = upstream.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/v1/sites/lab/license-policy/findings");
  assert.equal(init.headers.Cookie, session);
  assert.equal(init.headers.Authorization, undefined);
  assert.equal(init.redirect, "error");
  assert.equal(init.body, undefined);
});

test("bridge passes refusals with their code and hides mismatched or unsupported replies", async t => {
  let reply = Response.json({ detail: "x", code: "evaluation_stale" }, { status: 409 });
  t.mock.method(globalThis, "fetch", async () => reply);
  const refused = await bridge({ op: "close", site_id: "lab", finding_key: hex("f"), expected_revision: 1, reason: "gone" });
  assert.equal(refused.status, 409);
  assert.equal((await refused.json()).code, "evaluation_stale");
  reply = Response.json({ site_id: "other", findings: [], more: false });
  assert.equal((await bridge({ op: "findings", site_id: "lab" })).status, 502);
  reply = new Response("oops", { status: 500 });
  assert.equal((await bridge({ op: "findings", site_id: "lab" })).status, 502);
});

test("the page accepts exactly what the bridge returns for the selected site", async t => {
  // The page validates bridge replies with the same readers the bridge applies to upstream replies, so a projected
  // reply must still carry the site binding and contract shape those readers require.
  const evaluation = { site_id: "lab", evidence_fingerprint: hex("e"), policy_revision: 1, declarations: 2, opened: 1,
    reopened: 0, updated: 0, not_current: 0, unchanged: 0,
    verdicts: { denied: 1, review: 0, allowed: 3, "not-covered": 1, unresolved: 2 } };
  const closed = finding({ status: "closed", evidence_state: "not_current", closed_at: "2026-12-16T02:00:00+00:00",
    close_reason: "removed", revision: 3 });
  let reply;
  t.mock.method(globalThis, "fetch", async () => Response.json(reply));
  for (const [write, upstream, read] of [
    [{ op: "policy", site_id: "lab" },
      { site_id: "lab", latest_revision: 2, approved: revision(1, "approved"), proposed: revision(2, "proposed") }, readLicensePolicy],
    [{ op: "policy", site_id: "lab" }, { site_id: "lab", latest_revision: 0, approved: null, proposed: null }, readLicensePolicy],
    [{ op: "findings", site_id: "lab" }, { site_id: "lab", findings: [finding(), closed], more: true }, readLicenseFindings],
    [{ op: "evaluate", site_id: "lab" }, evaluation, readLicenseEvaluation],
    [{ op: "close", site_id: "lab", finding_key: hex("f"), expected_revision: 2, reason: "removed" }, closed, readLicenseFinding],
    [{ op: "propose", site_id: "lab", expected_revision: 1, deny: ["gpl-3.0-only"], allow: ["mit"] }, revision(2, "proposed"), readLicenseRevision],
    [{ op: "reject", site_id: "lab", revision: 2, digest: hex("d"), reason: "too broad" },
      { ...revision(2, "rejected"), decision_reason: "too broad" }, readLicenseRevision],
  ]) {
    reply = upstream;
    const res = await bridge(write);
    assert.equal(res.status, 200, write.op);
    const projected = await res.json();
    assert.deepEqual(read(projected, "lab"), projected, `${write.op} reply is readable by the page`);
    assert.equal(read(projected, "other"), undefined, `${write.op} reply stays bound to its site`);
  }
  // What the page shows is what the backend stored.
  reply = { site_id: "lab", latest_revision: 2, approved: revision(1, "approved"), proposed: revision(2, "proposed") };
  const policy = readLicensePolicy(await (await bridge({ op: "policy", site_id: "lab" })).json(), "lab");
  assert.deepEqual([policy.approved.rules, policy.proposed.digest, policy.latest_revision],
    [{ deny: ["gpl-3.0-only"], allow: ["mit"] }, hex("d"), 2]);
  reply = evaluation;
  assert.deepEqual(readLicenseEvaluation(await (await bridge({ op: "evaluate", site_id: "lab" })).json(), "lab").verdicts,
    evaluation.verdicts);
});

// ----- Entry, return path, site selection and scope -------------------------------------------------------------

const inFuture = minutes => new Date(Date.now() + minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
const operator = (overrides = {}) => ({
  account: { operator_id: `opr_${"4".repeat(32)}`, username: "operator", display_name: "Fixture operator", must_change_password: false },
  administrator: false, global_permissions: [],
  sites: [{ site_id: "lab", name: "Lab", role: "viewer", permissions: ["findings.read", "inventory.read"] },
    { site_id: "plant", name: "Plant", role: "responder", permissions: ["inventory.read"] }],
  csrf_token: "fixture-token", authenticated_at: inFuture(-1), idle_expires_at: inFuture(30), expires_at: inFuture(480),
  ...overrides,
});

test("sign-in returns to exactly the license policy page and site, never a sibling or another origin", async () => {
  const { operatorEntry, operatorEntryTarget, authorizedOperatorTarget } = await import("../lib/operator-entry.ts");
  const { licensePolicyHref, licenseSignInHref } = await import("../lib/license-policy.ts");
  assert.equal(operatorEntryTarget("/license-policy", "?site=lab"), "/license-policy?site=lab");
  assert.equal(operatorEntryTarget("/license-policy", ""), "/license-policy");
  assert.deepEqual(await operatorEntry({ cookie: null, path: "/license-policy", search: "?site=lab" }),
    { kind: "signin", reason: "anonymous", target: "/license-policy?site=lab" });
  for (const sibling of ["/license-policyx", "/license-policy/bridge", "/license-policy/../workspaces/settings"]) {
    assert.equal(operatorEntryTarget(sibling, "?site=lab"), "/", sibling);
  }
  // The account tab's saved return honours this page and site, exactly as it was requested.
  const signIn = licenseSignInHref("lab");
  const url = new URL(signIn, "https://oaw.test");
  assert.equal(url.pathname + "?tab=" + url.searchParams.get("tab"), "/workspaces/settings?tab=account");
  assert.equal(url.searchParams.get("returnTo"), licensePolicyHref("lab"));
  assert.equal(operatorEntryTarget(url.pathname, url.search), "/license-policy?site=lab");
  assert.equal(new URL(licenseSignInHref(), "https://oaw.test").searchParams.get("returnTo"), "/license-policy");
  // After sign-in the gate keeps only a single granted site; anything else falls back to Overview.
  const granted = operator();
  assert.equal(authorizedOperatorTarget("/license-policy?site=lab", granted), "/license-policy?site=lab");
  for (const refused of ["/license-policy?site=other", "/license-policy?site=lab&site=plant", "/license-policyx?site=lab"]) {
    assert.equal(authorizedOperatorTarget(refused, granted), "/", refused);
  }
  assert.equal(authorizedOperatorTarget("/license-policy?site=other", operator({ administrator: true })), "/license-policy?site=other");
  const read = async () => Response.json(operator());
  const cookie = "__Host-oaw_session=fixture";
  assert.deepEqual(await operatorEntry({ cookie, path: "/license-policy", search: "?site=other", fetch: read }),
    { kind: "redirect", target: "/" });
  assert.equal((await operatorEntry({ cookie, path: "/license-policy", search: "?site=lab", fetch: read })).kind, "workspace");
});

test("site links carry only a well-formed site and the chooser offers only sites the session may review", async () => {
  const { licensePolicyHref, licenseSiteChoices } = await import("../lib/license-policy.ts");
  assert.equal(licensePolicyHref("lab-1.a_b"), "/license-policy?site=lab-1.a_b");
  for (const bad of [undefined, null, "", "a/b", "a b", "x".repeat(129), "lab&site=other"]) {
    assert.equal(licensePolicyHref(bad), "/license-policy", String(bad));
  }
  const listed = { sites: [{ site_id: "plant", name: "Plant" }, { site_id: "lab", name: "Lab" }, { site_id: "lab", name: "Again" },
    { site_id: "other", name: "Other" }] };
  // "plant" grants inventory only and "other" is not granted: only "lab" can be reviewed.
  assert.deepEqual(licenseSiteChoices(operator(), listed), [{ site_id: "lab", name: "Lab" }]);
  assert.deepEqual(licenseSiteChoices(operator({ administrator: true, global_permissions: ["policies.manage"], sites: [] }), listed)
    .map(s => s.site_id), ["lab", "other", "plant"]);
  assert.deepEqual(licenseSiteChoices(operator(), { sites: [{ site_id: "lab", name: "  " }] }), [{ site_id: "lab", name: "lab" }]);
  for (const bad of [undefined, {}, { sites: "lab" }, { sites: [{ site_id: "a/b", name: "x" }] }, { sites: [null] },
    { sites: Array.from({ length: 1001 }, (_, i) => ({ site_id: `s${i}`, name: "s" })) }]) {
    assert.equal(licenseSiteChoices(operator(), bad), undefined);
  }
});

test("stale scope: a reply or write for another site or session is never shown or sent", async () => {
  const { licenseInScope, licenseWriteInScope } = await import("../lib/license-policy.ts");
  const value = { policy: {}, findings: { findings: [], more: false } };
  assert.equal(licenseInScope({ site: "lab", value }, "lab"), value);
  assert.equal(licenseInScope({ site: "lab", value }, "plant"), undefined);
  assert.equal(licenseInScope(undefined, "lab"), undefined);
  const scope = { site: "lab", authority: "A" };
  const write = { op: "evaluate", site_id: "lab" };
  assert.equal(licenseWriteInScope(write, scope, "lab", "A"), true);
  // The page moved to another site, the write names another site, or the session changed underneath it.
  assert.equal(licenseWriteInScope(write, scope, "plant", "A"), false);
  assert.equal(licenseWriteInScope({ ...write, site_id: "plant" }, scope, "lab", "A"), false);
  assert.equal(licenseWriteInScope(write, { ...scope, site: "plant" }, "lab", "A"), false);
  assert.equal(licenseWriteInScope(write, scope, "lab", "B"), false);
  assert.equal(licenseWriteInScope(write, scope, "lab", undefined), false);
});

test("sensitive refusals end the page's authority; recoverable ones keep it", async () => {
  const { licenseRefusal, licenseMessages, licenseFallback } = await import("../lib/license-policy.ts");
  assert.deepEqual(licenseRefusal(401, "session_expired"), { kind: "signin", message: licenseMessages.session_expired });
  assert.deepEqual(licenseRefusal(401, ""), { kind: "signin", message: licenseMessages.authentication_required });
  assert.deepEqual(licenseRefusal(401, "authentication_required").kind, "signin");
  assert.deepEqual(licenseRefusal(404, ""), { kind: "denied", message: licenseMessages.site_unavailable });
  assert.deepEqual(licenseRefusal(403, "permission_denied"), { kind: "denied", message: licenseMessages.permission_denied });
  // A refusal never echoes upstream text; unknown codes get the fixed fallback.
  assert.deepEqual(licenseRefusal(403, "recent_authentication_required"),
    { kind: "retry", message: licenseMessages.recent_authentication_required });
  assert.equal(licenseRefusal(403, "csrf_failed").kind, "retry");
  assert.deepEqual(licenseRefusal(409, "revision_conflict"), { kind: "retry", message: licenseMessages.revision_conflict });
  assert.deepEqual(licenseRefusal(502, "<script>"), { kind: "retry", message: licenseFallback });
});

test("the page keys its view by site and the navigation links through the shared builder", async () => {
  const { readFile } = await import("node:fs/promises");
  const page = await readFile(new URL("../app/license-policy/page.tsx", import.meta.url), "utf8");
  assert.match(page, /<LicensePolicyView key=\{site\} site=\{site\} \/>/);
  assert.match(page, /<LicenseSiteChooser \/>/);
  const view = await readFile(new URL("../app/license-policy/license-policy-view.tsx", import.meta.url), "utf8");
  assert.match(view, /licenseInScope\(loaded, site\)/);
  assert.match(view, /licenseWriteInScope\(write, access\.scope, site,/);
  assert.match(view, /href=\{licenseSignInHref\(site\)\}/);
  const navigation = await readFile(new URL("../app/workspace-navigation.tsx", import.meta.url), "utf8");
  assert.match(navigation, /href=\{licensePolicyHref\(scope\.site\)\}/);
});

// ----- Password confirmation (recent authentication) -----------------------------------------------------------------

const reauthSecret = "correct horse battery staple";
const operatorBridge = async () => (await import("../app/api/operator/[operation]/route.ts"));
const reauth = async (body, extra = {}, { method = "POST", search = "", raw } = {}) => {
  const { GET, POST: post } = await operatorBridge();
  const init = { method, headers: { Cookie: "other=1; " + session, Origin: "https://oaw.test", "X-OpenAssetWatch-CSRF": "token",
    "Content-Type": "application/json", Authorization: "Bearer denied", ...extra } };
  if (method === "POST" && (raw !== undefined || body !== undefined)) init.body = raw ?? JSON.stringify(body);
  for (const [name, value] of Object.entries(init.headers)) if (value === null) delete init.headers[name];
  const request = new Request("https://oaw.test/api/operator/reauthenticate" + search, init);
  return (method === "GET" ? GET : post)(request, { params: Promise.resolve({ operation: "reauthenticate" }) });
};
const rotated = (overrides = {}) => operator({ administrator: true, global_permissions: ["policies.manage"], sites: [],
  csrf_token: "rotated-token", authenticated_at: inFuture(0), ...overrides });

test("password confirmation is an exact POST that forwards only the session, origin, CSRF and the password", async t => {
  const cookies = ["__Host-oaw_session=rotated; Secure; HttpOnly; SameSite=Strict; Path=/"];
  const upstream = t.mock.method(globalThis, "fetch", async () => {
    const response = Response.json({ ...rotated(), unexpected: "dropped" });
    for (const cookie of cookies) response.headers.append("Set-Cookie", cookie);
    return response;
  });
  const res = await reauth({ password: reauthSecret });
  assert.equal(res.status, 200);
  const [url, init] = upstream.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/v1/auth/reauthenticate");
  assert.equal(init.method, "POST");
  assert.equal(init.cache, "no-store");
  assert.equal(init.redirect, "error");
  assert.deepEqual([...new Headers(init.headers)], [["accept", "application/json"], ["content-type", "application/json"],
    ["cookie", session], ["origin", "https://oaw.test"], ["x-openassetwatch-csrf", "token"]]);
  assert.equal(new TextDecoder().decode(init.body), JSON.stringify({ password: reauthSecret }));
  assert.deepEqual(res.headers.getSetCookie(), cookies, "The rotated session cookie reaches the browser.");
  assert.match(res.headers.get("cache-control"), /no-store/);
  const text = await res.text();
  assert.equal(text.includes(reauthSecret), false);
  const body = JSON.parse(text);
  assert.equal(body.unexpected, undefined, "Only the validated session view is returned.");
  assert.equal(body.csrf_token, "rotated-token");
  assert.equal((await reauth(undefined, {}, { method: "GET" })).status, 404);
  assert.equal(upstream.mock.callCount(), 1);
});

test("password confirmation refuses missing or malformed input without contacting the backend or echoing it", async t => {
  const upstream = t.mock.method(globalThis, "fetch", () => { throw Error("not reached"); });
  const huge = "x".repeat(5000);
  for (const [label, body, extra, options, status, code] of [
    ["no session", { password: reauthSecret }, { Cookie: "other=1" }, {}, 401, "authentication_required"],
    ["duplicate session", { password: reauthSecret }, { Cookie: `${session}; ${session}` }, {}, 401, "authentication_required"],
    ["no CSRF", { password: reauthSecret }, { "X-OpenAssetWatch-CSRF": null }, {}, 403, "csrf_failed"],
    ["no origin", { password: reauthSecret }, { Origin: null }, {}, 403, "csrf_failed"],
    ["cross-site", { password: reauthSecret }, { "Sec-Fetch-Site": "cross-site" }, {}, 403, "csrf_failed"],
    ["not JSON", { password: reauthSecret }, { "Content-Type": "text/plain" }, {}, 415, undefined],
    ["query", { password: reauthSecret }, {}, { search: "?password=x" }, 400, undefined],
    ["missing body", undefined, {}, {}, 400, "invalid_request"],
    ["malformed", undefined, {}, { raw: `{"password":"${reauthSecret}"` }, 400, "invalid_request"],
    ["extra key", { password: reauthSecret, username: "admin" }, {}, {}, 400, "invalid_request"],
    ["wrong key", { current_password: reauthSecret }, {}, {}, 400, "invalid_request"],
    ["not a string", { password: 12345678 }, {}, {}, 400, "invalid_request"],
    ["empty", { password: "" }, {}, {}, 400, "invalid_request"],
    ["array", [reauthSecret], {}, {}, 400, "invalid_request"],
    ["over the backend bound", { password: "p".repeat(1025) }, {}, {}, 400, "invalid_request"],
    ["oversized", { password: huge }, {}, {}, 413, undefined],
  ]) {
    const res = await reauth(body, extra, options);
    assert.equal(res.status, status, label);
    assert.match(res.headers.get("cache-control"), /no-store/, label);
    const text = await res.text();
    assert.equal(text.includes(reauthSecret) || text.includes(huge.slice(0, 64)), false, label);
    if (code) assert.equal(JSON.parse(text).code, code, label);
  }
  assert.equal(upstream.mock.callCount(), 0);
});

test("password confirmation passes refusals by code only and keeps retry timing", async t => {
  let reply;
  t.mock.method(globalThis, "fetch", async () => reply());
  for (const [upstream, status, code, retry] of [
    [() => Response.json({ detail: "the password is not correct", code: "invalid_credentials" }, { status: 401 }), 401, "invalid_credentials"],
    [() => Response.json({ detail: "the session has ended", code: "session_expired" }, { status: 401 }), 401, "session_expired"],
    [() => Response.json({ detail: "missing or stale CSRF token", code: "csrf_failed" }, { status: 403 }), 403, "csrf_failed"],
    [() => Response.json({ detail: "wait", code: "rate_limited" }, { status: 429, headers: { "Retry-After": "30" } }), 429, "rate_limited", "30"],
    // A validation error that reflects the submitted value is never passed on.
    [() => Response.json({ detail: [{ loc: ["body", "password"], input: reauthSecret, msg: "bad" }] }, { status: 422 }), 422, undefined],
    [() => Response.json({ detail: reauthSecret, code: `<b>${reauthSecret}</b>` }, { status: 401 }), 401, undefined],
  ]) {
    reply = upstream;
    const res = await reauth({ password: reauthSecret });
    assert.equal(res.status, status, code);
    assert.equal(res.headers.get("retry-after"), retry ?? null);
    assert.match(res.headers.get("cache-control"), /no-store/);
    const text = await res.text();
    assert.equal(text.includes(reauthSecret), false, `${code} does not echo the password`);
    assert.equal(JSON.parse(text).code, code);
  }
  for (const upstream of [() => new Response("oops", { status: 500 }), () => new Response("<html>", { status: 200 }),
    () => Response.json({ account: {} }), () => { throw new TypeError("network"); }]) {
    reply = upstream;
    const res = await reauth({ password: reauthSecret });
    assert.equal(res.status, 502);
    assert.equal((await res.text()).includes(reauthSecret), false);
  }
});

test("a confirmation is accepted only as a rotated session of the same administrator for this site", async () => {
  const { licenseReauthentication, licenseMessages } = await import("../lib/license-policy.ts");
  const before = operator({ administrator: true, global_permissions: ["policies.manage"], sites: [], authenticated_at: inFuture(-10) });
  const result = (status, body, retryAfter = null) => licenseReauthentication({ status, body, retryAfter }, before, "lab");
  const confirmed = result(200, rotated());
  assert.equal(confirmed.kind, "confirmed");
  assert.equal(confirmed.session.csrf_token, "rotated-token");
  assert.equal(confirmed.message, licenseMessages.reauthenticated);
  // Not rotated, not newer, malformed, another operator, or no longer allowed to manage: never adopted.
  assert.equal(result(200, rotated({ csrf_token: before.csrf_token })).kind, "retry");
  assert.equal(result(200, rotated({ authenticated_at: before.authenticated_at })).kind, "retry");
  assert.equal(result(200, { ...rotated(), csrf_token: "" }).kind, "retry");
  const foreign = rotated({ account: { ...before.account, operator_id: `opr_${"9".repeat(32)}` } });
  assert.equal(result(200, foreign).kind, "denied");
  assert.equal(result(200, rotated({ administrator: false, global_permissions: [] })).kind, "denied");
  assert.equal(result(200, rotated({ account: { ...before.account, must_change_password: true } })).kind, "denied");
  // A wrong password keeps the page and the form; an ended session ends the page.
  assert.deepEqual(result(401, { code: "invalid_credentials" }), { kind: "wrong", message: licenseMessages.invalid_credentials });
  assert.equal(result(401, { code: "session_expired" }).kind, "signin");
  assert.equal(result(401, { code: "authentication_required" }).kind, "signin");
  assert.equal(result(401, {}).kind, "signin");
  assert.deepEqual(result(429, { code: "rate_limited" }, "30"),
    { kind: "retry", message: "Too many attempts. Wait 30 seconds before trying again." });
  assert.equal(result(429, { code: "rate_limited" }, "soon").message, licenseMessages.rate_limited);
  assert.equal(result(403, { code: "csrf_failed" }).message, licenseMessages.csrf_failed);
  for (const [status, body] of [[502, { code: "unavailable" }], [400, { code: "<script>" }], [200, undefined]]) {
    const refused = result(status, body);
    assert.equal(refused.kind, "retry");
    assert.equal(/script|unavailable/.test(refused.message), false);
  }
});

test("the page confirms a password in place, clears it, and never replays the refused action", async () => {
  const { readFile } = await import("node:fs/promises");
  const view = await readFile(new URL("../app/license-policy/license-policy-view.tsx", import.meta.url), "utf8");
  // An explicit password field, offered only to a manager after a real recent-authentication refusal.
  assert.match(view, /type="password"/);
  assert.match(view, /autoComplete="current-password"/);
  assert.match(view, /access\.manage && confirming &&/);
  assert.match(view, /reply\.code === "recent_authentication_required"/);
  assert.match(view, /fetch\("\/api\/operator\/reauthenticate"/);
  assert.match(view, /licenseReauthentication\(/);
  // The value is never held in React state and is cleared on submit, completion, error and unmount.
  assert.doesNotMatch(view, /useState[^\n]*[Pp]assword/);
  assert.ok((view.match(/password\.current\.value = ""/g) ?? []).length >= 2);
  // Success adopts the new session for this page and refreshes the server gate; the pending action is not stored.
  assert.match(view, /router\.refresh\(\)/);
  assert.doesNotMatch(view, /pending/i);
});
