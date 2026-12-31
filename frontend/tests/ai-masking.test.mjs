import assert from "node:assert/strict";
import test from "node:test";
import { POST } from "../app/ai-masking/bridge/route.ts";
import {
  aiMaskingEntry, aiMaskingHref, aiMaskingSite, buildMaskingPolicy, maskingClasses, maskingPolicyVersion, maskingPreviewFailure,
  readMaskingPreview, readMaskingPreviewBody,
} from "../lib/ai-masking.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const finding = "fnd_" + "5".repeat(32);
const policy = { version: maskingPolicyVersion, classes: { hostnames: true, ip_addresses: false }, operator_terms: ["Project Falcon"] };
const body = { question: "Why is payroll-db01 at risk?", site_id: "site-a", finding_id: finding, policy };

const allClasses = ["secrets", "email_addresses", "ip_addresses", "hardware_addresses", "hostnames", "usernames",
  "asset_identifiers", "site_names", "operator_terms"];

function preview(overrides = {}) {
  const context = JSON.stringify({ scope: { site_id: "SITE_1", asset_id: "HOST_1" }, evidence: [] });
  return {
    preview_version: "oaw.ai-masking.preview.v1", status: "experimental", site_id: "site-a",
    policy: { version: maskingPolicyVersion, classes: allClasses.map(name => ({ masking_class: name, masked: name !== "ip_addresses",
      locked: name === "secrets" })), operator_term_count: 1 },
    question: "Why is HOST_1 at risk?", context, context_chars: context.length, provider_context_limit: 60000,
    within_provider_limit: true,
    placeholders: [{ token: "HOST_1", masking_class: "hostnames", kind: null }, { token: "SITE_1", masking_class: "site_names", kind: null },
      { token: "SECRET_1", masking_class: "secrets", kind: "bearer-token" }, { token: "NET_PRIV_1/24", masking_class: "ip_addresses", kind: null }],
    class_counts: { hostnames: 1, site_names: 1, secrets: 1, ip_addresses: 1 },
    tools_used: ["environment_summary", "findings_by_site"], sent_to_model: false, mapping_retained: false,
    applied_to_advisor_runs: false, limitations: ["Experimental: masking is previewed only and is not applied to Advisor answers yet."],
    ...overrides,
  };
}

// ----- the request contract ------------------------------------------------------------------------------------

test("a preview request is rebuilt from the allowlist with a strict policy", () => {
  assert.deepEqual(readMaskingPreviewBody({ ...body, question: "  Why is payroll-db01 at risk?  " }), body);
  assert.deepEqual(readMaskingPreviewBody({ question: "Explain it", site_id: "site-a" }), { question: "Explain it", site_id: "site-a" });
  assert.deepEqual(readMaskingPreviewBody({ question: "Explain it", site_id: "site-a", asset_id: "payroll-db01" }),
    { question: "Explain it", site_id: "site-a", asset_id: "payroll-db01" });
});

test("a request with unknown fields or values is refused (fail closed)", () => {
  const refused = [
    null, [], "x", { ...body, tenant_id: "site-b" }, { ...body, send: true }, { ...body, site_id: "" }, { ...body, site_id: "a b" },
    { ...body, question: "hi" }, { ...body, question: "x".repeat(501) }, { ...body, finding_id: "fnd_1" },
    { ...body, asset_id: "" }, { ...body, asset_id: "x".repeat(161) }, { ...body, asset_id: "a\u0000b" },
    { ...body, policy: { ...policy, version: "oaw.ai-masking.policy.v2" } },
    { ...body, policy: { version: maskingPolicyVersion, classes: { everything: false } } },
    { ...body, policy: { version: maskingPolicyVersion, classes: { secrets: false } } },
    { ...body, policy: { version: maskingPolicyVersion, classes: { hostnames: "false" } } },
    { ...body, policy: { version: maskingPolicyVersion, extra: true } },
    { ...body, policy: { version: maskingPolicyVersion, operator_terms: ["ab"] } },
    { ...body, policy: { version: maskingPolicyVersion, operator_terms: ["x".repeat(129)] } },
    { ...body, policy: { version: maskingPolicyVersion, operator_terms: ["bad\nterm"] } },
    { ...body, policy: { version: maskingPolicyVersion, operator_terms: Array.from({ length: 201 }, (_, i) => `term-${i}`) } },
    { ...body, policy: [] }, { ...body, policy: "default" },
  ];
  for (const value of refused) assert.equal(readMaskingPreviewBody(value), undefined, JSON.stringify(value)?.slice(0, 120));
  const inherited = Object.create({ question: "Explain it", site_id: "site-a" });
  assert.equal(readMaskingPreviewBody(inherited), undefined, "Inherited values satisfy nothing.");
});

test("term lengths count code points, as the backend does", () => {
  const emoji = "\u{1F512}".repeat(128);
  assert.ok(readMaskingPreviewBody({ ...body, policy: { version: maskingPolicyVersion, operator_terms: [emoji] } }));
  assert.equal(readMaskingPreviewBody({ ...body, policy: { version: maskingPolicyVersion, operator_terms: [emoji + "\u{1F512}"] } }), undefined);
});

test("the policy is built from the switches and terms; secrets cannot be switched off", () => {
  const switches = Object.fromEntries(maskingClasses.map(item => [item.id, item.id !== "usernames"]));
  switches.secrets = false;
  assert.deepEqual(buildMaskingPolicy(switches, " Project Falcon \n\n  acme-labs \nproject falcon"), {
    version: maskingPolicyVersion,
    classes: Object.fromEntries(maskingClasses.map(item => [item.id, item.id === "secrets" ? true : item.id !== "usernames"])),
    operator_terms: ["Project Falcon", "acme-labs"],
  });
  assert.deepEqual(maskingClasses.map(item => item.id), allClasses);
  assert.deepEqual(maskingClasses.filter(item => item.locked).map(item => item.id), ["secrets"]);
});

// ----- the response contract -----------------------------------------------------------------------------------

test("a preview for the requested site is read", () => {
  const reading = readMaskingPreview(preview(), "site-a");
  assert.ok(reading);
  assert.equal(reading.question, "Why is HOST_1 at risk?");
  assert.equal(reading.placeholders.length, 4);
});

test("a preview that could carry values, claims it was sent, or belongs elsewhere is refused", () => {
  const refused = [
    preview({ site_id: "site-b" }), preview({ preview_version: "oaw.ai-masking.preview.v2" }), preview({ status: "stable" }),
    preview({ sent_to_model: true }), preview({ mapping_retained: true }), preview({ applied_to_advisor_runs: true }),
    preview({ placeholders: [{ token: "HOST_1", masking_class: "hostnames", kind: null, value: "payroll-db01" }] }),
    preview({ placeholders: [{ token: "payroll-db01", masking_class: "hostnames", kind: null }] }),
    preview({ placeholders: [{ token: "HOST_1", masking_class: "everything", kind: null }] }),
    preview({ mapping: { HOST_1: "payroll-db01" } }), preview({ question: 7 }), preview({ context: null }),
    preview({ context_chars: 3 }), preview({ class_counts: { hostnames: -1 } }), preview({ class_counts: { everything: 1 } }),
    preview({ policy: { version: maskingPolicyVersion, classes: [], operator_term_count: 0, terms: ["x"] } }),
  ];
  for (const value of refused) assert.equal(readMaskingPreview(value, "site-a"), undefined, JSON.stringify(value).slice(0, 200));
  assert.equal(readMaskingPreview(preview(), ""), undefined);
});

test("refusals map to view states without showing server detail", () => {
  assert.equal(maskingPreviewFailure(0, undefined), "offline");
  assert.equal(maskingPreviewFailure(401, { code: "session_expired" }), "expired");
  assert.equal(maskingPreviewFailure(401, {}), "anonymous");
  assert.equal(maskingPreviewFailure(403, { code: "csrf_failed" }), "csrf");
  assert.equal(maskingPreviewFailure(403, { code: "permission_denied" }), "denied");
  assert.equal(maskingPreviewFailure(404, {}), "not-found");
  for (const code of ["masking_policy_unknown", "masking_policy_invalid", "masking_policy_locked"]) {
    assert.equal(maskingPreviewFailure(400, { code }), "policy");
  }
  assert.equal(maskingPreviewFailure(422, { code: "masking_context_incomplete" }), "incomplete");
  assert.equal(maskingPreviewFailure(502, { code: "masking_verification_failed" }), "unverified");
  assert.equal(maskingPreviewFailure(400, { code: "ambiguous_scope" }), "invalid");
  assert.equal(maskingPreviewFailure(502, {}), "unavailable");
});

// ----- the bridge --------------------------------------------------------------------------------------------------

function ask({ payload = body, cookie = `theme=dark; ${session}; other=1`, csrf = "session-csrf", origin = "https://oaw.test",
  fetchSite = "same-origin", type = "application/json", url = "https://oaw.test/ai-masking/bridge", extra = {} } = {}) {
  const headers = new Headers({ ...extra });
  if (cookie !== null) headers.set("Cookie", cookie);
  if (csrf !== null) headers.set("X-OpenAssetWatch-CSRF", csrf);
  if (origin !== null) headers.set("Origin", origin);
  if (fetchSite !== null) headers.set("Sec-Fetch-Site", fetchSite);
  if (type !== null) headers.set("Content-Type", type);
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}

test("a valid request is forwarded once to the fixed preview operation with only the session, origin and CSRF", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(preview(), { headers: { "Set-Cookie": "x=1" } }));
  const response = await ask({ extra: { Authorization: "Bearer synthetic", "X-OpenAssetWatch-Admin-Token": "synthetic" } });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), preview());
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.equal(response.headers.get("Set-Cookie"), null);
  assert.equal(upstream.mock.callCount(), 1);
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(String(url), "http://127.0.0.1:8000/api/v1/ai/masking/preview");
  assert.equal(options.method, "POST");
  assert.equal(options.redirect, "error");
  assert.equal(options.cache, "no-store");
  assert.ok(options.signal);
  const sent = new Headers(options.headers);
  assert.deepEqual([...sent.keys()].sort(), ["accept", "content-type", "cookie", "origin", "x-openassetwatch-csrf"]);
  assert.equal(sent.get("Cookie"), session);
  assert.deepEqual(JSON.parse(options.body), body);
});

test("requests without a session, origin, CSRF or a valid body are refused before any upstream call", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(preview()));
  const cases = [
    [{ cookie: null }, 401, "authentication_required"], [{ cookie: "theme=dark" }, 401, "authentication_required"],
    [{ cookie: `${session}; ${session}` }, 401, "authentication_required"],
    [{ csrf: null }, 403, "csrf_failed"], [{ csrf: "x".repeat(257) }, 403, "csrf_failed"], [{ origin: null }, 403, "csrf_failed"],
    [{ fetchSite: "cross-site" }, 403, "csrf_failed"], [{ type: "text/plain" }, 415, undefined],
    [{ url: "https://oaw.test/ai-masking/bridge?site=b" }, 400, undefined],
    [{ payload: { ...body, tenant_id: "x" } }, 400, undefined], [{ payload: "{" }, 400, undefined],
    [{ payload: JSON.stringify({ ...body, padding: "x".repeat(140_000) }) }, 413, undefined],
  ];
  for (const [options, status, code] of cases) {
    const response = await ask(options);
    assert.equal(response.status, status, JSON.stringify(options).slice(0, 80));
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    if (code) assert.equal((await response.json()).code, code);
  }
  assert.equal(upstream.mock.callCount(), 0);
});

test("the bridge forwards the rebuilt body, not the raw one", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(preview()));
  const response = await ask({ payload: { ...body, question: "  Why is payroll-db01 at risk?  ",
    policy: { ...policy, operator_terms: [" Project Falcon ", "project falcon"] } } });
  assert.equal(response.status, 200);
  assert.deepEqual(JSON.parse(upstream.mock.calls[0].arguments[1].body), body);
});

test("the largest valid policy fits the bridge limit", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(preview()));
  const terms = Array.from({ length: 200 }, (_, i) => String(i).padStart(3, "0") + "\u{1F512}".repeat(125));
  const response = await ask({ payload: { ...body, question: "x".repeat(500), policy: { version: maskingPolicyVersion, operator_terms: terms } } });
  assert.equal(response.status, 200);
  assert.equal(upstream.mock.callCount(), 1);
});

test("a reply for another site or with values is never passed on", async (t) => {
  for (const reply of [preview({ site_id: "site-b" }), preview({ mapping: { HOST_1: "payroll-db01" } }),
    preview({ placeholders: [{ token: "HOST_1", masking_class: "hostnames", kind: null, value: "payroll-db01" }] })]) {
    t.mock.method(globalThis, "fetch", async () => Response.json(reply));
    const response = await ask();
    assert.equal(response.status, 502);
    const text = await response.text();
    assert.doesNotMatch(text, /payroll-db01|site-b/);
    t.mock.restoreAll();
  }
});

test("refusals keep only a well-formed code; failures say nothing more", async (t) => {
  const replies = [
    [Response.json({ detail: "secret detail", code: "masking_policy_unknown" }, { status: 400 }), 400, "masking_policy_unknown"],
    [Response.json({ detail: "x", code: "permission_denied" }, { status: 403 }), 403, "permission_denied"],
    [Response.json({ detail: "x", code: "Bad Code!" }, { status: 404 }), 404, undefined],
    [Response.json({ detail: "x", code: "masking_context_incomplete" }, { status: 422 }), 422, "masking_context_incomplete"],
    [Response.json({ detail: "host payroll-db01", code: "masking_verification_failed" }, { status: 500 }), 502,
      "masking_verification_failed"],
    [Response.json({ detail: "stack" }, { status: 500 }), 502, "preview_unavailable"],
    [Response.json({ detail: "stack", code: "database_error" }, { status: 500 }), 502, "preview_unavailable"],
    [new Response(JSON.stringify(preview()), { status: 200, headers: { "Content-Type": "text/plain" } }), 502, "preview_unavailable"],
    [new Response("<html>", { status: 200, headers: { "Content-Type": "text/html" } }), 502, "preview_unavailable"],
  ];
  for (const [reply, status, code] of replies) {
    t.mock.method(globalThis, "fetch", async () => reply);
    const response = await ask();
    assert.equal(response.status, status);
    const json = await response.json();
    assert.equal(json.code, code);
    assert.doesNotMatch(JSON.stringify(json), /secret detail|payroll-db01|stack/);
    t.mock.restoreAll();
  }
  t.mock.method(globalThis, "fetch", async () => { throw new TypeError("network"); });
  const offline = await ask();
  assert.equal(offline.status, 502);
});

// ----- the entry route and navigation -------------------------------------------------------------------------

const operator = (permissions, site = "site-a") => ({
  account: { operator_id: "op", username: "u", display_name: "U", must_change_password: false }, administrator: false,
  global_permissions: [], sites: [{ site_id: site, name: "A", role: "responder", permissions }], csrf_token: "c",
  authenticated_at: "2026-12-16T10:00:00Z", idle_expires_at: "2026-12-16T11:00:00Z", expires_at: "2026-12-16T12:00:00Z" });

test("the preview page has one exact path, optionally for one canonical site", () => {
  assert.equal(aiMaskingHref("site-a"), "/ai-masking?site=site-a");
  for (const bad of ["", ".", "..", "a/b", "site a", "x".repeat(129)]) assert.equal(aiMaskingHref(bad), undefined, bad);
  assert.equal(aiMaskingSite(new URLSearchParams("site=site-a")), "site-a");
  for (const bad of ["", "site=", "site=.", "site=..", "site=a%2Fb", "site=site-a&site=site-b", "site=site-a&view=findings", "asset=x"])
    assert.equal(aiMaskingSite(new URLSearchParams(bad)), undefined, bad);
  assert.equal(aiMaskingEntry("/ai-masking"), "/ai-masking");
  assert.equal(aiMaskingEntry("/ai-masking?site=site-a"), "/ai-masking?site=site-a");
  for (const bad of ["/ai-masking/bridge", "/ai-masking/", "/ai-maskingx", "/ai-masking?", "/ai-masking#x", "/ai-masking?site=site-a#x",
    "/ai-masking?site=site-a&site=site-b", "/ai-masking?site=site-a&x=1", "/ai-masking?x=1&site=site-a", "/ai-masking?site=..",
    "/ai-masking?site=site%2Da", "/ai-masking?site=site-a\u0000"])
    assert.equal(aiMaskingEntry(bad), undefined, bad);
});

test("a dot-only site is refused before any upstream call", () => {
  for (const site of [".", ".."]) assert.equal(readMaskingPreviewBody({ question: "Explain it", site_id: site }), undefined, site);
});

test("sign-in returns to the preview only by its exact path, and an ungranted site never renders", async () => {
  const { operatorReturnPath } = await import("../lib/workspaces.ts");
  const { authorizedOperatorTarget } = await import("../lib/operator-entry.ts");
  for (const good of ["/ai-masking", "/ai-masking?site=site-a"]) assert.equal(operatorReturnPath(good), good);
  for (const bad of ["/ai-masking/bridge", "/ai-masking?site=site-a&x=1", "/ai-masking?site=..", "/ai-masking#x", "/ai-maskingx"])
    assert.equal(operatorReturnPath(bad), undefined, bad);
  const responder = operator(["advisor.query"]);
  assert.equal(authorizedOperatorTarget("/ai-masking", responder), "/ai-masking");
  assert.equal(authorizedOperatorTarget("/ai-masking?site=site-a", responder), "/ai-masking?site=site-a");
  // The existing site gate applies unchanged: a site the session was not granted falls back to Overview.
  assert.equal(authorizedOperatorTarget("/ai-masking?site=site-b", responder), "/");
  assert.equal(authorizedOperatorTarget("/ai-masking?site=site-a&site=site-b", responder), "/");
});

test("navigation and the entry gate offer the preview only where the session holds advisor.query", async () => {
  const { readFile } = await import("node:fs/promises");
  const { authorizedOperatorTarget, moduleLinks } = await import("../lib/operator-entry.ts");
  const hrefs = session => moduleLinks("site-a", session).map(link => link.href);
  assert.ok(hrefs(operator(["advisor.query"])).includes("/ai-masking?site=site-a"));
  const viewer = operator(["inventory.read"]);
  assert.ok(!hrefs(viewer).some(href => href.startsWith("/ai-masking")));
  assert.equal(authorizedOperatorTarget("/ai-masking?site=site-a", viewer), "/");
  assert.equal(authorizedOperatorTarget("/ai-masking", viewer), "/");
  const page = await readFile(new URL("../app/ai-masking/page.tsx", import.meta.url), "utf8");
  assert.match(page, /operatorRoute\(aiMaskingPath, params\)/);
  assert.match(page, /const site = aiMaskingSite\(new URLSearchParams\(searchFromParams\(params\)\)\);/);
  assert.match(page, /<MaskingPreviewView site=\{site\} \/>/);
});
