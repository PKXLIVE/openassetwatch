import assert from "node:assert/strict";
import test from "node:test";
import { POST } from "../app/api/operator/advisor-query/route.ts";
import { advisorFixture } from "./advisor-fixture.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const finding = "fnd_" + "5".repeat(32);
const body = { question: "Does this affect host-b?", site_id: "site-a", finding_id: finding };

function ask({ payload = body, cookie = `theme=dark; ${session}; other=1`, csrf = "session-csrf", origin = "https://oaw.test",
  fetchSite = "same-origin", type = "application/json", url = "https://oaw.test/api/operator/advisor-query", extra = {} } = {}) {
  const headers = new Headers({ ...extra });
  if (cookie !== null) headers.set("Cookie", cookie);
  if (csrf !== null) headers.set("X-OpenAssetWatch-CSRF", csrf);
  if (origin !== null) headers.set("Origin", origin);
  if (fetchSite !== null) headers.set("Sec-Fetch-Site", fetchSite);
  if (type !== null) headers.set("Content-Type", type);
  return POST(new Request(url, { method: "POST", headers, body: typeof payload === "string" ? payload : JSON.stringify(payload) }));
}

test("a valid question is forwarded once to the fixed Advisor operation with only the operator session, origin and CSRF", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(advisorFixture, { headers: { "Set-Cookie": "x=1" } }));
  const response = await ask({ payload: { ...body, question: "  Does this affect host-b?  " },
    extra: { Authorization: "Bearer synthetic", "X-OpenAssetWatch-Admin-Token": "synthetic", "X-Forwarded-Host": "evil.invalid" } });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), advisorFixture);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.equal(response.headers.get("Set-Cookie"), null, "The operation never sets cookies.");
  assert.equal(upstream.mock.callCount(), 1);
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(String(url), "http://127.0.0.1:8000/api/v1/ai/advisor/query");
  assert.equal(options.method, "POST");
  assert.equal(options.redirect, "error");
  assert.equal(options.cache, "no-store");
  assert.ok(options.signal);
  const sent = new Headers(options.headers);
  assert.deepEqual([...sent.keys()].sort(), ["accept", "content-type", "cookie", "origin", "x-openassetwatch-csrf"]);
  assert.equal(sent.get("Cookie"), session, "Only the operator session cookie is forwarded.");
  assert.equal(sent.get("X-OpenAssetWatch-CSRF"), "session-csrf");
  assert.equal(sent.get("Origin"), "https://oaw.test");
  assert.deepEqual(JSON.parse(options.body), body, "The body is re-serialized from the allowlist.");
});

test("requests without one valid operator session are refused before any upstream call", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(advisorFixture));
  for (const cookie of [null, "", "theme=dark", "__Host-oaw_session=", `${session}; ${session}`, "__Host-oaw_session=a b", "oaw_session=abc"]) {
    const response = await ask({ cookie });
    assert.equal(response.status, 401, String(cookie));
    assert.deepEqual(await response.json(), { detail: "Sign in to ask the Advisor", code: "authentication_required" });
    assert.equal(response.headers.get("Cache-Control"), "no-store");
  }
  assert.equal(upstream.mock.callCount(), 0);
});

test("cross-site or tokenless requests are refused before any upstream call", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(advisorFixture));
  for (const options of [{ csrf: null }, { csrf: "" }, { csrf: "x".repeat(257) }, { fetchSite: "cross-site" }, { fetchSite: "same-site" }, { origin: null }]) {
    const response = await ask(options);
    assert.equal(response.status, 403, JSON.stringify(options));
    assert.equal((await response.json()).code, "csrf_failed");
  }
  assert.equal(upstream.mock.callCount(), 0);
});

test("malformed or widened requests are refused before any upstream call", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(advisorFixture));
  const cases = [
    [{ url: "https://oaw.test/api/operator/advisor-query?site_id=site-b" }, 400],
    [{ type: "text/plain" }, 415],
    [{ type: null }, 415],
    [{ payload: "x".repeat(5000) }, 413],
    [{ payload: "{" }, 400],
    [{ payload: { ...body, asset_id: "host-b" } }, 400],
    [{ payload: { ...body, provider: "external" } }, 400],
    [{ payload: { ...body, site_id: undefined } }, 400],
    [{ payload: { ...body, finding_id: "finding-1" } }, 400],
    [{ payload: { ...body, question: "x" } }, 400],
  ];
  for (const [options, status] of cases) {
    const response = await ask(options);
    assert.equal(response.status, status, JSON.stringify(options));
    assert.equal(response.headers.get("Cache-Control"), "no-store");
  }
  assert.equal(upstream.mock.callCount(), 0);
});

test("backend refusals keep their status and code without relaying anything else", async (t) => {
  const replies = [
    [401, { detail: "authentication required", code: "authentication_required" }],
    [401, { detail: "session expired", code: "session_expired" }],
    [403, { detail: "csrf validation failed", code: "csrf_failed" }],
    [403, { detail: "permission denied", code: "permission_denied", private: "x" }],
    [404, { detail: "site not found" }],
    [400, { detail: "ambiguous scope", code: "ambiguous_scope" }],
    [422, { detail: [{ loc: ["body", "x"], msg: "private" }] }],
  ];
  let next = 0;
  t.mock.method(globalThis, "fetch", async () => { const [status, json] = replies[next++]; return Response.json(json, { status }); });
  for (const [status, json] of replies) {
    const response = await ask();
    assert.equal(response.status, status);
    const relayed = await response.json();
    assert.deepEqual(Object.keys(relayed).filter(key => !["detail", "code"].includes(key)), []);
    if (typeof json.code === "string") assert.equal(relayed.code, json.code);
    assert.equal(typeof relayed.detail, "string");
    assert.doesNotMatch(JSON.stringify(relayed), /private/);
  }
});

test("unavailable, non-JSON, oversized and redirected backend replies become a generic failure", async (t) => {
  const replies = [
    () => new Response("private upstream diagnostic", { status: 500 }),
    () => new Response("<html>", { status: 200, headers: { "Content-Type": "text/html" } }),
    () => Response.json({ detail: "private" }, { status: 503 }),
    () => new Response("x".repeat(300_000), { status: 200, headers: { "Content-Type": "application/json" } }),
    () => { throw new TypeError("redirect refused"); },
  ];
  let next = 0;
  t.mock.method(globalThis, "fetch", async () => replies[next++]());
  for (let index = 0; index < replies.length; index++) {
    const response = await ask();
    assert.equal(response.status, 502, String(index));
    assert.deepEqual(await response.json(), { detail: "The Advisor is unavailable", code: "advisor_unavailable" });
    assert.equal(response.headers.get("Cache-Control"), "no-store");
  }
});

test("administration projects only the deployment policy and suppresses credential-bearing failures", async t => {
  const route = await import("../app/api/operator/[operation]/route.ts");
  const path = "https://oaw.test/api/operator/advisor-configuration";
  const context = { params: Promise.resolve({ operation: "advisor-configuration" }) };
  const policy = { provider: "demo", model: null, revision: 1 };
  const upstream = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ ...policy, api_key: "never-display", endpoint: "private" }));
  const result = await route.GET(new Request(path, { headers: { Cookie: session } }), context);
  assert.deepEqual(await result.json(), policy);
  assert.equal(result.headers.get("cache-control"), "no-store");
  upstream.mock.mockImplementation(async () => Response.json({ detail: "never-display" }, { status: 403 }));
  const failed = await route.POST(new Request(path, { method: "POST", body: JSON.stringify(policy),
    headers: { Cookie: session, "Content-Type": "application/json", Origin: "https://oaw.test",
      "X-OpenAssetWatch-CSRF": "fixture" } }), context);
  assert.equal(failed.status, 403);
  assert.doesNotMatch(await failed.text(), /never-display/);
});

test("follow-ups carry only bounded question text, never client-supplied answers or citations", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json(advisorFixture));
  const followup = { ...body, previous_question: "Which findings are urgent?" };
  assert.equal((await ask({ payload: followup })).status, 200);
  assert.deepEqual(JSON.parse(fetch.mock.calls[0].arguments[1].body), followup);
  for (const extra of [{ previous_question: "x".repeat(501) }, { evidence: [] }, { answer: "invented" }]) {
    assert.equal((await ask({ payload: { ...followup, ...extra } })).status, 400);
  }
  assert.equal(fetch.mock.callCount(), 1);
});
