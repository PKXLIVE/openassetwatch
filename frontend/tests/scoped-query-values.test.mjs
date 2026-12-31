import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { GET } from "../app/scoped-query-values/values/route.ts";
import {
  completionLabel, maxValues, moveActive, readValuesReply, readValuesRequest, valuesFieldsFor, valuesProxyPath, valuesUpstreamPath,
} from "../lib/scoped-query-values.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const base = "https://oaw.test/scoped-query-values/values";

test("uncounted fallback refuses non-enum and wrong-prefix values at the bridge", async t => {
  const values = value => [{ value, count: null }];
  const payload = (field, value) => reply({ field, prefix: "h", counted: false, matched_total: null, values: values(value) });
  let answer = payload("severity", "low");
  t.mock.method(globalThis, "fetch", async () => Response.json(answer));
  assert.equal((await get({ entity: "findings", field: "severity", prefix: "h" })).status, 502);
  answer = payload("site_id", "hidden-site");
  assert.equal((await get({ entity: "findings", field: "site_id", prefix: "h" })).status, 502);
  answer = payload("severity", "high");
  assert.equal((await get({ entity: "findings", field: "severity", prefix: "h" })).status, 200);
});
const request = (params = { entity: "findings", field: "severity" }) => readValuesRequest(new URLSearchParams(params));
const reply = (extra = {}) => ({
  entity: "findings", field: "severity", prefix: "", limit: 10, filters: {}, counted: true, truncated: false, matched_total: 4,
  values: [{ value: "high", count: 2 }, { value: "low", count: 1 }, { value: "medium", count: 1 }], ...extra,
});
function get(params = { entity: "findings", field: "severity" }, { cookie = session, fetchSite = "same-origin", url } = {}) {
  const headers = new Headers();
  if (cookie !== null) headers.set("Cookie", cookie);
  if (fetchSite !== null) headers.set("Sec-Fetch-Site", fetchSite);
  return GET(new Request(url ?? `${base}?${new URLSearchParams(params)}`, { headers }));
}
function upstream(t, body, { status = 200, type = "application/json", headers = {} } = {}) {
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers: { "Content-Type": type, ...headers } });
  });
  return calls;
}

test("requests accept only allowlisted entities, fields and typed filters", () => {
  assert.deepEqual(request(), { entity: "findings", field: "severity", prefix: "", limit: 10, filters: {} });
  assert.deepEqual(request({ entity: "inventory", field: "os", platform: "windows", prefix: " Win ", limit: "5" }),
    { entity: "inventory", field: "os", prefix: "Win", limit: 5, filters: { platform: "windows" } });
  for (const params of [
    { entity: "operators", field: "username" }, { entity: "findings", field: "title" }, { entity: "inventory", field: "hostname" },
    { entity: "findings", field: "severity", authorized_sites: "site-b" }, { entity: "findings", field: "severity", operator_id: "x" },
    { entity: "findings", field: "severity", limit: "21" }, { entity: "findings", field: "severity", limit: "0" },
    { entity: "findings", field: "severity", limit: "1e1" }, { entity: "findings", field: "severity", status: "open" },
    { entity: "findings", field: "category", prefix: "a".repeat(101) }, { entity: "findings", field: "category", prefix: "a\u0000" },
    { entity: "findings", field: "severity", site_id: "x".repeat(161) }, { entity: "inventory", field: "os", severity: "high" },
    { field: "severity" }, { entity: "findings" },
  ]) assert.equal(request(params), undefined, JSON.stringify(params));
  assert.equal(readValuesRequest(new URLSearchParams("entity=findings&entity=findings&field=severity")), undefined);
  // The completed field is left out of its own filter, as the server does.
  assert.deepEqual(request({ entity: "findings", field: "status", status: "active", severity: "low" }).filters, { severity: "low" });
});

test("the upstream path is rebuilt from the validated request only", () => {
  const path = valuesUpstreamPath(request({ entity: "findings", field: "category", prefix: "50%_&x=1", site_id: "site-a" }));
  assert.equal(path, "/api/v1/scoped-query-values?entity=findings&field=category&limit=10&prefix=50%25_%26x%3D1&site_id=site-a");
  assert.equal(valuesProxyPath({ entity: "findings", field: "severity", prefix: "h", limit: 5, filters: { status: "active" } }),
    "/scoped-query-values/values?entity=findings&field=severity&limit=5&prefix=h&status=active");
  assert.deepEqual(valuesFieldsFor("inventory").map(f => f.key), ["delivery_state", "observation_source", "os", "platform", "site_id"]);
  assert.deepEqual(valuesFieldsFor("nope"), []);
});

test("replies are accepted only when they answer the request within bounds", () => {
  const asked = request();
  assert.deepEqual(readValuesReply(reply(), asked)?.values.map(completionLabel), ["high (2)", "low (1)", "medium (1)"]);
  const uncounted = readValuesReply(reply({ counted: false, matched_total: null, values: [{ value: "high", count: null }] }), asked);
  assert.deepEqual(uncounted?.values.map(completionLabel), ["high"]);
  for (const bad of [
    reply({ prefix: "lo" }),
    reply({ entity: "inventory" }), reply({ field: "status" }), reply({ limit: 20 }), reply({ filters: { status: "active" } }),
    reply({ matched_total: 3 }), reply({ values: [{ value: "high", count: -1 }] }), reply({ values: [{ value: "high", count: 1.5 }] }),
    reply({ values: [{ value: "", count: 1 }] }), reply({ values: [{ value: "x".repeat(257), count: 1 }] }),
    reply({ values: [{ value: "a\u0007b", count: 1 }] }), reply({ values: [{ value: "high", count: 1 }, { value: "high", count: 1 }] }),
    reply({ values: Array.from({ length: 11 }, (_, i) => ({ value: `v${i}`, count: 0 })), matched_total: 0 }),
    reply({ counted: false }), reply({ counted: true, values: [{ value: "high", count: null }] }), reply({ truncated: "no" }),
    reply({ values: [{ value: 7, count: 1 }] }), reply({ values: [{ value: "high", count: 1, extra: "<script>" }] }), null, [], "x",
  ]) assert.equal(readValuesReply(bad, asked), undefined, JSON.stringify(bad));
});

test("length bounds count characters as the server does, not UTF-16 code units", () => {
  const wide = "\u{1F600}";
  // Prefix and filter limits match the server's character limits.
  assert.equal(request({ entity: "findings", field: "category", prefix: wide.repeat(100) })?.prefix, wide.repeat(100));
  assert.equal(request({ entity: "findings", field: "category", prefix: wide.repeat(101) }), undefined);
  assert.deepEqual(request({ entity: "findings", field: "category", site_id: wide.repeat(160) })?.filters, { site_id: wide.repeat(160) });
  assert.equal(request({ entity: "findings", field: "category", site_id: wide.repeat(161) }), undefined);
  // A stored value of the maximum length is a selectable option; one character more is outside the contract.
  const asked = request({ entity: "findings", field: "category" });
  const at = reply({ field: "category", values: [{ value: wide.repeat(256), count: 1 }], matched_total: 1 });
  assert.equal(readValuesReply(at, asked)?.values[0].value, wide.repeat(256));
  const over = reply({ field: "category", values: [{ value: wide.repeat(257), count: 1 }], matched_total: 1 });
  assert.equal(readValuesReply(over, asked), undefined);
});

test("control characters are refused in every position the contract checks", () => {
  for (const char of ["\u0000", "\u0001", "\t", "\n", "\r", "\u001b", "\u001f", "\u007f", "\u0080", "\u0085", "\u009f"]) {
    assert.equal(request({ entity: "findings", field: "category", prefix: `a${char}` }), undefined, JSON.stringify(char));
    assert.equal(request({ entity: "findings", field: "category", rule_id: `r${char}` }), undefined, JSON.stringify(char));
    const asked = request({ entity: "findings", field: "category" });
    assert.equal(readValuesReply(reply({ field: "category", values: [{ value: `v${char}`, count: 1 }], matched_total: 1 }), asked),
      undefined, JSON.stringify(char));
  }
  // The neighbours of the control ranges stay printable.
  for (const char of [" ", "~", " ", "é"]) {
    assert.equal(request({ entity: "findings", field: "category", rule_id: `r${char}` })?.filters.rule_id, `r${char}`);
  }
});

test("a truncated reply must fill the requested limit", () => {
  const asked = request({ entity: "findings", field: "severity", limit: "2" });
  const full = { limit: 2, truncated: true, matched_total: 4, values: [{ value: "high", count: 2 }, { value: "low", count: 1 }] };
  assert.equal(readValuesReply(reply(full), asked)?.truncated, true);
  assert.equal(readValuesReply(reply({ ...full, values: [{ value: "high", count: 2 }] }), asked), undefined);
  const uncounted = { limit: 2, truncated: true, counted: false, matched_total: null };
  assert.equal(readValuesReply(reply({ ...uncounted, values: [{ value: "critical", count: null }] }), asked), undefined);
  assert.equal(readValuesReply(reply({ ...uncounted, values: [{ value: "critical", count: null }, { value: "high", count: null }] }), asked)
    ?.values.length, 2);
});

test("markup in a value stays text in the completion label", () => {
  const asked = request({ entity: "findings", field: "category" });
  const accepted = readValuesReply(reply({ field: "category", values: [{ value: "<img src=x onerror=alert(1)>", count: 1 }], matched_total: 1 }), asked);
  assert.equal(completionLabel(accepted.values[0]), "<img src=x onerror=alert(1)> (1)");
});

test("keyboard movement stays inside the option list", () => {
  assert.equal(moveActive(-1, 3, "ArrowDown"), 0);
  assert.equal(moveActive(2, 3, "ArrowDown"), 2);
  assert.equal(moveActive(0, 3, "ArrowUp"), 0);
  assert.equal(moveActive(-1, 3, "ArrowUp"), 2);
  assert.equal(moveActive(1, 0, "ArrowDown"), -1);
  assert.equal(moveActive(1, 3, "Home"), 0);
  assert.equal(moveActive(1, 3, "End"), 2);
  assert.equal(maxValues, 20);
});

test("the proxy forwards only the session cookie and the rebuilt query, never caching", async t => {
  const calls = upstream(t, reply());
  const response = await get({ entity: "findings", field: "severity" });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  const relayed = await response.json();
  assert.deepEqual(relayed.values.map(v => v.value), ["high", "low", "medium"]);
  // The browser component applies the same reply check to what the proxy returns.
  assert.deepEqual(readValuesReply(relayed, request())?.values, reply().values);
  assert.equal(calls.length, 1);
  assert.equal(new URL(calls[0].url).pathname + new URL(calls[0].url).search, "/api/v1/scoped-query-values?entity=findings&field=severity&limit=10");
  assert.equal(calls[0].init.cache, "no-store");
  assert.equal(calls[0].init.redirect, "error");
  assert.deepEqual(Object.keys(calls[0].init.headers).sort(), ["Accept", "Cookie"]);
  assert.equal(calls[0].init.headers.Cookie, session);
});

test("the proxy forwards only the operator session cookie when the browser sends others", async t => {
  // Browsers send every same-origin cookie. Only the session cookie may reach the backend: decoys, including names
  // that merely contain the session cookie name, and other request credentials stay behind.
  const calls = upstream(t, reply({ filters: { site_id: "site-a" } }));
  const headers = new Headers({
    Cookie: `decoy=private-site-b; __Host-oaw_session_shadow=${"d".repeat(43)}; ${session}; x__Host-oaw_session=${"x".repeat(43)}; theme=dark`,
    "Sec-Fetch-Site": "same-origin", Authorization: "Bearer decoy-token", "X-CSRF-Token": "decoy-csrf",
  });
  const response = await GET(new Request(`${base}?entity=findings&field=severity&site_id=site-a`, { headers }));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.equal(calls.length, 1);
  assert.equal(new URL(calls[0].url).search, "?entity=findings&field=severity&limit=10&site_id=site-a");
  assert.deepEqual(Object.keys(calls[0].init.headers).sort(), ["Accept", "Cookie"]);
  assert.equal(calls[0].init.headers.Cookie, session);
  assert.doesNotMatch(JSON.stringify(calls[0].init.headers), /decoy|shadow|theme|x__Host|private-site-b/);
});

test("the proxy refuses before calling upstream when the request is not allowed", async t => {
  const calls = upstream(t, reply());
  assert.equal((await get({ entity: "findings", field: "severity", authorized_sites: "site-b" })).status, 400);
  assert.equal((await get({ entity: "findings", field: "title" })).status, 400);
  const anonymous = await get(undefined, { cookie: null });
  assert.equal(anonymous.status, 401);
  assert.equal(anonymous.headers.get("Cache-Control"), "no-store");
  assert.equal((await get(undefined, { fetchSite: "cross-site" })).status, 403);
  assert.equal((await get(undefined, { cookie: `${session}; ${session}` })).status, 401);
  assert.equal(calls.length, 0);
});

test("upstream refusals are relayed without server detail and failures become unavailable", async t => {
  for (const [status, code, expected] of [[401, "session_expired", 401], [403, "permission_denied", 403], [400, "unsupported_field", 400],
    [429, "query_values_busy", 429], [404, undefined, 404]]) {
    t.mock.restoreAll();
    upstream(t, { detail: "private grant site-b", ...(code ? { code } : {}) }, { status });
    const response = await get();
    assert.equal(response.status, expected);
    const body = await response.json();
    assert.doesNotMatch(JSON.stringify(body), /private|site-b/);
    if (code) assert.equal(body.code, code);
  }
  for (const [body, options] of [[reply(), { status: 500 }], ["<html>", { type: "text/html" }], ["{", {}],
    [reply({ entity: "inventory" }), {}], [{ ...reply(), values: "x".repeat(70_000) }, {}]]) {
    t.mock.restoreAll();
    upstream(t, body, options);
    const response = await get();
    assert.equal(response.status, 502);
    assert.equal((await response.json()).code, "values_unavailable");
  }
  t.mock.restoreAll();
  t.mock.method(globalThis, "fetch", async () => { throw new Error("network"); });
  assert.equal((await get()).status, 502);
});

test("each request is answered fresh: a revoked grant is reflected on the next identical request", async t => {
  let answer = reply();
  t.mock.method(globalThis, "fetch", async () => Response.json(answer));
  assert.equal((await (await get()).json()).values.length, 3);
  answer = reply({ values: [], matched_total: 0 });
  assert.deepEqual((await (await get()).json()).values, []);
  assert.equal(globalThis.fetch.mock.callCount(), 2);
});

// The opt-in real-API value check in workspaces.browser.mjs must run alone and before any other check's seed loads.
// Windows reads environment names without case, so a lower-case flag still loads its seed: the guard must refuse it too.
test("the real-API value check refuses every other check, in any letter case, before any seed loads", async () => {
  const runner = (await readFile(new URL("./workspaces.browser.mjs", import.meta.url), "utf8")).replace(/\r\n/g, "\n");
  const at = pattern => {
    const index = runner.search(pattern);
    assert.ok(index >= 0, `workspaces.browser.mjs has ${pattern}`);
    return index;
  };
  const guard = at(/^assert\.ok\(!oRealApi /m);
  assert.ok(at(/^const oRealApi = /m) < guard);
  assert.ok(guard < at(/^const \w+Seed = .*await load\w+Seed\(\)/m), "the guard runs before the first seed is loaded");
  assert.ok(guard < at(/^const site = /m), "the guard runs before the site is chosen");
  assert.ok(at(/^if \(oRealApi\) \{\n {2}await runORealApi\(\);\n {2}process\.exit\(0\);\n\}$/m) < at(/^if \(pRealApi\) \{$/m),
    "the value check finishes before the license policy check can start");
  assert.ok(at(/^if \(pRealApi\) \{$/m) < at(/^reservation\.listen\(/m), "both finish before the shared frontend port is reserved");

  const statement = runner.slice(guard, runner.indexOf("\n\"Run the real-API scoped value completion check alone", guard));
  const opener = ".some(name => ";
  const body = statement.slice(statement.indexOf(opener) + opener.length, statement.lastIndexOf(")),"));
  const conflicting = new Function("process", "name", `return ${body};`);
  const refused = env => Object.keys(env).some(name => conflicting({ env }, name));
  assert.equal(refused({ OAW_O_REAL_API: "1" }), false);
  assert.equal(refused({ oaw_o_real_api: "1" }), false, "the check's own flag is never a conflict");
  assert.equal(refused({ OAW_O_REAL_API: "1", OAW_P_REAL_API: "0", OAW_X_REAL_API: "" }), false, "only an enabled check conflicts");
  for (const other of ["OAW_L_REAL_API", "oaw_l_real_api", "Oaw_P_Real_Api", "OAW_X_FIXTURE", "oaw_x_fixture"]) {
    assert.equal(refused({ OAW_O_REAL_API: "1", [other]: "1" }), true, `${other}=1 is refused`);
  }
});
