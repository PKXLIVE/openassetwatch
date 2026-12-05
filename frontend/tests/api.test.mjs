import assert from "node:assert/strict";
import test from "node:test";
import { GET } from "../app/api/dashboard/[source]/route.ts";

const adminHeader = "X-OpenAssetWatch-Admin-Token";

function read(source, query = "") {
  return GET(new Request(`http://localhost:3000/api/dashboard/${source}${query}`, {
    headers: { [adminHeader]: "synthetic", Authorization: "Bearer synthetic", Cookie: "synthetic=value" },
  }), { params: Promise.resolve({ source }) });
}

test("the dashboard route allowlists API reads and leaves browser credentials out of upstream requests", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ items: [] }));
  assert.equal((await read("__proto__")).status, 404);
  assert.equal(upstream.mock.callCount(), 0);

  const assetResponse = await read("assets", "?url=https://example.invalid");
  const [assetUrl, assetOptions] = upstream.mock.calls[0].arguments;
  assert.equal(assetUrl.pathname, "/api/v1/control-tower/assets");
  assert.equal(assetUrl.search, "");
  assert.equal(assetOptions.headers.has(adminHeader), false);
  assert.equal(assetResponse.headers.get("Cache-Control"), "no-store");

  await read("acknowledged", "?site=north%26west&status=resolved");
  const [findingUrl, findingOptions] = upstream.mock.calls[1].arguments;
  assert.equal(findingUrl.searchParams.get("site_id"), "north&west");
  assert.equal(findingUrl.searchParams.get("status"), "acknowledged");
  assert.equal(findingOptions.headers.has(adminHeader), false);
  assert.equal(findingOptions.headers.has("Authorization"), false);
  assert.equal(findingOptions.headers.has("Cookie"), false);
  assert.equal(findingOptions.redirect, "error");
});

test("authentication failures remain visible without relaying upstream credentials or error content", async (t) => {
  t.mock.method(globalThis, "fetch", async () => new Response("private upstream diagnostic", { status: 401 }));
  const response = await read("active");
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { error: "Control Tower API request failed" });
});

test("readiness reflects only the backend and database readiness contract", async (t) => {
  const { GET: readiness } = await import("../app/api/ready/route.ts");
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({
    status: "ready", service: "openassetwatch-control-tower", schema_state: "ready", current_schema_version: 9,
  }));
  const result = await readiness(new Request("http://localhost/api/ready?path=/wrong", {
    headers: { Cookie: "synthetic=value", Authorization: "Bearer synthetic" },
  }));
  assert.equal(result.status, 200);
  assert.deepEqual(await result.json(), { status: "ready" });
  assert.equal(result.headers.get("Cache-Control"), "no-store");
  const [origin, options] = fetch.mock.calls[0].arguments;
  assert.equal(origin.pathname, "/ready");
  assert.equal(origin.search, "");
  assert.deepEqual([...new Headers(options.headers).keys()], ["accept"]);
  assert.equal(options.redirect, "error");

  for (const upstream of [
    () => Response.json({ status: "ready", schema_state: "unready" }),
    () => Response.json({ status: "unready", failure_code: "private-detail" }, { status: 503 }),
    () => new Response("Unexpected content"),
    () => { throw new Error("Private endpoint unreachable"); },
  ]) {
    fetch.mock.mockImplementation(upstream);
    const response = await readiness();
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { status: "unready" });
  }

  const previousOrigin = process.env.OAW_API_ORIGIN;
  const requests = fetch.mock.callCount();
  try {
    process.env.OAW_API_ORIGIN = "http://internal.example";
    assert.equal((await readiness()).status, 503);
    assert.equal(fetch.mock.callCount(), requests);
  } finally {
    if (previousOrigin === undefined) delete process.env.OAW_API_ORIGIN;
    else process.env.OAW_API_ORIGIN = previousOrigin;
  }
});

function readWith(source, query, headers) {
  return GET(new Request(`http://localhost:3000/api/dashboard/${source}${query}`, { headers }),
    { params: Promise.resolve({ source }) });
}

const sessionCookie = "__Host-oaw_session";

test("an allowed dashboard read presents exactly the operator session cookie and nothing else", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ agents: [] }));
  const forwarded = () => {
    const options = upstream.mock.calls.at(-1).arguments[1];
    return new Headers(options.headers);
  };

  await readWith("workspace-collectors", "?site=site-a", {
    Cookie: `unrelated=1; __Host-oaw_login=login-fixture; ${sessionCookie}=operator-fixture; __host-oaw_session=lower; ${sessionCookie}x=near`,
    Authorization: "Bearer synthetic", [adminHeader]: "synthetic", "X-Forwarded-For": "198.51.100.7", Origin: "http://localhost:3000",
  });
  assert.equal(forwarded().get("Cookie"), `${sessionCookie}=operator-fixture`, "only the exact session cookie is forwarded");
  assert.deepEqual([...forwarded().keys()].sort(), ["accept", "cookie"]);

  for (const ambiguous of [
    `${sessionCookie}=first; ${sessionCookie}=second`,
    `${sessionCookie}=`,
    `${sessionCookie}=bad value`,
    `${sessionCookie}="quoted"`,
    `${sessionCookie}=ok, other=1`,
  ]) {
    await readWith("workspace-collectors", "", { Cookie: ambiguous });
    assert.equal(forwarded().has("Cookie"), false, "ambiguous or malformed sessions send no credential");
  }

  await readWith("workspace-collectors", "", {});
  assert.equal(forwarded().has("Cookie"), false, "a missing session yields an anonymous upstream request");

  const calls = upstream.mock.callCount();
  for (const [source, query] of [["unknown-source", ""], ["workspace-collectors", "?site=a&site=b"], ["workspace-collectors", "?site=a%20b"],
    ["workspace-collectors", "?unexpected=1"], ["metric-catalog", "?site=a&site=b"], ["metric-catalog", "?unexpected=1"]]) {
    const response = await readWith(source, query, { Cookie: `${sessionCookie}=operator-fixture` });
    assert.ok(response.status === 400 || response.status === 404, `${source}${query} fails before any upstream fetch`);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
  }
  assert.equal(upstream.mock.callCount(), calls);
});

test("the operator's upstream refusal stays a refusal and redirects carry no credential onward", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "session_expired" }, { status: 401 }));
  const refused = await readWith("workspace-collectors", "", { Cookie: `${sessionCookie}=operator-fixture` });
  assert.equal(refused.status, 401);
  assert.deepEqual(await refused.json(), { error: "Control Tower API request failed" });
  assert.equal(refused.headers.get("Cache-Control"), "no-store");
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.equal(url.origin, new URL(process.env.OAW_API_ORIGIN ?? "http://127.0.0.1:8000").origin);
  assert.equal(options.redirect, "error");
  assert.equal(new Headers(options.headers).get("Cookie"), `${sessionCookie}=operator-fixture`);

  upstream.mock.mockImplementation(async () => { throw new TypeError("redirect refused"); });
  const redirected = await readWith("workspace-collectors", "", { Cookie: `${sessionCookie}=operator-fixture` });
  assert.equal(redirected.status, 502);
  assert.equal(redirected.headers.get("Cache-Control"), "no-store");
});

test("the metric catalog sends the one selected site upstream as site_id", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ metrics: [] }));
  const selected = await readWith("metric-catalog", "?site=site-a", { Cookie: `${sessionCookie}=operator-fixture` });
  assert.equal(selected.status, 200);
  const [url] = upstream.mock.calls.at(-1).arguments;
  assert.equal(url.pathname, "/api/v1/metrics/catalog");
  assert.deepEqual([...url.searchParams], [["site_id", "site-a"]]);

  await readWith("metric-catalog", "", { Cookie: `${sessionCookie}=operator-fixture` });
  assert.equal(upstream.mock.calls.at(-1).arguments[0].search, "", "an administrator's all-sites catalog names no site");

  const calls = upstream.mock.callCount();
  assert.equal((await readWith("metric-catalog", "?site=bad%20site", {})).status, 400);
  assert.equal(upstream.mock.callCount(), calls);
});
