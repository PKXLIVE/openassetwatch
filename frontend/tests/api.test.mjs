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
