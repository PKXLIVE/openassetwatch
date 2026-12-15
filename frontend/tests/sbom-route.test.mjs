import assert from "node:assert/strict";
import test from "node:test";
import { POST } from "../app/api/dashboard/sbom/route.ts";
import { sbomSubject } from "../app/workspaces/sbom-subject.ts";

test("declaration requests bind the scoped asset ID, never the inventory key", () => {
  const row = { key: "internal-row", cells: { asset_id: "ws", site_id: "lab" } };
  assert.deepEqual(sbomSubject("lab", row), { site: "lab", asset: "ws" });
  assert.equal(sbomSubject("foreign", row), undefined);
  assert.equal(sbomSubject("lab", { ...row, cells: { site_id: "lab" } }), undefined);
  assert.equal(sbomSubject("lab", { cells: { ...row.cells, asset_id: ".." } }), undefined);
});

const session = "__Host-oaw_session=" + "s".repeat(43);
const artifact = "a".repeat(64);
const headers = { Cookie: "other=123; " + session, Origin: "https://oaw.test", "X-OpenAssetWatch-CSRF": "token",
  "Content-Type": "application/json", Authorization: "Bearer denied" };
function post(op, body, extra = {}) {
  return POST(new Request("https://oaw.test/api/dashboard/sbom?site=lab&asset=ws&op=" + op,
    { method: "POST", body, headers: { ...headers, ...extra } }));
}
const ack = { site_id: "lab", asset_id: "ws", artifact_sha256: artifact, generation: 2,
  evidence_type: "declared-only", installation_status: "unknown", applicability: "unknown" };

test("browser previews and imports respect the 64 KiB edge boundary", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(ack));
  for (const op of ["preview", "import&artifact=" + artifact]) {
    assert.equal((await post(op, "x".repeat(65537))).status, 413);
  }
  assert.equal(upstream.mock.callCount(), 0);
  assert.equal((await post("import&artifact=" + artifact, "x".repeat(65536))).status, 200);
});

test("rollback requires current import and its predecessor from authenticated history", async () => {
  const { canRollBack } = await import("../app/workspaces/sbom-subject.ts");
  const graph = { artifact, generation: 3, digest: "abc" };
  const head = { ...graph, action: "import" };
  const previous = { ...head, generation: 2, digest: "def" };
  assert.equal(canRollBack(graph, [head, previous]), true);
  for (const rows of [[head], [{ ...head, action: "rollback" }, previous],
    [{ ...head, digest: "stale" }, previous], [head, { ...previous, artifact: "other" }],
    [head, { ...previous, generation: 1 }], [{ ...head, generation: 4 }, head, previous]]) {
    assert.equal(canRollBack(graph, rows), false);
  }
});

test("history requires a session, CSRF, same-origin context and a closed path", async t => {
  const upstream = t.mock.method(globalThis, "fetch", () => { throw Error(); });
  for (const [op, body, extra, status] of [
    ["history", undefined, { Cookie: "" }, 401], ["history", undefined, { "X-OpenAssetWatch-CSRF": "" }, 403],
    ["history", undefined, { "Sec-Fetch-Site": "cross-site" }, 403], ["history&site=x", undefined, {}, 400],
    ["rollback&artifact=" + artifact + "&generation=0", undefined, {}, 400], ["../import", "{}", {}, 400],
    ["preview", "x".repeat(2097153), {}, 413], ["current&artifact=" + artifact, "{}", {}, 413],
  ]) assert.equal((await post(op, body, extra)).status, status);
  assert.equal(upstream.mock.callCount(), 0);
});

test("import preserves bytes and strips ambient headers", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ ...ack, secret: "hidden" }));
  const res = await post("import&artifact=" + artifact, ' { "x":1 } ');
  assert.deepEqual(await res.json(), { generation: 2 });
  assert.match(res.headers.get("cache-control"), /no-store/);
  const [url, init] = upstream.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/v1/sites/lab/sbom/ws/" + artifact + "/import");
  assert.equal(init.headers.Cookie, session);
  assert.equal(init.headers.Authorization, undefined);
  assert.equal(init.redirect, "error");
  assert.equal(new TextDecoder().decode(init.body), ' { "x":1 } ');
});

test("mismatched site, artifact and unsupported claims stay unavailable", async t => {
  let reply;
  t.mock.method(globalThis, "fetch", async () => Response.json(reply));
  for (const changes of [{ site_id: "other" }, { asset_id: "other" }, { artifact_sha256: "b".repeat(64) },
    { applicability: "safe" }]) {
    reply = { ...ack, ...changes };
    assert.equal((await post("rollback&artifact=" + artifact + "&generation=1")).status, 502);
  }
});

test("history strips actor and payload, current projects declarations and advisory basis", async t => {
  let reply = { ...ack, events: [{ action: "import", generation: 2, artifact_sha256: artifact, digest: artifact,
    format: "SPDX-2.3", revision: null, recorded_at: "now", operator_id: "hidden", payload: "hidden" }], more: false };
  t.mock.method(globalThis, "fetch", async () => Response.json(reply));
  const history = await post("history");
  assert.equal(history.status, 200);
  assert.doesNotMatch(await history.text(), /hidden/);
  reply = { ...ack, correlation_scope: "approved-imports", graph: { site_id: "lab", digest: artifact,
    artifact_sha256: artifact, format: "SPDX-2.3", created: "now", root: "pkg:npm/x@1", edges: [],
    packages: [{ purl: "pkg:npm/x@1", declared: [], concluded: [] }] },
    correlations: [{ purl: "pkg:npm/x@1", advisory_id: "id", basis: "exact-version-listed", source: "vendor",
      catalog_import_id: "import", advisory_checksum: artifact, dependency_depth: 0, range_ids: [] }] };
  const response = await post("current&artifact=" + artifact);
  const body = await response.json();
  assert.equal(body.correlations[0].basis, "exact-version-listed");
  assert.deepEqual(body.packages[0].unspecified, []);
  reply.graph.packages[0].unspecified = ["MIT"];
  const licenses = await (await post("current&artifact=" + artifact)).json();
  assert.deepEqual(licenses.packages[0].unspecified, ["MIT"]);
  assert.deepEqual(licenses.packages[0].declared, []);
  reply.graph.packages[0].unspecified = [null];
  assert.equal((await post("current&artifact=" + artifact)).status, 502);
});

const component = { name: "tool", version: "2", purl: "pkg:npm/tool@2", freshness: "fresh" };
test("asset export binds the session, projects only inventory and never accepts a partial page", async t => {
  const snapshot = { site_id: "lab", asset_id: "ws", components: [{ ...component, secret: "hidden" }], raw: "hidden" };
  let reply = snapshot;
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(reply));
  assert.equal((await post("export", "{}")).status, 413);
  assert.equal((await post("export&site=other")).status, 400);
  assert.equal((await post("export", undefined, { "X-OpenAssetWatch-CSRF": "" })).status, 403);
  assert.equal(upstream.mock.callCount(), 0);
  assert.deepEqual(await (await post("export")).json(), { components: [component] });
  const [url, init] = upstream.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/v1/sites/lab/sbom/ws/export");
  assert.equal(init.method, "POST");
  assert.equal(init.body, undefined);
  assert.equal(init.headers.Cookie, session);
  assert.equal(init.headers["X-OpenAssetWatch-CSRF"], "token");
  for (const changes of [{ site_id: "other" }, { asset_id: "other" }, { more: true }, { truncated: true },
    { total: 2 }, { components: [{ ...component, version: null }] },
    { components: [{ ...component, purl: "pkg:npm/tool@3" }] },
    { components: [{ ...component, purl: "pkg:npm/tool@2?token=hidden" }] }, { components: [{ ...component, name: null }] }, { components: Array(10001).fill(component) }]) {
    reply = { ...snapshot, ...changes };
    assert.equal((await post("export")).status, 502);
  }
  reply = { ...snapshot, components: Array(10000).fill(component) };
  assert.equal((await (await post("export")).json()).components.length, 10000);
  upstream.mock.mockImplementation(async () => new Response("hidden", { status: 403 }));
  const denied = await post("export");
  assert.equal(denied.status, 403);
  assert.doesNotMatch(await denied.text(), /hidden/);
});

test("inventory downloads retain duplicates and omit absent identity fields and private data", async () => {
  const { inventoryDocument } = await import("../app/workspaces/sbom-export.ts");
  const rows = [component, { ...component, name: "abc", version: null, purl: null, raw: "hidden" }, component];
  const cdx = inventoryDocument("cyclonedx", rows);
  assert.equal(cdx.specVersion, "1.6");
  assert.deepEqual(cdx.components.map(c => c.name), ["abc", "tool", "tool"]);
  assert.equal(new Set(cdx.components.map(c => c["bom-ref"])).size, 3);
  assert.equal(cdx.components[1].purl, component.purl);
  assert.equal(cdx.components[1].properties[0].value, "fresh");
  const spdx = inventoryDocument("spdx", rows);
  assert.equal(spdx.spdxVersion, "SPDX-2.3");
  assert.equal(spdx.packages[1].versionInfo, "2");
  assert.equal(spdx.packages[1].externalRefs[0].referenceLocator, component.purl);
  assert.deepEqual(spdx.relationships.map(r => r.relatedSpdxElement), spdx.packages.map(p => p.SPDXID));
  assert.doesNotMatch(JSON.stringify([cdx, spdx]), /hidden|null/);
  assert.throws(() => inventoryDocument("csv", rows));
});

test("site report requires explicit op and rejects asset or cross-site responses", async t => {
  const request = query => POST(new Request("https://oaw.test/api/dashboard/sbom?site=lab&op=" + query,
    { method: "POST", headers }));
  const result = { site_id: "lab", asset_id: null, components: [component] };
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json(result));
  for (const op of ["export", "export-site&asset=ws", "export-site&foo=x", "export-site&site=other"])
    assert.equal((await request(op)).status, 400);
  assert.equal(upstream.mock.callCount(), 0);
  assert.deepEqual(await (await request("export-site")).json(), { components: [component] });
  assert.equal(upstream.mock.calls[0].arguments[0].pathname, "/api/v1/sites/lab/sbom/export-site");
  result.asset_id = "ws";
  assert.equal((await request("export-site")).status, 502);
  result.asset_id = null;
  result.site_id = "other";
  assert.equal((await request("export-site")).status, 502);
});
