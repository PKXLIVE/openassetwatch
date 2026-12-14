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
  assert.equal((await response.json()).correlations[0].basis, "exact-version-listed");
});
