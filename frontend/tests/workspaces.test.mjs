import assert from "node:assert/strict";
import test from "node:test";
import { GET } from "../app/api/dashboard/[source]/route.ts";
import { readScope } from "../lib/dashboard.ts";
import { checkWorkflowDraft, workflowDrafts } from "../lib/workflow-drafts.ts";
import * as filterControls from "../lib/workspace-filters.ts";
import { browseRows, exportRows, inventoryPage, metricResult, workspaceHref, workspacePages } from "../lib/workspaces.ts";

test("workspace navigation retains only established scope and selects known sections", () => {
  const scope = readScope(new URLSearchParams("site=north%26west&range=7d&asOf=2026-11-30T12%3A00%3A00Z&view=findings&details=1"));
  const url = new URL(workspaceHref(scope, "inventory", "software"), "http://localhost");
  assert.equal(url.pathname, "/workspaces/inventory");
  assert.deepEqual([...url.searchParams.keys()].sort(), ["asOf", "range", "site", "tab"]);
  assert.equal(url.searchParams.get("site"), "north&west");
  assert.ok(workspacePages("inventory").some(({ id }) => id === "software"));
  assert.equal(workspacePages("__proto__"), undefined);
});

test("operator access provides distinct destinations for absent credentials and denied permissions", async () => {
  const { operatorReadFailure } = await import("../lib/operator-access.ts");
  assert.equal(operatorReadFailure(401).tab, "account");
  assert.equal(operatorReadFailure(403).tab, "access");
  assert.notEqual(operatorReadFailure(401).message, operatorReadFailure(403).message);
  assert.equal(operatorReadFailure(503), undefined);
  assert.ok(workspacePages("settings").some(({ id }) => id === "account"));
});

test("inventory scopes, deduplicates, sorts and CSV-escapes rows from live responses", () => {
  const [page] = workspacePages("inventory");
  const { rows } = inventoryPage({
    assets: [
      { asset_key: "a", asset_id: "a", site_id: "north", hostname: "Zulu" },
      { asset_key: "b", asset_id: "b", site_id: "south", hostname: "Cross-site" },
      { asset_key: "c", asset_id: "c", site_id: "north", hostname: '=SUM("1")' },
      { asset_key: "a", asset_id: "a", site_id: "north", hostname: "Duplicate" },
    ],
  }, page, "north");
  assert.deepEqual(rows.map(({ title }) => title), ["Zulu", '=SUM("1")']);
  assert.deepEqual(browseRows(rows, "sum", "title", "asc").map(({ title }) => title), ['=SUM("1")']);
  assert.deepEqual(browseRows(rows, "", "title", "asc").map(({ title }) => title), ['=SUM("1")', "Zulu"]);
  assert.ok(exportRows(rows, page.fields).includes(`"'=SUM(""1"")"`));
  assert.throws(() => inventoryPage({ assets: [{ hostname: "No site binding" }] }, page, "north"));
});

test("new workspace reads preserve upstream auth, bound pagination and reject unsafe request parameters", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response("internal upstream text", { status: 401 }));
  const read = (source, query) => GET(new Request(`http://localhost/api/dashboard/${source}?${query}`, {
    headers: { "X-OpenAssetWatch-Admin-Token": "fake", Authorization: "Bearer fake", Cookie: "session=fake" },
  }), { params: Promise.resolve({ source }) });
  assert.equal((await read("external-scopes", "offset=0")).status, 400);
  assert.equal((await read("software", "site=north&offset=-1")).status, 400);
  assert.equal((await read("software", "site=north&url=https://example.invalid")).status, 400);
  assert.equal(fetch.mock.callCount(), 0);
  assert.equal((await read("software", "site=north&offset=50")).status, 401);
  const [url, options] = fetch.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/v1/components");
  assert.deepEqual(Object.fromEntries(url.searchParams), { site_id: "north", limit: "50", offset: "50" });
  assert.deepEqual([...options.headers.keys()], ["accept"]);
  assert.equal(options.redirect, "error");
});

test("metric reads accept only canonical identifiers and complete UTC windows", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ status: "measured" }));
  const read = query => GET(new Request(`http://localhost/api/dashboard/metric-result?${query}`), {
    params: Promise.resolve({ source: "metric-result" }),
  });
  assert.equal((await read("metric=..%2Fadmin&site=north")).status, 400);
  assert.equal((await read("metric=work.verified&start=2026-11-01T00%3A00%3A00.000Z")).status, 400);
  assert.equal(fetch.mock.callCount(), 0);
  assert.equal((await read("metric=work.verified&site=north")).status, 200);
  const [url] = fetch.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/v1/metrics/work.verified");
  assert.equal(url.search, "?site_id=north");
});

test("workspace filters apply to upstream pages and accept only source-specific values", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ items: [], total: 0 }));
  const read = (source, query) => GET(new Request(`http://localhost/api/dashboard/${source}?${query}`), {
    params: Promise.resolve({ source }),
  });
  assert.equal((await read("findings-list", "status=active&status=resolved")).status, 400);
  assert.equal((await read("findings-list", "severity=unknown")).status, 400);
  assert.equal((await read("findings-list", "known_exploited=false")).status, 400);
  assert.equal((await read("unverified", "verification_state=verified")).status, 400);
  assert.equal(upstream.mock.callCount(), 0);

  assert.equal((await read("findings-list", "site=north&offset=50&status=active&severity=high")).status, 200);
  const [findingsUrl] = upstream.mock.calls[0].arguments;
  assert.deepEqual(Object.fromEntries(findingsUrl.searchParams), {
    site_id: "north", limit: "50", offset: "50", status: "active", severity: "high",
  });
  assert.equal((await read("vulnerabilities", "known_exploited=false&match_status=affected")).status, 200);
  const [vulnerabilitiesUrl] = upstream.mock.calls[1].arguments;
  assert.equal(vulnerabilitiesUrl.searchParams.get("known_exploited"), "false");
  assert.equal(vulnerabilitiesUrl.searchParams.get("match_status"), "affected");
  assert.equal((await read("external-scopes", "site=north&status=expired")).status, 200);
});

test("shareable views retain supported filters, discard duplicates and preserve navigation scope", () => {
  const incoming = new URLSearchParams("severity=high&status=active&status=resolved&known_exploited=true&site=north");
  assert.equal(filterControls.workspaceFilterQuery("findings-list", incoming), "severity=high");
  assert.equal(filterControls.workspaceFilterQuery("vulnerabilities", incoming), "severity=high&known_exploited=true");
  assert.equal(filterControls.workspaceFilterQuery("unverified", new URLSearchParams("verification_state=verified")), "");
  const [all, knownExploited] = filterControls.workspaceQuickViews("vulnerabilities");
  assert.equal(all.query, "");
  assert.equal(knownExploited.query, "known_exploited=true");
  assert.equal(filterControls.workspaceViewHref("/workspaces/findings?site=north&tab=vulnerabilities", knownExploited.query),
    "/workspaces/findings?site=north&tab=vulnerabilities&known_exploited=true");
  assert.deepEqual(filterControls.workspaceQuickViews("workspace-assets"), []);
});

test("workspace asset delivery scopes records on the server and projects only display fields", async (t) => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ assets: [
    { asset_key: "north:a", asset_id: "a", site_id: "north", hostname: "Inventory asset", metadata_json: { internal: "ignored" } },
    { asset_key: "south:b", asset_id: "b", site_id: "south", hostname: "Other site" },
  ] }));
  const response = await GET(new Request("http://localhost/api/dashboard/workspace-assets?site=north"), {
    params: Promise.resolve({ source: "workspace-assets" }),
  });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { assets: [
    { asset_key: "north:a", asset_id: "a", site_id: "north", hostname: "Inventory asset" },
  ] });
});

test("inventory typed filters: closed delivery states, exact bounded free text for platform, OS and source", () => {
  const filters = filterControls.workspaceFilters("workspace-assets");
  assert.deepEqual(filters.map(({ key, label, values, text }) => ({ key, label, values, text })), [
    { key: "platform", label: "Platform", values: [], text: true },
    { key: "os", label: "Operating system", values: [], text: true },
    { key: "observation_source", label: "Observation source", values: [], text: true },
    { key: "delivery_state", label: "Delivery state", values: ["live", "cached-retry"], text: undefined },
  ]);
  const query = input => filterControls.workspaceFilterQuery("workspace-assets", new URLSearchParams(input));
  // Free text is kept exactly: no trimming or case folding, and LIKE metacharacters are plain text.
  assert.equal(new URLSearchParams(query("os=%20Windows%2011&platform=LINUX&observation_source=50%25_off&delivery_state=cached-retry"))
    .toString(), "platform=LINUX&os=+Windows+11&observation_source=50%25_off&delivery_state=cached-retry");
  // Lengths count characters (code points) as the server does: 160 astral characters are 320 UTF-16 code units.
  for (const longest of ["é".repeat(160), "𝔸".repeat(160)]) {
    assert.equal(new URLSearchParams(query(new URLSearchParams({ os: longest }).toString())).get("os"), longest);
  }
  assert.equal(query(new URLSearchParams({ os: "𝔸".repeat(161) }).toString()), "");
  // Out-of-bound, duplicated or control-character values, unknown delivery states and other keys are dropped.
  for (const input of ["os=", `os=${"x".repeat(161)}`, "os=a%00", "os=a%7F", "os=a%C2%85", "os=a%0A", "os=a&os=b",
    "delivery_state=queued", "delivery_state=LIVE", "site_id=north", "authorized_sites=north", "hostname=h"]) {
    assert.equal(query(input), "", input);
  }
  // The shared acceptance rule the completion and the bridge apply.
  const [platform, , , delivery] = filters;
  assert.equal(filterControls.workspaceFilterAccepts(platform, "windows/amd64"), true);
  assert.equal(filterControls.workspaceFilterAccepts(platform, "\ud800"), false);
  assert.equal(filterControls.workspaceFilterAccepts(delivery, "live"), true);
  assert.equal(filterControls.workspaceFilterAccepts(delivery, "windows/amd64"), false);
  assert.deepEqual(filterControls.workspaceFilters("findings-list").map(({ text }) => text), [undefined, undefined]);
});

test("the inventory bridge forwards the selected site and typed filters upstream and nothing else", async (t) => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ assets: [
    { asset_key: "north:a", asset_id: "a", site_id: "north", hostname: "h", os: "Windows 11", observation_source: "x",
      delivery_state: "live", metadata: { private: true } },
    { asset_key: "south:b", asset_id: "b", site_id: "south", hostname: "other site" },
  ] }));
  const read = (query, cookie) => GET(new Request(`http://localhost/api/dashboard/workspace-assets?${query}`,
    { headers: cookie ? { Cookie: cookie } : {} }), { params: Promise.resolve({ source: "workspace-assets" }) });
  for (const query of ["delivery_state=queued", "os=a%00", `os=${"x".repeat(161)}`, "os=", "os=a&os=b", "site_id=south",
    "authorized_sites=south", "sites=south", "offset=50", "hostname=h", "site=no%20such%20site"]) {
    assert.equal((await read(query)).status, 400, query);
  }
  assert.equal(upstream.mock.callCount(), 0);

  const response = await read("site=north&os=Windows%2011&platform=windows%2Famd64&observation_source=50%25_off&delivery_state=live",
    "theme=dark; __Host-oaw_session=session-token; other=value");
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  const [url, init] = upstream.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/v1/control-tower/assets");
  assert.deepEqual([...url.searchParams].sort(), [["delivery_state", "live"], ["observation_source", "50%_off"],
    ["os", "Windows 11"], ["platform", "windows/amd64"], ["site_id", "north"]]);
  assert.equal(init.headers.get("Cookie"), "__Host-oaw_session=session-token");
  // The projection is unchanged: only the listed display fields of the selected site's rows.
  assert.deepEqual(await response.json(), { assets: [{ asset_key: "north:a", asset_id: "a", site_id: "north", hostname: "h" }] });

  // All sites: no site filter is sent; the server's own grants decide the sites.
  assert.equal((await read("os=Windows%2011")).status, 200);
  assert.deepEqual([...upstream.mock.calls[1].arguments[0].searchParams], [["os", "Windows 11"]]);
  assert.equal((await read("")).status, 200);
  assert.equal(upstream.mock.calls[2].arguments[0].search, "");
});

test("metric results preserve zero and require the requested site and time window", () => {
  const start = "2026-11-29T00:00:00.000Z";
  const end = "2026-11-30T00:00:00.000Z";
  const window = { start: Date.parse(start), end: Date.parse(end) };
  const result = {
    metric_id: "work.verified", unit: "findings", status: "measured", status_reasons: [], total: { value: 0 },
    filters: { site_id: "north" }, time_semantics: "window", time_range: { start, end }, computed_at: end,
  };
  assert.equal(metricResult(result, "work.verified", "north", window).value, 0);
  assert.throws(() => metricResult(result, "work.verified", "south", window));
  assert.throws(() => metricResult(result, "work.verified", "north", { ...window, end: window.end + 1000 }));
  assert.throws(() => metricResult({ ...result, computed_at: "2026-11-30T00:00:00" }, "work.verified", "north", window));
  const current = { ...result, time_semantics: "current", time_range: { start: null, end } };
  assert.equal(metricResult(current, "work.verified", "north", null).start, null);
  assert.throws(() => metricResult(current, "work.verified", "north", window));
});

test("verification details keep authoritative reasons and before/after evidence scoped to the record", () => {
  const page = workspacePages("work").find(({ id }) => id === "verification");
  const { rows } = inventoryPage({ items: [
    { finding_id: "a", site_id: "north", reasons: [{ code: "EVIDENCE_STALE", explanation: "Evidence is older than the report." }],
      before_evidence_references: [{ evidence_ref: "before:a", evidence_type: "component", freshness: "fresh" }, { evidence_ref: {} }],
      after_evidence_references: [{ evidence_ref: "after:a", evidence_type: "component", freshness: "stale" }] },
    { finding_id: "b", site_id: "south", after_evidence_references: [{ evidence_ref: "other site" }] },
  ], total: 2 }, page, "north");
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0].review.reasons, [{ code: "EVIDENCE_STALE", explanation: "Evidence is older than the report." }]);
  assert.deepEqual(rows[0].review.groups.map(group => group.items.map(item => [item.reference, item.freshness])),
    [[["before:a", "fresh"]], [["after:a", "stale"]], []]);
});

test("workflow drafts validate local input without claiming a backend operation", () => {
  const report = workflowDrafts.reports;
  assert.equal(checkWorkflowDraft(report, { start: "2026-12-01", end: "2026-11-01", format: "csv" }), "End date must be on or after start date.");
  assert.equal(checkWorkflowDraft(report, { start: "2026-02-31", end: "2026-11-01", format: "csv" }), "Enter a valid Start date.");
  assert.equal(checkWorkflowDraft(report, { start: "2026-12-01", end: "2026-12-10", format: "unknown" }), "Choose a valid Format.");
  assert.equal(checkWorkflowDraft(report, { start: "2026-12-01", end: "2026-12-10", format: "csv" }), undefined);
  assert.equal(checkWorkflowDraft(workflowDrafts.advisor, { question: "  x " }), "Enter at least 3 characters for Question.");
});

test("the metric catalog carries the selected site and accepts unbound catalog rows", () => {
  const metrics = workspacePages("insights").find(page => page.id === "metrics");
  assert.equal(metrics.read.site, "query", "the catalog read forwards the selected site");
  const rows = inventoryPage({ metrics: [{ metric_id: "work.verified", display_name: "Verified work", version: "1" }] }, metrics, "site-a").rows;
  assert.deepEqual(rows.map(row => row.key), ["work.verified"]);
});

test("Sensors requires a site, sends that site upstream and returns only its display fields", async t => {
  const page = workspacePages("inventory").find(item => item.id === "sensors");
  assert.equal(page.read.site, "required");
  let calls = 0;
  t.mock.method(globalThis, "fetch", async url => {
    calls++;
    assert.equal(new URL(url).searchParams.get("site_id"), "north");
    return Response.json({ sensors: [
      { site_id: "north", sensor_id: "one", credential_id: "private" },
      { site_id: "south", sensor_id: "two" },
    ] });
  });
  const ctx = { params: Promise.resolve({ source: "sensors" }) };
  const path = "http://localhost/api/dashboard/sensors";
  assert.equal((await GET(new Request(path), ctx)).status, 400);
  assert.equal(calls, 0);
  const scoped = await GET(new Request(path + "?site=north"), ctx);
  assert.equal(scoped.status, 200);
  assert.deepEqual(await scoped.json(), { sensors: [{ site_id: "north", sensor_id: "one" }] });
  assert.equal(calls, 1);
});
