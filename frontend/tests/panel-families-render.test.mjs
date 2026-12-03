import assert from "node:assert/strict";
import test from "node:test";
import { readScope } from "../lib/dashboard.ts";
import { panelFindingResults } from "../lib/panel-families.ts";
import { findings, h, panels, renderToStaticMarkup, scope } from "./panel-fixture.mjs";

const finding = (finding) => ({ view: "findings", finding });
const hrefs = (html) => Array.from(html.matchAll(/href="([^"]+)"/g), ([, href]) =>
  readScope(new URL(href.replaceAll("&amp;", "&"), "http://localhost").searchParams));
const render = (panel, props) => renderToStaticMarkup(h(panel, { title: "Fixture panel", scope, ...props }));

test("a metric opens the scoped findings population and displays measurement time with quality", () => {
  const html = render(panels.MetricSummaryPanel, {
    value: 0, state: "stale", freshness: "2026-11-20T12:00:00Z", note: "Fixture data is delayed.",
    drilldown: { view: "findings" },
  });
  assert.deepEqual(hrefs(html), [scopeFor({})]);
  assert.match(html, /Showing a stale measurement/);
  assert.match(html, /Fixture data is delayed/);
  assert.match(html, /<time[^>]*>2026-11-20T12:00:00Z<\/time>/);
});

test("a series mark and its accessible data link open the same bucket", () => {
  const html = render(panels.TimeSeriesPanel, {
    points: [
      { id: "early", label: "Early", value: 1, quality: ["late", "backfilled"], drilldown: { view: "findings", bucket: 0 } },
      { id: "gap", label: "Gap", value: null, quality: ["incomplete"] },
      { id: "late", label: "Late", value: 2 },
    ],
    maxPoints: 1,
  });
  assert.deepEqual(hrefs(html), [scopeFor({ bucket: 0 }), scopeFor({ bucket: 0 })]);
  assert.match(html, /omits 1 segment/);
  assert.match(html, /role="region"[^>]*tabindex="0"[^>]*aria-label="Fixture panel values"/);
  assert.match(html, /Late, Backfilled/);
  assert.match(html, /No measurement<\/td><td>Incomplete/);
});

test("ranked bars use a typed category destination and disclose excluded values", () => {
  const html = render(panels.RankedBarPanel, {
    values: [
      { id: "high", label: "Renamed category", value: 2, drilldown: { view: "findings", severity: "high" } },
      { id: "invalid", label: "Invalid", value: -1 },
    ],
  });
  assert.deepEqual(hrefs(html), [scopeFor({})]);
  assert.match(html, /Excluded 1 invalid value/);
});

test("composition links a source Other category while the grouped remainder is plain text", () => {
  const html = render(panels.CompositionPanel, {
    values: [
      { id: "other", label: "Other", value: 80, drilldown: { view: "findings", bucket: 0 } },
      { id: "smaller", label: "Smaller", value: 60 },
    ],
    limit: 1, denominator: 100,
  });
  assert.deepEqual(hrefs(html), [scopeFor({ bucket: 0 })]);
  assert.match(html, /Category counts exceed the supplied total/);
  assert.match(html, /80 \(Share unavailable\)/);
  assert.match(html, /60 \(Share unavailable\)/);
});

test("reordered table rows retain the correct entity targets", () => {
  const rows = ["alpha", "beta"].map((id) => ({
    id, cells: [{ content: "Same display label" }], drilldown: { label: `Open ${id}`, target: finding(id) },
  }));
  const first = render(panels.TablePanel, { headers: ["Finding"], rows });
  const reordered = render(panels.TablePanel, { headers: ["Finding"], rows: [...rows].reverse() });
  assert.deepEqual(hrefs(first), [scopeFor({ finding: "alpha" }), scopeFor({ finding: "beta" })]);
  assert.deepEqual(hrefs(reordered), [scopeFor({ finding: "beta" }), scopeFor({ finding: "alpha" })]);
  assert.match(reordered, /role="region"[^>]*tabindex="0"[^>]*aria-label="Fixture panel data"/);
});

test("a matrix cell retains both selected dimensions and active scope", () => {
  const html = render(panels.StatusMatrixPanel, {
    scope: { ...scope, severity: null },
    rows: [{ id: "site-a", label: "Fixture site", entries: [{
      id: "bucket-0", label: "First bucket", status: "late",
      drilldown: { view: "findings", severity: "high", bucket: 0 },
    }] }],
  });
  assert.deepEqual(hrefs(html), [scopeFor({ bucket: 0 })]);
  assert.deepEqual(panelFindingResults(findings, hrefs(html)[0]).map(({ finding_id }) => finding_id), ["fixture-alpha"]);
  assert.match(html, /role="region"[^>]*tabindex="0"[^>]*aria-label="Fixture panel status table"/);
});

test("scoped finding results constrain detail and population to the same records", () => {
  const ids = (changes) => panelFindingResults(findings, scopeFor(changes)).map(({ finding_id }) => finding_id);
  assert.deepEqual(ids({}), ["fixture-alpha", "fixture-beta"]);
  assert.deepEqual(ids({ finding: "fixture-alpha", bucket: 0 }), ["fixture-alpha"]);
  for (const finding of ["fixture-beta", "fixture-low", "fixture-other-site", "fixture-old"]) {
    assert.deepEqual(ids({ finding, bucket: 0 }), []);
  }
});

test("panel links reject a different site, a replaced filter, or a destination that drops a filter", () => {
  for (const target of [
    { view: "findings", site: "outside" },
    { view: "findings", severity: "low" },
    { view: "assets", asset: "arbitrary" },
    { view: "findings", bucket: 6 },
    { view: "findings", range: "30d" },
    { view: "findings", asOf: null },
  ]) {
    assert.deepEqual(hrefs(render(panels.MetricSummaryPanel, { value: 3, drilldown: target })), []);
  }
  assert.deepEqual(hrefs(render(panels.MetricSummaryPanel, {
    scope: { ...scope, site: "" }, value: 3, drilldown: { view: "findings", site: "site-a" },
  })), [scopeFor({})]);
});

test("empty panels show a message and an error panel hides stale row limits", () => {
  for (const [panel, props] of [
    [panels.TimeSeriesPanel, { points: [] }],
    [panels.RankedBarPanel, { values: [] }],
    [panels.CompositionPanel, { denominator: 10, values: [] }],
    [panels.TablePanel, { headers: [], rows: [] }],
    [panels.StatusMatrixPanel, { rows: [] }],
  ]) {
    assert.match(render(panel, props), /No records/);
  }
  const rows = ["alpha", "beta"].map((id) => ({ id, cells: [{ content: id }] }));
  const error = render(panels.TablePanel, { headers: ["Finding"], rows, state: "error", maxRows: 1 });
  assert.doesNotMatch(error, /Showing 1 of 2/);
});

function scopeFor(changes) {
  return { ...scope, ...changes, drawer: true };
}
