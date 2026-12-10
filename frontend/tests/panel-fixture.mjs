import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { registerHooks } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createElement as h } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";
import { dashboardUrl, readScope } from "../lib/dashboard.ts";
import { panelFindingResults } from "../lib/panel-families.ts";
import { readAdvisorResponse } from "../lib/advisor.ts";
import { advisorFixture } from "./advisor-fixture.ts";

// Node's test runner strips types but does not transform the application's TSX.
const frontend = new URL("../", import.meta.url).href;
const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (context.parentURL?.startsWith(frontend) && specifier === "next/image") {
      // The CommonJS entry exposes the component as `default` on its exports, as Next's bundler unwraps it.
      const { url } = next("next/image.js", context);
      return { url: `data:text/javascript,${encodeURIComponent(`import m from ${JSON.stringify(url)}; export default m.default ?? m;`)}`, shortCircuit: true };
    }
    if (context.parentURL?.startsWith(frontend) && /^next\/(link|navigation)$/.test(specifier)) {
      return next(`${specifier}.js`, context);
    }
    if (context.parentURL?.startsWith(frontend) && /^\.\.?\//.test(specifier) && !/\.[a-z]+$/i.test(specifier)) {
      for (const extension of [".ts", ".tsx"]) {
        const candidate = new URL(specifier + extension, context.parentURL);
        if (ts.sys.fileExists(fileURLToPath(candidate))) return next(candidate.href, context);
      }
    }
    return next(specifier, context);
  },
  load(url, context, next) {
    if (!url.startsWith(frontend) || !url.endsWith(".tsx")) return next(url, context);
    const source = readFileSync(new URL(url), "utf8");
    return { format: "module", shortCircuit: true, source: ts.transpileModule(source, {
      compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.ESNext },
    }).outputText };
  },
});
const panels = await import("../app/panel-families.tsx");
const tableSkeleton = await import("../app/table-skeleton.tsx");
const themeSelector = await import("../app/theme-toggle.tsx");
const operatorSettings = await import("../app/workspaces/operator-settings.tsx");
const operatorSignIn = await import("../app/operator-signin.tsx");
const advisorAnswer = await import("../app/advisor-answer.tsx");
export const { HeaderControls } = await import("../app/header-controls.tsx");
export const { AdvisorLauncher } = await import("../app/advisor-launcher.tsx");
hooks.deregister();

const scope = readScope(new URLSearchParams("view=findings&site=site-a&range=7d&asOf=2026-11-27T12:00:00Z&severity=high"));
const startQuery = dashboardUrl(scope);
const findings = [
  { finding_id: "fixture-alpha", title: "Fixture finding Alpha", site_id: "site-a", severity: "high", first_seen_at: "2026-11-20T13:00:00Z" },
  { finding_id: "fixture-beta", title: "Fixture finding Beta", site_id: "site-a", severity: "high", first_seen_at: "2026-11-25T15:00:00Z" },
  { finding_id: "fixture-low", title: "Fixture finding Low", site_id: "site-a", severity: "low", first_seen_at: "2026-11-20T14:00:00Z" },
  { finding_id: "fixture-other-site", title: "Fixture finding at site B", site_id: "site-b", severity: "high", first_seen_at: "2026-11-20T15:00:00Z" },
  { finding_id: "fixture-old", title: "Fixture finding outside the range", site_id: "site-a", severity: "high", first_seen_at: "2026-11-19T12:00:00Z" },
];

function findingTable(scope, rows) {
  return h(panels.TablePanel, {
    title: "Matching findings", scope, headers: ["Finding", "Severity"],
    rows: rows.map(({ finding_id, title, severity }) => ({
      id: finding_id, cells: [{ content: title }, { content: severity }],
      drilldown: { label: `Open ${title}`, target: { view: "findings", finding: finding_id } },
    })),
  });
}

function overview(scope, rows) {
  return h("div", { className: "fixture-grid" },
    h(panels.MetricSummaryPanel, {
      title: "Open findings", value: rows.length, scope, drilldown: { view: "findings" },
      state: "stale", freshness: "2026-11-27T11:42:00Z", note: "Synthetic collection is delayed.",
    }),
    h(panels.TimeSeriesPanel, { title: "Findings by interval", scope, maxPoints: 2, points: [
      { id: "interval-0", label: "First interval", value: 1, quality: ["late", "backfilled"], drilldown: { view: "findings", bucket: 0 } },
      { id: "interval-1", label: "Second interval", value: null, quality: ["incomplete"] },
      { id: "interval-4", label: "Fifth interval", value: 1, drilldown: { view: "findings", bucket: 4 } },
    ] }),
    h(panels.RankedBarPanel, { title: "Findings by severity", scope, values: [
      { id: "high", label: "High", value: rows.length, drilldown: { view: "findings", severity: "high" } },
      { id: "low", label: "Low", value: 0, drilldown: { view: "findings", severity: "low" } },
    ] }),
    h(panels.CompositionPanel, { title: "First interval share", scope, denominator: 2, limit: 1, values: [
      { id: "other", label: "Other", value: 1, drilldown: { view: "findings", bucket: 0 } },
      { id: "later", label: "Remaining intervals", value: 1 },
    ] }),
    findingTable(scope, [...rows].reverse()),
    h(panels.StatusMatrixPanel, { title: "Coverage checks", scope, rows: [{
      id: "site-a", label: "Fixture site A", entries: [{
        id: "interval-0", label: "High severity, first interval", status: "late",
        drilldown: { view: "findings", severity: "high", bucket: 0 },
      }],
    }] }),
  );
}

const css = readFileSync(new URL("../app/globals.css", import.meta.url), "utf8");

function startFixture(port = 3410) {
  return createServer((request, response) => {
    const url = new URL(request.url, "http://127.0.0.1");
    if (url.pathname === "/style.css") {
      response.writeHead(200, { "Content-Type": "text/css; charset=utf-8" }).end(css);
      return;
    }
    if (url.pathname === "/advisor") {
      // Synthetic Advisor answer review: ?theme=light|dark&state=answer|out-of-scope&site=site-a
      const theme = url.searchParams.get("theme") === "dark" ? "dark" : "light";
      const selection = readScope(new URLSearchParams({ site: url.searchParams.get("site") ?? "site-a", range: "7d", asOf: "2026-11-27T12:00:00Z" }));
      const body = structuredClone(advisorFixture);
      if (url.searchParams.get("state") === "out-of-scope") body.evidence[0].site_id = "site-b";
      const markup = renderToStaticMarkup(h("main", { className: "fixture" }, h("h1", null, "Synthetic Advisor answer review fixture"),
        h(advisorAnswer.AdvisorAnswer, { reading: readAdvisorResponse(body, selection), scope: selection })));
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(
        `<!doctype html><html lang="en" data-theme="${theme}" data-theme-preference="${theme}"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Advisor review fixture</title><link rel="stylesheet" href="/style.css"><style>.fixture{max-width:1100px;margin:auto;padding:16px;display:grid;gap:12px}</style><body>${markup}</body></html>`);
      return;
    }
    if (url.pathname !== "/") { response.writeHead(404).end(); return; }
    if (!url.search) { response.writeHead(302, { Location: startQuery }).end(); return; }

    const selection = readScope(url.searchParams);
    const rows = panelFindingResults(findings, selection);
    const selected = rows[0];
    const content = selection.finding
      ? h("p", { id: "finding-detail" }, selected?.title ?? "No matching finding")
      : selection.drawer ? findingTable(selection, rows) : overview(selection, rows);
    const body = renderToStaticMarkup(h("main", { className: "fixture" },
      h("h1", null, "Synthetic panel-family review fixture"),
      h("p", null, `Site ${selection.site} · Range ${selection.range} · As of ${selection.asOf === null ? "Unknown" : new Date(selection.asOf).toISOString()} · Severity ${selection.severity ?? "all"}`),
      content));
    response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(
      `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Panel review fixture</title><link rel="stylesheet" href="/style.css"><style>.fixture{max-width:1200px;margin:auto;padding:16px}.fixture-grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(min(340px,100%),1fr))}.fixture-grid>section{min-width:0}</style><body>${body}</body></html>`);
  }).listen(port, "127.0.0.1");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = startFixture(Number(process.argv[2] ?? 3410));
  server.once("listening", () => console.log(`Synthetic fixture at http://127.0.0.1:${server.address().port}`));
}

export { advisorAnswer, findings, h, operatorSettings, operatorSignIn, panels, renderToStaticMarkup, scope, startFixture, tableSkeleton, themeSelector };
