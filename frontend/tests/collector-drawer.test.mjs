import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";
import { dashboardUrl, readScope } from "../lib/dashboard.ts";
import { panelDrilldownUrl } from "../lib/panel-families.ts";

const cutoff = "2026-11-30T12:00:00.000Z";
const openedAt = Date.parse("2026-11-30T12:10:00.000Z");
const frontend = new URL("../", import.meta.url).href;
const dashboard = new URL("../app/dashboard.tsx", import.meta.url).href;
const fixtureKey = "__oawCollectorDrawerTest";
const virtualModule = (source) => `data:text/javascript,${encodeURIComponent(source)}`;
const react = JSON.stringify(import.meta.resolve("react"));
const clockModule = virtualModule(`
  export * from ${react};
  import { useState as realUseState } from ${react};
  export function useState(initial) {
    return realUseState(initial === 0 ? globalThis.${fixtureKey}.now : initial);
  }
`);
const link = virtualModule(`
  import { createElement } from ${react};
  export default function Link({ href, children, prefetch, ...props }) {
    return createElement("a", { href, ...props }, children);
  }
`);
const image = virtualModule(`
  import { createElement } from ${react};
  export default function Image(props) { return createElement("img", props); }
`);
const navigation = virtualModule(`
  export const useRouter = () => ({ push() {}, replace() {} });
  export const useSearchParams = () => globalThis.${fixtureKey}.params;
`);
const sources = virtualModule(`
  export const useSource = (path) => globalThis.${fixtureKey}.sources[path.split("?")[0]];
`);

// Supply the mounted client clock and external hook boundaries only. All
// filtering, labels, tables and the DetailDrawer come from production Dashboard.
const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (context.parentURL === dashboard) {
      const mock = { react: clockModule, "next/navigation": navigation, "./data": sources }[specifier];
      if (mock) return { url: mock, shortCircuit: true };
    }
    if (context.parentURL?.startsWith(frontend) && ["next/link", "next/image"].includes(specifier)) {
      return { url: specifier === "next/link" ? link : image, shortCircuit: true };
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
    return { format: "module", shortCircuit: true, source: ts.transpileModule(readFileSync(new URL(url), "utf8"), {
      compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.ESNext },
    }).outputText };
  },
});
const { Dashboard } = await import("../app/dashboard.tsx");
hooks.deregister();

const collector = (agent_id, last_seen_at) => ({
  agent_id, display_name: agent_id, agent_type: "endpoint", site_id: "site-a", last_seen_at,
});
const records = [
  collector("Ten-minute check-in", "2026-11-30T11:50:00.000Z"),
  collector("Boundary check-in", "2026-11-30T11:45:00.000Z"),
  collector("Before boundary", "2026-11-30T11:44:59.999Z"),
  collector("At cutoff", cutoff),
  collector("Later-only check-in", "2026-11-30T12:05:00.000Z"),
  collector("No recorded check-in", null),
  { ...collector("Other site", "2026-11-30T11:50:00.000Z"), site_id: "site-b" },
];

function render(filter = null, panel = true, collectors = records) {
  const source = readScope(new URLSearchParams({ site: "site-a", range: "7d", asOf: cutoff }));
  const target = { view: "collectors", ...(filter && { collector: filter }) };
  const href = panel ? panelDrilldownUrl(source, target) : dashboardUrl(source, { ...target, drawer: true });
  globalThis[fixtureKey] = {
    now: openedAt, params: new URL(href, "http://localhost").searchParams,
    sources: {
      sites: { data: [{ site_id: "site-a", name: "Site A" }] },
      assets: { data: [] }, collectors: { data: collectors },
      active: { data: { items: [], total: 0, truncated: false } },
      acknowledged: { data: { items: [], total: 0, truncated: false } },
    },
  };
  try {
    const html = renderToStaticMarkup(createElement(Dashboard));
    const drawer = html.match(/<dialog\b(?=[^>]*aria-labelledby="drawer-title")[^>]*>([\s\S]*?)<\/dialog>/)?.[1];
    assert.ok(drawer, "production collector drawer is rendered");
    return { html, drawer };
  } finally {
    delete globalThis[fixtureKey];
  }
}
function row(drawer, name) {
  return [...drawer.matchAll(/<tr>([\s\S]*?)<\/tr>/g)]
    .map((match) => match[1]).find((html) => html.includes(`<strong>${name}</strong>`));
}
function labeled(drawer, name, label) {
  const html = row(drawer, name);
  assert.ok(html, `${name} is included`);
  assert.ok(html.includes(`<td>${label}</td>`), `${name} is labeled ${label}`);
}

test("production panel collector drawer filters and labels at the cutoff, not page-open time", () => {
  const { drawer } = render("reporting");
  labeled(drawer, "Ten-minute check-in", "Reporting");
  labeled(drawer, "Boundary check-in", "Reporting");
  labeled(drawer, "At cutoff", "Reporting");
  for (const name of ["Before boundary", "Later-only check-in", "No recorded check-in", "Other site"]) {
    assert.equal(row(drawer, name), undefined, name);
  }
});

test("production collector drawer includes the 15-minute boundary and excludes one millisecond earlier", () => {
  const { drawer } = render();
  labeled(drawer, "Boundary check-in", "Reporting");
  labeled(drawer, "Before boundary", "Stale");
  labeled(render("stale").drawer, "Before boundary", "Stale");
  assert.equal(row(render("stale").drawer, "Boundary check-in"), undefined);
});

test("later-only check-ins are Unknown at cutoff, distinct from no recorded check-in", () => {
  for (const filter of [null, "unknown"]) {
    const { drawer } = render(filter);
    labeled(drawer, "Later-only check-in", "Unknown at cutoff");
    labeled(drawer, "No recorded check-in", "No check-in");
  }
  for (const filter of ["reporting", "stale"]) {
    assert.equal(row(render(filter).drawer, "Later-only check-in"), undefined);
  }
});

test("a single later-only check-in cannot populate either historical reporting or stale results", () => {
  const onlyLater = [collector("Only later", "2026-11-30T12:05:00.000Z")];
  labeled(render(null, true, onlyLater).drawer, "Only later", "Unknown at cutoff");
  for (const filter of ["reporting", "stale"]) {
    const { drawer } = render(filter, true, onlyLater);
    assert.equal(row(drawer, "Only later"), undefined);
    assert.match(drawer, /No collectors match this status at the selected cutoff\./);
    assert.doesNotMatch(drawer, /No enrolled collectors in this scope/);
  }
});

test("an empty site says no collectors are enrolled for both panel and live destinations", () => {
  const otherSite = [{ ...collector("Other site only", cutoff), site_id: "site-b" }];
  for (const panel of [true, false]) {
    for (const filter of [null, "reporting", "stale", "unknown"]) {
      for (const available of [[], otherSite]) {
        const { drawer } = render(filter, panel, available);
        assert.match(drawer, /No enrolled collectors in this scope\./);
        assert.doesNotMatch(drawer, /No collectors match this status/);
      }
    }
  }
});

test("historical no-match copy distinguishes enrolled collectors from an empty site", () => {
  for (const [filter, seen] of [
    ["reporting", "2026-11-30T12:05:00.000Z"],
    ["stale", "2026-11-30T11:50:00.000Z"],
    ["unknown", "2026-11-30T11:50:00.000Z"],
  ]) {
    const { drawer } = render(filter, true, [collector("Enrolled collector", seen)]);
    assert.match(drawer, /No collectors match this status at the selected cutoff\./);
    assert.doesNotMatch(drawer, /No enrolled collectors in this scope/);
  }
});

test("live no-match copy uses the live clock rather than suggesting a historical cutoff", () => {
  const available = [collector("Live stale collector", "2026-11-30T11:50:00.000Z")];
  for (const filter of ["reporting", "unknown"]) {
    const { drawer } = render(filter, false, available);
    assert.match(drawer, /No collectors match this status\./);
    assert.doesNotMatch(drawer, /No enrolled collectors|selected cutoff/);
  }
});

test("panel drawer cutoff leaves the Overview reporting count live", () => {
  const { html, drawer } = render("reporting");
  assert.match(html, /2 of 6 collectors reporting/);
  labeled(drawer, "Ten-minute check-in", "Reporting");
});

test("non-panel collector drawer preserves live status even with an asOf URL", () => {
  const { drawer } = render(null, false);
  labeled(drawer, "Ten-minute check-in", "Stale");
  labeled(drawer, "Boundary check-in", "Stale");
  labeled(drawer, "Later-only check-in", "Reporting");
  assert.equal(row(render("reporting", false).drawer, "Ten-minute check-in"), undefined);
});

test("check-ins after the live snapshot do not count as reporting or as the latest check-in", () => {
  const future = collector("After live snapshot", new Date(openedAt + 1).toISOString());
  const unavailable = render(null, false, [future]);
  assert.match(unavailable.html, /0 of 1 collectors reporting/);
  assert.doesNotMatch(unavailable.html, /Latest check-in /);
  labeled(unavailable.drawer, "After live snapshot", "After snapshot");

  const available = [future, collector("At live snapshot", new Date(openedAt).toISOString()),
    collector("No recorded check-in", null)];
  const reporting = render("reporting", false, available);
  assert.match(reporting.html, /1 of 3 collectors reporting/);
  labeled(reporting.drawer, "At live snapshot", "Reporting");
  assert.equal(row(reporting.drawer, "After live snapshot"), undefined);
  assert.equal(row(render("stale", false, available).drawer, "After live snapshot"), undefined);
  const unknown = render("unknown", false, available).drawer;
  labeled(unknown, "After live snapshot", "After snapshot");
  labeled(unknown, "No recorded check-in", "No check-in");
});
