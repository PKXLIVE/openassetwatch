import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { h, renderToStaticMarkup, tableSkeleton, themeSelector } from "./panel-fixture.mjs";

test("loading placeholders keep column geometry and stay out of the accessibility tree", () => {
  const html = renderToStaticMarkup(h(tableSkeleton.TableSkeleton, { columns: ["", "Record", "Site", "Last seen"], rows: 3 }));
  assert.match(html, /^<div class="table-scroll table-skeleton" aria-hidden="true">/);
  assert.equal(html.match(/<th /g).length, 4);
  assert.equal(html.match(/<tr>/g).length, 4);
  assert.equal(html.match(/class="skeleton-bar"/g).length, 12);
  assert.doesNotMatch(html, /role="status"|aria-live|tabindex/);
});

test("the theme selector offers Light, Dark and System and checks none before hydration", () => {
  const html = renderToStaticMarkup(h(themeSelector.ThemeSelector));
  assert.match(html, /role="radiogroup" aria-label="Color theme"/);
  assert.deepEqual(Array.from(html.matchAll(/data-preference="(\w+)"/g), ([, value]) => value), ["light", "dark", "system"]);
  assert.deepEqual(Array.from(html.matchAll(/<span class="visually-hidden">(\w+)<\/span>/g), ([, label]) => label), ["Light", "Dark", "System"]);
  assert.equal(html.match(/type="radio"/g).length, 3);
  assert.doesNotMatch(html, /checked/);
});

test("decorative motion is gated, glass has an opaque fallback, and spectrum colors stay decorative", async () => {
  const css = await readFile(new URL("../app/globals.css", import.meta.url), "utf-8");
  const outsideMotionQueries = css.replace(/@media \(prefers-reduced-motion: no-preference\) \{[\s\S]*?\n\}/g, "");
  assert.doesNotMatch(outsideMotionQueries, /(animation|transition)\s*:/, "Animation and transitions belong in no-preference blocks.");
  assert.match(css, /@supports not \(\(backdrop-filter: blur\(1px\)\) or \(-webkit-backdrop-filter: blur\(1px\)\)\) \{\s*:root \{ --glass-surface: var\(--surface\); --glass-strong: var\(--surface\); --glass-sidebar: var\(--sidebar\);/);
  assert.match(css, /@media \(prefers-reduced-transparency: reduce\)/);
  // Spectrum tokens only decorate panel edges; text, marks and status keep their tested roles.
  const uses = Array.from(css.matchAll(/^[^\n]*var\(--spectrum-[a-z]+\)[^\n]*$/gm), ([line]) => line);
  assert.ok(uses.length > 0);
  for (const line of uses) assert.match(line, /--panel-accent|\.panel::before/, line);
  // Form fields expose a boundary that meets the tested 3:1 control target.
  assert.doesNotMatch(css, /min-height: 44px; padding: 7px 9px; border: 1px solid var\(--line\)/);
});

test("the sticky topbar has its own surface role that turns opaque in both fallbacks", async () => {
  const css = await readFile(new URL("../app/globals.css", import.meta.url), "utf-8");
  const rule = (selector) => css.match(new RegExp(`^${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} \\{([^}]*)\\}`, "m"))?.[1] ?? "";
  const block = (opener) => css.slice(css.indexOf(opener)).match(/\{\s*:root \{([^}]*)\}/)?.[1] ?? "";
  // The default keeps the translucent canvas treatment and the shared blur.
  assert.match(css.slice(0, css.indexOf(":root[data-theme=\"dark\"]")), /--topbar-surface: color-mix\(in srgb, var\(--canvas\) 90%, transparent\);/);
  assert.match(css, /--topbar-backdrop: blur\(var\(--glass-blur\)\);/);
  const backdrop = rule(".topbar::before");
  assert.match(backdrop, /background: var\(--topbar-surface\);/);
  assert.match(backdrop, /backdrop-filter: var\(--topbar-backdrop\);/);
  assert.doesNotMatch(backdrop, /color-mix|blur\(/, "The topbar paints only through its surface role.");
  // Without blur support the surface is opaque canvas.
  assert.match(block("@supports not ((backdrop-filter: blur(1px))"), /--topbar-surface: var\(--canvas\);/);
  // With reduced transparency the surface is opaque canvas and the blur is off.
  const reduced = block("@media (prefers-reduced-transparency: reduce)");
  assert.match(reduced, /--topbar-surface: var\(--canvas\);/);
  assert.match(reduced, /--topbar-backdrop: none;/);
});
