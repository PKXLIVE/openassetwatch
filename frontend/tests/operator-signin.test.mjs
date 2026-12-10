import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { h, operatorSettings, operatorSignIn, renderToStaticMarkup, scope } from "./panel-fixture.mjs";

const render = (tab) => renderToStaticMarkup(h(operatorSettings.OperatorSettings, { tab, scope }));

test("the standalone sign-in is the one branded presentation, around the operator credentials", () => {
  const html = renderToStaticMarkup(h(operatorSignIn.OperatorSignIn, { target: "/", reason: "anonymous" }));
  assert.match(html, /^<main class="operator-entry" id="main-content"><section class="panel operator-settings operator-signin" aria-labelledby="[^"]+">/);
  const story = html.match(/<div class="signin-story">([\s\S]*?)<\/div><div class="signin-panel">/)?.[1];
  assert.ok(story, "The brand story precedes the sign-in panel.");
  // The existing OpenAssetWatch mark is decorative; the visible name carries the brand.
  assert.match(story, /<img[^>]*alt=""[^>]*src="[^"]*openassetwatch-icon\.png[^"]*"|<img[^>]*src="[^"]*openassetwatch-icon\.png[^"]*"[^>]*alt=""/);
  assert.match(story, /OpenAssetWatch/);
  // The story adds no headings, landmarks or focus stops, so the heading order and tab order stay the panel's.
  assert.doesNotMatch(story, /<h[1-6]|<a |<button|<input|tabindex|role=/);
  const panel = html.slice(html.indexOf('<div class="signin-panel">'));
  assert.match(panel, /<p class="eyebrow">Secure workspace access<\/p><h1 id="[^"]+">Operator sign-in<\/h1>/);
  assert.equal(html.match(/<h[1-6]/g).length, 1);
  assert.equal((html.match(/<form/g) ?? []).length, 1, "The sign-in form is not duplicated.");
  // Settings Account no longer repeats the brand story or a sign-in form.
  assert.doesNotMatch(render("account"), /signin-|operator-signin|name="username"/);
});

test("Site access keeps the standard panel without the sign-in brand story", () => {
  const html = render("access");
  assert.match(html, /^<section class="panel panel-pad operator-settings" aria-labelledby=/);
  assert.doesNotMatch(html, /signin-|operator-signin|openassetwatch-icon/);
});

test("the sign-in presentation uses theme tokens, stacks in narrow shells and adds no motion", async () => {
  const css = await readFile(new URL("../app/globals.css", import.meta.url), "utf-8");
  const lines = css.split(/\r?\n/).filter(line => /\.operator-signin|\.signin-/.test(line));
  assert.ok(lines.length > 0);
  for (const line of lines) {
    assert.doesNotMatch(line, /#[0-9a-f]{3,8}\b|rgba?\(|hsla?\(/i, `Use palette tokens so Light and Dark keep tested contrast: ${line}`);
    assert.doesNotMatch(line, /animation|transition/, line);
    assert.doesNotMatch(line, /backdrop-filter/, "Translucency comes only from the shared glass roles and their fallbacks.");
  }
  assert.match(css, /\.operator-signin \{[^}]*grid-template-columns: minmax\(0, 1\.05fr\) minmax\(0, 1fr\);/);
  assert.match(css, /@container shell \(max-width: 759px\) \{[^@]*\.operator-signin \{ grid-template-columns: minmax\(0, 1fr\);/);
});
