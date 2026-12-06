import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import test from "node:test";
import { advisorEvidenceHref, readAdvisorResponse } from "../lib/advisor.ts";
import { readScope } from "../lib/dashboard.ts";
import { workspaceSections } from "../lib/workspaces.ts";
import { advisorFixture } from "./advisor-fixture.ts";
import { advisorAnswer, h, renderToStaticMarkup } from "./panel-fixture.mjs";

const scope = readScope(new URLSearchParams("site=site-a&range=7d&asOf=2026-11-27T12:00:00Z"));
const allSites = readScope(new URLSearchParams("range=7d"));
const copy = () => structuredClone(advisorFixture);
const render = (reading, at = scope) => renderToStaticMarkup(h(advisorAnswer.AdvisorAnswer, { reading, scope: at }));

test("the Advisor page states that asking is unavailable for every operator until the scope-safe service exists", () => {
  const page = workspaceSections.find(({ id }) => id === "operations").pages.find(({ id }) => id === "advisor");
  assert.equal(page.blocked.action, "Ask Advisor");
  assert.match(page.blocked.reason, /scope-safe Advisor query service is pending/);
  assert.match(page.blocked.reason, /including signed-in operators/);
  assert.match(page.blocked.reason, /No question is sent/);
  assert.doesNotMatch(page.blocked.reason, /needs an authorized server-side session/, "Signing in alone does not enable the Advisor.");
  assert.equal(page.read, undefined, "The page reads no Advisor data.");
  // The description is visible on load, while the reason sits with the disabled action in the collapsed draft.
  assert.match(page.description, /not available yet/);
  assert.match(page.description, /scope-safe query service/);
});

test("Advisor responses are accepted only when they match the contract and the requested site", () => {
  assert.deepEqual(readAdvisorResponse(copy(), scope), { kind: "answer", response: advisorFixture, site: "site-a" });
  const foreign = copy(); foreign.evidence[1].site_id = "site-b";
  assert.deepEqual(readAdvisorResponse(foreign, scope), { kind: "rejected", reason: "out-of-scope" });
  const foreignSite = copy(); foreignSite.affected_sites = ["site-a", "site-b"];
  assert.deepEqual(readAdvisorResponse(foreignSite, scope), { kind: "rejected", reason: "out-of-scope" });
  for (const change of [
    (r) => { r.advisory_only = false; },
    (r) => { r.authoritative_source = "advisor"; },
    (r) => { r.mode = "cloud"; },
    (r) => { r.data_state = "guessed"; },
    (r) => { r.confidence = 1.5; },
    (r) => { r.evidence[0].authority = "advisor"; },
    (r) => { r.evidence[0].freshness = "new"; },
    (r) => { r.recommended_actions = "act now"; },
    (r) => { r.unexpected = true; },
    (r) => { r.evidence[0].href = "https://example.invalid"; },
    (r) => { r.data_as_of = "not a date"; },
  ]) {
    const body = copy(); change(body);
    assert.deepEqual(readAdvisorResponse(body, scope), { kind: "rejected", reason: "invalid" }, change.toString());
  }
  assert.deepEqual(readAdvisorResponse(null, scope), { kind: "rejected", reason: "invalid" });
});

test("a reading requires exactly one selected site, even when the response itself is valid", () => {
  for (const selection of [allSites, { site: "" }, { site: "   " }, { site: " site-a" }, {}, { site: null }, { site: ["site-a"] }]) {
    assert.deepEqual(readAdvisorResponse(copy(), selection), { kind: "rejected", reason: "no-site" }, JSON.stringify(selection));
  }
});

test("evidence without a recorded site and entities not bound by site evidence are rejected", () => {
  const unbound = [
    (r) => { delete r.evidence[2].site_id; },
    (r) => { r.evidence[2].site_id = null; },
    (r) => { delete r.evidence[0].site_id; },
    (r) => { r.evidence[1].site_id = null; },
    (r) => { r.affected_assets.push("fixture-asset-elsewhere"); },
    (r) => { r.affected_sensors.push("fixture-sensor-elsewhere"); },
  ];
  for (const change of unbound) {
    const body = copy(); change(body);
    assert.deepEqual(readAdvisorResponse(body, scope), { kind: "rejected", reason: "unbound-evidence" }, change.toString());
  }
  const foreignEntity = copy(); foreignEntity.evidence[0].site_id = "site-b";
  assert.deepEqual(readAdvisorResponse(foreignEntity, scope), { kind: "rejected", reason: "out-of-scope" });
});

test("a genuine empty reply stays bound to the site it was requested for", () => {
  const empty = copy(); empty.evidence = []; empty.affected_sites = []; empty.affected_assets = []; empty.affected_sensors = [];
  const reading = readAdvisorResponse(empty, scope);
  assert.equal(reading.kind, "answer");
  assert.equal(reading.site, "site-a");
  const siteB = readScope(new URLSearchParams("site=site-b&range=7d"));
  assert.deepEqual(readAdvisorResponse(empty, siteB).site, "site-b");
  const html = render(reading, siteB);
  assert.match(html, /role="status"/);
  assert.doesNotMatch(html, /No supporting evidence|Advisory answer/);
});

test("unknown keys are rejected even when they name built-in object properties", () => {
  for (const key of ["constructor", "toString", "valueOf", "hasOwnProperty", "isPrototypeOf", "__proto__"]) {
    const top = JSON.parse(JSON.stringify(copy()).replace(/^\{/, `{"${key}":1,`));
    assert.ok(Object.hasOwn(top, key), key);
    assert.deepEqual(readAdvisorResponse(top, scope), { kind: "rejected", reason: "invalid" }, `response.${key}`);
    const nested = JSON.parse(JSON.stringify(copy()).replace('{"evidence_id"', `{"${key}":1,"evidence_id"`));
    assert.deepEqual(readAdvisorResponse(nested, scope), { kind: "rejected", reason: "invalid" }, `evidence.${key}`);
  }
  // Fields must be the object's own: inherited values do not satisfy the contract.
  const { run_id, ...rest } = copy();
  assert.deepEqual(readAdvisorResponse(Object.assign(Object.create({ run_id }), rest), scope), { kind: "rejected", reason: "invalid" });
});

test("evidence links require the selected site and never change it", () => {
  const [finding, observation, freshness] = advisorFixture.evidence;
  const findingHref = new URL(advisorEvidenceHref(scope, finding), "http://x");
  assert.equal(findingHref.pathname, "/");
  assert.equal(findingHref.searchParams.get("view"), "findings");
  assert.equal(findingHref.searchParams.get("finding"), "fixture-alpha");
  assert.equal(findingHref.searchParams.get("site"), "site-a");
  assert.equal(findingHref.searchParams.get("range"), "7d");
  const assetHref = new URL(advisorEvidenceHref(scope, observation), "http://x");
  assert.equal(assetHref.pathname, "/workspaces/inventory");
  assert.equal(assetHref.searchParams.get("tab"), "assets");
  assert.equal(assetHref.searchParams.get("asset"), "fixture-asset-alpha");
  assert.equal(assetHref.searchParams.get("site"), "site-a");
  assert.equal(advisorEvidenceHref(scope, freshness), undefined);
  const siteB = readScope(new URLSearchParams("site=site-b&range=7d"));
  for (const [selection, item, label] of [
    [allSites, finding, "all sites"], [allSites, observation, "all sites"], [{ ...scope, site: "" }, finding, "blank"],
    [{ ...scope, site: "  " }, finding, "whitespace"], [siteB, finding, "foreign item"], [siteB, observation, "foreign item"],
    [scope, { ...finding, site_id: null }, "unbound item"], [scope, { ...observation, site_id: undefined }, "unbound item"],
  ]) assert.equal(advisorEvidenceHref(selection, item), undefined, label);
});

test("the view re-checks the reading against the current scope before rendering anything", () => {
  const reading = readAdvisorResponse(copy(), scope);
  const siteB = readScope(new URLSearchParams("site=site-b&range=7d&asOf=2026-11-27T12:00:00Z"));
  for (const [selection, message] of [[siteB, /outside the selected site scope/], [allSites, /no single site is selected/], [{ ...scope, site: " " }, /no single site is selected/]]) {
    const html = render(reading, selection);
    assert.match(html, /^<div class="message advisor-rejected" role="status">/);
    assert.match(html, message);
    assert.doesNotMatch(html, /<a |Fixture asset Alpha|fixture-alpha|most likely|Advisory answer/);
  }
  // A reading not produced by the reader, or altered after it, is not trusted.
  for (const forged of [
    { kind: "answer", response: copy() },
    { kind: "answer", response: copy(), site: "site-b" },
    { ...reading, response: { ...copy(), evidence: [{ ...advisorFixture.evidence[0], site_id: "site-b" }] } },
    { ...reading, response: { ...copy(), unexpected: true } },
  ]) {
    const html = render(forged, scope);
    assert.match(html, /role="status"/);
    assert.doesNotMatch(html, /<a |most likely|Advisory answer/);
  }
  assert.match(render({ kind: "rejected", reason: "unbound-evidence" }), /not bound to the selected site/);
  assert.match(render({ kind: "rejected", reason: "no-site" }), /no single site is selected/);
});

test("the answer separates deterministic facts, interpretation and human recommendations", () => {
  const html = render(readAdvisorResponse(copy(), scope));
  assert.match(html, /^<section class="panel panel-pad advisor-answer" aria-labelledby="[^"]+">/);
  const headings = Array.from(html.matchAll(/<h([23])[^>]*>([^<]+)<\/h\1>/g), ([, level, text]) => `${level}:${text}`);
  assert.deepEqual(headings, ["2:Advisory answer", "3:Deterministic facts", "3:Advisor interpretation", "3:For human review", "3:Warnings", "3:Limitations"]);
  const facts = html.slice(html.indexOf("Deterministic facts"), html.indexOf("Advisor interpretation"));
  const interpretation = html.slice(html.indexOf("Advisor interpretation"), html.indexOf("For human review"));
  const review = html.slice(html.indexOf("For human review"), html.indexOf("Warnings"));
  // Facts carry recorded evidence and authority; the generated answer appears only under interpretation.
  for (const item of advisorFixture.evidence) assert.ok(facts.includes(item.summary), item.evidence_id);
  assert.match(facts, /Deterministic engine/);
  assert.match(facts, /Normalized evidence · authenticated endpoint/);
  assert.match(facts, /href="\/\?view=findings&amp;site=site-a&amp;range=7d&amp;asOf=2026-11-27T12%3A00%3A00.000Z&amp;finding=fixture-alpha"/);
  assert.match(facts, /href="\/workspaces\/inventory\?[^"]*tab=assets[^"]*asset=fixture-asset-alpha"/);
  assert.doesNotMatch(facts, /most likely remediation priority/);
  assert.match(interpretation, /most likely remediation priority/);
  assert.match(interpretation, /Advisory only/);
  assert.match(interpretation, /Confidence 72%/);
  for (const action of advisorFixture.recommended_actions) assert.ok(review.includes(action));
  assert.match(review, /not applied automatically/);
  // Provider and data state are disclosed; the default deterministic mode reads as the no-model fallback.
  assert.match(html, /Deterministic demo mode · no language model/);
  assert.match(html, /Demonstration data/);
  assert.match(html, /Data as of <time dateTime="2026-11-27T12:00:00.000Z">2026-11-27 12:00 UTC<\/time>/);
  // Presentation only: no controls, forms or live regions.
  assert.doesNotMatch(html, /<button|<form|<input|<textarea|aria-live|role="alert"/);
});

test("provider modes and empty evidence are disclosed without inventing facts", () => {
  const local = copy(); local.mode = "local"; local.provider = "fixture-local-runtime"; local.data_state = "live";
  assert.match(render(readAdvisorResponse(local, scope)), /Local model · fixture-local-runtime/);
  const external = copy(); external.mode = "external"; external.provider = "fixture-external";
  assert.match(render(readAdvisorResponse(external, scope)), /External provider · fixture-external · evidence left this deployment/);
  const empty = copy(); empty.evidence = []; empty.affected_sites = []; empty.affected_assets = []; empty.affected_sensors = [];
  const html = render(readAdvisorResponse(empty, scope));
  assert.match(html, /No supporting evidence was returned\./);
  assert.doesNotMatch(html, /<a /);
});

test("a rejected response shows the reason and none of its content", () => {
  const foreign = copy(); foreign.evidence[0].site_id = "site-b";
  const html = render(readAdvisorResponse(foreign, scope));
  assert.match(html, /<div class="message advisor-rejected" role="status">/);
  assert.match(html, /outside the selected site scope/);
  assert.doesNotMatch(html, /Fixture asset Alpha|most likely/);
  assert.match(render({ kind: "rejected", reason: "invalid" }), /did not match the Advisor response contract/);
});

test("the application sends no Advisor request and mounts no fixture answer", async () => {
  const root = new URL("../", import.meta.url);
  const files = [];
  for (const dir of ["app", "lib"]) {
    for (const entry of await readdir(new URL(dir + "/", root), { recursive: true })) if (/\.(ts|tsx)$/.test(entry)) files.push(`${dir}/${entry.replaceAll("\\", "/")}`);
  }
  for (const file of files) {
    const source = await readFile(new URL(file, root), "utf8");
    assert.doesNotMatch(source, /ai\/advisor|advisor\/query|provider-status/, `${file} must not call the Advisor service`);
    assert.doesNotMatch(source, /advisor-fixture/, `${file} must not import synthetic Advisor data`);
  }
  const importers = [];
  for (const file of files) if (file !== "app/advisor-answer.tsx" && /from "[^"]*advisor-answer"/.test(await readFile(new URL(file, root), "utf8"))) importers.push(file);
  assert.deepEqual(importers, [], "The answer view is not mounted until a validated in-scope source exists.");
});

test("the Advisor answer styles use palette tokens and add no motion or blur", async () => {
  const css = await readFile(new URL("../app/globals.css", import.meta.url), "utf-8");
  const lines = css.split(/\r?\n/).filter(line => /\.advisor-/.test(line));
  assert.ok(lines.length > 0);
  for (const line of lines) {
    assert.doesNotMatch(line, /#[0-9a-f]{3,8}\b|rgba?\(|hsla?\(/i, line);
    assert.doesNotMatch(line, /animation|transition|backdrop-filter/, line);
  }
});
