import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import test from "node:test";
import { advisorAuthorityKey, advisorEntitlement, advisorEvidenceHref, advisorQueryFailure, advisorReplyIsCurrent, advisorSequence,
  readAdvisorFindings, readAdvisorQueryBody, readAdvisorResponse } from "../lib/advisor.ts";
import { readScope } from "../lib/dashboard.ts";
import { workspaceSections } from "../lib/workspaces.ts";
import { advisorFixture } from "./advisor-fixture.ts";
import { advisorAnswer, h, renderToStaticMarkup } from "./panel-fixture.mjs";

const scope = readScope(new URLSearchParams("site=site-a&range=7d&asOf=2026-11-27T12:00:00Z"));
const allSites = readScope(new URLSearchParams("range=7d"));
const copy = () => structuredClone(advisorFixture);
const render = (reading, at = scope) => renderToStaticMarkup(h(advisorAnswer.AdvisorAnswer, { reading, scope: at }));
const finding = "fnd_" + "5".repeat(32);
const instant = seconds => new Date(Date.now() + seconds * 1000).toISOString();
const session = (overrides = {}) => ({
  account: { operator_id: "opr_" + "1".repeat(32), username: "rita", display_name: "Rita", must_change_password: false },
  administrator: false, global_permissions: [], csrf_token: "session-csrf",
  sites: [{ site_id: "site-a", name: "Site A", role: "responder", permissions: ["inventory.read", "advisor.query"] },
    { site_id: "site-v", name: "Site V", role: "viewer", permissions: ["inventory.read"] }],
  authenticated_at: instant(0), idle_expires_at: instant(1800), expires_at: instant(28800), ...overrides,
});

test("the Advisor page asks the deterministic service for one selected site and reads no list data", () => {
  const page = workspaceSections.find(({ id }) => id === "operations").pages.find(({ id }) => id === "advisor");
  assert.equal(page.blocked, undefined, "Asking is available to an entitled operator.");
  assert.equal(page.read, undefined, "The page reads no Advisor list data.");
  assert.match(page.description, /selected site/);
  assert.match(page.description, /recorded/);
});

test("the request body carries only the question, the selected site and an explicit finding", () => {
  assert.deepEqual(readAdvisorQueryBody({ question: "  Does this affect host-b?  ", site_id: "site-a", finding_id: finding }),
    { question: "Does this affect host-b?", site_id: "site-a", finding_id: finding });
  assert.deepEqual(readAdvisorQueryBody({ question: "Summarize this site.", site_id: "site-a" }),
    { question: "Summarize this site.", site_id: "site-a" });
  for (const body of [
    null, [], "question", { question: "Why?", site_id: "site-a", asset_id: "host-b" },
    { question: "Why?", site_id: "site-a", provider: "external" }, { question: "Why?", site_id: "site-a", base_url: "https://x.invalid" },
    { question: "Why?", site_id: "site-a", tools: ["x"] }, { question: "Why?", site_id: "site-a", api_key: "k" },
    { question: "Why?" }, { question: "Why?", site_id: "" }, { question: "Why?", site_id: "site a" }, { question: "Why?", site_id: "x".repeat(129) },
    { question: "x", site_id: "site-a" }, { question: "x".repeat(501), site_id: "site-a" }, { question: 7, site_id: "site-a" },
    { question: "Why?", site_id: "site-a", finding_id: "fnd_" + "A".repeat(32) }, { question: "Why?", site_id: "site-a", finding_id: "finding-1" },
    { question: "Why?", site_id: "site-a", finding_id: "" }, Object.assign(Object.create({ asset_id: "x" }), { question: "Why?", site_id: "site-a" }),
  ]) assert.equal(readAdvisorQueryBody(body), undefined, JSON.stringify(body));
});

test("asking requires the advisor permission on the one selected site; administrators hold it globally", () => {
  assert.equal(advisorEntitlement(session(), "site-a"), "entitled");
  assert.equal(advisorEntitlement(session(), "site-v"), "denied", "a viewer grant does not include asking");
  assert.equal(advisorEntitlement(session(), "site-x"), "denied", "an ungranted site is denied");
  assert.equal(advisorEntitlement(session(), ""), "no-site");
  assert.equal(advisorEntitlement(undefined, "site-a"), "anonymous");
  assert.equal(advisorEntitlement(session({ sites: [], administrator: true, global_permissions: ["advisor.query"] }), "site-x"), "entitled");
  assert.equal(advisorEntitlement(session({ sites: [], administrator: true, global_permissions: [] }), "site-x"), "denied");
  assert.equal(advisorEntitlement(session({ account: { ...session().account, must_change_password: true } }), "site-a"), "password-change");
});

test("failures map to a state without relaying server detail", () => {
  assert.equal(advisorQueryFailure(401, { code: "authentication_required", detail: "x" }), "anonymous");
  assert.equal(advisorQueryFailure(401, { code: "session_expired" }), "expired");
  assert.equal(advisorQueryFailure(403, { code: "csrf_failed" }), "csrf");
  assert.equal(advisorQueryFailure(403, { code: "permission_denied" }), "denied");
  assert.equal(advisorQueryFailure(404, { detail: "site not found" }), "not-found");
  assert.equal(advisorQueryFailure(400, { code: "ambiguous_scope" }), "invalid");
  assert.equal(advisorQueryFailure(422, {}), "invalid");
  assert.equal(advisorQueryFailure(429, {}), "unavailable");
  assert.equal(advisorQueryFailure(502, { detail: "private upstream" }), "unavailable");
  assert.equal(advisorQueryFailure(0, undefined), "offline");
});

test("the authority key changes with identity, sign-in or any grant, and ignores session timing", () => {
  const base = session();
  const key = advisorAuthorityKey(base);
  assert.equal(advisorAuthorityKey(undefined), "anonymous");
  // Reading the session again moves its idle deadline and keeps its token; neither is an authority change.
  assert.equal(advisorAuthorityKey({ ...base, idle_expires_at: instant(1700), csrf_token: "same-session-other-read" }), key);
  assert.equal(advisorAuthorityKey({ ...base, global_permissions: ["b", "a"] }), advisorAuthorityKey({ ...base, global_permissions: ["a", "b"] }));
  for (const [label, changed] of [
    ["another operator", { ...base, account: { ...base.account, operator_id: "opr_" + "2".repeat(32), username: "omar" } }],
    ["a new sign-in", { ...base, authenticated_at: instant(5) }],
    ["administrator demoted", { ...session({ administrator: true, global_permissions: ["advisor.query"] }) }],
    ["global permission removed", { ...base, administrator: true }],
    ["global permissions changed", { ...base, global_permissions: ["audit.read"] }],
    ["password change required", { ...base, account: { ...base.account, must_change_password: true } }],
    ["site role changed", { ...base, sites: [{ ...base.sites[0], role: "viewer", permissions: ["inventory.read"] }, base.sites[1]] }],
    ["site grant removed", { ...base, sites: [base.sites[1]] }],
    ["site permission changed", { ...base, sites: [{ ...base.sites[0], permissions: ["inventory.read"] }, base.sites[1]] }],
  ]) assert.notEqual(advisorAuthorityKey(changed), key, label);
  // An administrator demoted with unchanged site grants is a change.
  const admin = session({ administrator: true, global_permissions: ["advisor.query", "operators.manage"] });
  assert.notEqual(advisorAuthorityKey({ ...admin, administrator: false, global_permissions: [] }), advisorAuthorityKey(admin));
});

test("only the latest session refresh may apply, whichever finishes last", () => {
  const sequence = advisorSequence();
  const focus = sequence.begin();
  const visible = sequence.begin();
  assert.equal(sequence.isLatest(focus), false, "an older refresh that resolves late is ignored");
  assert.equal(sequence.isLatest(visible), true);
  const ask = sequence.begin();
  assert.equal(sequence.isLatest(visible), false);
  assert.equal(sequence.isLatest(ask), true);
  sequence.invalidate();
  assert.equal(sequence.isLatest(ask), false, "unmounting or an authority change invalidates every pending refresh");
});

test("a reply is used only for the latest request, for the site and authority that are current", () => {
  const request = { generation: 3, site: "site-a", authority: advisorAuthorityKey(session()) };
  assert.equal(advisorReplyIsCurrent(request, { ...request }), true);
  assert.equal(advisorReplyIsCurrent(request, { ...request, generation: 4 }), false, "a newer question supersedes it");
  assert.equal(advisorReplyIsCurrent(request, { ...request, site: "site-b" }), false, "a site switch discards it");
  assert.equal(advisorReplyIsCurrent(request, { ...request, authority: advisorAuthorityKey(session({ administrator: true })) }), false,
    "an authority change discards it");
  assert.equal(advisorReplyIsCurrent(request, undefined), false, "signing out discards it");
});

test("the finding selector lists only well-formed findings recorded for the selected site", () => {
  const items = [
    { finding_id: finding, site_id: "site-a", title: "Sensor stopped reporting", asset_id: null, sensor_id: "sensor-1", severity: "low", status: "active" },
    { finding_id: "fnd_" + "6".repeat(32), site_id: "site-a", title: "Unknown asset", asset_id: "host-a", sensor_id: null, severity: "medium", status: "active" },
    { finding_id: "fnd_" + "7".repeat(32), site_id: "site-b", title: "Foreign", asset_id: "host-b", sensor_id: null },
    { finding_id: "finding-8", site_id: "site-a", title: "Malformed" },
    { finding_id: "fnd_" + "9".repeat(32), site_id: "site-a", title: "" },
  ];
  assert.deepEqual(readAdvisorFindings({ items }, "site-a"), [
    { id: finding, title: "Sensor stopped reporting", subject: "Sensor sensor-1", severity: "low" },
    { id: "fnd_" + "6".repeat(32), title: "Unknown asset", subject: "Asset host-a", severity: "medium" },
  ]);
  assert.deepEqual(readAdvisorFindings({ items: "x" }, "site-a"), []);
  assert.deepEqual(readAdvisorFindings(null, "site-a"), []);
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
  assert.equal(assetHref.searchParams.get("asset"), "site-a:fixture-asset-alpha");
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
  assert.match(facts, /href="\/workspaces\/inventory\?[^"]*tab=assets[^"]*asset=site-a%3Afixture-asset-alpha"/);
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

test("one fixed server operation reaches the Advisor service, and only the query view mounts the answer", async () => {
  const root = new URL("../", import.meta.url);
  const files = [];
  for (const dir of ["app", "lib"]) {
    for (const entry of await readdir(new URL(dir + "/", root), { recursive: true })) if (/\.(ts|tsx)$/.test(entry)) files.push(`${dir}/${entry.replaceAll("\\", "/")}`);
  }
  const callers = [], clients = [], importers = [];
  for (const file of files) {
    const source = await readFile(new URL(file, root), "utf8");
    if (/ai\/advisor/.test(source)) callers.push(file);
    if (/\/api\/operator\/advisor-query/.test(source)) clients.push(file);
    assert.doesNotMatch(source, /provider-status|providers\/status/, `${file} must not read hosted provider status`);
    assert.doesNotMatch(source, /advisor-fixture/, `${file} must not import synthetic Advisor data`);
    if (file !== "app/advisor-answer.tsx" && /from "[^"]*advisor-answer"/.test(source)) importers.push(file);
  }
  assert.deepEqual(callers, ["app/api/operator/advisor-query/route.ts"], "Only the server operation calls the Advisor service.");
  assert.deepEqual(clients, ["app/workspaces/advisor-query.tsx"], "Only the query view posts to the operation.");
  assert.deepEqual(importers, ["app/workspaces/advisor-query.tsx"]);
  const route = await readFile(new URL("app/api/operator/advisor-query/route.ts", root), "utf8");
  assert.match(route, /`\$\{origin\}\/api\/v1\/ai\/advisor\/query`/, "The upstream path is fixed.");
  assert.doesNotMatch(route, /export (async )?function (GET|PUT|PATCH|DELETE)/, "The operation accepts POST only.");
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
