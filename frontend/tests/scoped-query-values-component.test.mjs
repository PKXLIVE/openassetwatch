import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";
import * as helpers from "../lib/scoped-query-values.ts";

test("closing the completion removes its options before the next request", async () => {
  // Exercise the real component while controlling hook state and the delayed request.
  let cursor = 0;
  let effect;
  let timer;
  const slots = [];
  const hooks = {
    useId: () => "completion",
    useState(initial) {
      const i = cursor++;
      if (!(i in slots)) slots[i] = initial;
      return [slots[i], value => { slots[i] = typeof value === "function" ? value(slots[i]) : value; }];
    },
    useMemo(fn, dependencies) {
      const i = cursor++;
      if (!slots[i] || dependencies.some((value, j) => !Object.is(value, slots[i].dependencies[j]))) {
        slots[i] = { value: fn(), dependencies };
      }
      return slots[i].value;
    },
    useEffect(fn) { effect = fn; },
  };
  const makeNode = (type, props) => typeof type === "function" ? type(props) : { type, ...props };
  const source = readFileSync(new URL("../app/scoped-query-values/filter-completion.tsx", import.meta.url), "utf8");
  const script = ts.transpileModule(source, { compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.CommonJS } }).outputText;
  const exports = {};
  const allowed = {
    ok: true, status: 200,
    json: async () => ({ entity: "findings", field: "severity", prefix: "", limit: helpers.defaultValues, filters: {},
      counted: true, truncated: false, matched_total: 1, values: [{ value: "private-old-option", count: 1 }] }),
  };
  let respond = async () => allowed;
  const window = { setTimeout(fn) { timer = fn; return 1; }, clearTimeout() {} };
  new Function("exports", "require", "window", "fetch", script)(exports,
    specifier => specifier === "react" ? hooks : specifier === "react/jsx-runtime" ? { jsx: makeNode, jsxs: makeNode } : helpers,
    window, (...args) => respond(...args));
  const selected = [];
  const props = { authorityKey: "fixture-a", entity: "findings", field: "severity", filters: { severity: "high" }, label: "Severity",
    onSelect(value) { selected.push(value); } };
  function render() {
    cursor = 0;
    return exports.FilterCompletion(props).children;
  }

  render()[1].onFocus();
  render();
  const dispose = effect();
  await timer();
  const [,, list] = render();
  assert.equal(list.hidden, false);
  assert.equal(list.children.length, 1);
  render()[1].onBlur();
  dispose();
  assert.equal(render()[2].children.length, 0);
  render()[1].onFocus();
  assert.equal(render()[2].children.length, 0);

  let release;
  respond = () => new Promise(resolve => { release = resolve; });
  const cancelPending = effect();
  const pending = timer();
  props.authorityKey = "fixture-b";
  assert.equal(render()[2].children.length, 0);
  cancelPending();
  respond = async () => ({ ok: false, status: 403 });
  effect();
  await timer();
  release(allowed);
  await pending;
  const [, input, deniedList, feedback] = render();
  const press = key => input.onKeyDown({ key, preventDefault() {} });
  press("ArrowDown");
  press("Enter");
  assert.equal(deniedList.children.length, 0);
  assert.match(feedback.children, /cannot see/);
  assert.deepEqual(selected, []);
});

// The workbench mounts value completion through WorkspaceValueFilters. These tests render the real module with
// controlled hooks, session read and fetch, as the test above does for FilterCompletion alone.
const findingsTyped = [
  { key: "severity", label: "Severity", values: ["critical", "high", "medium", "low", "informational"] },
  { key: "status", label: "Status", values: ["active", "acknowledged", "resolved", "suppressed"] },
];

async function loadCompletion({ readSession, respond }) {
  const { operatorAuthority } = await import("../lib/session-monitor.ts");
  const state = { cursor: 0, slots: [], effects: [], timers: [], fetched: [], completions: [] };
  const hooks = {
    useId: () => "completion",
    useState(initial) {
      const i = state.cursor++;
      if (!(i in state.slots)) state.slots[i] = initial;
      return [state.slots[i], value => { state.slots[i] = typeof value === "function" ? value(state.slots[i]) : value; }];
    },
    useMemo(fn, dependencies) {
      const i = state.cursor++;
      if (!state.slots[i] || dependencies.some((value, j) => !Object.is(value, state.slots[i].dependencies[j]))) {
        state.slots[i] = { value: fn(), dependencies };
      }
      return state.slots[i].value;
    },
    useEffect(fn) { state.effects.push(fn); },
  };
  const makeNode = (type, props) => {
    if (typeof type !== "function") return { type, ...props };
    if (type.name === "FilterCompletion") state.completions.push(props);
    return type(props);
  };
  const source = readFileSync(new URL("../app/scoped-query-values/filter-completion.tsx", import.meta.url), "utf8");
  const script = ts.transpileModule(source, { compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.CommonJS } }).outputText;
  const exports = {};
  const modules = {
    react: hooks,
    "react/jsx-runtime": { jsx: makeNode, jsxs: makeNode, Fragment: "fragment" },
    "../../lib/scoped-query-values.ts": helpers,
    "../../lib/workspace-filters.ts": await import("../lib/workspace-filters.ts"),
    "../../lib/session-monitor.ts": { operatorAuthority },
    "../workspaces/operator-settings": { readSession },
  };
  const window = { setTimeout(fn) { state.timers.push(fn); return state.timers.length; }, clearTimeout() {} };
  new Function("exports", "require", "window", "fetch", script)(exports, specifier => {
    if (!Object.hasOwn(modules, specifier)) throw new Error(`unexpected import ${specifier}`);
    return modules[specifier];
  }, window, (url, init) => { state.fetched.push({ url, init }); return respond(url); });
  state.render = props => {
    state.cursor = 0;
    state.effects = [];
    state.completions = [];
    return exports.WorkspaceValueFilters(props);
  };
  return { exports, state, operatorAuthority };
}

const activeSession = {
  account: { operator_id: `opr_${"6".repeat(32)}`, username: "operator", display_name: "Fixture operator", must_change_password: false },
  administrator: false, global_permissions: [], authenticated_at: "2026-12-22T12:00:00.000Z",
  sites: [{ site_id: "site-a", name: "North plant", role: "viewer", permissions: ["findings.read", "inventory.read"] }],
  csrf_token: "fixture-token", idle_expires_at: "2026-12-22T12:30:00.000Z", expires_at: "2026-12-22T20:00:00.000Z",
};

test("the value filter plan offers only list-founded fields with the list's own canonical filters", async () => {
  const { exports } = await loadCompletion({ readSession: async () => ({ kind: "loading" }), respond: async () => undefined });
  const plan = exports.valueFilterPlan("findings-list", findingsTyped, new URLSearchParams("status=resolved&severity=high"), "site-a");
  assert.deepEqual(plan.map(({ entity, field, label, filters }) => ({ entity, field, label, filters })), [
    { entity: "findings", field: "severity", label: "Severity", filters: { site_id: "site-a", status: "resolved" } },
    { entity: "findings", field: "status", label: "Status", filters: { site_id: "site-a", severity: "high" } },
  ]);
  // All sites: no site filter, exactly as the list asks for all readable sites.
  assert.deepEqual(exports.valueFilterPlan("findings-list", findingsTyped, new URLSearchParams(), "")[0].filters, {});
  // A value outside the typed vocabulary is never forwarded as a filter.
  assert.deepEqual(exports.valueFilterPlan("findings-list", findingsTyped, new URLSearchParams("status=open"), "site-a")[0].filters,
    { site_id: "site-a" });
  // Lists the value read does not count exactly as they are listed get no completion at all.
  for (const source of ["vulnerabilities", "decisions", "work-items", "software", "workspace-collectors", "constructor", "__proto__"]) {
    assert.deepEqual(exports.valueFilterPlan(source, findingsTyped, new URLSearchParams(), "site-a"), [], source);
  }
  // A typed filter the value read cannot apply makes every count unfounded while it is set, so nothing is offered.
  const extra = [...findingsTyped, { key: "known_exploited", label: "Known exploited", values: ["true", "false"] }];
  assert.equal(exports.valueFilterPlan("findings-list", extra, new URLSearchParams(), "site-a").length, 2);
  assert.deepEqual(exports.valueFilterPlan("findings-list", extra, new URLSearchParams("known_exploited=true"), "site-a"), []);
});

test("workspace value filters wait for the admitted authority and select only canonical typed values", async () => {
  let resolveSession;
  const { state, operatorAuthority } = await loadCompletion({
    readSession: signal => new Promise(resolve => { resolveSession = value => resolve(value); state.sessionSignal = signal; }),
    respond: async url => ({ ok: true, status: 200, json: async () => ({
      entity: "findings", field: "severity", prefix: "", limit: helpers.defaultValues, filters: { site_id: "site-a", status: "resolved" },
      counted: true, truncated: false, matched_total: 3, values: [{ value: "high", count: 2 }, { value: "low", count: 1 }],
    }) }),
  });
  const chosen = [];
  const props = { source: "findings-list", typed: findingsTyped, current: new URLSearchParams("status=resolved"), site: "site-a",
    onSelect: (key, value) => chosen.push([key, value]) };

  // Nothing renders and nothing is asked before the session read confirms the operator's authority.
  assert.equal(state.render(props), null);
  const [readAuthority] = state.effects;
  const cancel = readAuthority();
  assert.equal(state.render(props), null);
  resolveSession({ kind: "active", session: activeSession, remainingMs: 60_000 });
  await Promise.resolve();
  await Promise.resolve();
  state.render(props);
  assert.equal(state.completions.length, 2);
  const authority = operatorAuthority(activeSession);
  assert.deepEqual(state.completions.map(({ authorityKey, entity, field, label, filters }) => ({ authorityKey, entity, field, label, filters })), [
    { authorityKey: authority, entity: "findings", field: "severity", label: "Find severity", filters: { site_id: "site-a", status: "resolved" } },
    { authorityKey: authority, entity: "findings", field: "status", label: "Find status", filters: { site_id: "site-a" } },
  ]);
  assert.equal(state.fetched.length, 0, "a completion asks only when opened");

  // Opening the severity completion asks the same-origin bridge with the list's canonical filters.
  const severity = () => state.render(props).children[0].children;
  severity()[1].onFocus();
  severity();
  state.effects[1]();
  await state.timers.at(-1)();
  assert.deepEqual(state.fetched.map(({ url, init }) => [url, init.cache, init.credentials]), [[
    "/scoped-query-values/values?entity=findings&field=severity&limit=10&site_id=site-a&status=resolved", "no-store", "same-origin",
  ]]);
  const [, input, list] = severity();
  assert.deepEqual(list.children.map(option => option["aria-label"]), ["high (2)", "low (1)"]);
  input.onKeyDown({ key: "ArrowDown", preventDefault() {} });
  severity()[1].onKeyDown({ key: "Enter", preventDefault() {} });
  assert.deepEqual(chosen, [["severity", "high"]]);

  // A reply value outside the typed vocabulary never becomes canonical filter state.
  state.render(props);
  state.completions[0].onSelect("unfounded-value");
  state.completions[1].onSelect("high");
  assert.deepEqual(chosen, [["severity", "high"]]);

  // Unmounting aborts a pending session read, and an ended session renders nothing.
  cancel();
  assert.equal(state.sessionSignal.aborted, true);
});

test("an open completion asks for the newly selected site and filters and never shows the old site's values", async () => {
  // One operator, two sites with different roles: changing the selected site keeps the session authority, so only the
  // site and filter key can move the completion to the new scope.
  const multiSite = { ...activeSession, sites: [
    { site_id: "site-a", name: "North plant", role: "responder", permissions: ["findings.read", "inventory.read"] },
    { site_id: "site-b", name: "South plant", role: "viewer", permissions: ["findings.read", "inventory.read"] },
  ] };
  // Each site and status answers differently, so every shown option identifies the request it came from.
  const values = {
    "site-a active": [{ value: "high", count: 2 }, { value: "low", count: 1 }],
    "site-b active": [{ value: "high", count: 3 }, { value: "critical", count: 1 }],
    "site-b resolved": [{ value: "low", count: 4 }],
    "site-b acknowledged": [{ value: "critical", count: 1 }],
    " acknowledged": [{ value: "critical", count: 2 }, { value: "medium", count: 1 }],
  };
  const held = [];
  const { state, operatorAuthority } = await loadCompletion({
    readSession: async () => ({ kind: "active", session: multiSite, remainingMs: 60_000 }),
    respond: url => {
      const params = new URL(url, "https://oaw.test").searchParams;
      const filters = Object.fromEntries([...params].filter(([key]) => !["entity", "field", "prefix", "limit"].includes(key)));
      const answer = values[`${filters.site_id ?? ""} ${filters.status}`];
      const response = { ok: true, status: 200, json: async () => ({ entity: "findings", field: "severity", prefix: "",
        limit: helpers.defaultValues, filters, counted: true, truncated: false,
        matched_total: answer.reduce((sum, option) => sum + option.count, 0), values: answer }) };
      return held.length ? new Promise(resolve => held.shift()(() => resolve(response))) : Promise.resolve(response);
    },
  });
  const chosen = [];
  const props = { source: "findings-list", typed: findingsTyped, current: new URLSearchParams("status=active"), site: "site-a",
    onSelect: (key, value) => chosen.push([key, value]) };
  state.render(props);
  state.effects[0]();
  await Promise.resolve();
  await Promise.resolve();
  const severity = () => state.render(props).children[0].children;
  const labels = list => list.children.map(option => option["aria-label"]);
  // As React does when the request changes: clean up the previous effect (aborting its request), then run the new one.
  let dispose;
  const ask = async () => {
    dispose?.();
    dispose = state.effects[1]();
    await state.timers.at(-1)();
  };
  const path = "/scoped-query-values/values?entity=findings&field=severity&limit=10";

  severity()[1].onFocus();
  severity();
  await ask();
  assert.deepEqual(labels(severity()[2]), ["high (2)", "low (1)"]);
  const authority = state.completions[0].authorityKey;
  assert.equal(authority, operatorAuthority(multiSite));

  // Switching to site-b while the box is open: site-a values vanish at once and the next request names site-b.
  props.site = "site-b";
  let [, input, list] = severity();
  assert.equal(state.completions[0].authorityKey, authority, "the site switch alone must move the completion");
  assert.deepEqual(state.completions[0].filters, { site_id: "site-b", status: "active" });
  assert.equal(list.hidden, true);
  assert.equal(list.children.length, 0);
  input.onKeyDown({ key: "ArrowDown", preventDefault() {} });
  severity()[1].onKeyDown({ key: "Enter", preventDefault() {} });
  assert.deepEqual(chosen, [], "no old-site option is selectable after the switch");
  await ask();
  assert.deepEqual(state.fetched.map(({ url }) => url), [`${path}&site_id=site-a&status=active`, `${path}&site_id=site-b&status=active`]);
  assert.deepEqual(labels(severity()[2]), ["high (3)", "critical (1)"]);

  // A list filter change while open: the shown values clear at once, the request carries the new filter, and a late
  // reply for the replaced filter is never shown.
  props.current = new URLSearchParams("status=resolved");
  assert.equal(severity()[2].children.length, 0, "a filter change clears the shown values before its reply");
  let releaseOld;
  held.push(release => { releaseOld = release; });
  const oldReply = ask();
  props.current = new URLSearchParams("status=acknowledged");
  assert.equal(severity()[2].children.length, 0);
  await ask();
  releaseOld();
  await oldReply;
  assert.deepEqual(state.fetched.slice(2).map(({ url }) => url),
    [`${path}&site_id=site-b&status=resolved`, `${path}&site_id=site-b&status=acknowledged`]);
  assert.deepEqual(labels(severity()[2]), ["critical (1)"]);

  // Choosing all sites drops the site filter entirely, as the list does; selection works on the current values only.
  props.site = "";
  assert.equal(severity()[2].children.length, 0);
  await ask();
  assert.equal(state.fetched.at(-1).url, `${path}&status=acknowledged`);
  assert.equal(state.fetched.length, 5);
  assert.deepEqual(labels(severity()[2]), ["critical (2)", "medium (1)"]);
  severity()[1].onKeyDown({ key: "ArrowDown", preventDefault() {} });
  severity()[1].onKeyDown({ key: "ArrowDown", preventDefault() {} });
  severity()[1].onKeyDown({ key: "Enter", preventDefault() {} });
  assert.deepEqual(chosen, [["severity", "medium"]]);
});

test("workspace value filters render nothing without an active session or for a list without completion", async () => {
  for (const session of [{ kind: "anonymous", expired: true }, { kind: "unavailable" }]) {
    const { state } = await loadCompletion({ readSession: async () => session, respond: async () => assert.fail("no request") });
    const props = { source: "findings-list", typed: findingsTyped, current: new URLSearchParams(), site: "site-a", onSelect() {} };
    state.render(props);
    state.effects[0]();
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(state.render(props), null, session.kind);
    assert.equal(state.fetched.length, 0);
  }
  const { state } = await loadCompletion({ readSession: async () => ({ kind: "active", session: activeSession, remainingMs: 1 }),
    respond: async () => assert.fail("no request") });
  const props = { source: "vulnerabilities", typed: findingsTyped, current: new URLSearchParams(), site: "site-a", onSelect() {} };
  state.render(props);
  state.effects[0]();
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(state.render(props), null);
});

// The Inventory > Assets list: its typed filters are the inventory fields the value read counts exactly as the list
// filters them, so the workbench offers completion for each of them.
const { workspaceFilters } = await import("../lib/workspace-filters.ts");
const assetsTyped = workspaceFilters("workspace-assets");

async function openInventory(respond, current = "delivery_state=live", site = "site-a") {
  const loaded = await loadCompletion({ readSession: async () => ({ kind: "active", session: activeSession, remainingMs: 60_000 }), respond });
  const chosen = [];
  const props = { source: "workspace-assets", typed: assetsTyped, current: new URLSearchParams(current), site,
    onSelect: (key, value) => chosen.push([key, value]) };
  loaded.state.render(props);
  loaded.state.effects[0]();
  await Promise.resolve();
  await Promise.resolve();
  return { ...loaded, props, chosen };
}

function inventoryReply(url, values, field = "os") {
  const params = new URL(url, "https://oaw.test").searchParams;
  const filters = Object.fromEntries([...params].filter(([key]) => !["entity", "field", "prefix", "limit"].includes(key)));
  return { ok: true, status: 200, json: async () => ({ entity: "inventory", field, prefix: params.get("prefix") ?? "",
    limit: helpers.defaultValues, filters, counted: true, truncated: false,
    matched_total: values.reduce((sum, option) => sum + option.count, 0) + 1, values }) };
}

test("the inventory list completes each typed filter with the selected site and the list's own other filters", async () => {
  const { exports } = await loadCompletion({ readSession: async () => ({ kind: "loading" }), respond: async () => undefined });
  const plan = exports.valueFilterPlan("workspace-assets", assetsTyped,
    new URLSearchParams("os=Windows 11&delivery_state=live"), "site-a");
  assert.deepEqual(plan.map(({ entity, field, label, filters }) => ({ entity, field, label, filters })), [
    { entity: "inventory", field: "platform", label: "Platform", filters: { site_id: "site-a", os: "Windows 11", delivery_state: "live" } },
    { entity: "inventory", field: "os", label: "Operating system", filters: { site_id: "site-a", delivery_state: "live" } },
    { entity: "inventory", field: "observation_source", label: "Observation source",
      filters: { site_id: "site-a", os: "Windows 11", delivery_state: "live" } },
    { entity: "inventory", field: "delivery_state", label: "Delivery state", filters: { site_id: "site-a", os: "Windows 11" } },
  ]);
  // All sites sends no site filter; a value the list would not apply is never forwarded as a filter.
  assert.deepEqual(exports.valueFilterPlan("workspace-assets", assetsTyped, new URLSearchParams(), "")[1].filters, {});
  for (const current of ["os=a%00", `os=${"x".repeat(161)}`, "os=", "delivery_state=queued"]) {
    assert.deepEqual(exports.valueFilterPlan("workspace-assets", assetsTyped, new URLSearchParams(current), "site-a")
      .map(({ filters }) => filters), assetsTyped.map(() => ({ site_id: "site-a" })), current);
  }
});

test("inventory completion selects only exact offered values and keeps delivery states closed", async () => {
  const { state, props, chosen } = await openInventory(async url => inventoryReply(url, [
    { value: "Windows 11", count: 2 }, { value: "windows 11", count: 1 }]));
  state.render(props);
  assert.deepEqual(state.completions.map(({ entity, field, label }) => [entity, field, label]), [
    ["inventory", "platform", "Find platform"], ["inventory", "os", "Find operating system"],
    ["inventory", "observation_source", "Find observation source"], ["inventory", "delivery_state", "Find delivery state"]]);
  const os = () => state.render(props).children[1].children;
  os()[1].onFocus();
  os();
  state.effects[2]();
  await state.timers.at(-1)();
  assert.deepEqual(state.fetched.map(({ url, init }) => [url, init.cache, init.credentials]), [[
    "/scoped-query-values/values?entity=inventory&field=os&limit=10&delivery_state=live&site_id=site-a", "no-store", "same-origin"]]);
  assert.deepEqual(os()[2].children.map(option => option["aria-label"]), ["Windows 11 (2)", "windows 11 (1)"]);
  // Typed text alone never becomes a filter: Enter without a chosen option selects nothing.
  os()[1].onChange({ target: { value: "Win" } });
  os()[1].onKeyDown({ key: "Enter", preventDefault() {} });
  assert.deepEqual(chosen, []);
  state.effects[2]();
  await state.timers.at(-1)();
  os()[1].onKeyDown({ key: "ArrowDown", preventDefault() {} });
  os()[1].onKeyDown({ key: "ArrowDown", preventDefault() {} });
  os()[1].onKeyDown({ key: "Enter", preventDefault() {} });
  assert.deepEqual(chosen, [["os", "windows 11"]], "the exact stored value, case included");

  // Selections reach the list only as values the list itself accepts.
  state.render(props);
  for (const [index, value] of [[3, "queued"], [3, "LIVE"], [1, "a\u0000"], [1, ""], [1, "x".repeat(161)], [0, "\ud800"]]) {
    state.completions[index].onSelect(value);
  }
  state.completions[3].onSelect("cached-retry");
  state.completions[0].onSelect("windows/amd64");
  assert.deepEqual(chosen, [["os", "windows 11"], ["delivery_state", "cached-retry"], ["platform", "windows/amd64"]]);
});

test("inventory completion follows a site switch, never shows a late reply and reports failed replies", async () => {
  const held = [];
  const answers = { "site-a": [{ value: "Windows 11", count: 4 }], "site-b": [{ value: "Ubuntu 24.04", count: 1 }] };
  let failure;
  const { state, props, chosen } = await openInventory(url => {
    if (failure) return Promise.resolve(failure);
    const site = new URL(url, "https://oaw.test").searchParams.get("site_id");
    const response = inventoryReply(url, answers[site]);
    return held.length ? new Promise(resolve => held.shift()(() => resolve(response))) : Promise.resolve(response);
  }, "");
  const os = () => state.render(props).children[1].children;
  const labels = () => os()[2].children.map(option => option["aria-label"]);
  let dispose;
  const ask = async () => {
    dispose?.();
    const scheduled = state.timers.length;
    dispose = state.effects[2]();
    assert.equal(state.timers.length, scheduled + 1, "the open completion schedules exactly one new request");
    await state.timers.at(-1)();
  };
  os()[1].onFocus();
  os();
  let releaseOld;
  held.push(release => { releaseOld = release; });
  const oldReply = ask();
  // The site changes while the site-a reply is still outstanding: it is never shown, and site-b is asked.
  props.site = "site-b";
  assert.equal(os()[2].children.length, 0);
  await ask();
  releaseOld();
  await oldReply;
  assert.deepEqual(state.fetched.map(({ url }) => new URL(url, "https://oaw.test").searchParams.get("site_id")), ["site-a", "site-b"]);
  assert.deepEqual(labels(), ["Ubuntu 24.04 (1)"]);
  os()[1].onKeyDown({ key: "ArrowDown", preventDefault() {} });
  os()[1].onKeyDown({ key: "Enter", preventDefault() {} });
  assert.deepEqual(chosen, [["os", "Ubuntu 24.04"]]);
  // Choosing closes the box; it asks again only when reopened.
  assert.equal(os()[2].hidden, true);
  os()[1].onFocus();

  // A failed or refused reply shows no options and says why.
  for (const [response, message] of [[{ ok: false, status: 502, json: async () => ({}) }, /unavailable/],
    [{ ok: false, status: 403, json: async () => ({}) }, /cannot see/],
    [{ ok: true, status: 200, json: async () => ({ entity: "inventory", field: "platform" }) }, /unavailable/]]) {
    failure = response;
    // Another list filter changes, so the OS completion asks again with it.
    props.current = new URLSearchParams(`platform=p${state.fetched.length}`);
    os();
    await ask();
    assert.equal(new URL(state.fetched.at(-1).url, "https://oaw.test").searchParams.get("platform"), `p${state.fetched.length - 1}`);
    const [,, list, feedback] = os();
    assert.equal(list.children.length, 0);
    assert.equal(list.hidden, true);
    assert.match(feedback.children, message);
  }
  assert.deepEqual(chosen, [["os", "Ubuntu 24.04"]]);
});
