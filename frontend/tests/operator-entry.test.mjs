import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { h, operatorSignIn, renderToStaticMarkup } from "./panel-fixture.mjs";

const sessionCookie = "__Host-oaw_session";
const future = (minutes) => new Date(Date.now() + minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
const session = (overrides = {}) => ({
  account: { operator_id: `opr_${"4".repeat(32)}`, username: "operator", display_name: "Fixture operator", must_change_password: false },
  administrator: false, global_permissions: [],
  sites: [{ site_id: "site-a", name: "North plant", role: "responder", permissions: ["finding.read"] }],
  csrf_token: "fixture-token", authenticated_at: future(-1), idle_expires_at: future(30), expires_at: future(480),
  ...overrides,
});

test("the protected entry target keeps only internal workspace routes and an explicit saved return", async () => {
  const { operatorEntryTarget } = await import("../lib/operator-entry.ts");
  assert.equal(operatorEntryTarget("/", ""), "/");
  assert.equal(operatorEntryTarget("/", "?view=findings&site=site-a"), "/?view=findings&site=site-a");
  assert.equal(operatorEntryTarget("/workspaces/findings", "?site=site-a&tab=findings"), "/workspaces/findings?site=site-a&tab=findings");
  // Settings tabs are protected routes of their own.
  assert.equal(operatorEntryTarget("/workspaces/settings", "?tab=access&site=site-a"), "/workspaces/settings?tab=access&site=site-a");
  assert.equal(operatorEntryTarget("/workspaces/settings", "?tab=account"), "/workspaces/settings?tab=account");
  // Only the Account tab honours an older saved return, and only a valid one.
  assert.equal(operatorEntryTarget("/workspaces/settings", "?tab=account&returnTo=%2F%3Fview%3Dfindings"), "/?view=findings");
  assert.equal(operatorEntryTarget("/workspaces/settings", "?tab=access&returnTo=%2F%3Fview%3Dfindings"), "/workspaces/settings?tab=access&returnTo=%2F%3Fview%3Dfindings");
  assert.equal(operatorEntryTarget("/workspaces/settings", "?tab=account&returnTo=%2F%2Fexternal.example"),
    "/workspaces/settings?tab=account&returnTo=%2F%2Fexternal.example");
  // A requested Findings route is never overridden by a returnTo parameter.
  assert.equal(operatorEntryTarget("/", "?view=findings&site=site-a&returnTo=%2Fworkspaces%2Finventory"),
    "/?view=findings&site=site-a&returnTo=%2Fworkspaces%2Finventory");
  assert.equal(operatorEntryTarget("/workspaces/unknown", ""), "/");
  assert.equal(operatorEntryTarget("/workspaces/settings", "?tab=%5Caccount"), "/workspaces/settings?tab=%5Caccount");
});

test("an admitted session on an ungranted site is redirected to its Overview before anything renders", async () => {
  const { operatorEntry } = await import("../lib/operator-entry.ts");
  const read = async () => Response.json(session());
  const cookie = `${sessionCookie}=fixture`;
  assert.deepEqual(await operatorEntry({ cookie, path: "/", search: "?view=findings&site=site-b", fetch: read }), { kind: "redirect", target: "/" });
  assert.deepEqual(await operatorEntry({ cookie, path: "/workspaces/findings", search: "?site=site-b&tab=findings", fetch: read }),
    { kind: "redirect", target: "/" });
  assert.deepEqual(await operatorEntry({ cookie, path: "/", search: "?site=site-a&site=site-b", fetch: read }), { kind: "redirect", target: "/" });
  assert.equal((await operatorEntry({ cookie, path: "/workspaces/settings", search: "?tab=access&site=site-a", fetch: read })).kind, "workspace");
  assert.equal((await operatorEntry({ cookie, path: "/", search: "?view=findings&site=site-a", fetch: read })).kind, "workspace");
});

test("sign-in returns only to a target the confirmed session is authorized to read", async () => {
  const { authorizedOperatorTarget } = await import("../lib/operator-entry.ts");
  const granted = session();
  assert.equal(authorizedOperatorTarget("/?view=findings&site=site-a", granted), "/?view=findings&site=site-a");
  assert.equal(authorizedOperatorTarget("/workspaces/findings?site=site-a&tab=findings", granted), "/workspaces/findings?site=site-a&tab=findings");
  assert.equal(authorizedOperatorTarget("/?view=findings", granted), "/?view=findings");
  for (const unauthorized of ["/?view=findings&site=site-b", "/?site=site-a&site=site-b", "//external.example/?site=site-a",
    "https://external.example/", "/api/operator/session", "/workspaces/settings?tab=access&site=site-b", "/workspaces/settings/../findings"]) {
    assert.equal(authorizedOperatorTarget(unauthorized, granted), "/", unauthorized);
  }
  assert.equal(authorizedOperatorTarget("/workspaces/settings?tab=access&site=site-a", granted), "/workspaces/settings?tab=access&site=site-a");
  assert.equal(authorizedOperatorTarget("/?site=site-b", session({ administrator: true })), "/?site=site-b");
});

test("the entry gate decides before any workspace read and forwards only the session cookie", async (t) => {
  const { operatorEntry } = await import("../lib/operator-entry.ts");
  const fetch = t.mock.fn(async () => Response.json(session()));

  // No credential: the sign-in is decided without a network request.
  assert.deepEqual(await operatorEntry({ cookie: "unrelated=1", path: "/", search: "?view=findings&site=site-a", fetch }),
    { kind: "signin", reason: "anonymous", target: "/?view=findings&site=site-a" });
  assert.equal(fetch.mock.callCount(), 0);

  const entry = await operatorEntry({ cookie: `other=1; ${sessionCookie}=fixture`, path: "/", search: "?view=findings&site=site-a", fetch });
  assert.equal(entry.kind, "workspace");
  const { operatorAuthority } = await import("../lib/session-monitor.ts");
  assert.equal(entry.authority, operatorAuthority(session()), "the admitted authority is the whole grant, not only the operator");
  const [url, options] = fetch.mock.calls[0].arguments;
  assert.equal(new URL(url).pathname, "/api/v1/auth/session");
  assert.deepEqual([...new Headers(options.headers)], [["accept", "application/json"], ["cookie", `${sessionCookie}=fixture`]]);
  assert.equal(options.cache, "no-store");
  assert.equal(options.redirect, "error");
});

test("expired, revoked, restricted and unavailable sessions never reach the workspace", async () => {
  const { operatorEntry } = await import("../lib/operator-entry.ts");
  const cookie = `${sessionCookie}=fixture`;
  const decide = (response) => operatorEntry({ cookie, path: "/", search: "", fetch: async () => response });
  assert.equal((await decide(Response.json({ detail: "expired", code: "session_expired" }, { status: 401 }))).reason, "expired");
  assert.equal((await decide(Response.json({ detail: "revoked", code: "authentication_required" }, { status: 401 }))).reason, "anonymous");
  assert.equal((await decide(Response.json(session({ idle_expires_at: future(-1) })))).reason, "expired");
  assert.equal((await decide(Response.json(session({ account: { ...session().account, must_change_password: true } })))).reason, "password");
  assert.equal((await decide(Response.json({ detail: "down" }, { status: 503 }))).reason, "unavailable");
  assert.equal((await decide(Response.json({ unexpected: true }))).reason, "unavailable");
  assert.equal((await operatorEntry({ cookie, path: "/", search: "", fetch: async () => { throw new Error("offline"); } })).reason, "unavailable");
});

test("the standalone sign-in renders the brand and credentials only, with no workspace shell or scope", () => {
  const html = renderToStaticMarkup(h(operatorSignIn.OperatorSignIn, { target: "/?view=findings&site=site-a", reason: "anonymous" }));
  assert.match(html, /^<main class="operator-entry" id="main-content">/);
  assert.match(html, /<section class="panel operator-settings operator-signin" aria-labelledby="[^"]+">/);
  assert.match(html, /openassetwatch-icon\.png/);
  assert.match(html, /<h1 id="[^"]+">Operator sign-in<\/h1>/);
  const input = (name) => html.match(new RegExp(`<input[^>]*name="${name}"[^>]*/>`))?.[0] ?? "";
  assert.match(input("username"), /autoComplete="username"/);
  assert.match(input("password"), /type="password"/);
  assert.match(input("password"), /autoComplete="current-password"/);
  for (const shell of [/sidebar/i, /North plant/, /site-a/, /<nav/, /Search OpenAssetWatch/, /Findings/, /aside/]) {
    assert.doesNotMatch(html, shell);
  }
  assert.match(renderToStaticMarkup(h(operatorSignIn.OperatorSignIn, { target: "/", reason: "expired" })), /Your operator session expired/);
  const down = renderToStaticMarkup(h(operatorSignIn.OperatorSignIn, { target: "/", reason: "unavailable" }));
  assert.match(down, /operator authentication service is unavailable/);
  assert.match(down, /<button type="submit"[^>]*disabled=""/);
  assert.match(down, /<button type="button" class="shell-control workspace-button">Retry<\/button>/, "an unavailable check offers a retry");
  assert.doesNotMatch(html, />Retry</);
});

test("Settings no longer carries a second sign-in form: it only shows the signed-in account", async () => {
  const { operatorSettings, scope } = await import("./panel-fixture.mjs");
  const html = renderToStaticMarkup(h(operatorSettings.OperatorSettings, { tab: "account", scope }));
  assert.doesNotMatch(html, /signin-|operator-signin|name="username"|Sign in<\/button>/);
  assert.match(html, /Checking operator authentication/);
  const source = await readFile(new URL("../app/workspaces/operator-settings.tsx", import.meta.url), "utf8");
  assert.doesNotMatch(source, /login-challenge|"login"/, "only the standalone entry signs in");
  assert.match(source, /state\.kind === "anonymous"[^;]*leaveOperatorSession\(currentOperatorRoute\(\)\)/, "an anonymous recheck returns to the entry gate");
});

test("ending a session purges scoped saved views and keeps only the theme preference", async () => {
  const { purgeOperatorStorage } = await import("../lib/operator-entry.ts");
  const values = new Map([
    ["openassetwatch.theme", "dark"],
    ["openassetwatch:workspace-views:v1:[\"site-a\",\"findings-list\"]", "[]"],
    ["openassetwatch:inventory-views:v1:[\"site-a\",\"software\"]", "[]"],
    ["unrelated", "kept"],
  ]);
  const storage = {
    get length() { return values.size; },
    key: (index) => [...values.keys()][index] ?? null,
    removeItem: (key) => values.delete(key),
  };
  purgeOperatorStorage(storage);
  assert.deepEqual([...values.keys()].sort(), ["openassetwatch.theme", "unrelated"]);
});

test("logout and sign-in responses clear the browser's cached workspace pages", async (t) => {
  const { POST } = await import("../app/api/operator/[operation]/route.ts");
  t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 204 }));
  const logout = await POST(new Request("http://localhost/api/operator/logout", {
    method: "POST", headers: { "X-OpenAssetWatch-CSRF": "fixture-token" },
  }), { params: Promise.resolve({ operation: "logout" }) });
  assert.equal(logout.headers.get("Clear-Site-Data"), '"cache"');

  t.mock.method(globalThis, "fetch", async () => Response.json(session()));
  const login = await POST(new Request("http://localhost/api/operator/login", {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": "fixture-token" },
  }), { params: Promise.resolve({ operation: "login" }) });
  assert.equal(login.headers.get("Clear-Site-Data"), '"cache"');

  t.mock.method(globalThis, "fetch", async () => Response.json({ code: "invalid_credentials" }, { status: 401 }));
  const refused = await POST(new Request("http://localhost/api/operator/login", {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": "fixture-token" },
  }), { params: Promise.resolve({ operation: "login" }) });
  assert.equal(refused.headers.get("Clear-Site-Data"), null);
});

test("protected pages render the workspace only after the server entry gate admits the session", async () => {
  for (const file of ["../app/page.tsx", "../app/workspaces/[section]/page.tsx"]) {
    const source = await readFile(new URL(file, import.meta.url), "utf8");
    assert.match(source, /await operatorRoute\(/, file);
    assert.match(source, /entry\.kind !== "workspace"\) return <OperatorSignIn /, file);
    assert.match(source, /if \(entry\.kind === "redirect"\) redirect\(entry\.target\);\s*if \(entry\.kind !== "workspace"\)/, file);
    assert.ok(source.indexOf("OperatorSignIn") < source.lastIndexOf("<SessionGuard"), file);
  }
});

test("a page leaving its session conceals at once and ignores its own announcement and later departures", async () => {
  const replaced = [];
  const attributes = [];
  const channels = [];
  const pageShow = [];
  class FakeChannel {
    constructor() { channels.push(this); }
    postMessage(message) { for (const channel of channels) if (channel !== this) channel.onmessage?.({ data: message }); }
    close() { channels.splice(channels.indexOf(this), 1); }
  }
  const storage = { length: 0, key: () => null, removeItem: () => undefined };
  Object.assign(globalThis, {
    window: { location: { href: "http://127.0.0.1:3312/workspaces/settings?tab=account", replace: (url) => replaced.push(new URL(url).pathname + new URL(url).search) }, localStorage: storage, sessionStorage: storage,
      addEventListener: (type, listener) => { if (type === "pageshow") pageShow.push(listener); } },
    document: { documentElement: { setAttribute: (name) => attributes.push(name) } },
    BroadcastChannel: FakeChannel,
  });
  try {
    const session = await import(`../app/operator-session.ts?first-departure`);
    let heard = 0;
    session.onOperatorSessionChange(() => { heard += 1; });
    session.leaveOperatorSession("/");
    assert.deepEqual(attributes, ["data-operator-concealed"], "concealed before navigating");
    assert.equal(heard, 0, "the page's own announcement does not trigger another check");
    session.leaveOperatorSession("/workspaces/settings?tab=account");
    assert.deepEqual(replaced, ["/"], "the first destination wins");
    for (const listener of pageShow) listener({ persisted: true });
    session.leaveOperatorSession("/?view=findings");
    assert.deepEqual(replaced, ["/", "/?view=findings"], "a page restored from the back-forward cache can leave again");
  } finally {
    delete globalThis.window;
    delete globalThis.document;
    delete globalThis.BroadcastChannel;
  }
});

test("leaving for the same document with a fragment reloads it instead of only moving to the fragment", async () => {
  const { operatorDeparture } = await import("../lib/operator-entry.ts");
  const here = "http://127.0.0.1:3312/workspaces/findings?site=site-a#scope";
  assert.deepEqual(operatorDeparture(here, "/workspaces/findings?site=site-a#scope"),
    { kind: "reload", url: "http://127.0.0.1:3312/workspaces/findings?site=site-a#scope" });
  assert.deepEqual(operatorDeparture("http://127.0.0.1:3312/workspaces/findings?site=site-a", "/workspaces/findings?site=site-a#scope"),
    { kind: "reload", url: "http://127.0.0.1:3312/workspaces/findings?site=site-a#scope" });
  assert.deepEqual(operatorDeparture(here, "/"), { kind: "replace", url: "http://127.0.0.1:3312/" });
  assert.deepEqual(operatorDeparture(here, "/workspaces/findings?site=site-a"),
    { kind: "replace", url: "http://127.0.0.1:3312/workspaces/findings?site=site-a" });
});
