import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const frontend = fileURLToPath(new URL("../", import.meta.url));
const useFixtures = process.env.OAW_TEST_FIXTURE_API === "1";
const site = process.env.OAW_TEST_SITE ?? (useFixtures ? "fixture-site" : "demo-lab");
const secondSite = "second-fixture-site";
const assetKey = "fixture asset & #key";
const screenshots = process.env.OAW_TEST_SCREENSHOTS;
const chromePath = process.env.CHROME_PATH ?? join(process.env.ProgramFiles ?? "", "Google", "Chrome", "Application", "chrome.exe");
assert.ok(existsSync(chromePath), "Set CHROME_PATH to the installed Chrome executable.");
assert.ok(existsSync(join(frontend, ".next/BUILD_ID")), "Run the production build first.");

let fixtureAuthenticatedAt = new Date().toISOString();
let denyFixtureAssetRead = false;
let operatorFixtureExpired = false;
let rejectNextFixtureLogin = false;
let fixtureSessionRevoked = false;
const bridgeCatalogRequests = [];
let temporaryPassword = true;
const initialFixturePassword = "fixture-password";
const changedFixturePassword = "fixture-new-password";
let fixturePassword = initialFixturePassword;
async function operatorFixture(request, path, response) {
  const instant = seconds => new Date(Date.now() + seconds * 1000).toISOString();
  const presented = request.headers.cookie?.includes("__Host-oaw_session=operator-fixture");
  const active = presented && !operatorFixtureExpired && !fixtureSessionRevoked;
  const session = {
    account: { operator_id: `opr_${"4".repeat(32)}`, username: "fixture-operator", display_name: "Fixture operator", must_change_password: temporaryPassword },
    administrator: false, global_permissions: [], sites: [{ site_id: site, name: "Fixture site", role: "viewer", permissions: ["inventory.read"] },
      { site_id: secondSite, name: "Second fixture site", role: "viewer", permissions: ["inventory.read"] }],
    csrf_token: "session-csrf-fixture", authenticated_at: fixtureAuthenticatedAt, idle_expires_at: instant(1800), expires_at: instant(28800),
  };
  const cookie = (name, value, extra = "") => `${name}=${value}; Secure; HttpOnly; SameSite=Strict; Path=/${extra}`;
  const reply = (status, body, headers = {}) => {
    response.writeHead(status, { "Content-Type": "application/json", ...headers });
    response.end(body ? JSON.stringify(body) : undefined);
  };
  if (request.headers["x-openassetwatch-admin-token"] || request.headers.authorization) return reply(400, { code: "ambiguous_principal" });
  if (path.endsWith("/session")) return active ? reply(200, session)
    : reply(401, { code: operatorFixtureExpired ? "session_expired" : "authentication_required" });
  if (path.endsWith("/login-challenge")) return reply(200, { login_token: "challenge-csrf-fixture", expires_at: instant(60) },
    { "Set-Cookie": cookie("__Host-oaw_login", "challenge-fixture") });
  if (request.method !== "POST" || request.headers.origin !== origin) return reply(403, { code: "csrf_failed" });
  if (path.endsWith("/login")) {
    if (rejectNextFixtureLogin) {
      rejectNextFixtureLogin = false;
      return reply(403, { code: "csrf_failed" });
    }
    if (!request.headers.cookie?.includes("__Host-oaw_login=challenge-fixture") || request.headers["x-openassetwatch-csrf"] !== "challenge-csrf-fixture") {
      return reply(403, { code: "csrf_failed" });
    }
    const chunks = await Array.fromAsync(request);
    const { username, password } = JSON.parse(Buffer.concat(chunks).toString());
    if (username !== "fixture-operator" || password !== fixturePassword) return reply(401, { code: "invalid_credentials" });
    // A new sign-in issues a new session: earlier expiry or revocation no longer applies.
    operatorFixtureExpired = false;
    fixtureSessionRevoked = false;
    fixtureAuthenticatedAt = new Date().toISOString();
    return reply(200, { ...session, authenticated_at: fixtureAuthenticatedAt }, { "Set-Cookie": [cookie("__Host-oaw_session", "operator-fixture"), cookie("__Host-oaw_login", "", "; Max-Age=0")] });
  }
  if (!active || request.headers["x-openassetwatch-csrf"] !== "session-csrf-fixture") return reply(403, { code: "csrf_failed" });
  if (path.endsWith("/password")) {
    const chunks = await Array.fromAsync(request);
    const { current_password, new_password } = JSON.parse(Buffer.concat(chunks).toString());
    const expectedNewPassword = fixturePassword === initialFixturePassword ? changedFixturePassword : initialFixturePassword;
    if (current_password !== fixturePassword || new_password !== expectedNewPassword) return reply(401, { code: "invalid_credentials" });
    fixturePassword = new_password;
    temporaryPassword = false;
    return reply(200, { ...session, account: { ...session.account, must_change_password: false } });
  }
  if (path.endsWith("/logout")) return reply(204, undefined, { "Set-Cookie": cookie("__Host-oaw_session", "", "; Max-Age=0") });
  return reply(404, { detail: "Unknown fixture route" });
}

async function startFixtureApi() {
  const observed = new Date().toISOString();
  const server = createServer((request, response) => {
    const { pathname: path, searchParams } = new URL(request.url, "http://127.0.0.1");
    if (path.startsWith("/api/v1/auth/")) {
      void operatorFixture(request, path, response).catch(() => { response.writeHead(502); response.end(); });
      return;
    }
    if (path === "/api/v1/metrics/catalog") {
      // A protected read through the real dashboard bridge: only counts and header names are recorded.
      bridgeCatalogRequests.push({
        sites: searchParams.getAll("site_id"),
        cookieNames: (request.headers.cookie ?? "").split(";").map(part => part.trim().split("=")[0]).filter(Boolean),
        extraHeaders: ["authorization", "x-openassetwatch-admin-token", "x-openassetwatch-csrf", "x-forwarded-for", "origin"]
          .filter(name => Object.hasOwn(request.headers, name)),
      });
      const active = !operatorFixtureExpired && !fixtureSessionRevoked
        && request.headers.cookie === "__Host-oaw_session=operator-fixture";
      const siteId = searchParams.get("site_id");
      const [status, body] = !active ? [401, { code: operatorFixtureExpired ? "session_expired" : "authentication_required" }]
        : siteId === null ? [400, { detail: "site_id is required" }]
        : siteId !== site ? [404, { detail: "site not found" }]
        : [200, { metrics: [{ metric_id: "work.verified", display_name: "Bridge catalog fixture", version: "1", time_semantics: "window" }] }];
      response.writeHead(status, { "Content-Type": "application/json" });
      response.end(JSON.stringify(body));
      return;
    }
    const sources = {
      "/ready": { status: "ready", service: "openassetwatch-control-tower", schema_state: "ready" },
      "/api/v1/sites": { sites: [{ site_id: site, name: "Fixture site" }, { site_id: secondSite, name: "Second fixture site" },
        { site_id: "another-fixture-site", name: "Other fixture site" }] },
      "/api/v1/agents": { agents: [
        { agent_id: "collector-fixture-1", site_id: site, display_name: "Fixture gateway sensor", agent_type: "sensor", identity_status: "authenticated", last_seen_at: observed },
        { agent_id: "collector-fixture-2", site_id: site, display_name: "Fixture endpoint agent", agent_type: "endpoint-agent", identity_status: "authenticated", last_seen_at: observed },
        { agent_id: "collector-fixture-3", site_id: "another-fixture-site", display_name: "Other fixture collector" },
      ] },
      "/api/v1/control-tower/assets": { assets: [
        { asset_key: assetKey, asset_id: "fixture-asset", site_id: site, hostname: "Fixture inventory asset", platform: "Linux", last_seen_at: observed },
        { asset_key: assetKey, asset_id: "other-asset", site_id: "another-fixture-site", hostname: "Other site asset", last_seen_at: observed },
      ] },
      "/api/v1/components": { items: [{
        site_id: searchParams.get("site_id"), component_id: "fixture-component",
        name: `Fixture ${searchParams.get("component_type") ?? "unfiltered"} software`,
      }], total: 1 },
    };
    const denied = denyFixtureAssetRead && path === "/api/v1/control-tower/assets";
    const fixture = !denied && request.method === "GET" && Object.hasOwn(sources, path) ? sources[path] : undefined;
    response.writeHead(fixture ? 200 : denied || path === "/api/v1/finding-work-items" ? 403 : 401, { "Content-Type": "application/json" });
    response.end(JSON.stringify(fixture ?? { detail: "Fixture denies protected reads" }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server;
}

async function waitFor(check, label) {
  for (let attempt = 0; attempt < 150; attempt++) {
    const result = await check();
    if (result) return result;
    await delay(75);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

function findingsFixture(query) {
  const offset = Number(query.get("offset"));
  const status = query.get("status") ?? "active";
  const title = `Browser fixture ${status} ${offset}`;
  return { items: [{ finding_id: `fixture-finding-${offset}`, site_id: site, title, status }], total: status === "resolved" ? 1 : 51 };
}

function metricFixture(query) {
  const end = query.get("end");
  return {
    metric_id: "work.verified", unit: "findings", status: "measured", status_reasons: [], total: { value: 0 },
    filters: { site_id: query.get("site") }, time_semantics: "window", time_range: { start: query.get("start"), end }, computed_at: end,
  };
}

const reservation = createServer();
reservation.listen(0, "127.0.0.1");
await once(reservation, "listening");
const port = reservation.address().port;
await new Promise(resolve => reservation.close(resolve));
const origin = `http://127.0.0.1:${port}`;
const tempRoot = await realpath(tmpdir());
const profile = await mkdtemp(join(tempRoot, "oaw-workspace-browser-"));
const failures = [];
const unexpectedBrowserRequests = [];
let chrome, next, ws, fixtureApi;
try {
  if (useFixtures) fixtureApi = await startFixtureApi();
  const api = fixtureApi ? `http://127.0.0.1:${fixtureApi.address().port}` : process.env.OAW_API_ORIGIN ?? "http://127.0.0.1:8000";
  const agentsResponse = await fetch(new URL("/api/v1/agents", api));
  assert.equal(agentsResponse.status, 200, "Run against the validation API or explicitly select fixture mode.");
  const { agents } = await agentsResponse.json();
  const scoped = agents.filter(row => row.site_id === site);
  assert.ok(scoped.length, "The validation site must have collector records.");
  const expected = [...new Set(scoped.map(row => row.display_name || row.agent_id))];

  const env = { ...process.env, OAW_API_ORIGIN: api };
  delete env.OPENASSETWATCH_ADMIN_TOKEN;
  next = spawn(process.execPath, [join(frontend, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", String(port)],
    { cwd: frontend, env, stdio: "ignore", windowsHide: true });
  await waitFor(async () => {
    if (next.exitCode !== null) throw new Error("Production frontend exited.");
    try { return (await fetch(origin + "/api/dashboard/sites")).ok; } catch { return false; }
  }, "production frontend");
  if (useFixtures) {
    const readiness = await fetch(origin + "/api/ready");
    assert.equal(readiness.status, 200);
    assert.deepEqual(await readiness.json(), { status: "ready" });
  }
  const projected = await (await fetch(`${origin}/api/dashboard/workspace-collectors?${new URLSearchParams({ site })}`)).json();
  assert.ok(projected.agents.every(row => row.site_id === site));
  assert.deepEqual(projected.agents.map(row => row.agent_id).sort(), scoped.map(row => row.agent_id).sort());
  const restricted = await fetch(`${origin}/api/dashboard/findings-list?${new URLSearchParams({ site, status: "active", severity: "high" })}`);
  assert.ok([401, 403].includes(restricted.status), "Protected findings must deny requests without an operator session in the validation lab.");
  chrome = spawn(chromePath, ["--headless=new", "--disable-gpu", "--disable-background-networking",
    "--no-first-run", "--no-default-browser-check", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"],
  { stdio: "ignore", windowsHide: true });
  const chromePort = await waitFor(async () => {
    try { return Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]); } catch { return false; }
  }, "Chrome");
  const targets = await (await fetch(`http://127.0.0.1:${chromePort}/json/list`)).json();
  const target = targets.find(item => item.type === "page");
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await once(ws, "open");
  let nextId = 0;
  const pending = new Map();
  const fixtureQueries = [];
  let savedViewFixtureActive = false;
  let bridgeCatalogActive = false;
  ws.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) {
      const request = pending.get(message.id);
      if (!request) return;
      pending.delete(message.id);
      if (message.error) request.reject(new Error(message.error.message));
      else request.resolve(message.result);
    } else if (message.method === "Runtime.exceptionThrown"
      || (message.method === "Runtime.consoleAPICalled" && message.params.type === "error")) {
      failures.push(message.method);
    } else if (message.method === "Network.requestWillBeSent") {
      const request = message.params.request;
      const approvedFixturePost = request.method === "POST" && /^\/api\/operator\/(login|password|logout)$/.test(new URL(request.url).pathname);
      if (request.url.startsWith(origin) && request.url.includes("/api/") &&
        ((request.method !== "GET" && !approvedFixturePost) || Object.keys(request.headers).some(key => /^(authorization|x-openassetwatch-.*token)$/i.test(key)))) {
        unexpectedBrowserRequests.push(request.method);
      }
    } else if (message.method === "Fetch.requestPaused") {
      const { requestId, request } = message.params;
      const { pathname, searchParams } = new URL(request.url);
      const source = pathname.split("/").at(-1);
      let body;
      if (source === "findings-list") {
        fixtureQueries.push(Object.fromEntries(searchParams));
        body = findingsFixture(searchParams);
      } else if (source === "vulnerabilities") {
        if (!savedViewFixtureActive) {
          void call("Fetch.continueRequest", { requestId }).catch(() => failures.push("Could not continue operator fixture request"));
          return;
        }
        const match = searchParams.get("match_status") ?? "all";
        body = { items: [{ match_id: "fixture-match", advisory_id: `Fixture ${match} matches`,
          site_id: searchParams.get("site"), match_status: match }], total: 1 };
      } else if (source === "metric-catalog") {
        if (bridgeCatalogActive) {
          void call("Fetch.continueRequest", { requestId }).catch(() => failures.push("Could not continue bridge catalog request"));
          return;
        }
        body = { metrics: [{ metric_id: "work.verified", display_name: "Browser metric fixture", time_semantics: "window" }] };
      } else if (source === "unverified") {
        body = { total: 1, items: [{ finding_id: "Verification fixture", site_id: site, verification_state: "evidence-stale",
          collection_completeness: "partial", ruleset_version: "oaw.verification.rules.v1",
          reasons: [{ code: "EVIDENCE_STALE", explanation: "Follow-up evidence is outside the accepted time window." }],
          before_evidence_references: [{ evidence_ref: "fixture:baseline", evidence_type: "component", freshness: "fresh" }],
          after_evidence_references: [{ evidence_ref: "fixture:follow-up", evidence_type: "component", freshness: "stale" }] }] };
      } else {
        body = metricFixture(searchParams);
      }
      void call("Fetch.fulfillRequest", {
        requestId, responseCode: 200, responseHeaders: [{ name: "Content-Type", value: "application/json" }],
        body: Buffer.from(JSON.stringify(body)).toString("base64"),
      }).catch(() => failures.push("Could not fulfill workspace browser fixture"));
    }
  });
  const call = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++nextId;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async expression => {
    const result = await call("Runtime.evaluate", { expression, returnByValue: true });
    assert.ok(!result.exceptionDetails, "Browser expression failed.");
    return result.result.value;
  };
  const key = async (name, code) => {
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: name, code: name, windowsVirtualKeyCode: code, ...(name === "Enter" ? { text: "\r" } : {}) });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: name, code: name, windowsVirtualKeyCode: code });
  };
  const activate = async selector => {
    await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)})?.getClientRects().length)`), selector);
    await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
    await key("Enter", 13);
  };
  const capture = async (name, width) => {
    if (!screenshots) return;
    await mkdir(screenshots, { recursive: true });
    const { data } = await call("Page.captureScreenshot", { format: "png" });
    await writeFile(join(screenshots, `${name}-${width}.png`), Buffer.from(data, "base64"));
  };
  const atEntry = () => evaluate('Boolean(document.querySelector("main.operator-entry"))');
  const assertNoShell = async label => assert.equal(
    await evaluate('Boolean(document.querySelector(".sidebar, .account-control, .workspace-navigation-desktop, .workspace-site, .workspace-table"))'),
    false, `The standalone entry renders no workspace shell, site or data ${label}.`);
  const entrySubmit = 'main.operator-entry form button[type="submit"]';
  const entryFill = async (name, value) => {
    const selector = `main.operator-entry input[name="${name}"]`;
    await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)}))`), `${name} entry field`);
    await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
    await call("Input.insertText", { text: value });
  };
  // Signs in through the standalone entry; a temporary password is replaced there before the workspace opens.
  const enterWorkspace = async (username, password, newPassword) => {
    await waitFor(() => evaluate('document.querySelector("main.operator-entry h1")?.textContent === "Operator sign-in"'), "standalone sign-in");
    await assertNoShell("before sign-in");
    await entryFill("username", username);
    await entryFill("password", password);
    await activate(entrySubmit);
    if (newPassword) {
      await waitFor(() => evaluate('document.querySelector("main.operator-entry h1")?.textContent === "Change password"'), "required password change");
      await waitFor(() => evaluate(`!document.querySelector(${JSON.stringify(entrySubmit)}).disabled`), "password form ready");
      await entryFill("current_password", password);
      await entryFill("new_password", newPassword);
      await activate(entrySubmit);
    }
    await waitFor(async () => !await atEntry() && await evaluate('Boolean(document.querySelector(".account-control"))'), "workspace after sign-in");
  };
  for (const command of ["Page.enable", "Runtime.enable", "Network.enable"]) await call(command);
  await call("Browser.grantPermissions", { origin, permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"] });
  await call("Fetch.enable", { patterns: ["findings-list", "metric-catalog", "metric-result", "unverified",
    ...(useFixtures ? ["vulnerabilities"] : [])].map(
    source => ({ urlPattern: `${origin}/api/dashboard/${source}*` }),
  ) });
  await call("Page.bringToFront");
  await call("Page.navigate", { url: `${origin}/` });
  if (useFixtures) {
    await enterWorkspace("fixture-operator", initialFixturePassword, changedFixturePassword);
  } else {
    const username = process.env.OAW_TEST_OPERATOR_USERNAME;
    const password = process.env.OAW_TEST_OPERATOR_PASSWORD;
    assert.ok(username && password, "Set OAW_TEST_OPERATOR_USERNAME and OAW_TEST_OPERATOR_PASSWORD for the validation API.");
    await enterWorkspace(username, password);
  }
  const completed = [];
  for (const width of [1280, 390]) {
    await call("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: false });
    const asOf = new Date().toISOString();
    const scope = new URLSearchParams({ site, range: "7d", asOf });
    await call("Page.navigate", { url: `${origin}/?${scope}` });
    const sections = width === 390 ? ".workspace-navigation-drawer" : ".workspace-navigation-desktop";
    if (width === 1280) {
      await waitFor(() => evaluate('document.querySelectorAll(".workspace-navigation-desktop button").length === 7'), "seven direct sections");
      assert.equal(await evaluate(`Array.from(document.querySelectorAll(".workspace-navigation-desktop button"))
        .every(button => button.getBoundingClientRect().bottom <= document.querySelector(".sidebar").getBoundingClientRect().bottom)`), true,
      "Every collapsed desktop section should fit in the first sidebar viewport.");
    }
    if (width === 390) {
      await activate('button[aria-label="Open navigation"]');
      assert.equal(await evaluate('document.activeElement.getAttribute("aria-label")'), "Close navigation");
      await key("Escape", 27);
      assert.equal(await evaluate('document.activeElement.getAttribute("aria-label")'), "Open navigation");
      await activate('button[aria-label="Open navigation"]');
    }
    const inventoryToggle = `${sections} button[title="Inventory"]`;
    const inventoryLink = `${sections} a[href*="tab=collectors"]`;
    assert.equal(await evaluate(`Boolean(document.querySelector(${JSON.stringify(inventoryLink)})?.getClientRects().length)`), false);
    await activate(inventoryToggle);
    assert.equal(await evaluate(`document.querySelector(${JSON.stringify(inventoryToggle)}).getAttribute("aria-expanded")`), "true");
    assert.equal(await evaluate(`Boolean(document.querySelector('${sections} a[title="Asset overview"]')?.getClientRects().length)`), true);
    await capture("expanded-sidebar", width);
    await activate(inventoryLink);
    await waitFor(() => evaluate('document.querySelector("h1")?.textContent === "Inventory" && !!document.querySelector(".workspace-table tbody tr")'), "live collector inventory");
    const current = new URL(await evaluate("location.href"));
    assert.equal(current.searchParams.get("site"), site);
    assert.equal(current.searchParams.get("range"), "7d");
    assert.equal(current.searchParams.get("asOf"), asOf);
    assert.equal(await evaluate('document.title.includes("OpenAssetWatch")'), true);
    if (width === 1280) {
      assert.equal(await evaluate('Boolean(document.querySelector(".workspace-navigation-desktop a[aria-current=page][href*=collectors]")?.getClientRects().length)'), true);
      await activate('button[aria-label="Compact sidebar"]');
      assert.equal(await evaluate('Boolean(document.querySelector(".workspace-navigation-desktop")?.getClientRects().length)'), false);
      await activate('button[aria-label="Open navigation"]');
      assert.equal(await evaluate('Boolean(document.querySelector(".workspace-navigation-drawer a[aria-current=page][href*=collectors]")?.getClientRects().length)'), true);
      await key("Escape", 27);
      await activate('button[aria-label="Compact sidebar"]');
    }
    assert.ok(await evaluate('document.querySelector("main").textContent.includes("This table shows current records for the selected site scope.")'));
    const rendered = await evaluate('[...document.querySelectorAll(".workspace-record-link")].map(node => node.textContent)');
    assert.deepEqual(rendered.sort(), expected.sort());
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true, "Workspace should fit its viewport.");
    await capture("collector-inventory", width);

    const search = '.workspace-controls input[type="search"]';
    await evaluate(`document.querySelector(${JSON.stringify(search)}).focus()`);
    await call("Input.insertText", { text: "oaw-browser-fixture-no-match-5985" });
    await waitFor(() => evaluate('document.querySelector(".workspace-records")?.textContent.includes("No records match this filter.")'), "empty search state");
    await activate(".workspace-controls button:last-child");
    await waitFor(() => evaluate('Boolean(document.querySelector(".workspace-record-link"))'), "reset search");
    await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").click()');
    assert.ok(await evaluate('document.querySelector(".workspace-actions").textContent.includes("Export selection")'));

    await activate(".workspace-record-link");
    await waitFor(() => evaluate('Boolean(document.querySelector("dialog.drawer[open]"))'), "record drawer");
    assert.equal(await evaluate('document.activeElement.getAttribute("aria-label")'), "Close details");
    assert.ok(await evaluate('document.querySelector("dialog.drawer").textContent.includes("Last seen")'));
    await key("Escape", 27);
    await waitFor(() => evaluate('!document.querySelector("dialog.drawer")'), "Escape dismissal");
    assert.equal(await evaluate('document.activeElement.matches(".workspace-record-link")'), true);
    assert.equal(await evaluate("Boolean(document.querySelector('[data-nextjs-dialog]'))"), false);
    if (useFixtures) {
      const inventory = new URL(`/workspaces/inventory?${scope}&tab=assets`, origin);
      await call("Page.navigate", { url: inventory.href });
      await activate(".workspace-record-link");
      await waitFor(() => evaluate('document.querySelector("dialog.drawer h2")?.textContent === "Fixture inventory asset"'), "Inventory asset detail");
      const detail = new URL(await evaluate("location.href"));
      assert.equal(detail.searchParams.get("asset"), assetKey, "Opening a scoped asset should put its identity in the URL.");
      assert.equal(detail.searchParams.get("site"), site);
      assert.equal(detail.searchParams.get("range"), "7d");
      assert.equal(detail.searchParams.get("asOf"), asOf);
      assert.ok(await evaluate('document.querySelector("dialog.drawer").textContent.includes("Last seen")'));
      assert.equal(await evaluate('document.querySelector("dialog.drawer").textContent.includes("Other site asset")'), false);
      const assetLink = 'dialog.drawer button[data-copy-asset-link]';
      await activate(assetLink);
      await waitFor(() => evaluate('document.querySelector("dialog.drawer [role=status]")?.textContent === "Asset link copied."'), "asset link copy");
      const clipboard = await call("Runtime.evaluate", { expression: "navigator.clipboard.readText()", awaitPromise: true, returnByValue: true });
      assert.equal(clipboard.result.value, detail.href);
      await evaluate("history.back()");
      await waitFor(() => evaluate('!document.querySelector("dialog.drawer")'), "Back to asset list");
      assert.equal(await evaluate('document.activeElement.matches(".workspace-record-link")'), true);
      await evaluate("history.forward()");
      await waitFor(() => evaluate('document.querySelector("dialog.drawer h2")?.textContent === "Fixture inventory asset"'), "Forward to asset detail");
      await call("Page.reload");
      await waitFor(() => evaluate('document.querySelector("dialog.drawer h2")?.textContent === "Fixture inventory asset"'), "reload asset detail");
      assert.equal(await evaluate('document.querySelector("dialog.drawer").getBoundingClientRect().width <= innerWidth'), true);
      await capture("asset-details", width);
      await activate('dialog.drawer a[data-return-to-inventory]');
      await waitFor(() => evaluate('!document.querySelector("dialog.drawer") && !new URL(location.href).searchParams.has("asset")'), "asset detail return link");
      assert.equal(await evaluate("location.href"), inventory.href);
      const missing = new URL(detail);
      missing.searchParams.set("asset", "not-in-inventory");
      const unscoped = new URL(detail);
      unscoped.searchParams.delete("site");
      const ambiguous = new URL(detail);
      ambiguous.searchParams.append("site", "another-fixture-site");
      for (const invalid of [missing, unscoped, ambiguous]) {
        await call("Page.navigate", { url: invalid.href });
        if (invalid === ambiguous) {
          // More than one explicit site is not an authorized target: the entry falls back to the Overview.
          await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), "ambiguous site falls back to Overview");
          assert.equal(await evaluate('Boolean(document.querySelector("dialog.drawer"))'), false);
          continue;
        }
        await waitFor(() => evaluate('document.querySelector(".workspace-records")?.textContent.includes("Asset details are unavailable for this site.")'), "unavailable asset detail");
        assert.equal(await evaluate('Boolean(document.querySelector("dialog.drawer"))'), false);
        if (invalid !== missing) assert.equal(await evaluate('Boolean(document.querySelector(".workspace-table"))'), false);
      }
      denyFixtureAssetRead = true;
      try {
        await call("Page.navigate", { url: detail.href });
        await waitFor(() => evaluate('document.querySelector(".workspace-records")?.textContent.includes("Access denied for this operation.")'), "asset detail denial");
        assert.equal(await evaluate('Boolean(document.querySelector("dialog.drawer"))'), false);
        assert.equal(await evaluate('document.querySelector("a[data-return-to-inventory]")?.href'), inventory.href,
          "A denied direct asset link should let the operator return to the same Inventory scope.");
      } finally {
        denyFixtureAssetRead = false;
      }
    }
    await call("Page.navigate", { url: `${origin}/workspaces/insights?${new URLSearchParams({ site, tab: "reports" })}` });
    await activate(".workspace-draft summary");
    await activate('.workspace-draft button[type="submit"]');
    assert.equal(await evaluate('document.querySelector(".workspace-draft [role=alert]").textContent'), "Enter Start date.");
    assert.equal(await evaluate('document.querySelector(".workspace-draft .workspace-unavailable button").disabled'), true);
    await activate('.workspace-draft .workspace-controls button[type="button"]');
    assert.equal(await evaluate('Boolean(document.querySelector(".workspace-draft [role=alert]"))'), false);

    fixtureQueries.length = 0;
    await call("Page.navigate", { url: `${origin}/workspaces/findings?${new URLSearchParams({ site })}` });
    const hasRecord = name => waitFor(() => evaluate(`document.querySelector(".workspace-record-link")?.textContent === ${JSON.stringify(name)}`), name);
    await hasRecord("Browser fixture active 0");
    await activate(".workspace-pagination button:last-child");
    await hasRecord("Browser fixture active 50");
    await evaluate(`(() => {
      const select = document.querySelector('.workspace-controls select[name="status"]');
      select.value = "resolved";
      select.dispatchEvent(new Event("change", { bubbles: true }));
    })()`);
    await hasRecord("Browser fixture resolved 0");
    assert.deepEqual(fixtureQueries.at(-1), { site, offset: "0", status: "resolved" });
    assert.equal(new URL(await evaluate("location.href")).searchParams.get("status"), "resolved");
    assert.equal(await evaluate('document.querySelector(".workspace-quick-views [aria-current]").textContent'), "Resolved");
    await activate('.workspace-quick-views a[href*="status=active"]');
    await hasRecord("Browser fixture active 0");
    assert.deepEqual(fixtureQueries.at(-1), { site, offset: "0", status: "active" });
    await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").click()');
    await waitFor(() => evaluate('document.querySelector(".workspace-actions").textContent.includes("Export selection")'), "selected row");
    await evaluate("history.back()");
    await hasRecord("Browser fixture resolved 0");
    assert.equal(await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").checked'), false);
    assert.ok(await evaluate('document.querySelector(".workspace-actions").textContent.includes("Export shown")'));
    await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").click()');
    await waitFor(() => evaluate('document.querySelector(".workspace-actions").textContent.includes("Export selection")'), "selected row before Forward");
    await evaluate("history.forward()");
    await hasRecord("Browser fixture active 0");
    assert.equal(await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").checked'), false);
    await evaluate("history.back()");
    await hasRecord("Browser fixture resolved 0");
    await activate(".workspace-controls button:nth-last-child(3)");
    await waitFor(() => evaluate('document.querySelector(".workspace-records").textContent.includes("Filtered view link copied.")'), "clipboard confirmation");
    const clipboard = await call("Runtime.evaluate", { expression: "navigator.clipboard.readText()", awaitPromise: true, returnByValue: true });
    const copied = new URL(clipboard.result.value);
    assert.equal(copied.searchParams.get("status"), "resolved");
    assert.equal(copied.searchParams.get("site"), site);
    await capture("findings-quick-view", width);
    await activate(".workspace-record-link");
    await waitFor(() => evaluate('Boolean(document.querySelector("dialog.drawer[open]"))'), "protected record drawer");
    await evaluate(`history.pushState(null, "", ${JSON.stringify(`/workspaces/findings?${new URLSearchParams({ site, status: "active" })}`)})`);
    await hasRecord("Browser fixture active 0");
    assert.equal(await evaluate('Boolean(document.querySelector("dialog.drawer[open]"))'), false);
    await activate(".workspace-controls button:last-child");
    await waitFor(() => fixtureQueries.at(-1)?.status === undefined && fixtureQueries.at(-1)?.offset === "0", "unfiltered reset request");
    await hasRecord("Browser fixture active 0");
    assert.deepEqual(fixtureQueries.at(-1), { site, offset: "0" });

    await call("Page.navigate", { url: `${origin}/workspaces/work?${new URLSearchParams({ site, tab: "verification" })}` });
    await hasRecord("Verification fixture");
    await activate(".workspace-record-link");
    await activate(".workspace-review summary");
    assert.ok(await evaluate('document.querySelector(\'.workspace-review [aria-label="Recorded reasons"]\').innerText.includes("EVIDENCE_STALE")'));
    assert.ok(await evaluate('document.querySelector(\'.workspace-review [aria-label="Before the report"]\').innerText.includes("fixture:baseline")'));
    assert.ok(await evaluate('document.querySelector(\'.workspace-review [aria-label="After the report"]\').innerText.includes("stale")'));
    await evaluate('document.querySelector(".workspace-review").scrollIntoView({ block: "start" })');
    await capture("verification-evidence", width);

    await call("Page.navigate", { url: `${origin}/workspaces/insights?${scope}` });
    await hasRecord("Browser metric fixture");
    await activate(".workspace-record-link");
    await waitFor(() => evaluate('document.querySelector(".workspace-reading")?.textContent.includes("0 findings")'), "measured zero in metric drawer");
    assert.deepEqual(await evaluate('[...document.querySelectorAll(".workspace-reading time")].map(time => time.dateTime)'),
      [new Date(Date.parse(asOf) - 7 * 24 * 60 * 60 * 1000).toISOString(), asOf, asOf]);
    await capture("metric-details", width);

    await call("Page.navigate", { url: `${origin}/?${scope}` });
    await activate(".account-control");
    await activate('#header-account a[href*="tab=account"]');
    await waitFor(() => evaluate('document.querySelector(".operator-settings h2")?.textContent === "Operator account"'), "operator account settings");
    await waitFor(() => evaluate('Boolean(document.querySelector(".operator-settings dl"))'), "signed-in operator identity");
    assert.equal(await evaluate('Boolean(document.querySelector(".operator-settings input, main.operator-entry"))'), false,
      "Settings holds no second sign-in form.");
    assert.equal(new URL(await evaluate("location.href")).searchParams.get("site"), site);
    await activate('.operator-settings a[href*="tab=access"]');
    await waitFor(() => evaluate('document.querySelector(".operator-settings h2")?.textContent === "Site access"'), "site access settings");
    assert.equal(await evaluate('document.querySelector(".operator-settings button").disabled'), true);
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);

    if (useFixtures) {
      // Protected reads stay authorized by the backend: a refused read inside the workspace still explains itself.
      await call("Page.navigate", { url: `${origin}/workspaces/findings?${new URLSearchParams({ site, tab: "vulnerabilities" })}` });
      await waitFor(() => evaluate('document.querySelector(".workspace-access-message")?.textContent.includes("An operator session is required.")'), "401 sign-in guidance");
      assert.ok(await evaluate('document.querySelector(".workspace-access-message a").href.includes("tab=account")'));
      await call("Page.navigate", { url: `${origin}/workspaces/work?${new URLSearchParams({ site, tab: "work-items" })}` });
      await waitFor(() => evaluate('document.querySelector(".workspace-access-message")?.textContent.includes("Access denied for this operation.")'), "403 permission guidance");
      assert.ok(await evaluate('document.querySelector(".workspace-access-message a").href.includes("tab=access")'));

      const browserRoute = () => evaluate("location.pathname + location.search + location.hash");
      const fill = async (name, value) => {
        const selector = `.operator-settings input[name="${name}"]`;
        await waitFor(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)}))`), `${name} field`);
        await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
        await call("Input.insertText", { text: value });
      };
      const submitCredentials = () => activate('.operator-settings form button[type="submit"]');
      const savePassword = async (currentPassword, newPassword) => {
        await fill("current_password", currentPassword);
        await fill("new_password", newPassword);
        await submitCredentials();
      };
      const passwordChanged = label => waitFor(() => evaluate('document.querySelector(".operator-notice")?.textContent === "Password changed."'), label);
      const scopedRoute = `/workspaces/findings?${new URLSearchParams({ site, tab: "vulnerabilities",
        status: "affected", range: "7d", asOf })}#scope`;

      // Sign-out leaves for the standalone entry; a direct deep link then shows the entry in place.
      await call("Page.navigate", { url: `${origin}/workspaces/settings?${new URLSearchParams({ site, tab: "account" })}` });
      await waitFor(() => evaluate('document.querySelector(".operator-settings")?.textContent.includes("Fixture operator")'), "active fixture session");
      await activate('.operator-settings .workspace-controls button:last-of-type:not(:disabled)');
      await activate('dialog .workspace-controls button:first-child');
      await waitFor(async () => await evaluate("location.pathname") === "/" && await atEntry(), "standalone entry after sign-out");
      await assertNoShell("after sign-out");
      await call("Page.navigate", { url: origin + scopedRoute });
      await waitFor(atEntry, "standalone entry at a direct Findings link");
      await assertNoShell("at a direct Findings link");
      assert.equal(await browserRoute(), scopedRoute, "The entry renders at the requested route.");
      assert.equal(await evaluate('new URL(location.href).searchParams.has("returnTo")'), false);
      await enterWorkspace("fixture-operator", fixturePassword);
      await waitFor(async () => await browserRoute() === scopedRoute, "exact scoped path, query and fragment after sign-in");
      assert.equal(await evaluate('document.cookie.includes("__Host-oaw_session")'), false, "Session cookie remains HttpOnly.");

      const accountWithReturn = `/workspaces/settings?${new URLSearchParams({ site, tab: "account", returnTo: scopedRoute })}`;
      await call("Page.navigate", { url: origin + accountWithReturn });
      const voluntaryButton = '.operator-settings .workspace-controls button:first-of-type:not(:last-of-type):not(:disabled)';
      await waitFor(() => evaluate(`document.querySelector(${JSON.stringify(voluntaryButton)})?.textContent === "Change password"`), "voluntary password control");
      await activate(voluntaryButton);
      await savePassword(changedFixturePassword, initialFixturePassword);
      await passwordChanged("voluntary password change on Account");
      assert.equal(await browserRoute(), accountWithReturn);
      await activate('.operator-settings a[href*="tab=access"]');
      await waitFor(() => evaluate('document.querySelector(".operator-grants")?.textContent.includes("inventory.read")'), "authorized site grants");
      assert.equal(await evaluate('document.querySelector(".operator-grants").textContent.includes("Other fixture site")'), false);

      // Expiry returns the requested route to the entry; a temporary password is changed there before entering.
      operatorFixtureExpired = true;
      temporaryPassword = true;
      await call("Page.navigate", { url: origin + scopedRoute });
      await waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent.includes("Your operator session expired.")'), "expired-session entry");
      await assertNoShell("after expiry");
      assert.equal(await browserRoute(), scopedRoute);
      await entryFill("username", "fixture-operator");
      await entryFill("password", "incorrect-password");
      await activate(entrySubmit);
      await waitFor(() => evaluate('document.querySelector("main.operator-entry .operator-notice")?.textContent.includes("The username or password was incorrect.")'), "invalid credentials");
      rejectNextFixtureLogin = true;
      await entryFill("password", initialFixturePassword);
      await activate(entrySubmit);
      await waitFor(() => evaluate('document.querySelector("main.operator-entry .operator-notice")?.textContent.includes("The authorization request could not be verified.")'), "CSRF rejection");
      assert.equal(await browserRoute(), scopedRoute);
      await entryFill("password", initialFixturePassword);
      await activate(entrySubmit);
      await waitFor(() => evaluate('document.querySelector("main.operator-entry [role=status]")?.textContent.includes("You must change your temporary password before using protected features.")'), "required password form after expired-session sign-in");
      assert.equal(await browserRoute(), scopedRoute);
      assert.equal(await evaluate('Boolean(document.querySelector("main.operator-entry input[name=username]"))'), false);
      await assertNoShell("during the required password change");
      await waitFor(() => evaluate(`!document.querySelector(${JSON.stringify(entrySubmit)}).disabled`), "password form ready");
      await entryFill("current_password", initialFixturePassword);
      await entryFill("new_password", changedFixturePassword);
      await activate(entrySubmit);
      await waitFor(async () => await browserRoute() === scopedRoute && !await atEntry(), "exact scoped path, query and fragment after required password change");
      assert.equal(await evaluate('document.cookie.includes("__Host-oaw_session")'), false);

      bridgeCatalogActive = true;
      try {
        const insights = target => `${origin}/workspaces/insights?${new URLSearchParams({ ...(target ? { site: target } : {}), range: "7d", asOf })}`;
        const catalogShown = () => evaluate('[...document.querySelectorAll(".workspace-record-link")].some(link => link.textContent === "Bridge catalog fixture")');
        const chooseSite = target => evaluate(`(() => {
          const select = document.querySelector(".workspace-site select");
          Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, ${JSON.stringify(target)});
          select.dispatchEvent(new Event("change", { bubbles: true }));
        })()`);
        bridgeCatalogRequests.length = 0;
        await call("Page.navigate", { url: insights(site) });
        await waitFor(catalogShown, "signed-in metric catalog through the dashboard bridge");
        assert.deepEqual(bridgeCatalogRequests.at(-1), { sites: [site], cookieNames: ["__Host-oaw_session"], extraHeaders: [] },
          "The bridge presents exactly the session cookie and the one selected site.");
        await activate(".workspace-record-link");
        await waitFor(() => evaluate('document.querySelector(".workspace-reading")?.textContent.includes("0 findings")'), "bridge catalog drilldown");
        const drilled = new URL(await evaluate("location.href")).searchParams;
        assert.deepEqual([drilled.get("site"), drilled.get("range"), drilled.get("asOf")], [site, "7d", asOf]);

        // An explicit site without a grant never reaches the workspace: the entry falls back to the authorized Overview.
        await call("Page.navigate", { url: insights(site) });
        await waitFor(catalogShown, "granted site before choosing a foreign site");
        const before = bridgeCatalogRequests.length;
        await chooseSite("another-fixture-site");
        await waitFor(async () => await evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), "Overview fallback for an ungranted site");
        assert.equal(await catalogShown(), false, "A preceding success leaves no rows for a denied site.");
        assert.equal(bridgeCatalogRequests.slice(before).some(request => request.sites.includes("another-fixture-site")), false,
          "No protected read starts for an ungranted site.");
        await call("Page.navigate", { url: insights("another-fixture-site") });
        await waitFor(() => evaluate('location.pathname === "/" && !new URL(location.href).searchParams.has("site")'), "direct ungranted site falls back");
        assert.equal(bridgeCatalogRequests.slice(before).some(request => request.sites.includes("another-fixture-site")), false);

        await call("Page.navigate", { url: insights("") });
        await waitFor(async () => bridgeCatalogRequests.at(-1)?.sites.length === 0
          && await evaluate('Boolean(document.querySelector(".workspace-access-message"))'), "missing site refusal");
        assert.equal(await catalogShown(), false, "No site is chosen silently.");

        for (const [label, revoke, status] of [
          ["revoked", () => { fixtureSessionRevoked = true; }, "Sign in to open the OpenAssetWatch workspace."],
          ["expired", () => { operatorFixtureExpired = true; }, "Your operator session expired."],
        ]) {
          revoke();
          const count = bridgeCatalogRequests.length;
          await call("Page.navigate", { url: insights(site) });
          await waitFor(() => evaluate(`document.querySelector("main.operator-entry [role=status]")?.textContent.includes(${JSON.stringify(status)}) ?? false`), `${label} session entry`);
          await assertNoShell(`for a ${label} session`);
          assert.equal(await catalogShown(), false);
          assert.equal(bridgeCatalogRequests.length, count, `A ${label} session starts no protected read.`);
          await enterWorkspace("fixture-operator", fixturePassword);
          await waitFor(catalogShown, `catalog after signing in again (${label})`);
        }
        assert.ok(bridgeCatalogRequests.every(request => request.extraHeaders.length === 0
          && request.cookieNames.every(name => name === "__Host-oaw_session")));
      } finally {
        bridgeCatalogActive = false;
        fixtureSessionRevoked = false;
        operatorFixtureExpired = false;
      }
    }
    if (useFixtures) {
      const views = ".workspace-saved-views";
      savedViewFixtureActive = true;
      const scopedInventory = `/workspaces/inventory?${new URLSearchParams({ site, range: "7d", asOf, tab: "software" })}`;
      const inventoryUrl = suffix => `${origin}${scopedInventory}${suffix}`;
      const notices = message => waitFor(() => evaluate(
        `document.querySelector("${views} [role=status]")?.textContent === ${JSON.stringify(message)}`), message);
      const editName = async name => {
        await evaluate(`document.querySelector("${views} input").select()`);
        await call("Input.insertText", { text: name });
      };
      await call("Page.navigate", { url: inventoryUrl("&component_type=application") });
      await hasRecord("Fixture application software");
      await activate(`${views} summary`);
      await editName("Applications");
      await activate(`${views} button[type=submit]`);
      await notices("View saved.");
      await activate(`${views} button[type=submit]`);
      await notices("A view with that name already exists.");
      const storageKey = `openassetwatch:inventory-views:v1:${JSON.stringify([site, "software"])}`;
      assert.deepEqual(await evaluate(`JSON.parse(localStorage.getItem(${JSON.stringify(storageKey)}))`),
        [{ name: "Applications", filters: "component_type=application" }]);
      await editName("Installed applications");
      await activate(`${views} form button[type=button]`);
      await notices("View renamed.");
      await call("Page.navigate", { url: inventoryUrl("") });
      await hasRecord("Fixture unfiltered software");
      await activate(`${views} summary`);
      await waitFor(() => evaluate(`document.querySelector("${views} select").options.length === 2`), "saved view after navigation");
      await evaluate(`(() => {
        const select = document.querySelector("${views} select");
        select.value = "Installed applications";
        select.dispatchEvent(new Event("change", { bubbles: true }));
      })()`);
      await activate(`${views} .workspace-controls > button:first-of-type`);
      await hasRecord("Fixture application software");
      assert.equal(await evaluate("location.pathname + location.search"), `${scopedInventory}&component_type=application`);
      await capture("inventory-saved-views", width);
      const otherSite = new URL(inventoryUrl(""));
      otherSite.searchParams.set("site", secondSite);
      await call("Page.navigate", { url: otherSite.href });
      await hasRecord("Fixture unfiltered software");
      await activate(`${views} summary`);
      await waitFor(() => evaluate(`document.querySelector("${views}").textContent.includes("No saved views for this site scope.")`),
        "other site has no saved views");
      await call("Page.navigate", { url: inventoryUrl("") });
      await hasRecord("Fixture unfiltered software");
      await activate(`${views} summary`);
      await waitFor(() => evaluate(`document.querySelector("${views} select").options.length === 2`), "original site's view survives");
      await evaluate(`(() => {
        const select = document.querySelector("${views} select");
        select.value = "Installed applications";
        select.dispatchEvent(new Event("change", { bubbles: true }));
      })()`);
      await activate(`${views} .workspace-controls > button:nth-of-type(2)`);
      await notices("View removed.");
      await evaluate(`localStorage.setItem(${JSON.stringify(storageKey)}, "{")`);
      await call("Page.reload");
      await hasRecord("Fixture unfiltered software");
      await activate(`${views} summary`);
      await waitFor(() => evaluate(`document.querySelector("${views}").textContent.includes("No saved views for this site scope.")`),
        "invalid storage shows an empty list");
      for (const [tab, filter, filtered, unfiltered] of [
        ["findings", "status=resolved", "Browser fixture resolved 0", "Browser fixture active 0"],
        ["vulnerabilities", "match_status=affected", "Fixture affected matches", "Fixture all matches"],
      ]) {
        const url = `${origin}/workspaces/findings?${new URLSearchParams({ site, range: "7d", asOf, tab })}`;
        await call("Page.navigate", { url: `${url}&${filter}` });
        await hasRecord(filtered);
        await activate(`${views} summary`);
        await waitFor(() => evaluate(`document.querySelector("${views}").textContent.includes("No saved views for this site scope.")`),
          "saved views are isolated by source");
        await editName("Review");
        await activate(`${views} button[type=submit]`);
        await notices("View saved.");
        await editName("Priority review");
        await activate(`${views} form button[type=button]`);
        await notices("View renamed.");
        await call("Page.navigate", { url });
        await hasRecord(unfiltered);
        await activate(`${views} summary`);
        await waitFor(() => evaluate(`document.querySelector("${views} select").options.length === 2`), "view available after navigation");
        await evaluate(`(() => {
          const select = document.querySelector("${views} select");
          select.value = "Priority review";
          select.dispatchEvent(new Event("change", { bubbles: true }));
        })()`);
        await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").click()');
        await waitFor(() => evaluate('document.querySelector(".workspace-actions").textContent.includes("Export selection")'),
          "selected overlapping row before saved view restore");
        await activate(`${views} .workspace-controls > button:first-of-type`);
        await hasRecord(filtered);
        assert.equal(await evaluate("location.href"), `${url}&${filter}`);
        assert.equal(await evaluate('document.querySelector(".workspace-table tbody input[type=checkbox]").checked'), false);
        await activate(`${views} .workspace-controls > button:nth-of-type(2)`);
        await notices("View removed.");
      }
      savedViewFixtureActive = false;
    }
    completed.push(width);
  }
  assert.deepEqual(unexpectedBrowserRequests, []);
  assert.deepEqual(failures, []);
  console.log(JSON.stringify({ result: "PASS", widths: completed, site, api: useFixtures ? "synthetic loopback fixtures" : "live validation API", verified: "expanded sidebar, scoped records, search/reset, selection and history reset, drawer focus, Escape, local drafts, quick views, evidence, metric windows, standalone operator entry, operator account and access", fixtureOnly: useFixtures ? "entry gate, sign-out, expiry, revocation, ungranted-site fallback, auth/denial/readiness, shareable site-scoped Asset details, and local Software, Findings and Vulnerabilities views" : undefined }));
} finally {
  ws?.close();
  chrome?.kill();
  next?.kill();
  fixtureApi?.closeAllConnections();
  fixtureApi?.close();
  await delay(700);
  const resolved = await realpath(profile);
  assert.equal(dirname(resolved), tempRoot);
  assert.ok(resolved.startsWith(join(tempRoot, "oaw-workspace-browser-")));
  await rm(resolved, { recursive: true, force: true, maxRetries: 3, retryDelay: 500 });
}
