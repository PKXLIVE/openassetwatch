// Native Chrome regression for the operator entry flow. Run after the production build:
//   node tests/operator-entry.browser.mjs [evidence-directory]
// Every API response is synthetic: two fictional operators on two fictional sites, never a live session.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const frontend = fileURLToPath(new URL("../", import.meta.url));
const evidence = process.argv[2];
const chromePath = process.env.CHROME_PATH ?? join(process.env.ProgramFiles ?? "", "Google", "Chrome", "Application", "chrome.exe");
assert.ok(existsSync(chromePath), "Set CHROME_PATH to the installed Chrome executable.");
assert.ok(existsSync(join(frontend, ".next/BUILD_ID")), "Run the production build first.");

const password = "fixture-password";
const operators = {
  "fixture-a": { id: `opr_${"a".repeat(32)}`, name: "Fixture operator A", site: { site_id: "site-a", name: "Fixture North" } },
  "fixture-b": { id: `opr_${"b".repeat(32)}`, name: "Fixture operator B", site: { site_id: "site-b", name: "Fixture South" } },
};
// Session token -> { username, authenticatedAt, expiresAt, revoked }
const sessions = new Map();
let sessionLookup = "normal"; // "normal" | "unavailable" | "stall" | "delay" | "unavailable-after-first"
let idleSeconds = 1800;
const apiLog = [];

function sessionView(token) {
  const record = sessions.get(token);
  const operator = operators[record.username];
  return {
    account: { operator_id: operator.id, username: record.username, display_name: operator.name, must_change_password: false },
    administrator: false, global_permissions: [],
    sites: [{ ...operator.site, role: "responder", permissions: ["finding.read"] }],
    csrf_token: `csrf-${token}`, authenticated_at: record.authenticatedAt,
    idle_expires_at: new Date(record.expiresAt).toISOString(), expires_at: new Date(record.expiresAt + 3_600_000).toISOString(),
  };
}

function currentToken(request) {
  const token = /(?:^|;\s*)__Host-oaw_session=([^;]+)/.exec(request.headers.cookie ?? "")?.[1];
  const record = token && sessions.get(token);
  if (!record) return { code: "authentication_required" };
  if (record.revoked) return { code: "authentication_required" };
  if (record.expiresAt <= Date.now()) return { code: "session_expired" };
  return { token };
}

async function startFixtureApi() {
  const server = createServer(async (request, response) => {
    const { pathname, searchParams } = new URL(request.url, "http://127.0.0.1");
    const reply = (status, body, headers = {}) => {
      response.writeHead(status, { "Content-Type": "application/json", ...headers });
      response.end(body === undefined ? undefined : JSON.stringify(body));
    };
    const cookie = (value, extra = "") => `__Host-oaw_session=${value}; Secure; HttpOnly; SameSite=Strict; Path=/${extra}`;
    const current = currentToken(request);
    apiLog.push({ at: Date.now(), path: pathname, authenticated: !!current.token });
    if (pathname === "/ready") return reply(200, { status: "ready", service: "openassetwatch-control-tower", schema_state: "ready" });
    if (pathname === "/api/v1/auth/session") {
      if (sessionLookup === "stall") return; // never answers
      if (sessionLookup === "delay") await delay(2_000);
      if (sessionLookup === "unavailable-after-first") sessionLookup = "unavailable"; // the gate's lookup succeeds once
      else if (sessionLookup === "unavailable") return reply(503, { detail: "unavailable" });
      return current.token ? reply(200, sessionView(current.token)) : reply(401, { detail: "no session", code: current.code });
    }
    if (pathname === "/api/v1/auth/login-challenge") {
      return reply(200, { login_token: "challenge-fixture", expires_at: new Date(Date.now() + 300_000).toISOString() });
    }
    if (pathname === "/api/v1/auth/login" && request.method === "POST") {
      let raw = "";
      for await (const chunk of request) raw += chunk;
      const { username, password: supplied } = JSON.parse(raw);
      if (!operators[username] || supplied !== password || request.headers["x-openassetwatch-csrf"] !== "challenge-fixture") {
        return reply(401, { detail: "invalid", code: "invalid_credentials" });
      }
      const token = `tok${sessions.size + 1}`;
      sessions.set(token, { username, authenticatedAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"), expiresAt: Date.now() + idleSeconds * 1000 });
      return reply(200, sessionView(token), { "Set-Cookie": cookie(token) });
    }
    if (pathname === "/api/v1/auth/logout" && request.method === "POST") {
      if (current.token) sessions.get(current.token).revoked = true;
      response.writeHead(204, { "Set-Cookie": cookie("", "; Max-Age=0") });
      return response.end();
    }
    if (!current.token) return reply(401, { detail: "operator session required", code: current.code });
    const site = operators[sessions.get(current.token).username].site;
    const requested = searchParams.get("site_id");
    if (requested && requested !== site.site_id) return reply(403, { detail: "site not granted" });
    if (pathname === "/api/v1/sites") return reply(200, { sites: [site] });
    if (pathname === "/api/v1/agents") return reply(200, { agents: [] });
    if (pathname === "/api/v1/control-tower/assets") return reply(200, { assets: [] });
    if (pathname === "/api/v1/findings") {
      const status = searchParams.get("status");
      return reply(200, { items: status === "active" ? [{ finding_id: `fnd_${site.site_id}`, site_id: site.site_id, title: `Fixture finding at ${site.name}`,
        severity: "medium", status: "active", first_seen_at: new Date(Date.now() - 3_600_000).toISOString() }] : [], total: status === "active" ? 1 : 0 });
    }
    return reply(404, { detail: "unknown fixture route" });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server;
}

async function waitFor(check, label, attempts = 200) {
  for (let attempt = 0; attempt < attempts; attempt++) {
    const result = await check();
    if (result) return result;
    await delay(75);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

// Recorded from the very start of every document: any workspace marker that is ever attached to the DOM.
const flashRecorder = `(() => {
  const seen = window.__oawWorkspaceMarkers = [];
  const markers = ['[aria-label="Workspace sidebar"]', '.app-shell', 'select[aria-label="Site"]'];
  const scan = () => { for (const marker of markers) if (document.querySelector(marker) && !seen.includes(marker)) seen.push(marker); };
  new MutationObserver(scan).observe(document, { childList: true, subtree: true });
})();`;

const reservation = createServer();
reservation.listen(0, "127.0.0.1");
await once(reservation, "listening");
const port = reservation.address().port;
await new Promise(resolve => reservation.close(resolve));
const origin = `http://127.0.0.1:${port}`;
const profile = await mkdtemp(join(await realpath(tmpdir()), "oaw-entry-browser-"));
const report = { origin: "loopback", steps: [] };
const failures = [];
let chrome, next, api, lastPage;
const sockets = [];

try {
  api = await startFixtureApi();
  const env = { ...process.env, OAW_API_ORIGIN: `http://127.0.0.1:${api.address().port}` };
  delete env.OPENASSETWATCH_ADMIN_TOKEN;
  next = spawn(process.execPath, [join(frontend, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", String(port)],
    { cwd: frontend, env, stdio: "ignore", windowsHide: true });
  await waitFor(async () => { try { return (await fetch(origin + "/api/ready")).ok; } catch { return false; } }, "production frontend");

  chrome = spawn(chromePath, ["--headless=new", "--disable-gpu", "--disable-background-networking", "--no-first-run",
    "--no-default-browser-check", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], { stdio: "ignore", windowsHide: true });
  const chromePort = await waitFor(async () => {
    try { return Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]); } catch { return false; }
  }, "Chrome");

  async function attach(url) {
    const target = url ? await (await fetch(`http://127.0.0.1:${chromePort}/json/new?${encodeURIComponent(url)}`, { method: "PUT" })).json()
      : (await (await fetch(`http://127.0.0.1:${chromePort}/json/list`)).json()).find(item => item.type === "page");
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    sockets.push(ws);
    await once(ws, "open");
    let nextId = 0;
    const pending = new Map();
    const network = [];
    const bfcache = [];
    ws.addEventListener("message", ({ data }) => {
      const message = JSON.parse(data);
      if (message.id) {
        const request = pending.get(message.id);
        pending.delete(message.id);
        if (message.error) request?.reject(new Error(message.error.message)); else request?.resolve(message.result);
      } else if (message.method === "Network.requestWillBeSent") {
        const { request, type, timestamp } = message.params;
        if (request.url.startsWith(origin)) network.push({ path: new URL(request.url).pathname + new URL(request.url).search, method: request.method, type, timestamp });
      } else if (message.method === "Page.backForwardCacheNotUsed") {
        bfcache.push(message.params.notRestoredExplanations.map(item => item.reason));
      } else if (message.method === "Runtime.exceptionThrown") {
        failures.push(`exception: ${message.params.exceptionDetails.text}`);
      }
    });
    const call = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
    await call("Page.enable");
    await call("Runtime.enable");
    await call("Network.enable");
    await call("Page.addScriptToEvaluateOnNewDocument", { source: flashRecorder });
    const evaluate = async (expression) => {
      const { result, exceptionDetails } = await call("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
      if (exceptionDetails) throw new Error(exceptionDetails.text);
      return result.value;
    };
    const page = {
      call, evaluate, network, bfcache,
      async open(path) {
        network.length = 0;
        await call("Page.navigate", { url: origin + path });
        await page.settled();
      },
      async settled() {
        await waitFor(() => evaluate("document.readyState === 'complete'").catch(() => false), "document");
        await delay(300);
      },
      text: () => evaluate("document.body?.innerText ?? ''"),
      url: () => evaluate("location.pathname + location.search"),
      markers: () => evaluate("window.__oawWorkspaceMarkers ?? []"),
      async waitText(text, label) { return waitFor(async () => (await page.text().catch(() => "")).includes(text), label ?? text); },
      async signIn(username) {
        await waitFor(() => evaluate("!!document.querySelector('main.operator-entry input[name=username]')"), "sign-in form");
        await evaluate(`(() => {
          const set = (name, value) => { const input = document.querySelector('input[name=' + name + ']');
            Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value);
            input.dispatchEvent(new Event('input', { bubbles: true })); };
          set('username', ${JSON.stringify(username)}); set('password', ${JSON.stringify(password)});
          document.querySelector('main.operator-entry button[type=submit]').click();
        })()`);
      },
      async screenshot(name) {
        if (!evidence) return;
        const { data } = await call("Page.captureScreenshot", { format: "png" });
        await writeFile(join(evidence, `${name}.png`), Buffer.from(data, "base64"));
      },
    };
    return page;
  }

  if (evidence) await mkdir(evidence, { recursive: true });
  const tab = await attach();
  lastPage = tab;
  await tab.call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 860, deviceScaleFactor: 1, mobile: false });

  async function anonymousEntry(path, step) {
    await tab.open(path);
    const html = await tab.evaluate("document.documentElement.outerHTML");
    const workspaceReads = tab.network.filter(item => item.path.startsWith("/api/dashboard/"));
    assert.ok(html.includes('class="operator-entry"'), `${step}: the sign-in is the document`);
    assert.deepEqual(await tab.markers(), [], `${step}: no workspace shell was ever attached`);
    assert.deepEqual(workspaceReads, [], `${step}: no workspace data was requested`);
    for (const leak of ["Fixture North", "Fixture South", "site-a", "Workspace sidebar"]) assert.ok(!(await tab.text()).includes(leak), `${step}: ${leak}`);
    report.steps.push({ step, url: await tab.url(), document: "sign-in", workspaceMarkers: 0, workspaceReads: 0,
      requests: tab.network.map(item => `${item.method} ${item.path.split("?")[0]}`) });
  }

  // 1. Overview and a direct Findings deep link, anonymous, in a fresh profile.
  await anonymousEntry("/", "anonymous /");
  await tab.screenshot("01-signin-root");
  await anonymousEntry("/?view=findings&site=site-a", "anonymous direct Findings");

  // 2. Sign in from the Findings deep link: back to that target, and no workspace read before the session exists.
  tab.network.length = 0;
  await tab.signIn("fixture-a");
  await tab.waitText("Fixture finding at Fixture North", "Findings after sign-in");
  assert.equal(await tab.url(), "/?view=findings&site=site-a");
  const loginAt = tab.network.find(item => item.path === "/api/operator/login")?.timestamp;
  const reads = tab.network.filter(item => item.path.startsWith("/api/dashboard/"));
  assert.ok(loginAt && reads.length && reads.every(item => item.timestamp > loginAt), "workspace reads start only after the login response");
  const documentAfterLogin = tab.network.find(item => item.type === "Document");
  assert.ok(documentAfterLogin && documentAfterLogin.timestamp > loginAt, "the workspace comes from a fresh server document");
  report.steps.push({ step: "sign-in returns to Findings", url: await tab.url(),
    order: tab.network.map(item => `${item.type} ${item.method} ${item.path.split("?")[0]}`) });
  await tab.screenshot("02-findings-after-signin");

  // 3. Sign out from Account: the sign-in, then Back and Refresh never show the workspace again.
  await tab.open("/workspaces/settings?tab=account&site=site-a");
  await tab.waitText("Fixture operator A");
  await tab.evaluate("[...document.querySelectorAll('button')].find(b => b.textContent === 'Sign out').click()");
  await tab.waitText("Confirm sign-out");
  tab.network.length = 0;
  await tab.evaluate("[...document.querySelectorAll('button')].find(b => b.textContent === 'Confirm sign-out').click()");
  await waitFor(async () => (await tab.url().catch(() => "")) === "/" && (await tab.text().catch(() => "")).includes("Operator sign-in"), "sign-in after sign-out")
    .catch(async error => {
      report.diagnostic = { url: await tab.url().catch(() => "?"), body: (await tab.evaluate("document.body?.outerHTML.slice(0, 600)").catch(() => "?")),
        requests: tab.network.map(item => `${item.type} ${item.method} ${item.path}`) };
      throw error;
    });
  assert.deepEqual(await tab.markers(), []);
  report.steps.push({ step: "sign-out", url: await tab.url(), document: "sign-in" });
  for (const [label, action] of [["Back", () => tab.call("Page.navigateToHistoryEntry", { entryId: 0 }).catch(async () => {
    const { currentIndex, entries } = await tab.call("Page.getNavigationHistory");
    await tab.call("Page.navigateToHistoryEntry", { entryId: entries[currentIndex - 1].id });
  })], ["Refresh", () => tab.call("Page.reload", { ignoreCache: false })]]) {
    tab.network.length = 0;
    if (label === "Back") {
      const { currentIndex, entries } = await tab.call("Page.getNavigationHistory");
      await tab.call("Page.navigateToHistoryEntry", { entryId: entries[currentIndex - 1].id });
    } else await action();
    await tab.settled();
    await waitFor(async () => (await tab.text()).includes("Operator sign-in"), `${label} shows the sign-in`);
    const text = await tab.text();
    assert.ok(!text.includes("Fixture finding") && !text.includes("Fixture operator A"), `${label}: no workspace content`);
    assert.deepEqual(await tab.markers(), [], `${label}: no workspace shell was attached`);
    report.steps.push({ step: `${label} after sign-out`, url: await tab.url(), document: "sign-in",
      bfcacheNotUsed: tab.bfcache.at(-1) ?? null, requests: tab.network.map(item => `${item.type} ${item.method} ${item.path.split("?")[0]}`) });
  }
  await tab.screenshot("03-back-after-signout");

  // 4. An unauthorized return target: a site the operator is not granted falls back to Overview.
  await anonymousEntry("/?view=findings&site=site-b", "anonymous Findings on an ungranted site");
  await tab.signIn("fixture-a");
  await waitFor(async () => (await tab.url()) === "/" && (await tab.text()).includes("Fixture North"), "Overview for the authorized site");
  report.steps.push({ step: "ungranted return target", requested: "/?view=findings&site=site-b", url: await tab.url() });

  // 5. Account switch in another tab: this tab leaves for a target the new operator may read.
  await tab.open("/?view=findings&site=site-a");
  await tab.waitText("Fixture finding at Fixture North");
  const other = await attach(`${origin}/workspaces/settings?tab=account&site=site-a`);
  await other.settled();
  await other.waitText("Fixture operator A");
  const csrf = await other.evaluate("fetch('/api/operator/session', { cache: 'no-store' }).then(r => r.json()).then(b => b.csrf_token)");
  await other.evaluate(`fetch('/api/operator/logout', { method: 'POST', headers: { 'X-OpenAssetWatch-CSRF': ${JSON.stringify(csrf)} } }).then(r => r.status)`);
  await other.open("/");
  await other.signIn("fixture-b");
  await other.waitText("Fixture South");
  // The first tab, in the background, leaves for the new operator's Overview at once; it renders once brought forward.
  await waitFor(async () => (await tab.url().catch(() => "")) === "/", "first tab follows the new operator");
  await tab.call("Page.bringToFront");
  await tab.waitText("Fixture South", "new operator's Overview in the first tab");
  assert.ok(!(await tab.text()).includes("Fixture North"), "no previous site or data after the account switch");
  report.steps.push({ step: "account switch in another tab", firstTab: await tab.url(), shows: "operator B overview" });
  await tab.screenshot("05-after-account-switch");
  await other.call("Page.close").catch(() => undefined);

  // 6. Known expiry with a stalled session lookup: the workspace is concealed and the page leaves to the sign-in.
  idleSeconds = 6;
  for (const record of sessions.values()) record.revoked = true;
  await tab.open("/");
  await tab.signIn("fixture-b");
  await tab.waitText("Fixture finding at Fixture South");
  sessionLookup = "stall";
  const expiry = Date.now() + 6_000;
  await waitFor(async () => Date.now() > expiry + 300, "expiry", 400);
  const concealed = await tab.evaluate("document.documentElement.hasAttribute('data-operator-concealed') || !document.querySelector('.app-shell')").catch(() => true);
  assert.ok(concealed, "the workspace is concealed at the known expiry even though the lookup stalls");
  sessionLookup = "unavailable";
  await waitFor(async () => (await tab.text().catch(() => "")).includes("operator authentication service is unavailable"), "fail-closed sign-in", 300);
  report.steps.push({ step: "expiry with stalled then unavailable lookup", url: await tab.url(), document: "sign-in (unavailable)" });
  sessionLookup = "normal";
  idleSeconds = 1800;

  // 7. An admitted session asking for an ungranted site is redirected by the server before any shell or read.
  await tab.open("/");
  await tab.signIn("fixture-a");
  await tab.waitText("Fixture finding at Fixture North");
  await tab.open("/?view=findings&site=site-b");
  assert.equal(await tab.url(), "/", "redirected to the authorized Overview");
  const redirectDocs = tab.network.filter(item => item.type === "Document").map(item => item.path);
  assert.deepEqual(tab.network.filter(item => item.path.startsWith("/api/dashboard/") && item.path.includes("site-b")), [], "no read for the ungranted site");
  assert.ok(!(await tab.text()).includes("Fixture South"));
  report.steps.push({ step: "authenticated direct link to an ungranted site", requested: "/?view=findings&site=site-b", url: await tab.url(),
    documents: redirectDocs, ungrantedReads: 0 });

  // 8. Foreground revalidation with a delayed lookup: hidden from the first frame, revealed only on confirmation.
  await tab.open("/?view=findings&site=site-a");
  await tab.waitText("Fixture finding at Fixture North");
  // The workspace stays mounted under concealment: the same nodes, focus and local state survive a confirmed check.
  await tab.evaluate(`(() => { window.__oawKept = document.querySelector('#main-content');
    const control = document.querySelector('#main-content button, #main-content a[href]'); control.focus(); window.__oawFocused = control; })()`);
  sessionLookup = "delay";
  const firstFrame = await tab.evaluate(`(() => { document.dispatchEvent(new Event('visibilitychange'));
    return { attribute: document.documentElement.hasAttribute('data-operator-concealed'),
      visibility: getComputedStyle(document.body).visibility }; })()`);
  assert.deepEqual(firstFrame, { attribute: true, visibility: "hidden" }, "concealed in the same task as the foreground event");
  await delay(1_000);
  assert.equal(await tab.evaluate("getComputedStyle(document.body).visibility"), "hidden", "still hidden while the lookup is delayed");
  await waitFor(async () => (await tab.evaluate("getComputedStyle(document.body).visibility")) === "visible"
    && (await tab.text()).includes("Fixture finding at Fixture North"), "revealed after confirmation");
  assert.deepEqual(await tab.evaluate("({ kept: window.__oawKept?.isConnected === true, focus: document.activeElement === window.__oawFocused })"),
    { kept: true, focus: true }, "a confirmed foreground check neither remounts the workspace nor moves focus");
  sessionLookup = "unavailable";
  await tab.evaluate("document.dispatchEvent(new Event('visibilitychange'))");
  await waitFor(async () => (await tab.text().catch(() => "")).includes("operator authentication service is unavailable"), "failed foreground check leaves", 300);
  assert.ok((await tab.text()).includes("Retry"), "the unavailable sign-in offers a retry");
  report.steps.push({ step: "foreground revalidation", delayedFirstFrame: firstFrame, keptMountedAndFocus: true, failed: "sign-in (unavailable) with Retry, never revealed" });
  sessionLookup = "normal";
  await tab.evaluate("[...document.querySelectorAll('button')].find(b => b.textContent === 'Retry').click()");
  await tab.settled();
  await tab.waitText("Fixture finding at Fixture North", "Retry restores the authorized route");

  // 9. Settings tabs are direct protected routes; an anonymous Settings visit gets the standalone sign-in only.
  await tab.open("/workspaces/settings?tab=access&site=site-a");
  await tab.waitText("Authorized site grants");
  for (const record of sessions.values()) record.revoked = true;
  await tab.open("/workspaces/settings?tab=account&site=site-a");
  assert.ok((await tab.text()).includes("Operator sign-in"));
  assert.equal(await tab.evaluate("document.querySelectorAll('form').length"), 1, "one sign-in form, outside any shell");
  assert.deepEqual(await tab.markers(), []);
  await tab.signIn("fixture-a");
  await waitFor(async () => (await tab.url()) === "/workspaces/settings?tab=account&site=site-a" && (await tab.text()).includes("Fixture operator A"), "Settings after sign-in");
  // Settings whose own session read finds the service unavailable offers Retry, which restores the account view.
  sessionLookup = "unavailable-after-first";
  await tab.open("/workspaces/settings?tab=account&site=site-a");
  await tab.waitText("operator authentication service is unavailable", "Settings unavailable");
  sessionLookup = "normal";
  await tab.evaluate("[...document.querySelectorAll('.operator-settings button')].find(b => b.textContent === 'Retry').click()");
  await tab.waitText("Fixture operator A", "Settings Retry restores the account");
  report.steps.push({ step: "Settings deep link", url: await tab.url(), unavailableRetry: "restored" });

  // A workstation clock two hours ahead of the server: the session the server admits stays open, with no reload loop.
  const skewed = await attach("about:blank");
  await skewed.call("Page.addScriptToEvaluateOnNewDocument", { source: `(() => {
    const shift = 2 * 3600 * 1000, RealDate = Date;
    globalThis.Date = class extends RealDate {
      constructor(...args) { super(...(args.length ? args : [RealDate.now() + shift])); }
      static now() { return RealDate.now() + shift; }
    };
  })()` });
  await skewed.call("Page.bringToFront");
  const skewChecks = {};
  for (const [path, text] of [["/workspaces/settings?tab=account&site=site-a", "Fixture operator A"], ["/?view=findings&site=site-a", "Fixture finding at Fixture North"]]) {
    await skewed.open(path);
    await skewed.waitText(text, `skewed clock: ${path}`);
    const documents = () => skewed.network.filter(item => item.type === "Document" && item.path === path).length;
    const loaded = documents();
    await delay(3_000);
    assert.equal(documents(), loaded, `no reload loop at ${path} with a skewed client clock`);
    assert.ok((await skewed.text()).includes(text), `still shown at ${path} with a skewed client clock`);
    skewChecks[path] = { documents: loaded };
  }
  report.steps.push({ step: "client clock two hours ahead", routes: skewChecks });
  await skewed.call("Page.close").catch(() => undefined);
  await tab.call("Page.bringToFront");

  // 10. Server-side revocation with no other signal: measured detection by the background check.
  await tab.open("/?view=findings&site=site-a");
  await tab.waitText("Fixture finding at Fixture North");
  const revokedAt = Date.now();
  for (const record of sessions.values()) record.revoked = true;
  await waitFor(async () => (await tab.text().catch(() => "")).includes("Operator sign-in"), "sign-in after revocation", 1_200);
  const detectedMs = Date.now() - revokedAt;
  assert.ok(detectedMs <= 66_000, `revocation detected in ${detectedMs} ms`);
  report.steps.push({ step: "server-side revocation (passive)", detectedMs, url: await tab.url() });

  assert.deepEqual(failures, [], "no page exceptions");
  report.result = "PASS";
  console.log(JSON.stringify(report, null, 2));
} catch (error) {
  report.result = "FAIL";
  report.lastPage ??= { url: await lastPage?.url().catch(() => "?"), text: (await lastPage?.text().catch(() => "?"))?.slice(0, 300),
    requests: lastPage?.network.slice(-12).map(item => `${item.type} ${item.method} ${item.path}`) };
  report.error = String(error?.stack ?? error);
  console.error(JSON.stringify(report, null, 2));
  process.exitCode = 1;
} finally {
  if (evidence) await writeFile(join(evidence, "entry-browser-report.json"), JSON.stringify(report, null, 2)).catch(() => undefined);
  for (const ws of sockets) ws.close();
  chrome?.kill();
  next?.kill();
  api?.close();
  await delay(500);
  await rm(profile, { recursive: true, force: true, maxRetries: 5 }).catch(() => undefined);
}
