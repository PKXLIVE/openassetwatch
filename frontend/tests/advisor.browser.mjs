// Live Advisor validation: the production frontend against a real backend and an isolated, disposable database.
// It runs only when OAW_ADVISOR_LIVE_API names that backend; see the f1 evidence record for the seeded data.
//   OAW_ADVISOR_LIVE_API      backend origin, for example http://127.0.0.1:18311
//   OAW_ADVISOR_CREDENTIALS   JSON file with generated test credentials { admin: {password}, rita: {password, operator_id} }
//   OAW_ADVISOR_FINDING       the seeded sensor finding in site-a
//   OAW_ADVISOR_EVIDENCE      optional folder for screenshots and the captured request
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import { fileURLToPath } from "node:url";

const api = process.env.OAW_ADVISOR_LIVE_API;
const frontend = fileURLToPath(new URL("../", import.meta.url));
const port = Number(process.env.OAW_ADVISOR_PORT ?? 3311);
const origin = `http://127.0.0.1:${port}`;
const evidence = process.env.OAW_ADVISOR_EVIDENCE;
const chromePath = process.env.CHROME_PATH ?? join(process.env.ProgramFiles ?? "", "Google", "Chrome", "Application", "chrome.exe");

test("an entitled operator asks the live Advisor about a selected sensor finding", { skip: !api && "set OAW_ADVISOR_LIVE_API" }, async () => {
  assert.ok(existsSync(join(frontend, ".next/BUILD_ID")), "Run the production build first.");
  const credentials = JSON.parse(await readFile(process.env.OAW_ADVISOR_CREDENTIALS, "utf8"));
  const sensorFinding = process.env.OAW_ADVISOR_FINDING;
  assert.match(sensorFinding, /^fnd_[0-9a-f]{32}$/);
  const secrets = [credentials.admin.password, credentials.rita.password, credentials.omar?.password, credentials.ada?.password].filter(Boolean);
  const profile = await mkdtemp(join(await realpath(tmpdir()), "oaw-advisor-browser-"));
  const failures = [], advisorRequests = [], findingsRequests = [], extraInfo = new Map();
  let chrome, next, ws, paused, inspect;
  const pausedSessions = [];
  const report = { steps: [] };
  const step = (name, detail = {}) => report.steps.push({ name, ...detail });
  try {
    next = spawn(process.execPath, [join(frontend, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", String(port)],
      { cwd: frontend, env: { ...process.env, OAW_API_ORIGIN: api, OPENASSETWATCH_ADMIN_TOKEN: "" }, stdio: "ignore", windowsHide: true });
    await waitFor(async () => { try { return (await fetch(origin + "/api/ready")).ok; } catch { return false; } }, "production frontend");
    chrome = spawn(chromePath, ["--headless=new", "--disable-gpu", "--disable-background-networking", "--no-first-run",
      "--no-default-browser-check", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], { stdio: "ignore", windowsHide: true });
    const chromePort = await waitFor(async () => { try { return Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]); } catch { return false; } }, "Chrome");
    const target = (await (await fetch(`http://127.0.0.1:${chromePort}/json/list`)).json()).find(item => item.type === "page");
    ws = new WebSocket(target.webSocketDebuggerUrl);
    await once(ws, "open");
    let nextId = 0;
    const pending = new Map();
    ws.addEventListener("message", ({ data }) => {
      const message = JSON.parse(data);
      if (message.id) {
        const request = pending.get(message.id);
        pending.delete(message.id);
        if (message.error) request?.reject(new Error(message.error.message)); else request?.resolve(message.result);
      } else if (message.method === "Runtime.exceptionThrown"
        || (message.method === "Runtime.consoleAPICalled" && message.params.type === "error")) {
        failures.push(JSON.stringify(message.params).slice(0, 300));
      } else if (message.method === "Network.requestWillBeSent" && message.params.request.url.includes("/api/operator/advisor-query")) {
        advisorRequests.push({ id: message.params.requestId, ...message.params.request });
      } else if (message.method === "Network.requestWillBeSent" && message.params.request.url.includes("/api/dashboard/findings-list")) {
        findingsRequests.push(message.params.request.url);
      } else if (message.method === "Network.requestWillBeSentExtraInfo") {
        extraInfo.set(message.params.requestId, message.params.headers);
      } else if (message.method === "Fetch.requestPaused") {
        if (message.params.request.url.includes("/api/operator/session")) pausedSessions.push(message.params.requestId);
        else paused = message.params.requestId;
      }
    });
    const call = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
    const evaluate = async (expression) => {
      const { result, exceptionDetails } = await call("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
      if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
      return result.value;
    };
    inspect = () => evaluate("location.pathname + location.search + ' | ' + document.body.innerText.slice(0, 1500)");
    const waitText = (text, label = text) => waitFor(() => evaluate(`document.body.innerText.includes(${JSON.stringify(text)})`), label);
    const open = async (path) => { await call("Page.navigate", { url: origin + path }); await waitFor(() => evaluate("document.readyState === 'complete'"), path); };
    const key = async (key, code = key, keyCode = 0) => {
      await call("Input.dispatchKeyEvent", { type: "keyDown", key, code, windowsVirtualKeyCode: keyCode, ...(key === "Enter" ? { text: "\r" } : {}) });
      await call("Input.dispatchKeyEvent", { type: "keyUp", key, code, windowsVirtualKeyCode: keyCode });
    };
    const tab = () => key("Tab", "Tab", 9);
    const focused = () => evaluate("(() => { const e = document.activeElement; return e ? (e.tagName + ':' + (e.getAttribute('type') ?? '') + ':' + (e.textContent ?? '').trim().slice(0, 40)) : '' })()");
    const shot = async (name, captureBeyondViewport = true) => {
      if (!evidence) return;
      const { data } = await call("Page.captureScreenshot", { format: "png", captureBeyondViewport });
      await writeFile(join(evidence, `${name}.png`), Buffer.from(data, "base64"));
    };
    const layout = async (width, theme) => {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 600 });
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      await waitFor(() => evaluate(`document.documentElement.dataset.theme === ${JSON.stringify(theme)}`), `${theme} theme`);
      const overflow = await evaluate("document.documentElement.scrollWidth - window.innerWidth");
      assert.ok(overflow <= 0, `no horizontal overflow at ${width}px ${theme}: ${overflow}`);
    };
    const askFromPage = (body, csrf) => evaluate(`fetch("/api/operator/advisor-query", { method: "POST", headers: { "Content-Type": "application/json"${csrf === null ? "" : `, "X-OpenAssetWatch-CSRF": ${JSON.stringify(csrf)}`} }, body: ${JSON.stringify(JSON.stringify(body))} }).then(async r => ({ status: r.status, body: await r.json(), cache: r.headers.get("cache-control") }))`);
    const sessionCsrf = () => evaluate(`fetch("/api/operator/session", { cache: "no-store" }).then(r => r.json()).then(b => b.csrf_token)`);
    const advisorUrl = (site) => `/workspaces/operations?${new URLSearchParams({ tab: "advisor", site, range: "7d" })}`;
    const answerShown = () => evaluate("!!document.querySelector('.advisor-answer')");
    const atEntry = () => evaluate("!!document.querySelector('main.operator-entry')");
    const noWorkspace = async (label) => assert.equal(
      await evaluate("!!document.querySelector('.advisor-query-form, .sidebar, .account-control, .workspace-site')"), false,
      `the standalone entry shows no workspace ${label}`);
    // The session guard re-checks when the page returns to the foreground; a changed session reloads through the entry gate.
    const markDocument = () => evaluate("window.__oawPreviousDocument = true");
    const foreground = () => evaluate("document.dispatchEvent(new Event('visibilitychange'))");
    const reloaded = (label) => waitFor(() => evaluate("!window.__oawPreviousDocument && document.readyState === 'complete'"), label);

    for (const command of ["Page.enable", "Runtime.enable", "Network.enable"]) await call(command);

    // Anonymous: the requested view shows only the standalone entry and the operation refuses without reaching the Advisor.
    await open(advisorUrl("site-a"));
    await layout(1280, "light");
    await waitFor(atEntry, "standalone entry");
    await noWorkspace("before sign-in");
    const anonymous = await askFromPage({ question: "What changed?", site_id: "site-a" }, "anything");
    assert.deepEqual([anonymous.status, anonymous.body.code, anonymous.cache], [401, "authentication_required", "no-store"]);
    step("anonymous", { status: anonymous.status, code: anonymous.body.code });
    advisorRequests.length = 0;
    await shot("anonymous-desktop-light");

    // Sign in on the standalone entry with the keyboard; it returns to the requested Advisor view.
    await waitFor(() => evaluate("!!document.querySelector('main.operator-entry input[name=username]')"), "sign-in form");
    await evaluate("document.querySelector('main.operator-entry input[name=username]').focus()");
    await call("Input.insertText", { text: "rita" });
    await tab();
    await call("Input.insertText", { text: credentials.rita.password });
    await key("Enter", "Enter", 13);
    await waitFor(async () => !(await atEntry()) && await evaluate(`location.pathname + location.search === ${JSON.stringify(advisorUrl("site-a"))} && !!document.querySelector('.account-control')`), "signed in at the requested view");
    step("signed-in");

    // The selected sensor finding, a question naming a different verified asset of the same site, asked by keyboard.
    await open(advisorUrl("site-a"));
    await waitFor(() => evaluate(`!!document.querySelector('.advisor-query-form select option[value="${sensorFinding}"]')`), "finding options");
    const options = await evaluate("[...document.querySelectorAll('.advisor-query-form select option')].map(o => o.value)");
    assert.ok(options.length >= 2 && options.includes(sensorFinding));
    await evaluate("document.querySelector('.advisor-query-form select').focus()");
    let moves = 0;
    while (await evaluate("document.querySelector('.advisor-query-form select').value") !== sensorFinding && moves++ < options.length) await key("ArrowDown", "ArrowDown", 40);
    assert.equal(await evaluate("document.querySelector('.advisor-query-form select').value"), sensorFinding, "keyboard selects the sensor finding");
    await tab();
    assert.match(await focused(), /^TEXTAREA/);
    const question = "Does this affect host-b?";
    await call("Input.insertText", { text: question });
    assert.equal(await evaluate("document.querySelectorAll('.advisor-query-form input[type=radio], .advisor-query-form button[type=submit]').length"), 0);
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", modifiers: 8, text: "\r" });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", modifiers: 8 });
    assert.match(await evaluate("document.querySelector('.advisor-query-form textarea').value"), /\n$/);
    assert.equal(await answerShown(), false);
    await shot("ready-desktop-light");
    await key("Enter", "Enter", 13);
    await waitFor(answerShown, "advisor answer");
    assert.equal(await evaluate("document.querySelectorAll('.advisor-thread .advisor-result').length"), 1);
    assert.match(await focused(), /^TEXTAREA/, "focus stays in the composer");

    // The first visible citation identifies the selected sensor finding.
    const citation = await evaluate(`(() => {
      const first = document.querySelector('.advisor-evidence > li');
      const box = first.getBoundingClientRect();
      const link = first.querySelector('a');
      return { visible: box.height > 0 && box.width > 0 && getComputedStyle(first).visibility !== 'hidden', text: first.innerText,
        href: link && new URL(link.href).searchParams.get('finding'), site: link && new URL(link.href).searchParams.get('site') };
    })()`);
    assert.ok(citation.visible);
    assert.ok(citation.text.includes(`Open finding ${sensorFinding}`), citation.text);
    assert.equal(citation.href, sensorFinding);
    assert.equal(citation.site, "site-a");
    assert.ok(/sensor/i.test(citation.text), citation.text);
    const provenance = await evaluate("document.querySelector('.advisor-badges').innerText");
    assert.match(provenance, /Deterministic/);
    step("first-citation", { citation: citation.text.split("\n")[0], finding: citation.href, provenance: provenance.replace(/\s+/g, " ") });

    // The one request: fixed same-origin path, POST, session CSRF, the selected site and explicit finding only.
    assert.equal(advisorRequests.length, 1);
    const [sent] = advisorRequests;
    assert.equal(sent.url, `${origin}/api/operator/advisor-query`);
    assert.equal(sent.method, "POST");
    assert.deepEqual(JSON.parse(sent.postData), { question, site_id: "site-a", finding_id: sensorFinding });
    const headerNames = Object.keys(sent.headers).map(name => name.toLowerCase());
    assert.ok(headerNames.includes("x-openassetwatch-csrf"));
    assert.ok(!headerNames.some(name => /authorization|token/.test(name)));
    const cookieHeader = Object.entries(extraInfo.get(sent.id) ?? {}).find(([name]) => name.toLowerCase() === "cookie")?.[1] ?? "";
    assert.deepEqual(cookieHeader.split(/;\s*/).map(part => part.split("=")[0]).filter(Boolean), ["__Host-oaw_session"]);
    report.request = { url: sent.url, method: sent.method, headers: headerNames.sort(), body: JSON.parse(sent.postData), cookies: ["__Host-oaw_session"] };

    for (const [width, theme] of [[1280, "light"], [1280, "dark"], [390, "light"], [390, "dark"]]) {
      await layout(width, theme);
      await shot(`answer-${width < 600 ? "narrow" : "desktop"}-${theme}`);
      if (theme === "dark") await shot(`answer-${width < 600 ? "narrow" : "desktop"}-dark-viewport`, false);
    }
    await layout(1280, "light");

    // Refusals from the backend: an invalid CSRF token and a site without a grant.
    const csrf = await sessionCsrf();
    const invalidCsrf = await askFromPage({ question, site_id: "site-a", finding_id: sensorFinding }, "not-the-session-token");
    assert.deepEqual([invalidCsrf.status, invalidCsrf.body.code], [403, "csrf_failed"]);
    const missingCsrf = await askFromPage({ question, site_id: "site-a" }, null);
    assert.deepEqual([missingCsrf.status, missingCsrf.body.code], [403, "csrf_failed"]);
    const ungranted = await askFromPage({ question: "What changed?", site_id: "site-d" }, csrf);
    assert.ok([403, 404].includes(ungranted.status), JSON.stringify(ungranted));
    const viewerSite = await askFromPage({ question: "What changed?", site_id: "site-c" }, csrf);
    assert.ok([403, 404].includes(viewerSite.status), JSON.stringify(viewerSite));
    const widened = await askFromPage({ question, site_id: "site-a", asset_id: "host-b" }, csrf);
    assert.equal(widened.status, 400);
    step("refusals", { invalidCsrf: [invalidCsrf.status, invalidCsrf.body.code], missingCsrf: [missingCsrf.status, missingCsrf.body.code],
      ungrantedSite: [ungranted.status, ungranted.body.code ?? null], viewerSite: [viewerSite.status, viewerSite.body.code ?? null], widenedBody: widened.status });
    // A viewer grant opens the site but the Advisor refuses; a site without any grant falls back to the Overview.
    await open(advisorUrl("site-c"));
    await waitText("Access denied for this operation.", "denied site-c");
    assert.equal(await evaluate("!!document.querySelector('.advisor-query-form')"), false);
    await open(advisorUrl("site-d"));
    await waitFor(() => evaluate("location.pathname === '/' && !new URL(location.href).searchParams.has('site')"), "ungranted site-d falls back to the Overview");
    assert.equal(await evaluate("!!document.querySelector('.advisor-query-form')"), false);
    await shot("denied-desktop-light");

    // A late reply for the previous site is discarded after a site switch.
    await open(advisorUrl("site-a"));
    await waitFor(() => evaluate("!!document.querySelector('.advisor-query-form textarea')"), "site-a form");
    await call("Fetch.enable", { patterns: [{ urlPattern: "*/api/operator/advisor-query*", requestStage: "Request" }] });
    paused = undefined;
    await evaluate("document.querySelector('.advisor-query-form textarea').focus()");
    await call("Input.insertText", { text: "What is the riskiest asset?" });
    await key("Enter", "Enter", 13);
    await waitFor(() => paused, "paused Advisor request");
    await evaluate(`(() => { const s = document.querySelector('.workspace-site select'); const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set; set.call(s, 'site-b'); s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
    await waitFor(() => evaluate("location.search.includes('site=site-b') && !!document.querySelector('.advisor-query-form textarea')"), "site-b form");
    await call("Fetch.continueRequest", { requestId: paused }).catch(() => undefined);
    await call("Fetch.disable");
    await delay(1500);
    assert.equal(await answerShown(), false, "the previous site's reply is not shown");
    assert.equal(await evaluate("document.body.innerText.includes('host-a')"), false);
    step("late-reply-discarded");

    // Offline: keep verified turns and offer a retry.
    await open(advisorUrl("site-a"));
    await waitFor(() => evaluate("!!document.querySelector('.advisor-query-form textarea')"), "site-a form");
    await evaluate("document.querySelector('.advisor-query-form textarea').focus()");
    await call("Input.insertText", { text: "Summarize this site." });
    await key("Enter", "Enter", 13);
    await waitFor(answerShown, "site answer");
    await call("Input.insertText", { text: "What evidence supports that?" });
    await call("Network.emulateNetworkConditions", { offline: true, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
    await key("Enter", "Enter", 13);
    await waitText("You appear to be offline", "offline fallback");
    assert.equal(await answerShown(), true, "the previous cited answer survives a failed follow-up");
    await shot("offline-desktop-light");
    await call("Network.emulateNetworkConditions", { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
    step("offline-fallback");

    // A grant change clears the answer when the view regains focus.
    await key("Enter", "Enter", 13);
    await waitFor(() => evaluate("document.querySelectorAll('.advisor-answer').length === 2"), "both turns before grant change");
    const admin = await adminSession(api, origin, credentials.admin.password);
    await admin.revoke(credentials.rita.operator_id, "site-a");
    await evaluate("window.dispatchEvent(new Event('focus'))");
    await waitText("Access denied for this operation.", "denied after grant change");
    assert.equal(await answerShown(), false);
    await markDocument();
    await foreground();
    await reloaded("reload after grant change");
    await waitFor(() => evaluate("location.pathname === '/' && !new URL(location.href).searchParams.has('site')"), "revoked site falls back to the Overview");
    await admin.grant(credentials.rita.operator_id, "site-a", "responder");
    await open(advisorUrl("site-a"));
    await waitFor(() => evaluate("!!document.querySelector('.advisor-query-form')"), "regranted");
    assert.equal(await evaluate("document.querySelector('.advisor-query-form textarea').value"), "", "a grant change starts a new form");
    step("grant-change-clears");

    // Signing out (here from another tab) clears the answer when the view regains focus.
    await evaluate("document.querySelector('.advisor-query-form textarea').focus()");
    await call("Input.insertText", { text: "Summarize this site." });
    await key("Enter", "Enter", 13);
    await waitFor(answerShown, "answer before sign-out");
    const signedOut = await evaluate(`fetch("/api/operator/logout", { method: "POST", headers: { "X-OpenAssetWatch-CSRF": ${JSON.stringify(await sessionCsrf())} } }).then(r => r.status)`);
    assert.equal(signedOut, 204);
    await evaluate("window.dispatchEvent(new Event('focus'))");
    await waitText("An operator session is required.", "anonymous after sign-out");
    assert.equal(await answerShown(), false);
    await markDocument();
    await foreground();
    await reloaded("reload after sign-out");
    await waitFor(atEntry, "standalone entry after sign-out elsewhere");
    await noWorkspace("after sign-out elsewhere");
    step("sign-out-clears");

    // Another operator signs in from a second tab: nothing of the previous operator's work survives.
    const signInFromPage = (username, password) => evaluate(`(async () => {
      const challenge = await fetch("/api/operator/login-challenge", { cache: "no-store" }).then(r => r.json());
      const reply = await fetch("/api/operator/login", { method: "POST", headers: { "Content-Type": "application/json",
        "X-OpenAssetWatch-CSRF": challenge.login_token }, body: JSON.stringify({ username: ${JSON.stringify(username)}, password: ${JSON.stringify(password)} }) });
      return reply.status; })()`);
    const signOutFromPage = async () => evaluate(`fetch("/api/operator/logout", { method: "POST", headers: { "X-OpenAssetWatch-CSRF": ${JSON.stringify(await sessionCsrf())} } }).then(r => r.status)`);
    const formState = () => evaluate(`(() => { const form = document.querySelector('.advisor-query-form'); return form && {
      question: form.querySelector('textarea').value, finding: form.querySelector('select').value,
      options: [...form.querySelectorAll('select option')].map(o => o.value) }; })()`);
    const prepareQuestion = async (text) => {
      await waitFor(() => evaluate(`!!document.querySelector('.advisor-query-form select option[value="${sensorFinding}"]')`), "finding options");
      await evaluate(`(() => { const s = document.querySelector('.advisor-query-form select'); const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set; set.call(s, ${JSON.stringify(sensorFinding)}); s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await evaluate("document.querySelector('.advisor-query-form textarea').focus()");
      await call("Input.insertText", { text });
    };
    const ritaQuestion = "Rita asks whether host-b is affected";
    assert.equal(await signInFromPage("rita", credentials.rita.password), 200);
    await open(advisorUrl("site-a"));
    await prepareQuestion(ritaQuestion);
    await key("Enter", "Enter", 13);
    await waitFor(answerShown, "rita's answer");
    let loads = findingsRequests.length;
    assert.equal(await signOutFromPage(), 204);
    assert.equal(await signInFromPage("omar", credentials.omar.password), 200);
    await evaluate("window.dispatchEvent(new Event('focus'))");
    await waitFor(async () => { const state = await formState(); return state && state.question === "" && !(await answerShown()); }, "reset after account switch");
    const switched = await formState();
    assert.equal(switched.finding, "", "the previous operator's finding selection is cleared");
    assert.equal(await evaluate(`document.body.innerText.includes(${JSON.stringify(ritaQuestion)})`), false);
    await waitFor(() => findingsRequests.length > loads, "findings reloaded for the new operator");
    await waitFor(async () => (await formState())?.options.includes(sensorFinding), "omar's authorized findings");
    await markDocument();
    await foreground();
    await reloaded("reload through the entry gate after the account switch");
    await waitFor(async () => (await formState())?.options.includes(sensorFinding), "omar's workspace after reload");
    assert.equal(await evaluate(`document.body.innerText.includes(${JSON.stringify(ritaQuestion)})`), false);
    step("account-switch-resets", { findingsReloads: findingsRequests.length - loads });

    // An administrator demoted with unchanged site grants: the answer given under administrator authority is cleared.
    const admin2 = await adminSession(api, origin, credentials.admin.password);
    // Reviewer grants on every site match the site list an administrator session shows, so demotion changes only
    // the administrator flag and global permissions.
    for (const site of ["site-a", "site-b", "site-c", "site-d"]) await admin2.grant(credentials.ada.operator_id, site, "reviewer");
    await admin2.administrator(credentials.ada.operator_id, true);
    assert.equal(await signOutFromPage(), 204);
    assert.equal(await signInFromPage("ada", credentials.ada.password), 200);
    await open(advisorUrl("site-a"));
    await prepareQuestion("Ada asks about this site as an administrator");
    await key("Enter", "Enter", 13);
    await waitFor(answerShown, "administrator answer");
    loads = findingsRequests.length;
    const before = await evaluate(`fetch("/api/operator/session", { cache: "no-store" }).then(r => r.json()).then(b => JSON.stringify(b.sites))`);
    await admin2.administrator(credentials.ada.operator_id, false);
    const after = await evaluate(`fetch("/api/operator/session", { cache: "no-store" }).then(r => r.json()).then(b => JSON.stringify(b.sites))`);
    assert.equal(after, before, "site grants are unchanged by the demotion");
    await evaluate("window.dispatchEvent(new Event('focus'))");
    await waitFor(async () => { const state = await formState(); return state && state.question === "" && !(await answerShown()); }, "reset after demotion");
    assert.equal((await formState()).finding, "");
    await waitFor(() => findingsRequests.length > loads, "findings reloaded after demotion");
    assert.equal(await evaluate("document.body.innerText.includes('Ada asks about this site')"), false);
    await markDocument();
    await foreground();
    await reloaded("reload through the entry gate after demotion");
    await waitFor(() => evaluate("!!document.querySelector('.advisor-query-form')"), "reviewer workspace after reload");
    step("demotion-resets", { findingsReloads: findingsRequests.length - loads });

    // Overlapping session refreshes: an older read that finishes last never overrides the newer one.
    await call("Fetch.enable", { patterns: [{ urlPattern: "*/api/operator/session*", requestStage: "Request" }] });
    await evaluate("window.dispatchEvent(new Event('focus'))");
    await waitFor(() => pausedSessions.length === 1, "first session refresh");
    await evaluate("window.dispatchEvent(new Event('focus'))");
    await waitFor(() => pausedSessions.length === 2, "second session refresh");
    const [older, newer] = pausedSessions;
    await call("Fetch.continueRequest", { requestId: newer });
    await delay(500);
    await call("Fetch.fulfillRequest", { requestId: older, responseCode: 401, responseHeaders: [{ name: "Content-Type", value: "application/json" },
      { name: "Cache-Control", value: "no-store" }], body: Buffer.from(JSON.stringify({ detail: "authentication required", code: "authentication_required" })).toString("base64") });
    await call("Fetch.disable");
    await delay(1000);
    assert.equal(await evaluate("!!document.querySelector('.advisor-query-form')"), true, "the stale signed-out read is ignored");
    assert.equal(await evaluate("document.body.innerText.includes('An operator session is required.')"), false);
    step("overlapping-refreshes-sequenced");
    await admin2.close();

    // No secrets in the page, its storage or its URL.
    const page = await evaluate("document.documentElement.outerHTML + JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }) + location.href");
    for (const secret of [...secrets, csrf]) assert.equal(page.includes(secret), false, "no secret in the page");
    assert.deepEqual(failures, []);
    step("no-secrets", { checked: secrets.length + 1 });
    await admin.close();
  } catch (error) {
    report.failure = { message: String(error.message).slice(0, 300), page: await inspect?.().catch(() => undefined) };
    throw error;
  } finally {
    if (evidence) await writeFile(join(evidence, "browser-report.json"), JSON.stringify(report, null, 1) + "\n");
    ws?.close();
    chrome?.kill();
    next?.kill();
    await delay(500);
    await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => undefined);
  }
});

async function waitFor(check, label, timeout = 20_000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const value = await check();
    if (value) return value;
    await delay(150);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

// An administrator session against the backend directly, for grant changes only.
async function adminSession(api, origin, password) {
  let cookies = {}, csrf;
  const call = async (method, path, body, token = csrf) => {
    const headers = { Origin: origin, Accept: "application/json" };
    if (body) headers["Content-Type"] = "application/json";
    if (token) headers["X-OpenAssetWatch-CSRF"] = token;
    const cookie = Object.entries(cookies).map(([name, value]) => `${name}=${value}`).join("; ");
    if (cookie) headers.Cookie = cookie;
    const response = await fetch(`${api}/api/v1${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined, redirect: "error" });
    for (const line of response.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const [name, value] = pair.split("=");
      if (/max-age=0/i.test(line)) delete cookies[name]; else cookies[name] = value;
    }
    const reply = response.status === 204 ? undefined : await response.json();
    if (!response.ok) throw new Error(`${method} ${path} ${response.status}`);
    if (reply?.csrf_token) csrf = reply.csrf_token;
    return reply;
  };
  const challenge = await call("GET", "/auth/login-challenge");
  await call("POST", "/auth/login", { username: "admin", password }, challenge.login_token);
  const revision = async (id) => (await call("GET", `/admin/operators/${id}`)).revision;
  return {
    revoke: async (id, site) => call("POST", `/admin/operators/${id}/site-grants/${site}/revoke`, { expected_revision: await revision(id) }),
    administrator: async (id, value) => call("POST", `/admin/operators/${id}/administrator`, { expected_revision: await revision(id), administrator: value }),
    grant: async (id, site, role) => call("POST", `/admin/operators/${id}/site-grants`, { expected_revision: await revision(id), site_id: site, role }),
    close: async () => { await call("POST", "/auth/logout").catch(() => undefined); cookies = {}; },
  };
}
