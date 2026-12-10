import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { existsSync } from 'node:fs';
import { mkdtemp, realpath, rm, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

// Run after the production build. All API responses are synthetic, never a live session.
const frontend = fileURLToPath(new URL('../', import.meta.url));
assert.ok(existsSync(join(frontend, '.next/BUILD_ID')), 'Run the production build first.');
const chromePath = process.env.CHROME_PATH ?? [
  join(process.env.ProgramFiles ?? 'C:\\Program Files', 'Google', 'Chrome', 'Application', 'chrome.exe'),
  join(process.env['ProgramFiles(x86)'] ?? 'C:\\Program Files (x86)', 'Google', 'Chrome', 'Application', 'chrome.exe'),
  '/usr/bin/google-chrome', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].find(existsSync);
assert.ok(chromePath && existsSync(chromePath), 'Chrome is required. Set CHROME_PATH to its executable.');
const tempRoot = await realpath(tmpdir());
const output = await mkdtemp(join(tempRoot, 'oaw-collector-evidence-'));
const { h, panels, renderToStaticMarkup } = await import(pathToFileURL(join(frontend, 'tests/panel-fixture.mjs')));
const { readScope } = await import(pathToFileURL(join(frontend, 'lib/dashboard.ts')));
const cutoff = '2026-11-30T12:00:00.000Z';
const openedAt = Date.parse('2026-11-30T12:10:00.000Z');
const sites = ['later', 'empty', 'old', 'boundary', 'clock'].map(id => ({ site_id: `site-${id}`, name: `Synthetic ${id} site` }));
const collector = (name, site, seen) => ({ agent_id: name, display_name: name, site_id: `site-${site}`, agent_type: 'endpoint', last_seen_at: seen });
const agents = [
  collector('Later-only check-in', 'later', '2026-11-30T12:05:00.000Z'),
  collector('Old live check-in', 'old', '2026-11-30T11:50:00.000Z'),
  collector('Ten-minute check-in', 'boundary', '2026-11-30T11:50:00.000Z'),
  collector('Boundary check-in', 'boundary', '2026-11-30T11:45:00.000Z'),
  collector('Before boundary', 'boundary', '2026-11-30T11:44:59.999Z'),
  collector('Later-only check-in at boundary site', 'boundary', '2026-11-30T12:05:00.000Z'),
  collector('No recorded check-in', 'boundary', null),
  collector('After live snapshot', 'clock', new Date(openedAt + 1).toISOString()),
];
const report = { data: 'Synthetic read-only loopback fixtures; production Next build and adapter', clock: { cutoff, openedAt: new Date(openedAt).toISOString(), zone: 'UTC' }, widths: [], errors: [], warnings: [], requests: [], checks: [] };
let origin;
// Synthetic operator session: the production entry gate admits only a signed-in operator. Fictional, never live.
const fixtureSession = {
  account: { operator_id: `opr_${'c'.repeat(32)}`, username: 'fixture-operator', display_name: 'Fixture operator', must_change_password: false },
  administrator: true, global_permissions: [], sites: sites.map(site => ({ ...site, role: 'reviewer', permissions: [] })), csrf_token: 'fixture-csrf',
  authenticated_at: '2026-11-30T12:00:00Z', idle_expires_at: '2099-01-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z',
};
const signedIn = req => /(?:^|;\s*)__Host-oaw_session=fixture-session(?:;|$)/.test(req.headers.cookie ?? '');
const api = createServer((req, res) => {
  report.requests.push({ method: req.method, url: req.url });
  const url = new URL(req.url, 'http://127.0.0.1');
  const json = (status, body, headers = {}) => res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers }).end(JSON.stringify(body));
  if (url.pathname === '/ready') { json(200, { status: 'ready', service: 'openassetwatch-control-tower', schema_state: 'ready' }); return; }
  if (url.pathname === '/api/v1/auth/session') { signedIn(req) ? json(200, fixtureSession) : json(401, { code: 'authentication_required' }); return; }
  if (url.pathname === '/api/v1/auth/login-challenge') { json(200, { login_token: 'fixture-challenge', expires_at: '2099-01-01T00:00:00Z' }); return; }
  if (url.pathname === '/api/v1/auth/login' && req.method === 'POST') {
    json(200, fixtureSession, { 'Set-Cookie': '__Host-oaw_session=fixture-session; Secure; HttpOnly; SameSite=Strict; Path=/' }); return;
  }
  if (req.method !== 'GET') { res.writeHead(405).end(); return; }
  const data = url.pathname === '/api/v1/sites' ? { sites }
    : url.pathname === '/api/v1/agents' ? { agents }
    : url.pathname === '/api/v1/control-tower/assets' ? { assets: [] }
    : url.pathname === '/api/v1/findings' ? { items: [], total: 0, truncated: false } : undefined;
  if (!data) { res.writeHead(404).end(); return; }
  res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }).end(JSON.stringify(data));
});
const css = await readFile(join(frontend, 'app/globals.css'), 'utf8');
const entry = createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  if (url.pathname === '/favicon.ico') { res.writeHead(204).end(); return; }
  const scope = readScope(new URLSearchParams({ site: url.searchParams.get('site') ?? 'site-later', range: '7d', asOf: cutoff }));
  const panel = renderToStaticMarkup(h(panels.MetricSummaryPanel, { title: 'Reporting collectors', value: 0, scope, drilldown: { view: 'collectors', collector: 'reporting' } }));
  res.writeHead(200, { 'Content-Type': 'text/html', 'Cache-Control': 'no-store' }).end(`<!doctype html><html lang="en"><head><title>Synthetic collector panel entry</title><base href="${origin}/"><style>${css}</style></head><body><main style="max-width:800px;margin:20px"><p>Synthetic entry using the production MetricSummaryPanel. Destination is the production build.</p>${panel}</main></body></html>`);
});
async function listening(server) { server.listen(0, '127.0.0.1'); await once(server, 'listening'); return `http://127.0.0.1:${server.address().port}`; }
async function waitFor(check, label) { for (let i = 0; i < 180; i++) { const value = await check(); if (value) return value; await delay(60); } throw new Error(`Timeout: ${label}`); }
async function connect(url) {
  const ws = new WebSocket(url); await once(ws, 'open');
  let id = 0; const pending = new Map();
  ws.addEventListener('message', ({ data }) => {
    const msg = JSON.parse(data);
    if (msg.id) { const request = pending.get(msg.id); if (!request) return; pending.delete(msg.id); msg.error ? request.reject(new Error(msg.error.message)) : request.resolve(msg.result); return; }
    if (msg.method === 'Runtime.exceptionThrown') report.errors.push({ type: 'uncaught', details: msg.params.exceptionDetails });
    if (msg.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(msg.params.type)) {
      (msg.params.type === 'error' ? report.errors : report.warnings).push({ type: 'console', ...msg.params });
    }
    if (msg.method === 'Log.entryAdded' && ['error', 'warning'].includes(msg.params.entry.level)) {
      (msg.params.entry.level === 'error' ? report.errors : report.warnings).push({ type: 'browser-log', ...msg.params.entry });
    }
  });
  return { close: () => ws.close(), call: (method, params = {}) => new Promise((resolve, reject) => { const requestId = ++id; pending.set(requestId, { resolve, reject }); ws.send(JSON.stringify({ id: requestId, method, params })); }) };
}
let next, chrome, browser, profile;
const nextOutput = [];
try {
  const apiOrigin = await listening(api);
  const portProbe = createServer();
  origin = await listening(portProbe);
  await new Promise(resolve => portProbe.close(resolve));
  next = spawn(process.execPath, [join(frontend, 'node_modules/next/dist/bin/next'), 'start', '--hostname', '127.0.0.1', '--port', new URL(origin).port], { cwd: frontend, env: { ...process.env, OAW_API_ORIGIN: apiOrigin }, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  next.stdout.on('data', data => nextOutput.push(String(data))); next.stderr.on('data', data => nextOutput.push(String(data)));
  await waitFor(async () => { if (next.exitCode !== null) throw new Error(nextOutput.join('')); try { return (await fetch(`${origin}/api/dashboard/sites`)).ok; } catch { return false; } }, 'production server');
  const entryOrigin = await listening(entry);
  profile = await mkdtemp(join(tempRoot, 'oaw-empty-browser-'));
  chrome = spawn(chromePath, ['--headless=new', '--disable-gpu', '--disable-background-networking', '--no-first-run', '--no-default-browser-check', '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], { windowsHide: true, stdio: 'ignore' });
  const port = await waitFor(async () => { try { return Number((await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0]); } catch { return false; } }, 'Chrome');
  report.chrome = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
  const target = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find(item => item.type === 'page');
  browser = await connect(target.webSocketDebuggerUrl); const { call } = browser;
  for (const method of ['Page.enable', 'Runtime.enable', 'Log.enable']) await call(method);
  await call('Page.addScriptToEvaluateOnNewDocument', { source: `Date.now = () => ${openedAt};` });
  await call('Emulation.setTimezoneOverride', { timezoneId: 'UTC' });
  const evaluate = async expression => { const result = await call('Runtime.evaluate', { expression, returnByValue: true }); if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails)); return result.result.value; };
  const text = selector => evaluate(`document.querySelector(${JSON.stringify(selector)})?.textContent`);
  const key = async (key, code) => { await call('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode: code, ...(key === 'Enter' && { text: '\r' }) }); await call('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode: code }); };
  const navigate = async url => { await call('Page.navigate', { url }); await waitFor(() => evaluate('document.readyState === "complete"'), 'document load'); };
  const drawer = async () => { await waitFor(() => evaluate('Boolean(document.querySelector("dialog.drawer[open]"))'), 'production drawer'); await waitFor(() => evaluate('!document.querySelector("dialog.drawer").textContent.includes("Loading…")'), 'collector data'); };
  const back = async () => { const { currentIndex, entries } = await call('Page.getNavigationHistory'); assert.ok(currentIndex > 0); await call('Page.navigateToHistoryEntry', { entryId: entries[currentIndex - 1].id }); };
  const focusByTab = async selector => { for (let i = 0; i < 45; i++) { await key('Tab', 9); if (await evaluate(`document.activeElement === document.querySelector(${JSON.stringify(selector)})`)) return; } throw new Error(`Tab did not reach ${selector}`); };
  const layout = async () => assert.deepEqual(await evaluate('(() => {const r=document.querySelector("dialog.drawer").getBoundingClientRect();return [innerWidth,document.documentElement.scrollWidth<=innerWidth,r.left>=0,r.right<=innerWidth,r.top>=0,r.bottom<=innerHeight]})()'), [report.currentWidth, true, true, true, true, true]);
  const shot = async name => { const { data } = await call('Page.captureScreenshot', { format: 'png' }); await writeFile(join(output, `${report.currentWidth}-${name}.png`), Buffer.from(data, 'base64')); };
  const url = (site, filter, panel = true) => `${origin}/?${new URLSearchParams({ view: 'collectors', site: `site-${site}`, range: '7d', asOf: cutoff, details: '1', ...(filter && { collector: filter }), ...(panel && { panel: '1' }) })}`;
  // Sign in once through the standalone operator entry; every later page is an admitted workspace.
  await navigate(`${origin}/`);
  await waitFor(() => evaluate('Boolean(document.querySelector("main.operator-entry input[name=username]"))'), 'operator sign-in');
  await evaluate(`(() => { const set = (name, value) => { const input = document.querySelector('input[name=' + name + ']');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value); input.dispatchEvent(new Event('input', { bubbles: true })); };
    set('username', 'fixture-operator'); set('password', 'fixture-password'); document.querySelector('main.operator-entry button[type=submit]').click(); })()`);
  await waitFor(() => evaluate('!document.querySelector("main.operator-entry") && document.readyState === "complete"'), 'admitted workspace');
  for (const width of [1280, 390]) {
    report.currentWidth = width;
    await call('Emulation.setDeviceMetricsOverride', { width, height: 844, deviceScaleFactor: 1, mobile: false });
    await navigate(`${entryOrigin}/?site=site-later`);
    await focusByTab('.family-drilldown');
    await key('Enter', 13); await drawer();
    assert.equal(await text('dialog.drawer .message'), 'No collectors match this status at the selected cutoff.');
    assert.equal(await evaluate('new URL(location.href).searchParams.get("panel")'), '1');
    assert.equal(await evaluate('document.activeElement?.getAttribute("aria-label")'), 'Close details');
    await layout(); await shot('historical-no-match');
    // Native modal navigation may pass through browser chrome, but must not
    // activate controls in the inert Overview behind the drawer.
    for (let i = 0; i < 3; i++) {
      await key('Tab', 9);
      assert.equal(await evaluate('document.activeElement === document.body || document.querySelector("dialog.drawer").contains(document.activeElement)'), true);
    }
    await back(); await waitFor(() => text('.family-drilldown'), 'panel after Back');
    assert.equal(await evaluate('document.activeElement === document.querySelector(".family-drilldown")'), true, 'Back restores panel trigger');
    report.checks.push({ width, check: 'Production panel link Enter → historical no-match drawer → Back restores trigger' });

    await navigate(url('empty', 'reporting')); await drawer();
    assert.equal(await text('dialog.drawer .message'), 'No enrolled collectors in this scope.');
    await layout(); await shot('empty-site');
    await key('Escape', 27); await waitFor(() => evaluate('!document.querySelector("dialog.drawer")'), 'Escape closes details');
    report.checks.push({ width, check: 'Empty enrollment message, responsive modal, Escape close' });

    await navigate(url('later', 'stale')); await drawer();
    assert.equal(await text('dialog.drawer .message'), 'No collectors match this status at the selected cutoff.');
    await navigate(url('old', 'reporting', false)); await drawer();
    assert.equal(await text('dialog.drawer .message'), 'No collectors match this status.');
    await layout(); await shot('live-no-match');
    report.checks.push({ width, check: 'Historical Stale no-match and live Reporting no-match wording' });

    await navigate(url('boundary', 'reporting')); await drawer();
    const reporting = await evaluate('[...document.querySelectorAll("dialog.drawer tbody tr")].map(row=>[row.querySelector("strong").textContent,row.cells[2].textContent])');
    assert.deepEqual(reporting, [['Ten-minute check-in', 'Reporting'], ['Boundary check-in', 'Reporting']]);
    await layout(); await shot('reporting-boundary');
    await navigate(url('boundary', 'stale')); await drawer();
    assert.deepEqual(await evaluate('[...document.querySelectorAll("dialog.drawer tbody tr")].map(row=>[row.querySelector("strong").textContent,row.cells[2].textContent])'), [['Before boundary', 'Stale']]);
    await navigate(url('boundary', 'unknown')); await drawer();
    assert.deepEqual(await evaluate('[...document.querySelectorAll("dialog.drawer tbody tr")].map(row=>[row.querySelector("strong").textContent,row.cells[2].textContent])'), [['Later-only check-in at boundary site', 'Unknown at cutoff'], ['No recorded check-in', 'No check-in']]);
    report.checks.push({ width, check: 'Cutoff labels/filter agree; inclusive 15-minute boundary; later-only vs absent check-in' });

    await navigate(`${origin}/?site=site-later&asOf=${encodeURIComponent(cutoff)}`);
    await waitFor(() => text('.notice strong'), 'live Overview');
    // The existing Overview uses the mounted 12:10 clock despite a 12:00 selected cutoff.
    await waitFor(() => evaluate('document.body.textContent.includes("1 of 1 collectors reporting")'), 'live count');
    await focusByTab('a[href*="view=collectors"][href*="details=1"]');
    await key('Enter', 13); await drawer();
    assert.equal(await text('dialog.drawer tbody tr td:nth-child(3)'), 'Reporting');
    await back(); await waitFor(() => evaluate('!document.querySelector("dialog.drawer")'), 'Overview after Back');
    assert.equal(await evaluate('document.activeElement?.matches(".notice a.text-link")'), true, 'Back restores live trigger');
    await shot('overview-after-back');
    report.checks.push({ width, check: 'Live Overview count preserved; keyboard collector health → Reporting → Back restores trigger' });

    await navigate(`${origin}/?site=site-clock`);
    await waitFor(() => evaluate('document.querySelector(".notice strong")?.textContent === "0 of 1 collectors reporting"'), 'future check-in omitted from Overview count');
    assert.equal(await evaluate('document.querySelector(".notice span") === null'), true);
    await focusByTab('.notice a.text-link');
    await key('Enter', 13); await drawer();
    assert.equal(await text('dialog.drawer tbody tr td:nth-child(3)'), 'After snapshot');
    await layout(); await shot('after-snapshot-check-in');
    await navigate(url('clock', 'reporting', false)); await drawer();
    assert.equal(await text('dialog.drawer .message'), 'No collectors match this status.');
    await navigate(url('clock', 'unknown', false)); await drawer();
    assert.equal(await text('dialog.drawer tbody tr td:nth-child(3)'), 'After snapshot');
    report.checks.push({ width, check: 'After-snapshot check-in excluded from Overview and Reporting, present in Unknown' });
    report.widths.push(width);
  }
  await delay(350);
  const writes = report.requests.filter(request => request.method !== 'GET');
  assert.deepEqual(writes.map(request => `${request.method} ${request.url}`), ['POST /api/v1/auth/login'], 'fixture traffic remains read-only after the one sign-in');
  assert.deepEqual(report.errors, [], 'no console errors, uncaught exceptions or browser log errors');
  report.result = 'PASS';
} catch (error) {
  report.result = 'FAIL'; report.failure = error.stack; process.exitCode = 1;
} finally {
  report.nextOutput = nextOutput.join('');
  await writeFile(join(output, 'browser-results.json'), JSON.stringify(report, null, 2));
  console.log(JSON.stringify({ result: report.result, failure: report.failure, widths: report.widths, checks: report.checks, errors: report.errors, warnings: report.warnings, chrome: report.chrome?.Browser, requestCount: report.requests.length, nextOutput: report.nextOutput }, null, 2));
  browser?.close(); chrome?.kill(); next?.kill(); api.closeAllConnections(); api.close(); entry.closeAllConnections(); entry.close();
  await delay(700);
  const resolvedOutput = await realpath(output);
  assert.equal(resolvedOutput, output); assert.equal(dirname(resolvedOutput), tempRoot);
  assert.ok(resolvedOutput.includes('oaw-collector-evidence-'));
  await rm(resolvedOutput, { recursive: true, force: true, maxRetries: 3, retryDelay: 500 });
  if (profile) { const resolved = await realpath(profile); const tempRoot = await realpath(tmpdir()); assert.equal(resolved, profile); assert.equal(dirname(resolved), tempRoot); assert.ok(resolved.includes('oaw-empty-browser-')); await rm(resolved, { recursive: true, force: true, maxRetries: 3, retryDelay: 500 }); }
}
