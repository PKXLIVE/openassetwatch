import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { startFixture } from "./panel-fixture.mjs";

async function waitFor(check, description) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const result = await check();
    if (result) return result;
    await delay(50);
  }
  throw new Error(`Timed out waiting for ${description}`);
}

async function connect(url) {
  const socket = new WebSocket(url);
  await once(socket, "open");
  const pending = new Map();
  let nextId = 0;
  socket.addEventListener("message", ({ data }) => {
    const { id, result, error } = JSON.parse(data);
    const request = pending.get(id);
    if (!request) return;
    pending.delete(id);
    if (error) request.reject(new Error(error.message));
    else request.resolve(result);
  });
  socket.addEventListener("close", () => {
    for (const { reject } of pending.values()) reject(new Error("Chrome DevTools disconnected"));
    pending.clear();
  });
  return {
    close: () => socket.close(),
    call: (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params }));
    }),
  };
}

async function checkPanels(browser, fixtureUrl, width) {
  const { call } = browser;
  const evaluate = async (expression) => {
    const evaluation = await call("Runtime.evaluate", { expression, returnByValue: true });
    if (evaluation.exceptionDetails) throw new Error(evaluation.exceptionDetails.text);
    return evaluation.result.value;
  };
  const key = async (key, code) => {
    const event = { key, code: key, windowsVirtualKeyCode: code };
    await call("Input.dispatchKeyEvent", { ...event, type: "keyDown", text: key === "Enter" ? "\r" : undefined });
    await call("Input.dispatchKeyEvent", { ...event, type: "keyUp" });
  };
  const text = (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)})?.textContent`);
  const focused = () => evaluate("document.activeElement?.getAttribute('aria-label') || document.activeElement?.textContent.trim()");
  const url = () => evaluate("location.href");
  const back = async () => {
    const { currentIndex, entries } = await call("Page.getNavigationHistory");
    await call("Page.navigateToHistoryEntry", { entryId: entries[currentIndex - 1].id });
  };
  const checkScope = (href, selection = {}) => {
    const params = new URL(href).searchParams;
    assert.equal(params.get("site"), "site-a");
    assert.equal(params.get("range"), "7d");
    assert.equal(params.get("asOf"), "2026-11-27T12:00:00.000Z");
    assert.equal(params.get("severity"), "high");
    assert.equal(params.get("bucket"), selection.bucket ?? null);
    assert.equal(params.get("finding"), selection.finding ?? null);
    assert.equal(params.get("panel"), selection.panel === undefined ? "1" : selection.panel);
  };

  await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
  await call("Page.navigate", { url: fixtureUrl });
  await waitFor(() => text(".fixture-grid"), "six rendered panels");
  assert.deepEqual(await evaluate("[innerWidth, document.documentElement.scrollWidth === document.documentElement.clientWidth, document.querySelectorAll('.fixture-grid > section').length]"), [width, true, 6]);

  const marker = await evaluate(`(() => {
    const mark = document.querySelector('.family-series-point');
    const { x, y, width, height } = mark.getBoundingClientRect();
    return { x: x + width / 2, y: y + height / 2 };
  })()`);
  await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...marker });
  assert.equal(await evaluate("getComputedStyle(document.querySelector('.family-series-point span')).display"), "block");
  assert.equal(await evaluate("document.querySelector('.family-series-point').href === document.querySelector('.chart-data td a').href"), true);
  checkScope(await evaluate("document.querySelector('.family-matrix a').href"), { bucket: "0" });
  assert.equal(await evaluate("document.querySelector('[aria-label=\"Findings by severity\"] li:nth-child(2) a') === null"), true);

  await key("Tab", 9);
  assert.equal(await focused(), "Open Open findings details, 2");
  checkScope(await url(), { panel: null });
  await key("Enter", 13);
  await waitFor(() => text('[aria-label="Matching findings data"] tr:nth-child(2)'), "matching records");
  checkScope(await url());
  assert.equal(await evaluate("document.querySelectorAll('tbody tr').length"), 2);
  await key("Tab", 9);
  assert.equal(await focused(), "Matching findings data");
  await key("Tab", 9);
  assert.equal(await focused(), "Open Fixture finding Alpha");
  await key("Enter", 13);
  await waitFor(() => text("#finding-detail"), "finding detail");
  assert.equal(await text("#finding-detail"), "Fixture finding Alpha");
  checkScope(await url(), { finding: "fixture-alpha" });
  await back();
  await waitFor(() => text('[aria-label="Matching findings data"] tr:nth-child(2)'), "records after Back");
  checkScope(await url());
  assert.equal(await focused(), "Open Fixture finding Alpha");
  await back();
  await waitFor(() => text(".fixture-grid"), "panels after Back");
  checkScope(await url(), { panel: null });
  assert.equal(await focused(), "Open Open findings details, 2");
  await key("Tab", 9);
  assert.equal(await focused(), "Open First interval, 1");
  assert.equal(await evaluate("getComputedStyle(document.activeElement.querySelector('span')).display"), "block");
  await key("Enter", 13);
  await waitFor(() => text('[aria-label="Matching findings data"]'), "time bucket records");
  const bucketUrl = await url();
  checkScope(bucketUrl, { bucket: "0" });
  assert.equal(await evaluate("document.querySelectorAll('tbody tr').length"), 1);
  await back();
  await waitFor(() => text(".fixture-grid"), "chart after Back");
  assert.equal(await focused(), "Open First interval, 1");
  await key("Tab", 9);
  assert.equal(await focused(), "Open Fifth interval, 1");
  await key("Tab", 9);
  assert.equal(await focused(), "View data");
  await key("Enter", 13);
  await waitFor(() => evaluate("document.querySelector('.chart-data').open"), "expanded View data");
  await key("Tab", 9);
  assert.equal(await focused(), "Findings by interval values");
  await key("Tab", 9);
  assert.equal(await focused(), "First interval");
  await key("Enter", 13);
  await waitFor(() => text('[aria-label="Matching findings data"]'), "time bucket results from View data");
  assert.equal(await url(), bucketUrl);
}

const chrome = process.env.CHROME_PATH ?? [
  join(process.env.ProgramFiles ?? "C:\\Program Files", "Google", "Chrome", "Application", "chrome.exe"),
  join(process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)", "Google", "Chrome", "Application", "chrome.exe"),
  "/usr/bin/google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
].find(existsSync);
assert.ok(chrome && existsSync(chrome), "Chrome is required. Set CHROME_PATH to its executable.");
const tempRoot = await realpath(tmpdir());
const profile = await mkdtemp(join(tempRoot, "oaw-panel-chrome-"));
const fixture = startFixture(0);
const processChrome = spawn(chrome, [
  "--headless=new", "--disable-gpu", "--disable-background-networking", "--no-first-run", "--no-default-browser-check",
  "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank",
], { stdio: "ignore", windowsHide: true });
let browser;
try {
  await once(fixture, "listening");
  const port = await waitFor(async () => {
    if (processChrome.exitCode !== null) throw new Error(`Chrome exited with code ${processChrome.exitCode}`);
    try { return (await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]; }
    catch (error) { if (error.code !== "ENOENT") throw error; }
  }, "Chrome DevTools");
  const tabs = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const tab = tabs.find(({ type }) => type === "page");
  assert.ok(tab, "Chrome did not expose a page");
  browser = await connect(tab.webSocketDebuggerUrl);
  const fixtureUrl = `http://127.0.0.1:${fixture.address().port}/`;
  for (const width of [1280, 390]) {
    await checkPanels(browser, fixtureUrl, width);
    console.log(`Chrome ${width}px: six panels, scoped drilldowns, keyboard activation, and Back focus restoration passed.`);
  }
} finally {
  browser?.close();
  fixture.closeAllConnections();
  fixture.close();
  if (processChrome.exitCode === null) {
    const closed = once(processChrome, "exit");
    processChrome.kill();
    await closed;
  }
  const resolvedProfile = await realpath(profile);
  assert.equal(dirname(resolvedProfile), tempRoot);
  assert.equal(resolvedProfile, profile);
  await rm(resolvedProfile, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
}
