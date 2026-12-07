import assert from "node:assert/strict";
import test from "node:test";
import { createSessionMonitor, operatorAuthority } from "../lib/session-monitor.ts";

const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const minute = 60_000;
const admittedAt = Date.parse("2026-12-07T11:59:00Z");

function session(clock, overrides = {}) {
  return {
    account: { operator_id: `opr_${"5".repeat(32)}`, username: "operator", display_name: "Fixture operator", must_change_password: false },
    administrator: false, global_permissions: [],
    sites: [{ site_id: "site-a", name: "North plant", role: "responder", permissions: ["finding.read"] }],
    csrf_token: "fixture-token", authenticated_at: iso(admittedAt),
    idle_expires_at: iso(clock.time + 30 * minute), expires_at: iso(clock.time + 480 * minute),
    ...overrides,
  };
}

// A manual clock: timers run only when the test advances time.
function harness(read, { expiresIn = 30 * minute, authorityOf } = {}) {
  const clock = { time: Date.parse("2026-12-07T12:00:00Z") };
  const timers = new Map();
  let next = 0;
  const events = [];
  const admitted = session(clock);
  const monitor = createSessionMonitor({
    authority: operatorAuthority(authorityOf ? authorityOf(admitted) : admitted),
    expiresIn,
    read: (signal) => read(clock, signal),
    route: () => "/?view=findings&site=site-a",
    now: () => clock.time,
    setTimeout: (callback, ms) => { const id = ++next; timers.set(id, { at: clock.time + ms, callback }); return id; },
    clearTimeout: (id) => timers.delete(id),
    conceal: () => events.push("conceal"),
    reveal: () => events.push("reveal"),
    leave: (destination) => events.push(`leave ${destination}`),
  });
  async function advance(ms) {
    const until = clock.time + ms;
    for (;;) {
      const due = [...timers].filter(([, timer]) => timer.at <= until).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      timers.delete(due[0]);
      clock.time = due[1].at;
      due[1].callback();
      await new Promise(resolve => setImmediate(resolve));
    }
    clock.time = until;
  }
  return { advance, clock, events, monitor, admitted };
}

test("at the known expiry a stalled session read conceals at once and then leaves without revealing", async () => {
  const { advance, events } = harness(() => new Promise(() => {}));
  await advance(30 * minute - 1);
  assert.deepEqual(events, [], "nothing changes while the session is inside its known lifetime");
  await advance(1);
  assert.deepEqual(events, ["conceal"], "the workspace is concealed before the session read completes");
  await advance(5_000);
  assert.deepEqual(events.filter(event => event !== "conceal"), ["leave /?view=findings&site=site-a"]);
  assert.ok(!events.includes("reveal"));
});

test("at the known expiry an unavailable session service fails closed", async () => {
  const { advance, events } = harness(async () => ({ kind: "unavailable" }));
  await advance(30 * minute);
  assert.ok(events.includes("leave /?view=findings&site=site-a"));
  assert.ok(!events.includes("reveal"));
});

test("before expiry a failing check keeps the page and retries; a revoked session leaves", async () => {
  let state = { kind: "unavailable" };
  const { advance, events } = harness(async () => state, { expiresIn: 30 * minute });
  await advance(minute);
  assert.deepEqual(events, [], "a transient failure inside the known lifetime neither conceals nor leaves");
  state = { kind: "anonymous" };
  await advance(minute);
  assert.equal(events.at(-1), "leave /?view=findings&site=site-a");
});

test("a confirmed renewal of the same authority reveals the workspace and moves the deadline", async () => {
  let renewals = 0;
  const { advance, events } = harness(async (clock) => { renewals += 1; return { kind: "active", session: session(clock) }; }, { expiresIn: minute / 2 });
  await advance(minute / 2);
  assert.deepEqual(events, ["conceal", "reveal"]);
  await advance(minute);
  assert.equal(renewals, 2);
  assert.ok(!events.some(event => event.startsWith("leave")));
});

test("a different operator, session or grant leaves for a target the new session may read", async () => {
  for (const change of [
    (clock) => session(clock, { account: { ...session(clock).account, operator_id: `opr_${"6".repeat(32)}` }, sites: [] }),
    (clock) => session(clock, { authenticated_at: iso(clock.time), sites: [] }),
    (clock) => session(clock, { sites: [{ site_id: "site-b", name: "South", role: "viewer", permissions: [] }] }),
  ]) {
    const { advance, events } = harness(async (clock) => ({ kind: "active", session: change(clock) }));
    await advance(minute);
    assert.equal(events.at(-1), "leave /", "the previous site is not carried into an unauthorized session");
  }
  const { advance, events } = harness(async (clock) => ({ kind: "active", session: session(clock, { global_permissions: ["admin.read"] }) }));
  await advance(minute);
  assert.equal(events.at(-1), "leave /?view=findings&site=site-a", "a grant change on the same site reloads the same route");
});

test("pagehide conceals synchronously and a restored page always leaves", () => {
  const { events, monitor } = harness(async () => new Promise(() => {}));
  monitor.pageHide();
  assert.deepEqual(events, ["conceal"]);
  monitor.pageShow(true);
  assert.deepEqual(events, ["conceal", "conceal", "leave /?view=findings&site=site-a"]);
});

test("a cross-tab or foreground check conceals in the same tick, before the delayed session read answers", async () => {
  let answer;
  const { events, monitor, advance } = harness(() => new Promise(resolve => { answer = resolve; }));
  const pending = monitor.check({ conceal: true });
  assert.deepEqual(events, ["conceal"], "concealed synchronously, before any response");
  await advance(1_000);
  assert.deepEqual(events, ["conceal"], "stays hidden while the read is delayed");
  answer({ kind: "active", session: session({ time: Date.parse("2026-12-07T12:00:01Z") }) });
  await pending;
  assert.deepEqual(events, ["conceal", "reveal"]);
});

test("a concealed check that fails or stalls never reveals the workspace", async () => {
  const failed = harness(async () => ({ kind: "unavailable" }));
  await failed.monitor.check({ conceal: true });
  assert.deepEqual(failed.events, ["conceal", "conceal", "leave /?view=findings&site=site-a"]);

  const stalled = harness(() => new Promise(() => {}));
  void stalled.monitor.check({ conceal: true });
  await stalled.advance(4_999);
  assert.deepEqual(stalled.events, ["conceal"]);
  await stalled.advance(1);
  assert.deepEqual(stalled.events, ["conceal", "conceal", "leave /?view=findings&site=site-a"]);
});

test("a client clock far ahead of the server keeps a confirmed session instead of reloading it", async () => {
  // The server issued the session two hours "before" the client clock: absolute expiry times are already past locally.
  const { advance, events } = harness(async (clock) => {
    const server = { time: clock.time - 120 * minute };
    return { kind: "active", session: session(server), remainingMs: 30 * minute };
  });
  await advance(0);
  assert.deepEqual(events, [], "a server-relative lifetime is not expired by local clock skew");
  await advance(35 * minute);
  assert.ok(events.includes("reveal"), "background checks confirm the server-relative renewal");
  assert.equal(events.some(event => event.startsWith("leave")), false, "no reload loop");
});

test("a server-confirmed renewal without remaining lifetime falls back to the session's own expiry", async () => {
  const { advance, events } = harness(async (clock) => ({ kind: "active", session: session(clock) }));
  await advance(35 * minute);
  assert.ok(events.includes("reveal"));
  assert.equal(events.some(event => event.startsWith("leave")), false);
});
