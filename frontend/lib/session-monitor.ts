import { operatorSessionExpiry, type OperatorSession } from "./operator-access.ts";
import { authorizedOperatorTarget, operatorAuthority } from "./operator-entry.ts";

export { operatorAuthority };

// remainingMs is the lifetime left as measured against the server clock, so client clock skew never decides expiry.
export type MonitoredSession = { kind: "active"; session: OperatorSession; remainingMs?: number } | { kind: "anonymous" } | { kind: "loading" | "unavailable" };

type Timers = { now(): number; setTimeout(callback: () => void, ms: number): unknown; clearTimeout(handle: unknown): void };

export type SessionMonitorOptions = Timers & {
  authority: string;
  // Lifetime left when the server admitted the session; the deadline is kept on this page's own clock.
  expiresIn: number;
  read(signal: AbortSignal): Promise<MonitoredSession>;
  route(): string;
  conceal(): void;
  reveal(): void;
  leave(destination: string): void;
  recheckMs?: number;
  stallMs?: number;
};

// Fails closed: at the known expiry the workspace is concealed before the session is read again, and it is shown
// again only for a confirmed renewal of the same authority. A stalled or failed read at expiry leaves the page.
export function createSessionMonitor(options: SessionMonitorOptions) {
  const { now, read, route, recheckMs = 60_000, stallMs = 5_000 } = options;
  let hidden = false;
  const conceal = () => { hidden = true; options.conceal(); };
  const reveal = () => { hidden = false; options.reveal(); };
  let expiresAt = now() + options.expiresIn;
  let timer: unknown;
  let stall: unknown;
  let controller: AbortController | undefined;
  let ended = false;

  const clear = () => {
    if (timer !== undefined) options.clearTimeout(timer);
    if (stall !== undefined) options.clearTimeout(stall);
    timer = stall = undefined;
  };
  const leave = (destination: string) => {
    if (ended) return;
    ended = true;
    clear();
    controller?.abort();
    conceal();
    options.leave(destination);
  };
  const schedule = () => {
    if (ended) return;
    if (timer !== undefined) options.clearTimeout(timer);
    timer = options.setTimeout(() => { timer = undefined; void check(); }, Math.max(0, Math.min(expiresAt - now(), recheckMs)));
  };

  // A concealed check (session expiry, another tab's change, the page returning to the foreground) hides the workspace
  // in the same tick and reveals it only for a confirmed renewal; a failed or stalled read then leaves the page.
  async function check({ conceal: hide = false }: { conceal?: boolean } = {}) {
    if (ended) return;
    // Once concealed, every later check is fail-closed too, so an overlapping background check cannot strand the page.
    const failClosed = hide || hidden || now() >= expiresAt;
    if (failClosed) conceal();
    controller?.abort();
    const current = new AbortController();
    controller = current;
    if (stall !== undefined) options.clearTimeout(stall);
    stall = failClosed ? options.setTimeout(() => leave(route()), stallMs) : undefined;
    // The next deadline never waits on this read: a stalled lookup cannot postpone the known expiry.
    if (!failClosed) schedule();
    let state: MonitoredSession;
    try {
      state = await read(current.signal);
    } catch {
      state = { kind: "unavailable" };
    }
    if (ended || current !== controller) return;
    if (stall !== undefined) options.clearTimeout(stall);
    stall = undefined;
    if (state.kind === "anonymous") return leave(route());
    if (state.kind !== "active") return failClosed ? leave(route()) : schedule();
    const { session } = state;
    if (operatorAuthority(session) !== options.authority) return leave(authorizedOperatorTarget(route(), session));
    if (session.account.must_change_password) return leave(route());
    const remaining = state.remainingMs ?? operatorSessionExpiry(session) - now();
    if (remaining <= 0) return leave(route());
    expiresAt = now() + remaining;
    reveal();
    schedule();
  }

  schedule();
  return {
    check,
    // Runs synchronously before the browser stores the page, so a Back navigation can never paint the workspace.
    pageHide() { conceal(); },
    pageShow(persisted: boolean) { if (persisted) leave(route()); },
    stop() { ended = true; clear(); controller?.abort(); },
  };
}
