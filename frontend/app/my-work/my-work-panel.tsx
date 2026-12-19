"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey } from "../../lib/advisor";
import { operatorAuthority } from "../../lib/operator-entry";
import { activeStatuses, assignmentFilters, cleanReason, identityText, intentKey, maxReason, myWorkEntitlement, myWorkFailure, myWorkPageWindow, myWorkRequestScope, readCandidates,
  readHistory, readMyWorkPage, readQueue, readBoundReceipt, readSummary, severities, severityText, statusText, workStates,
  type AssignmentFilter, type Entitlement, type HistoryPage, type Identity, type Intent, type MyWorkFailure, type MyWorkPage, type MyWorkWrite, type QueuePage, type Severity,
  type Summary, type WorkItem, type WorkState } from "../../lib/my-work";
import type { OperatorSession } from "../../lib/operator-access";
import { readSession } from "../workspaces/operator-settings";

// My Work: the signed-in operator's own assigned finding work, and (with a site selected) that site's work queue.
// Assigning work records who holds it. It never changes the finding, its status or risk, or the work status; those
// are shown read-only beside the assignment.

const endpoint = "/my-work/bridge";
const failures: Record<MyWorkFailure, string> = {
  anonymous: "Sign in with an operator account to view your work.",
  expired: "Your operator session expired. Sign in again.",
  csrf: "The request could not be verified for this session. Reload the page and try again.",
  denied: "Your access does not include this work action for this site.",
  "not-found": "The site or work item was not found.",
  conflict: "The assignment changed since you loaded it. The current state is shown; review it and try again.",
  ineligible: "That operator cannot hold work on this site: the account is inactive or cannot work on this site.",
  "not-assignable": "Finished or cancelled work cannot be assigned. It can still be released.",
  unchanged: "Nothing changed: the work is already held by that operator, or is not assigned.",
  invalid: "The request was refused. Check the reason and try again.",
  unavailable: "My Work is unavailable. Try again.",
};
const stateText: Record<WorkState, string> = { active: "Active", all: "All", ...statusText };
const filterText: Record<AssignmentFilter, string> = {
  any: "All work", unassigned: "Unassigned", assigned: "Assigned", ineligible: "Held by operators without access",
};

type Access = {
  session: OperatorSession; authority: string; lifetime: AbortController; data: AbortController;
  mutation: boolean;
};
type Request = ReturnType<ReturnType<typeof myWorkRequestScope>["begin"]>;
type Fail = (message: string) => void;
type Changes = { refresh: (message: string) => void; begin: () => (() => void) | undefined; busy: boolean };

async function get(params: Record<string, string>, signal: AbortSignal) {
  const response = await fetch(`${endpoint}?${new URLSearchParams(params)}`, { cache: "no-store", redirect: "error", signal });
  const body: unknown = await response.json().catch(() => undefined);
  return { response, body };
}

function code(body: unknown) {
  return body && typeof body === "object" && typeof (body as { code?: unknown }).code === "string" ? (body as { code: string }).code : undefined;
}

function readFailure(reply: { response: Response; body: unknown }) {
  return failures[reply.response.ok ? "unavailable" : myWorkFailure(reply.response.status, code(reply.body))];
}

export async function protectedRead<T>(params: Record<string, string>, parse: (value: unknown) => T | undefined,
  request: Request, fail: Fail): Promise<T | undefined> {
  if (!request.isCurrent()) return;
  const reply = await get(params, request.signal);
  if (!request.isCurrent()) return;
  const value = reply.response.ok ? parse(reply.body) : undefined;
  // Fail immediately on the individual denial or malformed result; never wait for a sibling response.
  if (value === undefined) fail(readFailure(reply));
  return value;
}

// Confirm the actor and exact grants on both sides of a protected read, and before a mutation. No payload from a
// changed session is applied, even if the shared session monitor has not yet performed its next check.
async function confirmed(access: Access, request: Request, fail: Fail) {
  if (!request.isCurrent()) return false;
  const state = await readSession(request.signal);
  if (!request.isCurrent()) return false;
  if (state.kind !== "active" || advisorAuthorityKey(state.session) !== access.authority
    || state.session.csrf_token !== access.session.csrf_token) {
    fail(state.kind === "anonymous" ? failures[state.expired ? "expired" : "anonymous"] : "Your operator access changed. Reload My Work.");
    return false;
  }
  return true;
}

async function send(session: OperatorSession, write: MyWorkWrite, intent: Intent, signal: AbortSignal) {
  const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error", body: intent.body, signal,
    headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": session.csrf_token, "Idempotency-Key": intent.key } });
  const body: unknown = await response.json().catch(() => undefined);
  if (response.ok && readBoundReceipt(body, write, session.account.operator_id)) return { failure: "", conceal: false };
  const failure = response.ok ? "unavailable" : myWorkFailure(response.status, code(body));
  return { failure: failure === "unavailable" ? "The assignment result could not be confirmed. Reload My Work and review the current assignment before trying again." : failures[failure],
    conceal: failure === "unavailable" || response.status === 401 || response.status === 403 || response.status === 404 };
}

export function MyWorkPanel({ site, admittedAuthority }: { site: string | null; admittedAuthority: string }) {
  const [access, setAccess] = useState<Access | string>("Checking operator access.");
  const [revision, setRevision] = useState(0);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const active = useRef<Access | undefined>(undefined);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      const state = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (state.kind !== "active") { setAccess(state.kind === "anonymous" ? failures[state.expired ? "expired" : "anonymous"] : failures.unavailable); return; }
      if (state.session.account.must_change_password) { setAccess("Change your password before viewing your work."); return; }
      if (operatorAuthority(state.session) !== admittedAuthority) { setAccess("Your operator access changed. Reload My Work."); return; }
      const admitted = { session: state.session, authority: advisorAuthorityKey(state.session), lifetime: controller,
        data: new AbortController(), mutation: false };
      active.current = admitted;
      setAccess(admitted);
    })().catch(() => { if (!controller.signal.aborted) setAccess(failures.unavailable); });
    return () => { controller.abort(); active.current?.data.abort(); active.current = undefined; };
  }, [admittedAuthority]);

  const fail = useCallback<Fail>(message => {
    const admitted = active.current;
    if (!admitted) return;
    admitted.lifetime.abort(); admitted.data.abort(); active.current = undefined;
    setNotice(""); setBusy(false); setAccess(message);
  }, []);
  const refresh = useCallback((message: string) => {
    const admitted = active.current;
    if (!admitted || admitted.lifetime.signal.aborted) return;
    // Invalidate both personal and site panels in the same task; delayed old filter results can never reappear.
    admitted.data.abort(); admitted.data = new AbortController();
    setNotice(message); setRevision(value => value + 1);
  }, []);
  const begin = useCallback(() => {
    const admitted = active.current;
    if (!admitted || admitted.lifetime.signal.aborted || admitted.mutation) return;
    admitted.mutation = true; setBusy(true);
    return () => { if (active.current === admitted) { admitted.mutation = false; setBusy(false); } };
  }, []);
  const changes = { refresh, begin, busy };

  return <main className="panel panel-pad" aria-label="My Work">
    <h2>My Work</h2>
    <p className="muted">Finding work assigned to you on the sites you can access. An assignment records who holds the work; it never
      changes the finding, its status or risk, or the work status.</p>
    {typeof access === "string" ? <p role="status">{access}</p> : <>
      {notice && <p role="alert">{notice}</p>}
      <AssignedToMe key={access.authority} access={access} revision={revision} fail={fail} changes={changes} />
      <SiteNavigation session={access.session} site={site} />
      {site && <SiteQueue key={`${access.authority}|${site}`} site={site} access={access} revision={revision}
        fail={fail} changes={changes} entitlement={myWorkEntitlement(access.session, site)} />}
    </>}
  </main>;
}

function siteName(session: OperatorSession, site: string) {
  return session.sites.find(s => s.site_id === site)?.name ?? site;
}

function SiteNavigation({ session, site }: { session: OperatorSession; site: string | null }) {
  const readable = session.sites.filter(s => myWorkEntitlement(session, s.site_id) !== "denied");
  if (!readable.length) return null;
  return <nav aria-label="Site work queues"><h3>Site work queues</h3><ul>{readable.map(s =>
    <li key={s.site_id}><a href={`/my-work?${new URLSearchParams({ site_id: s.site_id })}`}
      aria-current={s.site_id === site ? "page" : undefined}>{s.name}</a></li>)}</ul></nav>;
}

function PageControls({ page, onPage, label }: { page: { items: unknown[]; total: number; limit: number; offset: number; truncated: boolean };
  onPage: (offset: number) => void; label: string }) {
  const window = myWorkPageWindow(page);
  return <div aria-label={label}>
    <p className="muted">{window.text}.{page.truncated && window.next === undefined ? " The supported page limit has been reached." : ""}</p>
    {window.previous !== undefined && <button type="button" onClick={() => onPage(window.previous!)}>Previous</button>}
    {window.next !== undefined && <button type="button" onClick={() => onPage(window.next!)}>Next</button>}
  </div>;
}

function AssignedToMe({ access, revision, fail, changes }: { access: Access; revision: number; fail: Fail; changes: Changes }) {
  const [state, setState] = useState<WorkState>("active");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [offset, setOffset] = useState(0);
  const [result, setResult] = useState<{ summary: Summary; page: MyWorkPage; revision: number; scope: AbortSignal }>();
  const requests = useRef(myWorkRequestScope()).current;

  useEffect(() => {
    const request = requests.begin(access.data.signal);
    void (async () => {
      if (!await confirmed(access, request, fail)) return;
      const params: Record<string, string> = { view: "mine", state, offset: String(offset) };
      if (severity) params.severity = severity;
      const readable = (site: string) => !["denied", "password-change"].includes(myWorkEntitlement(access.session, site));
      const [summary, page] = await Promise.all([
        protectedRead({ view: "summary" }, body => { const value = readSummary(body); return value?.sites.every(s => readable(s.site_id)) ? value : undefined; }, request, fail),
        protectedRead(params, body => {
          const value = readMyWorkPage(body);
          return value?.offset === offset && value.state === state && value.items.every(i => i.assignee?.operator_id === access.session.account.operator_id
            && readable(i.site_id) && (!severity || i.severity === severity)
            && (state === "all" || (state === "active" ? (activeStatuses as readonly string[]).includes(i.work_status) : i.work_status === state))) ? value : undefined;
        }, request, fail),
      ]);
      if (summary && page && await confirmed(access, request, fail)) setResult({ summary, page, revision, scope: request.signal });
    })().catch(() => { if (request.isCurrent()) fail(failures.unavailable); });
    return () => requests.invalidate();
  }, [access, revision, state, severity, offset, requests, fail]);

  function changePage(next: number) { requests.invalidate(); setResult(undefined); setOffset(next); }
  const current = result?.revision === revision && !result.scope.aborted ? result : undefined;
  const summary = current?.summary;
  const page = current?.page;
  return <section aria-labelledby="assigned-to-me">
    <h3 id="assigned-to-me">Assigned to me{summary ? ` (${summary.total_active} active)` : ""}</h3>
    {summary && <p className="muted">
      {workStates.filter(s => s !== "active" && s !== "all").map(s => `${stateText[s]}: ${summary.by_status[s as keyof Summary["by_status"]]}`).join(" · ")}
    </p>}
    <form className="toolbar" onSubmit={event => event.preventDefault()} aria-label="Filter my work">
      <label>Work status <select value={state} onChange={e => { changePage(0); setState(e.target.value as WorkState); }}>
        {workStates.map(s => <option key={s} value={s}>{stateText[s]}{summary && s !== "all"
          ? ` (${s === "active" ? summary.total_active : summary.by_status[s as keyof Summary["by_status"]]})` : ""}</option>)}
      </select></label>
      <label>Severity <select value={severity} onChange={e => { changePage(0); setSeverity(e.target.value as Severity | ""); }}>
        <option value="">Any</option>
        {severities.map(s => <option key={s} value={s}>{severityText[s]}</option>)}
      </select></label>
    </form>
    {page && <>{page.items.length === 0 ? <p>No work matches.</p> :
      <WorkTable items={page.items} access={access} scope={current!.scope} showSite fail={fail} changes={changes} mode="mine" />}
      <PageControls page={page} onPage={changePage} label="My work pages" />
    </>}
  </section>;
}

function SiteQueue({ site, access, entitlement, revision, fail, changes }: { site: string; access: Access; entitlement: Entitlement;
  revision: number; fail: Fail; changes: Changes }) {
  const [filter, setFilter] = useState<AssignmentFilter>("unassigned");
  const [offset, setOffset] = useState(0);
  const [result, setResult] = useState<{ page: QueuePage; candidates: Identity[]; revision: number; scope: AbortSignal }>();
  const requests = useRef(myWorkRequestScope()).current;

  useEffect(() => {
    if (entitlement === "denied" || entitlement === "password-change") return;
    const request = requests.begin(access.data.signal);
    void (async () => {
      if (!await confirmed(access, request, fail)) return;
      const [page, candidates] = await Promise.all([
        protectedRead({ view: "queue", site_id: site, assignment: filter, offset: String(offset) }, body => {
          const value = readQueue(body, site);
          return value?.offset === offset && value.items.every(i => (activeStatuses as readonly string[]).includes(i.work_status)
            && (filter === "any" || (filter === "assigned" ? i.assignee !== null : i.assignee_state === filter))) ? value : undefined;
        }, request, fail),
        entitlement === "assign" ? protectedRead({ view: "candidates", site_id: site }, body => readCandidates(body, site), request, fail) : [],
      ]);
      if (page && candidates && await confirmed(access, request, fail)) setResult({ page, candidates, revision, scope: request.signal });
    })().catch(() => { if (request.isCurrent()) fail(failures.unavailable); });
    return () => requests.invalidate();
  }, [access, entitlement, site, filter, offset, revision, requests, fail]);

  function changePage(next: number) { requests.invalidate(); setResult(undefined); setOffset(next); }
  if (entitlement === "denied" || entitlement === "password-change") {
    return <section aria-label="Site work queue"><p role="status">Your access does not include this site's work.</p></section>;
  }
  const current = result?.revision === revision && !result.scope.aborted ? result : undefined;
  return <section aria-labelledby="site-queue">
    <h3 id="site-queue">Work queue: {siteName(access.session, site)}</h3>
    <label>Show <select value={filter} onChange={e => { changePage(0); setFilter(e.target.value as AssignmentFilter); }}>
      {assignmentFilters.map(f => <option key={f} value={f}>{filterText[f]}</option>)}
    </select></label>
    {current && <>{current.page.items.length === 0 ? <p>No work matches.</p> :
      <WorkTable items={current.page.items} access={access} scope={current.scope} fail={fail} changes={changes} mode={entitlement} candidates={current.candidates} />}
      <PageControls page={current.page} onPage={changePage} label="Work queue pages" />
    </>}
  </section>;
}

function WorkTable({ items, access, scope, showSite = false, fail, changes, mode, candidates = [] }: {
  items: WorkItem[]; access: Access; scope: AbortSignal; showSite?: boolean; fail: Fail; changes: Changes; mode: "mine" | Entitlement; candidates?: Identity[];
}) {
  return <table className="table">
    <caption className="sr-only">Finding work</caption>
    <thead><tr><th scope="col">Severity</th><th scope="col">Finding</th>{showSite && <th scope="col">Site</th>}
      <th scope="col">Work status</th><th scope="col">Finding status</th><th scope="col">Held by</th><th scope="col">Actions</th></tr></thead>
    <tbody>{items.map(item => <tr key={`${item.site_id}:${item.work_item_id}:${item.revision}`}>
      <td>{severityText[item.severity]}</td><td>{item.title}</td>
      {showSite && <td>{siteName(access.session, item.site_id)}</td>}
      <td>{statusText[item.work_status]}</td><td>{item.finding_status}</td>
      <td>{identityText(item.assignee)}{item.assignee_state === "ineligible" ? " (no longer able to work this site)" : ""}</td>
      <td><WorkActions item={item} access={access} scope={scope} mode={mode} candidates={candidates} fail={fail} changes={changes} /></td>
    </tr>)}</tbody>
  </table>;
}

export function WorkActions({ item, access, scope, mode, candidates, fail, changes }: {
  item: WorkItem; access: Access; scope: AbortSignal; mode: "mine" | Entitlement; candidates: Identity[]; fail: Fail; changes: Changes;
}) {
  const session = access.session;
  const me = session.account.operator_id;
  const entitlement = mode === "mine" ? myWorkEntitlement(session, item.site_id) : mode;
  const held = item.assignee?.operator_id ?? null;
  const assignable = item.work_status === "open" || item.work_status === "in_progress" || item.work_status === "blocked";
  const canTake = assignable && held === null && (entitlement === "take" || entitlement === "assign");
  const canRelease = held !== null && (held === me ? entitlement === "take" || entitlement === "assign" : entitlement === "assign");
  const canAssign = assignable && entitlement === "assign" && candidates.length > 0;
  const [reason, setReason] = useState("");
  const [target, setTarget] = useState("");
  const [message, setMessage] = useState("");
  const [history, setHistory] = useState<HistoryPage>();
  const intent = useRef<Intent | undefined>(undefined);
  const writes = useRef(myWorkRequestScope()).current;
  const histories = useRef(myWorkRequestScope()).current;
  useEffect(() => () => { writes.invalidate(); histories.invalidate(); }, [writes, histories]);

  async function act(write: MyWorkWrite) {
    const finish = changes.begin();
    if (!finish) return;
    const request = writes.begin(scope);
    // Only a still-current row can initiate a write. After dispatch, do not cancel a possibly committed write just
    // because a filter changed; its outcome must invalidate both currently visible panels, not its old row.
    let dispatched = false;
    try {
      if (!await confirmed(access, request, fail)) return;
      intent.current = intentKey(intent.current, write);
      dispatched = true;
      const result = await send(session, write, intent.current, access.lifetime.signal);
      if (access.lifetime.signal.aborted) return;
      if (result.conceal) { fail(result.failure); return; }
      const authorityRequest = { signal: access.lifetime.signal, isCurrent: () => !access.lifetime.signal.aborted };
      if (!await confirmed(access, authorityRequest, fail)) return;
      changes.refresh(result.failure);
    } catch {
      if (dispatched && !access.lifetime.signal.aborted) fail("The assignment result could not be confirmed. Reload My Work and review the current assignment before trying again.");
      else if (request.isCurrent()) fail(failures.unavailable);
    } finally { finish(); }
  }

  function submit(event: FormEvent, kind: "take" | "assign" | "release") {
    event.preventDefault();
    if (changes.busy || (kind === "take" && !canTake) || (kind === "release" && !canRelease)
      || (kind === "assign" && (!canAssign || !candidates.some(c => c.operator_id === target && c.operator_id !== held)))) return;
    const cleaned = cleanReason(reason);
    if (!cleaned) { setMessage(`Give a reason of 1 to ${maxReason} characters.`); return; }
    const base = { site_id: item.site_id, work_item_id: item.work_item_id, expected_revision: item.revision, reason: cleaned };
    if (kind === "release") void act({ action: "release", ...base });
    else void act({ action: "assign", ...base, assignee_operator_id: kind === "take" ? me : target });
  }

  async function showHistory(offset = 0) {
    const request = histories.begin(scope);
    setHistory(undefined); setMessage("");
    try {
      if (!await confirmed(access, request, fail)) return;
      const reply = await get({ view: "history", site_id: item.site_id, work_item_id: item.work_item_id, offset: String(offset) }, request.signal);
      if (!request.isCurrent()) return;
      const page = reply.response.ok ? readHistory(reply.body, item.site_id, item.work_item_id) : undefined;
      if (!page || page.offset !== offset) { fail(readFailure(reply)); return; }
      if (await confirmed(access, request, fail)) setHistory(page);
    } catch { if (request.isCurrent()) fail(failures.unavailable); }
  }

  return <div>
    {(canTake || canRelease || canAssign) && <form onSubmit={event => submit(event, canTake ? "take" : canRelease ? "release" : "assign")} aria-label="Change assignment">
      <label>Reason <input value={reason} maxLength={maxReason} required onChange={e => setReason(e.target.value)} /></label>
      {canTake && <button type="submit" disabled={changes.busy}>Take</button>}
      {canRelease && <button type="button" disabled={changes.busy} onClick={event => submit(event, "release")}>Release</button>}
      {canAssign && <>
        <label>Assign to <select value={target} onChange={e => setTarget(e.target.value)}>
          <option value="">Choose an operator</option>
          {candidates.filter(c => c.operator_id !== held).map(c => <option key={c.operator_id} value={c.operator_id}>{c.display_name}</option>)}
        </select></label>
        <button type="button" disabled={changes.busy || !target} onClick={event => submit(event, "assign")}>{held ? "Reassign" : "Assign"}</button>
      </>}
    </form>}
    <button type="button" onClick={() => void showHistory()}>History</button>
    {message && <p role="alert">{message}</p>}
    {history && <><ol aria-label="Assignment history">{history.items.map(e => <li key={e.event_id}>
      <time dateTime={e.occurred_at}>{new Date(e.occurred_at).toLocaleString()}</time>: {e.action} {e.from ? `from ${identityText(e.from)} ` : ""}
      {e.to ? `to ${identityText(e.to)} ` : ""}by {identityText(e.actor)} - {e.reason}</li>)}</ol>
      <PageControls page={history} onPage={next => void showHistory(next)} label="Assignment history pages" />
    </>}
  </div>;
}
