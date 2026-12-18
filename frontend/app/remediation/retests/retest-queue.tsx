"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import type { OperatorSession } from "../../../lib/operator-access";
import { allowedOutcomes, newClaimId, newIdempotencyKey, observations, retestEntitlement, retestFailure, retestStates,
  type Retest, type RetestEvent, type RetestFailure, type RetestPage, type RetestState } from "../../../lib/remediation-retest";
import { readSession } from "../../workspaces/operator-settings";

// Operator view of the remediation retest queue (EXPERIMENTAL). People record fresh evidence they obtained by a manual
// check or by reviewing a later authorized collection; a second operator reviews it. Nothing here runs a check, contacts
// a target or starts a collection, and no outcome changes the finding: its status stays owned by deterministic evaluation.
const endpoint = "/remediation/retests/api";
const failures: Record<RetestFailure, string> = {
  anonymous: "Your operator session has ended. Sign in again to use the retest queue.",
  expired: "Your operator session expired. Sign in again to use the retest queue.",
  csrf: "The request could not be verified for this session. Reload the page and try again.",
  denied: "Your access does not include this retest action for this site.",
  "not-found": "The finding or retest is not available in the selected site.",
  stale: "The finding changed since it was loaded. Load it again before requesting a retest.",
  duplicate: "This finding already has an active retest.",
  lease: "You no longer hold this retest. It may have expired and returned to the queue.",
  "second-reviewer": "A result must be reviewed by an operator other than the one who submitted it.",
  "seen-after": "Evaluation observed the finding after this evidence was collected, so it cannot be confirmed remediated.",
  conflict: "The retest changed in another session. The latest state is shown; review it and try again.",
  invalid: "The change could not be sent. Check the fields and try again.",
  unavailable: "The retest queue is unavailable. Try again shortly.",
};
const words = (value: string) => value.replaceAll("-", " ");
const when = (value: string | null) => value ? new Date(value).toLocaleString() : "—";

type Lease = { request_id: string; claim_id: string };

export function RetestQueue() {
  const [session, setSession] = useState<OperatorSession>();
  const [access, setAccess] = useState("Checking operator access...");
  const [site, setSite] = useState("");
  const [filter, setFilter] = useState<RetestState | "">("");
  const [page, setPage] = useState<RetestPage>();
  const [selected, setSelected] = useState<{ request: Retest; events: RetestEvent[]; events_total: number; events_truncated: boolean }>();
  const [lease, setLease] = useState<Lease>();
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [findingId, setFindingId] = useState("");
  const [method, setMethod] = useState<"manual-check" | "collection-review">("manual-check");
  const [observation, setObservation] = useState<(typeof observations)[number]>("inconclusive");
  const [summary, setSummary] = useState("");
  const [references, setReferences] = useState("");
  const [requestNote, setRequestNote] = useState("");
  const [reviewNote, setReviewNote] = useState("");
  const [cancelNote, setCancelNote] = useState("");
  const [observedAt, setObservedAt] = useState("");
  const [assignee, setAssignee] = useState("");
  const alive = useRef(new AbortController());

  const entitlement = session && site ? retestEntitlement(session, site) : "denied";
  const update = entitlement === "update";
  const me = session?.account.operator_id;

  const send = useCallback(async (body: Record<string, unknown>) => {
    const { signal } = alive.current;
    const fresh = await readSession(signal);
    if (fresh.kind !== "active") return { ok: false as const, failure: "anonymous" as RetestFailure };
    const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error", signal,
      headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token }, body: JSON.stringify(body) });
    const reply: unknown = await response.json().catch(() => undefined);
    return response.ok ? { ok: true as const, reply: reply as Record<string, unknown> }
      : { ok: false as const, failure: retestFailure(response.status, reply) };
  }, []);

  const load = useCallback(async (current = site) => {
    if (!current) return;
    const listed = await send({ action: "query", site_id: current, ...(filter ? { state: filter } : {}) });
    if (!listed.ok) { setPage(undefined); setMessage(failures[listed.failure]); return; }
    setPage(listed.reply as unknown as RetestPage);
  }, [site, filter, send]);

  const open = useCallback(async (requestId: string) => {
    const viewed = await send({ action: "view", site_id: site, request_id: requestId });
    if (!viewed.ok) { setSelected(undefined); setMessage(failures[viewed.failure]); return; }
    setSelected(viewed.reply as unknown as NonNullable<typeof selected>);
  }, [site, send]);

  useEffect(() => {
    const controller = new AbortController();
    alive.current = controller;
    void (async () => {
      const state = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (state.kind !== "active") { setAccess("Sign in with an operator account to use the retest queue."); return; }
      setSession(state.session);
      const sites = state.session.sites.filter(entry => retestEntitlement(state.session, entry.site_id) !== "denied");
      const requested = new URLSearchParams(window.location.search).get("site");
      const initial = requested === null ? sites[0]?.site_id : sites.find(entry => entry.site_id === requested)?.site_id;
      if (state.session.account.must_change_password) { setAccess("Change your password before using the retest queue."); return; }
      if (!initial) { setAccess(requested === null ? "Your access does not include remediation work for any site." : "The requested site is unavailable for retesting."); return; }
      setAccess("");
      setSite(initial);
    })().catch(() => { if (!controller.signal.aborted) setMessage(failures.unavailable); });
    return () => controller.abort();
  }, []);

  useEffect(() => { setSelected(undefined); void load().catch(() => setMessage(failures.unavailable)); }, [load]);

  async function act(event: FormEvent | null, body: Record<string, unknown>, done: string,
    after?: (reply: Record<string, unknown>) => string | void) {
    event?.preventDefault();
    if (busy || !update) return;
    setBusy(true);
    setMessage("Saving...");
    try {
      const result = await send({ site_id: site, ...body });
      if (!result.ok) {
        setMessage(failures[result.failure]);
        if (result.failure === "lease") setLease(undefined);
      } else {
        setMessage(after?.(result.reply) || done);
      }
      await load();
      const current = (result.ok && (result.reply.request as Retest | null)?.request_id) || selected?.request.request_id;
      if (current) await open(current);
    } catch {
      setMessage("Save status unknown. Reload to check the current queue.");
    } finally {
      setBusy(false);
    }
  }

  async function requestRetest(event: FormEvent) {
    event.preventDefault();
    if (busy || !update) return;
    // Load the finding as the operator sees it now; the backend refuses the request if it changed since.
    const response = await fetch(`${endpoint}?${new URLSearchParams({ site_id: site, finding_id: findingId.trim() })}`,
      { cache: "no-store", redirect: "error" }).catch(() => undefined);
    const body = await response?.json().catch(() => undefined) as { finding?: { status: string; updated_at: string } } | undefined;
    if (!response?.ok || !body?.finding) { setMessage(failures[response ? retestFailure(response.status, body) : "unavailable"]); return; }
    await act(null, { action: "create", finding_id: findingId.trim(), idempotency_key: newIdempotencyKey(), method,
      expected_finding_status: body.finding.status, expected_finding_updated_at: body.finding.updated_at,
      ...(requestNote.trim() ? { note: requestNote.trim() } : {}) }, "Retest requested.", () => { setFindingId(""); setRequestNote(""); });
  }

  const claimNext = () => {
    const claim_id = newClaimId();
    void act(null, { action: "claim", claim_id, lease_seconds: 600 }, "Retest claimed. Record the evidence before the lease ends.",
      reply => {
        const request = reply.request as Retest | null;
        if (!request) return "No retest is ready to claim.";
        setLease({ request_id: request.request_id, claim_id });
      });
  };

  const r = selected?.request;
  const held = r && lease?.request_id === r.request_id && r.state === "claimed" && r.lease_owner === me ? lease : undefined;
  const refs = references.split(",").map(value => value.trim()).filter(Boolean);

  return <main className="shell-main">
    <section className="panel panel-pad" aria-label="Remediation retest queue">
      <h2>Remediation retest queue <span className="muted">(experimental)</span></h2>
      <p className="muted">A retest asks for fresh evidence after remediation work, from a manual check or a later authorized
        collection. OpenAssetWatch does not run the check. A reviewed outcome is recorded with the evidence; it does not resolve,
        reopen or suppress the finding.</p>
      {access ? <p role="status">{access}</p> : <>
        <div className="workspace-draft-form">
          <label>Site<select value={site} disabled={busy} onChange={e =>
            window.location.assign("/remediation/retests?" + new URLSearchParams({ site: e.currentTarget.value }))}>
            {session?.sites.filter(entry => retestEntitlement(session, entry.site_id) !== "denied")
              .map(entry => <option key={entry.site_id} value={entry.site_id}>{entry.name}</option>)}</select></label>
          <label>State<select value={filter} onChange={e => setFilter(e.currentTarget.value as RetestState | "")}>
            <option value="">All states</option>{retestStates.map(state => <option key={state} value={state}>{words(state)}</option>)}</select></label>
          {update && <button type="button" className="shell-control" disabled={busy} onClick={claimNext}>Claim next retest</button>}
          {update && <button type="button" className="shell-control" disabled={busy}
            onClick={() => void act(null, { action: "reconcile" }, "Queue reconciled.")}>Reconcile queue</button>}
        </div>
        {!update && <p className="muted">Your access is read-only for this site.</p>}
        {update && <form className="workspace-draft-form" onSubmit={requestRetest} aria-label="Request a retest">
          <label>Finding ID<input value={findingId} maxLength={36} pattern="fnd_[0-9a-f]{32}" required disabled={busy}
            onChange={e => setFindingId(e.currentTarget.value)} /></label>
          <label>Method<select value={method} disabled={busy} onChange={e => setMethod(e.currentTarget.value as typeof method)}>
            <option value="manual-check">Manual check</option><option value="collection-review">Review of a later authorized collection</option></select></label>
          <label>Note (optional)<textarea maxLength={1000} rows={2} value={requestNote} disabled={busy} onChange={e => setRequestNote(e.currentTarget.value)} /></label>
          <button className="shell-control" disabled={busy}>Request retest</button>
        </form>}
        {page && <table className="data-table">
          <caption>{page.total} retest{page.total === 1 ? "" : "s"}{page.truncated ? ` (first ${page.items.length} shown)` : ""}</caption>
          <thead><tr><th>Finding</th><th>State</th><th>Method</th><th>Attempts</th><th>Assignee</th><th>Lease ends</th><th>Observation</th>
            <th>Reviewed outcome</th><th>Finding status (evaluation)</th></tr></thead>
          <tbody>{page.items.map(item => <tr key={item.request_id} aria-selected={item.request_id === r?.request_id}>
            <td><button type="button" className="text-link" onClick={() => void open(item.request_id)}>{item.finding_id}</button></td>
            <td>{words(item.state)}</td><td>{words(item.method)}</td><td>{item.attempts} of {item.max_attempts}</td>
            <td>{item.assignee_operator_id ?? "Anyone"}</td><td>{when(item.lease_expires_at)}</td>
            <td>{item.observation ? words(item.observation) : "—"}</td><td>{item.review_outcome ? words(item.review_outcome) : "—"}</td>
            <td>{item.finding_status}</td></tr>)}</tbody>
        </table>}
      </>}
      <p role="status">{message}</p>
    </section>

    {r && <section className="panel panel-pad" aria-label="Selected retest">
      <h3>Retest {r.request_id}</h3>
      <dl className="details-list">
        <div className="workspace-detail"><dt>State</dt><dd>{words(r.state)} (revision {r.revision})</dd></div>
        <div className="workspace-detail"><dt>Finding</dt><dd>{r.finding_id}: {r.finding_status} now, {r.finding_status_at_request} when requested</dd></div>
        <div className="workspace-detail"><dt>Attempts</dt><dd>{r.attempts} of {r.max_attempts}{r.last_error_code ? `; last error ${r.last_error_code}` : ""}</dd></div>
        <div className="workspace-detail"><dt>Next attempt from</dt><dd>{when(r.available_at)}</dd></div>
        {r.evidence && <div className="workspace-detail"><dt>Evidence (untrusted operator text)</dt><dd>
          {words(r.observation ?? "")} by {words(r.evidence.method)} at {when(r.evidence.observed_at)}: {r.evidence.summary}
          {r.evidence.references.length > 0 && <> (references: {r.evidence.references.join(", ")})</>}</dd></div>}
        {r.review_outcome && <div className="workspace-detail"><dt>Reviewed outcome</dt><dd>{words(r.review_outcome)} by {r.reviewed_by}
          at {when(r.reviewed_at)}. The finding is unchanged.</dd></div>}
      </dl>

      {update && held && <form className="workspace-draft-form" aria-label="Record retest result" onSubmit={e => {
        e.preventDefault();
        // The operator states when the observation was made; the backend bounds it by the request and its own clock.
        const observed = Date.parse(observedAt);
        if (!Number.isFinite(observed) || observed < Date.parse(r.created_at) - 60_000) {
          setMessage("Enter when you made the observation. It must be after the retest was requested."); return;
        }
        void act(null, { action: "result", request_id: r.request_id, claim_id: held.claim_id, observation,
          evidence: { method: r.method, observed_at: new Date(observed).toISOString(), summary: summary.trim(), references: refs } },
          "Result recorded for review.", () => { setLease(undefined); setSummary(""); setReferences(""); setObservedAt(""); });
      }}>
        <label>Observation<select value={observation} disabled={busy} onChange={e => setObservation(e.currentTarget.value as typeof observation)}>
          {observations.map(value => <option key={value} value={value}>{words(value)}</option>)}</select></label>
        <label>Observed at (your local time)<input type="datetime-local" required value={observedAt} disabled={busy}
          onChange={e => setObservedAt(e.currentTarget.value)} /></label>
        <label>What was observed<textarea required maxLength={500} rows={2} value={summary} disabled={busy} onChange={e => setSummary(e.currentTarget.value)} /></label>
        <label>Ticket or change references (comma separated, optional)<input value={references} disabled={busy} onChange={e => setReferences(e.currentTarget.value)} /></label>
        <button className="shell-control" disabled={busy}>Submit result</button>
        <button type="button" className="shell-control" disabled={busy} onClick={() => void act(null,
          { action: "heartbeat", request_id: r.request_id, claim_id: held.claim_id, lease_seconds: 600 }, "Lease extended.")}>Extend lease</button>
        <button type="button" className="shell-control" disabled={busy} onClick={() => void act(null,
          { action: "failure", request_id: r.request_id, claim_id: held.claim_id, error_code: "not-performed", retryable: true },
          "Attempt released for retry.", () => setLease(undefined))}>Could not perform</button>
      </form>}

      {update && r.state === "submitted" && <form className="workspace-draft-form" aria-label="Review retest result"
        onSubmit={e => { e.preventDefault(); const outcome = (e.currentTarget.elements.namedItem("outcome") as HTMLSelectElement).value;
          if (!reviewNote.trim()) { setMessage("Enter a review note."); return; }
          void act(null, { action: "review", request_id: r.request_id, expected_revision: r.revision, outcome, note: reviewNote.trim() },
            "Outcome recorded. The finding is unchanged.", () => setReviewNote("")); }}>
        {r.submitted_by === me ? <p className="muted">You submitted this result; another operator must review it.</p> : <>
          <label>Outcome<select name="outcome" disabled={busy}>{allowedOutcomes(r.observation ?? "").map(value =>
            <option key={value} value={value}>{words(value)}</option>)}</select></label>
          <label>Review note<textarea required maxLength={1000} rows={2} value={reviewNote} disabled={busy} onChange={e => setReviewNote(e.currentTarget.value)} /></label>
          <button className="shell-control" disabled={busy}>Record outcome</button></>}
      </form>}

      {update && (r.state === "queued" || r.state === "claimed" || r.state === "submitted") && <form className="workspace-draft-form" aria-label="Assign or cancel"
        onSubmit={e => { e.preventDefault(); if (r.state === "submitted") return;
          void act(null, { action: "assign", request_id: r.request_id, expected_revision: r.revision,
            assignee_operator_id: assignee.trim() || null }, "Assignment saved."); }}>
        {r.state !== "submitted" && <>
          <label>Assignee operator ID (empty for anyone)<input value={assignee} maxLength={36} disabled={busy} onChange={e => setAssignee(e.currentTarget.value)} /></label>
          <button className="shell-control" disabled={busy}>Save assignment</button></>}
        <label>Cancellation reason<input value={cancelNote} maxLength={1000} disabled={busy} onChange={e => setCancelNote(e.currentTarget.value)} /></label>
        <button type="button" className="shell-control" disabled={busy || !cancelNote.trim()} onClick={() => void act(null,
          { action: "cancel", request_id: r.request_id, expected_revision: r.revision, note: cancelNote.trim() }, "Retest cancelled.",
          () => setCancelNote(""))}>Cancel retest</button>
      </form>}

      <h4>Audit history</h4>
      {selected?.events_truncated && <p>Only the latest {selected.events.length} of {selected.events_total} changes are shown.</p>}
      <ol className="details-list">{(selected?.events ?? []).map(event => <li key={event.event_id}>
        <strong>{words(event.event_type)}</strong> {event.from_state ? `${words(event.from_state)} → ` : ""}{words(event.to_state)}
        {" "}by {event.actor_kind === "system" ? "the queue" : event.actor_id} (attempt {event.attempt}) at {when(event.occurred_at)}
      </li>)}</ol>
    </section>}
  </main>;
}
