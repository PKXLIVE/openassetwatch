"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey } from "../../lib/advisor";
import { readFindingView, readHistory, readList, readPreview, readRecord, reviewEntitlement, reviewFailure, statusText,
  suppressionReviewHref, type FindingView, type Preview, type ReviewEvent, type ReviewFailure, type ReviewRecord, type WriteAction } from "../../lib/suppression-review";
import { readSession } from "../workspaces/operator-settings";

// Reviewed false-positive suppression. The finding's own state, its deterministic risk decision, its technical
// verification and the human suppression disposition are shown as four separate facts; a suppression never changes
// the other three and never closes the finding. Every write re-reads the session for the current CSRF token and
// authority, sends the revision it was shown, and refreshes on conflict. All operator text is rendered as text.
const endpoint = "/suppression-review/bridge";
const failures: Record<ReviewFailure, string> = {
  anonymous: "Your operator session has ended. Sign in again to review suppressions.",
  expired: "Your operator session expired. Sign in again to review suppressions.",
  csrf: "The request could not be verified for this session. Reload the page and try again.",
  denied: "Your access does not include this suppression review action for this site.",
  "self-approval": "A different reviewer must approve this proposal.",
  "not-issuer": "Only the reviewer who proposed this may edit it.",
  reauthenticate: "Confirm your password (sign in again) within the last five minutes before approving.",
  "not-found": "This finding or review is not available in the selected site.",
  stale: "The finding or its cited evidence changed. The latest state is shown; prepare the proposal again.",
  overlap: "This finding already has a live suppression review.",
  "expired-review": "This proposal expired. Propose a new review if it is still a false positive.",
  conflict: "This review changed in another session. The latest state is shown; review it and try again.",
  invalid: "The change could not be sent. Check the fields and try again.",
  unavailable: "Suppression review is unavailable. Try again shortly.",
};
const date = (value: string | null) => value ? new Date(value).toISOString().slice(0, 10) : "—";
const who = (person: { operator_id: string; display_name: string | null } | null) =>
  person ? (person.display_name ?? `${person.operator_id} (no access to this site)`) : "—";
const dayAfter = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
const newKey = () => crypto.randomUUID().replaceAll("-", "");
// Dates are chosen by day; the instant is the end of that UTC day, so a review date of today is still ahead.
const endOfDay = (day: string) => `${day}T23:59:59Z`;
const earlier = (a: string, b: string) => (a < b ? a : b);

async function get(params: Record<string, string>, signal: AbortSignal) {
  const response = await fetch(`${endpoint}?${new URLSearchParams(params)}`, { cache: "no-store", redirect: "error", signal });
  return { response, body: await response.json().catch(() => undefined) as unknown };
}

type Access = { authority: string; review: boolean; operator: string; ownerDefault: string } | string;
type Draft = { mode: "propose" | "amend"; review?: ReviewRecord; preview: Preview; citations: string[]; rationale: string;
  owner: string; reviewBy: string; expiresAt: string };

export function SuppressionReviewPanel({ site, finding }: { site: string; finding?: string }) {
  const [access, setAccess] = useState<Access>("Checking operator access...");
  const [view, setView] = useState<FindingView>();
  const [list, setList] = useState<{ items: ReviewRecord[]; total: number }>();
  const [history, setHistory] = useState<{ review: string; items: ReviewEvent[]; total: number }>();
  const [draft, setDraft] = useState<Draft>();
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const alive = useRef(new AbortController());
  const pending = useRef<{ signature: string; key: string }>(undefined);

  const load = useCallback(async () => {
    const { signal } = alive.current;
    const { response, body } = await get(finding ? { op: "finding", site_id: site, finding_id: finding } : { op: "list", site_id: site }, signal);
    if (signal.aborted) return;
    if (!response.ok) { setView(undefined); setList(undefined); setMessage(failures[reviewFailure(response.status, body)]); return; }
    if (finding) {
      const parsed = readFindingView(body, site, finding);
      if (!parsed) { setMessage(failures.unavailable); return; }
      setView(parsed);
    } else {
      const parsed = readList(body, site);
      if (!parsed) { setMessage(failures.unavailable); return; }
      setList(parsed);
    }
    return true;
  }, [site, finding]);

  useEffect(() => {
    const controller = new AbortController();
    alive.current = controller;
    void (async () => {
      const session = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (session.kind !== "active") { setAccess("Sign in with an operator account to view suppression reviews."); return; }
      const entitlement = reviewEntitlement(session.session, site);
      if (entitlement === "password-change") { setAccess("Change your password before reviewing suppressions."); return; }
      if (entitlement === "denied") { setAccess("Your access does not include findings for this site."); return; }
      // Only an operator granted on this site can own a review, so an administrator without a grant starts blank.
      const granted = session.session.sites.some(grant => grant.site_id === site);
      setAccess({ authority: advisorAuthorityKey(session.session), review: entitlement === "review", operator: session.session.account.operator_id,
        ownerDefault: granted ? session.session.account.operator_id : "" });
      await load();
    })().catch(() => { if (!controller.signal.aborted) setMessage(failures.unavailable); });
    return () => controller.abort();
  }, [site, load]);

  async function prepare(record?: ReviewRecord) {
    if (!finding || typeof access === "string") return;
    const { response, body } = await get({ op: "preview", site_id: site, finding_id: finding }, alive.current.signal);
    const preview = response.ok ? readPreview(body, site, finding) : undefined;
    if (!preview) { setMessage(failures[response.ok ? "unavailable" : reviewFailure(response.status, body)]); return; }
    setDraft(record ? { mode: "amend", review: record, preview, citations: record.citations.map(c => c.evidence_ref), rationale: record.rationale,
      owner: record.owner.operator_id, reviewBy: date(record.review_by), expiresAt: date(record.expires_at) }
      : { mode: "propose", preview, citations: [], rationale: "", owner: access.ownerDefault, reviewBy: dayAfter(30), expiresAt: dayAfter(90) });
    setMessage(record || preview.proposal_allowed ? "" : failures.overlap);
  }

  async function send(action: WriteAction, fields: Record<string, unknown>, review?: ReviewRecord) {
    if (busy || typeof access === "string" || !access.review) return;
    const { signal } = alive.current;
    // One idempotency key per intended change, reused only when the same change is retried after an unknown outcome.
    const signature = JSON.stringify([action, review?.review_id, fields]);
    if (pending.current?.signature !== signature) pending.current = { signature, key: newKey() };
    setBusy(true);
    setMessage("Saving...");
    try {
      const fresh = await readSession(signal);
      if (signal.aborted) return;
      // A different operator, sign-in or grant must never write with the state this panel was loaded under.
      if (fresh.kind !== "active" || advisorAuthorityKey(fresh.session) !== access.authority) {
        setAccess("Your session changed. Reload to check access before changing suppression reviews.");
        setView(undefined);
        return;
      }
      const body = { action, site_id: site, ...(review ? { review_id: review.review_id } : {}), idempotency_key: pending.current.key, ...fields };
      const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error", signal,
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token }, body: JSON.stringify(body) });
      const reply: unknown = await response.json().catch(() => undefined);
      if (signal.aborted) return;
      pending.current = undefined;
      if (response.ok && readRecord((reply as { review?: unknown })?.review, site)) {
        setDraft(undefined);
        setHistory(undefined);
        if (await load()) setMessage("Suppression review saved.");
        return;
      }
      const failure = response.ok ? "unavailable" : reviewFailure(response.status, reply);
      if ((failure === "conflict" || failure === "stale" || failure === "overlap") && !(await load())) return;
      if (failure === "stale") setDraft(undefined);
      setMessage(failures[failure]);
    } catch {
      if (!signal.aborted) setMessage("Save status unknown. Retrying the same change is safe; or reload to check the current review.");
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  function submitDraft(event: FormEvent) {
    event.preventDefault();
    if (!draft || !finding) return;
    const cited = draft.preview.evidence.filter(e => draft.citations.includes(e.evidence_ref))
      .map(({ evidence_ref, evidence_type, source }) => ({ evidence_ref, evidence_type, source }));
    if (!cited.length) { setMessage("Cite at least one piece of current evidence."); return; }
    const fields = { expected_subject_digest: draft.preview.subject_digest, rationale: draft.rationale, owner_id: draft.owner.trim(),
      review_by: endOfDay(earlier(draft.reviewBy, draft.expiresAt)), expires_at: endOfDay(draft.expiresAt), citations: cited };
    if (draft.mode === "propose") void send("propose", { finding_id: finding, expected_revision: draft.preview.subject_revision, ...fields });
    else void send("amend", { expected_revision: draft.review!.revision, ...fields }, draft.review);
  }

  async function showHistory(review: ReviewRecord) {
    const { response, body } = await get({ op: "history", site_id: site, review_id: review.review_id }, alive.current.signal);
    const parsed = response.ok ? readHistory(body, site, review.review_id) : undefined;
    if (!parsed) { setMessage(failures[response.ok ? "unavailable" : reviewFailure(response.status, body)]); return; }
    setHistory({ review: review.review_id, ...parsed });
  }

  if (typeof access === "string") return <section className="panel panel-pad" aria-label="Suppression review"><h2>Suppression review</h2><p role="status">{access}</p></section>;
  const reviewer = access.review;
  const reason = (id: string) => reasons[id] ?? "";
  const setReason = (id: string, value: string) => setReasons(current => ({ ...current, [id]: value }));

  function actions(record: ReviewRecord) {
    if (!reviewer) return null;
    const own = record.issuer.operator_id === (typeof access === "string" ? "" : access.operator);
    const closeField = <label>Reason<input maxLength={500} disabled={busy} value={reason(record.review_id)} onChange={e => setReason(record.review_id, e.currentTarget.value)} /></label>;
    const close = (action: "reject" | "revoke") => () => reason(record.review_id).trim()
      ? void send(action, { expected_revision: record.revision, reason: reason(record.review_id) }, record) : setMessage("Enter a reason.");
    if (record.stored_state === "proposed") return <div className="workspace-actions">
      {record.status === "proposed" && !own && <button type="button" disabled={busy} onClick={() => void send("approve", { expected_revision: record.revision }, record)}>Approve as second reviewer</button>}
      {own && record.status !== "expired" && <button type="button" disabled={busy} onClick={() => void prepare(record)}>Edit proposal</button>}
      {closeField}<button type="button" disabled={busy} onClick={close("reject")}>{own ? "Withdraw (reject)" : "Reject"}</button>
    </div>;
    if (record.stored_state === "approved") return <div className="workspace-actions">
      {record.status === "effective" && <button type="button" disabled={busy} onClick={() => reason(record.review_id).trim()
        ? void send("review", { expected_revision: record.revision, review_by: endOfDay(earlier(dayAfter(30), date(record.expires_at))),
          note: reason(record.review_id) }, record)
        : setMessage("Enter a review note.")}>Record periodic review (next review in 30 days, or at expiry if sooner)</button>}
      {closeField}<button type="button" disabled={busy} onClick={close("revoke")}>Revoke</button>
    </div>;
    return null;
  }

  function recordCard(record: ReviewRecord) {
    return <article key={record.review_id} className="panel panel-pad" aria-label={`Suppression review ${record.review_id}`}>
      <h4>{record.status}{record.status_reason ? ` (${record.status_reason.replaceAll("_", " ")})` : ""}{record.review_overdue ? " — review overdue" : ""}</h4>
      <p>{statusText(record.status)}</p>
      <dl className="details-list">
        <div className="workspace-detail"><dt>Rationale (operator text)</dt><dd style={{ whiteSpace: "pre-wrap" }}>{record.rationale}</dd></div>
        <div className="workspace-detail"><dt>Issuer</dt><dd>{who(record.issuer)} on {date(record.issued_at)}</dd></div>
        <div className="workspace-detail"><dt>Approver</dt><dd>{record.approver ? `${who(record.approver)} on ${date(record.approved_at)}` : "Not approved"}</dd></div>
        <div className="workspace-detail"><dt>Owner</dt><dd>{who(record.owner)}</dd></div>
        <div className="workspace-detail"><dt>Review by / expires</dt><dd>{date(record.review_by)} / {date(record.expires_at)}</dd></div>
        <div className="workspace-detail"><dt>Cited evidence</dt><dd><ul>{record.citations.map(c =>
          <li key={c.evidence_ref}>{c.evidence_ref} ({c.evidence_type}, {c.source}) {!c.present ? "— no longer present" : c.current ? "" : "— content changed since review"}</li>)}</ul></dd></div>
        {record.closed_by && <div className="workspace-detail"><dt>Closed</dt><dd>{who(record.closed_by)} on {date(record.closed_at)}: {record.close_reason}</dd></div>}
        {record.last_reviewed_by && <div className="workspace-detail"><dt>Last review</dt><dd>{who(record.last_reviewed_by)} on {date(record.last_reviewed_at)}: {record.last_review_note}</dd></div>}
      </dl>
      {actions(record)}
      <button type="button" disabled={busy} onClick={() => void showHistory(record)}>Show history</button>
      {history?.review === record.review_id && <ol aria-label="Immutable history">{history.items.map(e =>
        <li key={e.event_id}>Revision {e.revision}: {e.action} by {who(e.actor)} ({e.actor_role}) on {date(e.occurred_at)}{e.note ? ` — ${e.note}` : ""}</li>)}
        {history.total > history.items.length && <li>Older events are not shown.</li>}</ol>}
    </article>;
  }

  return <section className="panel panel-pad" aria-label="Suppression review">
    <h2>Suppression review</h2>
    <p>A reviewed false-positive disposition for one finding. It is separate from the finding's state, its risk decision and its
      technical verification, and it never closes the finding or starts remediation.</p>
    {message && <p role="status">{message}</p>}
    {!finding && list && <>
      <p>{list.total} review{list.total === 1 ? "" : "s"} recorded for this site{list.total > list.items.length ? `; the latest ${list.items.length} are shown` : ""}.</p>
      <ul>{list.items.map(r => <li key={r.review_id}>
        <a href={suppressionReviewHref(site, r.finding_id)}>{r.finding_id}</a>: {r.status}, expires {date(r.expires_at)}
      </li>)}</ul>
    </>}
    {finding && view && <>
      <div className="workspace-grid">
        <section aria-label="Finding state"><h3>Finding state</h3><p>{view.finding.title}</p>
          <p>Status: {view.finding.status} (set by evidence evaluation). Severity: {view.finding.severity}.</p></section>
        <section aria-label="Risk decision"><h3>Risk decision</h3><p>{!view.decision.disclosed ? "Not available with your access."
          : view.decision.state === "not_evaluated" ? "Not evaluated yet."
          : `Band: ${view.decision.action_band ?? "none"}; prioritization ${view.decision.prioritization_excluded ? "excluded" : "included"}.`}</p></section>
        <section aria-label="Technical verification"><h3>Technical verification</h3>
          {view.verification.state === "not_disclosed" ? <p>Not disclosed.</p> : <>
            <p>Current technical verification: unknown.</p>
            {view.verification.last_recorded ? <p>Last recorded outcome (historical): {view.verification.last_recorded.state.replaceAll("-", " ")} at {view.verification.last_recorded.evaluated_at}.</p>
              : <p>No recorded outcome.</p>}
          </>}
        </section>
        <section aria-label="Suppression disposition"><h3>Suppression disposition</h3>
          <p>{view.suppression.state === "reviewed_false_positive" ? "Reviewed false positive (applies now)." : "No reviewed suppression applies."}</p></section>
      </div>
      {reviewer && !draft && <button type="button" disabled={busy} onClick={() => void prepare()}>Prepare a false-positive proposal</button>}
      {draft && <form onSubmit={submitDraft} aria-label="Suppression proposal">
        <h3>{draft.mode === "propose" ? "Propose" : "Edit proposal"}: preview</h3>
        <ul>{draft.preview.effects.map(effect => <li key={effect}>{effect}</li>)}</ul>
        {draft.mode === "propose" && !draft.preview.proposal_allowed && <p role="status">{failures.overlap}</p>}
        <fieldset><legend>Cite current evidence (at least one)</legend>{draft.preview.evidence.map(e => <label key={e.evidence_ref}>
          <input type="checkbox" disabled={busy} checked={draft.citations.includes(e.evidence_ref)} onChange={ev => {
            const checked = ev.currentTarget.checked;
            setDraft(d => d && { ...d, citations: checked ? [...d.citations, e.evidence_ref] : d.citations.filter(x => x !== e.evidence_ref) });
          }} /> {e.evidence_ref} ({e.evidence_type}, {e.source}, {e.freshness}): {e.summary}</label>)}
          {draft.preview.evidence_truncated && <p>Only the first 50 evidence records are shown.</p>}</fieldset>
        <label>Rationale (20 to 2000 characters)<textarea required minLength={20} maxLength={2000} rows={4} disabled={busy} value={draft.rationale}
          onChange={e => { const v = e.currentTarget.value; setDraft(d => d && { ...d, rationale: v }); }} /></label>
        <label>Owner (operator ID with access to this site)<input required pattern="opr_[0-9a-f]{32}" disabled={busy} value={draft.owner}
          onChange={e => { const v = e.currentTarget.value; setDraft(d => d && { ...d, owner: v }); }} /></label>
        <label>Review by<input type="date" required disabled={busy} value={draft.reviewBy} onChange={e => { const v = e.currentTarget.value; setDraft(d => d && { ...d, reviewBy: v }); }} /></label>
        <label>Expires (at most {draft.preview.max_lifetime_days} days)<input type="date" required disabled={busy} value={draft.expiresAt}
          onChange={e => { const v = e.currentTarget.value; setDraft(d => d && { ...d, expiresAt: v }); }} /></label>
        <button type="submit" disabled={busy || (draft.mode === "propose" && !draft.preview.proposal_allowed)}>Submit for second-reviewer approval</button>
        <button type="button" disabled={busy} onClick={() => setDraft(undefined)}>Cancel</button>
      </form>}
      <h3>Reviews of this finding</h3>
      {view.records.length ? view.records.map(recordCard) : <p>No suppression reviews recorded.</p>}
    </>}
  </section>;
}
