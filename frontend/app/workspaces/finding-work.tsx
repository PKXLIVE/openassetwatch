"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey } from "../../lib/advisor";
import { readWorkEvents, readWorkItem, workEntitlement, workFailure, workTransitions, type WorkEvent, type WorkFailure,
  type WorkItem, type WorkStatus } from "../../lib/finding-work";
import { readSession } from "./operator-settings";

// Remediation work for one selected finding. Keyed by site and finding by its parent; every write re-reads the
// session for the current CSRF token and authority, sends the revision it was shown, and refreshes on conflict.
// Nothing here closes the finding or starts a collection: finding status stays owned by deterministic evaluation.
const endpoint = "/api/operator/finding-work";
const failures: Record<WorkFailure, string> = {
  anonymous: "Your operator session has ended. Sign in again to manage this work.",
  expired: "Your operator session expired. Sign in again to manage this work.",
  csrf: "The request could not be verified for this session. Reload the page and try again.",
  denied: "Your access does not include updating work for this site.",
  "not-found": "This finding is not available for work tracking in the selected site.",
  conflict: "This work item changed in another session. The latest state is shown; review it and try again.",
  invalid: "The change could not be sent. Check the fields and try again.",
  unavailable: "Work tracking is unavailable. Try again shortly.",
};
const label = (status: string) => status.replace("_", " ");

type Loaded = { item: WorkItem | null; events: WorkEvent[]; partial: boolean };

export function FindingWork({ site, finding }: { site: string; finding: string }) {
  const [access, setAccess] = useState<{ authority: string; update: boolean } | string>("Checking operator access...");
  const [work, setWork] = useState<Loaded>();
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<WorkStatus | "">("");
  const [note, setNote] = useState("");
  const [ownerKind, setOwnerKind] = useState<"" | "person" | "team">("");
  const [ownerLabel, setOwnerLabel] = useState("");
  const alive = useRef(new AbortController());

  const load = useCallback(async () => {
    const { signal } = alive.current;
    const response = await fetch(`${endpoint}?${new URLSearchParams({ site_id: site, finding_id: finding })}`,
      { cache: "no-store", redirect: "error", signal });
    const body: unknown = await response.json().catch(() => undefined);
    if (signal.aborted) return;
    if (!response.ok) { setWork(undefined); setMessage(failures[workFailure(response.status, body)]); return; }
    const value = body as { item?: unknown; events?: unknown; partial?: boolean } | undefined;
    const item = value?.item === null ? null : readWorkItem(value?.item, site, finding);
    const events = readWorkEvents({ items: value?.events }, site, finding);
    if (item === undefined || !events) { setWork(undefined); setMessage(failures.unavailable); return; }
    setWork({ item, events, partial: value?.partial === true });
    setOwnerKind(item?.owner?.kind ?? "");
    setOwnerLabel(item?.owner?.label ?? "");
    setStatus("");
    return true;
  }, [site, finding]);

  useEffect(() => {
    const controller = new AbortController();
    alive.current = controller;
    void (async () => {
      const session = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (session.kind !== "active") { setAccess("Sign in with an operator account to view remediation work."); return; }
      const entitlement = workEntitlement(session.session, site);
      if (entitlement === "password-change") { setAccess("Change your password before managing remediation work."); return; }
      if (entitlement === "denied") { setAccess("Your access does not include remediation work for this site."); return; }
      setAccess({ authority: advisorAuthorityKey(session.session), update: entitlement === "update" });
      await load();
    })().catch(() => { if (!controller.signal.aborted) setMessage(failures.unavailable); });
    return () => controller.abort();
  }, [site, load]);

  async function submit(event: FormEvent, action: "create" | "owner" | "status") {
    event.preventDefault();
    if (busy || typeof access === "string" || !access.update || !work) return;
    const item = work.item;
    if ((action === "create") !== (item === null) || (action === "status" && !status)) return;
    if (!!ownerKind !== !!ownerLabel.trim() && action !== "status") { setMessage("Enter both an owner type and an owner name, or neither."); return; }
    const { signal } = alive.current;
    setBusy(true);
    setMessage("Saving...");
    try {
      const fresh = await readSession(signal);
      if (signal.aborted) return;
      // A different operator, sign-in or grant must never write with the state this panel was loaded under.
      if (fresh.kind !== "active" || advisorAuthorityKey(fresh.session) !== access.authority) {
        setAccess("Your session changed. Reload to check access before changing work.");
        setWork(undefined);
        return;
      }
      const owner = ownerKind ? { owner_kind: ownerKind, owner_label: ownerLabel.trim() } : {};
      const text = note.trim() ? { note: note.trim() } : {};
      const body = action === "create" ? { action, site_id: site, finding_id: finding, ...owner, ...text }
        : action === "owner" ? { action, site_id: site, finding_id: finding, expected_revision: item!.revision,
          owner_kind: ownerKind || null, owner_label: ownerKind ? ownerLabel.trim() : null }
        : { action, site_id: site, finding_id: finding, expected_revision: item!.revision, status, ...text };
      const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error", signal,
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token }, body: JSON.stringify(body) });
      const reply: unknown = await response.json().catch(() => undefined);
      if (signal.aborted) return;
      if (response.ok) {
        setNote("");
        if (await load()) setMessage("Work item saved.");
        return;
      }
      const failure = workFailure(response.status, reply);
      if (failure === "conflict" && !(await load())) return;
      if (failure === "anonymous" || failure === "expired" || failure === "denied") setWork(undefined);
      setMessage(failures[failure]);
    } catch {
      if (!signal.aborted) setMessage("Save status unknown. Reload to check the current work item.");
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  const item = work?.item;
  const ownerFields = <>
    <label>Owner type<select value={ownerKind} disabled={busy} onChange={e => setOwnerKind(e.currentTarget.value as typeof ownerKind)}>
      <option value="">No owner</option><option value="person">Person</option><option value="team">Team</option></select></label>
    {ownerKind && <label>Owner name<input maxLength={120} disabled={busy} value={ownerLabel} onChange={e => setOwnerLabel(e.currentTarget.value)} /></label>}
  </>;
  const noteField = <label>Change note (optional)<textarea maxLength={1000} rows={2} disabled={busy} value={note} onChange={e => setNote(e.currentTarget.value)} /></label>;

  return <section className="panel panel-pad" aria-label="Remediation work">
    <h3>Remediation work</h3>
    {typeof access === "string" ? <p role="status">{access}</p> : <>
      {work && (item ? <dl className="details-list">
        <div className="workspace-detail"><dt>Work status</dt><dd>{label(item.work_status)}</dd></div>
        <div className="workspace-detail"><dt>Owner</dt><dd>{item.owner ? `${item.owner.label} (${item.owner.kind}, unverified)` : "Unassigned"}</dd></div>
        <div className="workspace-detail"><dt>Finding status</dt><dd>{item.finding_status} (set by evidence evaluation)</dd></div>
        <div className="workspace-detail"><dt>Revision</dt><dd>{item.revision}</dd></div>
      </dl> : <p className="muted">No work item is tracked for this finding.</p>)}
      {work && access.update && !item && <form className="workspace-draft-form" onSubmit={event => submit(event, "create")}>
        {ownerFields}{noteField}<button className="shell-control" disabled={busy}>Start work item</button></form>}
      {item && access.update && <form className="workspace-draft-form" onSubmit={event => submit(event, "status")}>
        <label>New status<select value={status} disabled={busy} onChange={e => setStatus(e.currentTarget.value as WorkStatus)}>
          <option value="">Choose a status</option>
          {workTransitions[item.work_status].map(next => <option key={next} value={next}>{label(next)}</option>)}</select></label>
        {noteField}<button className="shell-control" disabled={busy || !status}>Update status</button></form>}
      {item && access.update && <form className="workspace-draft-form" onSubmit={event => submit(event, "owner")}>
        {ownerFields}<button className="shell-control" disabled={busy}>Change owner</button></form>}
      {work && !access.update && <p className="muted">Your access is read-only for this site.</p>}
      <p className="muted">Marking work done reports remediation; it does not resolve the finding. The finding is verified only when
        deterministic evaluation of newly collected evidence shows the issue is gone. This panel does not start a collection.</p>
      {item?.work_status === "done" && <p role="note">Reported done. Wait for a later authorized collection and evaluation to verify the fix; reopen the work if the finding remains.</p>}
      {work?.partial && <p>Only the earliest {work.events.length} changes are shown. Later changes are omitted.</p>}
      {work && work.events.length > 0 && <><h4>History</h4><ol className="details-list">{work.events.map(event => <li key={event.event_id}>
        <strong>{label(event.event_type)}</strong>{event.to_status ? ` to ${label(event.to_status)}` : ""}
        {event.event_type === "owner_changed" ? ` to ${event.owner_label ?? "unassigned"}` : ""}
        {" "}by {event.actor_label} ({event.principal}, unverified label) at {new Date(event.occurred_at).toLocaleString()}
        {event.note && <p>{event.note}</p>}</li>)}</ol></>}
    </>}
    <p role="status">{message}</p>
  </section>;
}
