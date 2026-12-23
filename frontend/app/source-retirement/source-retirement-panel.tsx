"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey } from "../../lib/advisor";
import {
  connectorTools, newRequestId, readRetirementChange, readRetirementList, readRetirementPreview, readSource, retirementEntitlement,
  retirementFailure, sourceKeyOf, type RetirementFailure, type RetirementList, type RetirementPreview, type SourceRef,
} from "../../lib/source-retirement";
import { readSession } from "../workspaces/operator-settings";

// EXPERIMENTAL. Stop using one source in the selected site. Every change starts from a preview, sends the revision
// that preview showed and one request identifier per preview, so retrying an uncertain save replays instead of acting
// twice. Nothing here closes, archives or hides findings, deletes evidence or revokes credentials.
const endpoint = "/source-retirement/bridge";
const failures: Record<RetirementFailure, string> = {
  anonymous: "Your operator session has ended. Sign in again to manage sources.",
  expired: "Your operator session expired. Sign in again to manage sources.",
  "step-up": "Confirm your password, then try again. Stopping or re-enabling a source needs a recent sign-in.",
  csrf: "The request could not be verified for this session. Reload the page and try again.",
  denied: "Your access does not include managing sources for this site.",
  "not-found": "This source is not recorded in the selected site.",
  conflict: "This source changed in another session. The latest state is shown; review it and try again.",
  "request-conflict": "This change was already sent with different details. Preview the source again.",
  invalid: "The request could not be sent. Check the fields and try again.",
  unavailable: "Source retirement is unavailable. Try again shortly.",
};

function sourceFromKey(key: string): SourceRef | undefined {
  const [kind, first, second] = key.split(":");
  return readSource(kind === "ingestion" ? { kind, source_id: first } : { kind, connector_id: first, tool: second });
}

export function SourceRetirementPanel({ site }: { site: string }) {
  const [access, setAccess] = useState<string | { authority: string }>("Checking operator access...");
  const [list, setList] = useState<RetirementList>();
  const [kind, setKind] = useState<SourceRef["kind"]>("connector");
  const [sourceId, setSourceId] = useState("");
  const [connectorId, setConnectorId] = useState("");
  const [tool, setTool] = useState<string>(connectorTools[0]);
  const [preview, setPreview] = useState<{ source: SourceRef; data: RetirementPreview; requestId: string }>();
  const [reason, setReason] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const alive = useRef(new AbortController());

  const post = useCallback(async (body: unknown) => {
    const { signal } = alive.current;
    const fresh = await readSession(signal);
    if (fresh.kind !== "active" || typeof access === "string" || advisorAuthorityKey(fresh.session) !== access.authority) return "session";
    const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error", signal,
      headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token }, body: JSON.stringify(body) });
    return { response, reply: await response.json().catch(() => undefined) as unknown };
  }, [access]);

  const loadList = useCallback(async () => {
    const { signal } = alive.current;
    const response = await fetch(`${endpoint}?${new URLSearchParams({ site_id: site })}`, { cache: "no-store", redirect: "error", signal });
    const body: unknown = await response.json().catch(() => undefined);
    if (signal.aborted) return;
    if (!response.ok) { setList(undefined); setMessage(failures[retirementFailure(response.status, body)]); return; }
    const value = readRetirementList(body, site);
    if (!value) setMessage(failures.unavailable);
    setList(value);
  }, [site]);

  const loadPreview = useCallback(async (source: SourceRef) => {
    const result = await post({ operation: "preview", site_id: site, source });
    if (result === "session") { setAccess("Your session changed. Reload to check access before managing sources."); return; }
    const { response, reply } = result;
    if (alive.current.signal.aborted) return;
    const data = response.ok ? readRetirementPreview((reply as { result?: unknown })?.result, site, sourceKeyOf(source)) : undefined;
    if (!data) { setPreview(undefined); setMessage(failures[response.ok ? "unavailable" : retirementFailure(response.status, reply)]); return; }
    // One request identifier per preview: a retry of the same confirmed change replays the recorded outcome.
    setPreview({ source, data, requestId: newRequestId() });
    setMessage("");
    return true;
  }, [post, site]);

  useEffect(() => {
    const controller = new AbortController();
    alive.current = controller;
    setPreview(undefined);
    void (async () => {
      const session = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (session.kind !== "active") { setAccess("Sign in with an administrator account to manage sources."); return; }
      const entitlement = retirementEntitlement(session.session);
      if (entitlement === "password-change") { setAccess("Change your password before managing sources."); return; }
      if (entitlement === "denied") { setAccess("Only an administrator can stop using a source."); return; }
      setAccess({ authority: advisorAuthorityKey(session.session) });
    })().catch(() => { if (!controller.signal.aborted) setMessage(failures.unavailable); });
    return () => controller.abort();
  }, [site]);

  useEffect(() => { if (typeof access !== "string") void loadList().catch(() => setMessage(failures.unavailable)); }, [access, loadList]);

  async function lookUp(event: FormEvent) {
    event.preventDefault();
    const source = readSource(kind === "ingestion" ? { kind, source_id: sourceId.trim() } : { kind, connector_id: connectorId.trim(), tool });
    if (!source) { setMessage(failures.invalid); return; }
    setBusy(true);
    try { await loadPreview(source); } catch { setMessage(failures.unavailable); } finally { setBusy(false); }
  }

  async function confirm(event: FormEvent) {
    event.preventDefault();
    if (busy || !preview) return;
    const action = preview.data.state === "retired" ? "reenable" : "retire";
    setBusy(true);
    setMessage("Saving...");
    try {
      const result = await post({ operation: "change", site_id: site, action, source: preview.source,
        expected_revision: preview.data.revision, reason: reason.trim(), request_id: preview.requestId });
      if (result === "session") { setAccess("Your session changed. Reload to check access before managing sources."); setPreview(undefined); return; }
      const { response, reply } = result;
      if (alive.current.signal.aborted) return;
      const changed = response.ok && readRetirementChange((reply as { result?: unknown })?.result, site, sourceKeyOf(preview.source));
      if (changed) {
        setReason("");
        await loadPreview(preview.source);
        await loadList();
        const enforced = preview.data.effect.admission_enforcement === "enforced";
        setMessage(changed.replayed ? "This change was already recorded." : changed.state === "retired"
          ? (enforced ? "New data from this source is now refused. Findings and evidence are unchanged."
            : "The decision is recorded. Admission enforcement is not active yet, so new data is not refused. Findings and evidence are unchanged.")
          : "This source is marked as in use again.");
        return;
      }
      const failure = response.ok ? "unavailable" : retirementFailure(response.status, reply);
      if (failure === "conflict") await loadPreview(preview.source);
      setMessage(failures[failure]);
    } catch {
      if (!alive.current.signal.aborted) setMessage("Save status unknown. Confirm again to replay the same request, or reload.");
    } finally {
      if (!alive.current.signal.aborted) setBusy(false);
    }
  }

  const data = preview?.data;
  return <section className="panel panel-pad" aria-label="Sources you stopped using">
    <h3>Stop using a source <span className="muted">(experimental)</span></h3>
    {typeof access === "string" ? <p role="status">{access}</p> : <>
      <form className="workspace-draft-form" onSubmit={lookUp}>
        <label>Source type<select value={kind} disabled={busy} onChange={e => setKind(e.currentTarget.value as SourceRef["kind"])}>
          <option value="connector">Connector</option><option value="ingestion">Collector, sensor or agent</option></select></label>
        {kind === "ingestion" ? <label>Source ID<input maxLength={36} disabled={busy} value={sourceId} onChange={e => setSourceId(e.currentTarget.value)} /></label>
          : <><label>Connector ID<input maxLength={96} disabled={busy} value={connectorId} onChange={e => setConnectorId(e.currentTarget.value)} /></label>
            <label>Tool<select value={tool} disabled={busy} onChange={e => setTool(e.currentTarget.value)}>
              {connectorTools.map(name => <option key={name} value={name}>{name}</option>)}</select></label></>}
        <button className="shell-control" disabled={busy}>Preview</button>
      </form>
      {data && preview && <form className="workspace-draft-form" onSubmit={confirm} aria-label="What happens">
        <h4>{data.source.source_key}</h4>
        <dl className="details-list">
          <div className="workspace-detail"><dt>State</dt><dd>{data.state === "retired" ? "Stopped" : "In use"} (revision {data.revision})</dd></div>
          <div className="workspace-detail"><dt>{data.source.kind === "ingestion" ? "Recorded collections kept" : "Recorded connector evidence kept"}</dt>
            <dd>{data.evidence.records}</dd></div>
          <div className="workspace-detail"><dt>Refused submissions</dt><dd>{data.refusals_total}{data.refusals_capped
            ? " (journal limit reached for this stop; later refusals are not listed)" : ""}</dd></div>
        </dl>
        {data.effect.admission_enforcement !== "enforced" && <p role="note">Admission enforcement is not active yet. Stopping a source
          records the decision and its reason; new data from it is not refused until enforcement is enabled.</p>}
        <ul>
          <li>{data.state === "retired" ? "The source will be marked as in use again."
            : data.effect.admission_enforcement === "enforced" ? "New data from this source will be refused, and each refusal recorded."
              : "Where enforcement is enabled, new data from this source will be refused and each refusal recorded."}</li>
          <li>Findings stay exactly as they are. Nothing is closed, archived or hidden.</li>
          <li>Recorded evidence and history are kept. Credentials are not revoked; revoke them separately if needed.</li>
          <li>Work already dispatched to this source is not stopped by this change.</li>
        </ul>
        <label>Reason (10 to 500 characters)<textarea minLength={10} maxLength={500} rows={2} required disabled={busy} value={reason}
          onChange={e => setReason(e.currentTarget.value)} /></label>
        <button className="shell-control" disabled={busy || reason.trim().length < 10}>
          {data.state === "retired" ? "Use this source again" : "Stop using this source"}</button>
        {data.history.length > 0 && <><h4>History</h4><ol className="details-list">{data.history.map(entry => <li key={entry.revision}>
          <strong>{entry.action === "retired" ? "Stopped" : "Used again"}</strong> by {entry.actor_id} at {new Date(entry.recorded_at).toLocaleString()}
          <p>{entry.reason}</p></li>)}</ol></>}
      </form>}
      {list && <><h4>Sources you stopped using</h4>{list.items.length === 0 ? <p className="muted">None in this site.</p>
        : <ul>{list.items.map(item => <li key={item.source_key}>
          <button type="button" className="shell-control" disabled={busy} onClick={() => {
            const source = sourceFromKey(item.source_key);
            if (source) void loadPreview(source).catch(() => setMessage(failures.unavailable));
          }}>{item.source_key}</button> {item.state === "retired" ? "Stopped" : "In use again"}, {item.refused_submissions}{item.refusals_capped ? " or more" : ""} refused</li>)}</ul>}
        {list.truncated && <p>Only the latest 500 sources are shown.</p>}</>}
    </>}
    <p role="status">{message}</p>
  </section>;
}
