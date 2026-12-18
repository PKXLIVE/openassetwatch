"use client";

import { useCallback, useEffect, useId, useState, type FormEvent } from "react";
import {
  candidateActions, candidateStates, duplicateSites, duplicateEntitlement, duplicateFailure, failureMessages, mergeReady, newIdempotencyKey,
  type Candidate, type CandidatePage, type CandidateState, type DuplicateEntitlement, type Merge, type Preview,
} from "../../lib/asset-duplicates.ts";
import type { OperatorSession } from "../../lib/operator-access.ts";
import { readSession } from "../workspaces/operator-settings";

const endpoint = "/asset-duplicates/api";
type Status = { tone: "info" | "error"; text: string } | undefined;

async function getJson(query: Record<string, string>) {
  const response = await fetch(`${endpoint}?${new URLSearchParams(query)}`, { cache: "no-store", redirect: "error" });
  const body: unknown = await response.json().catch(() => undefined);
  return { response, body };
}

async function postJson(csrf: string, payload: Record<string, unknown>) {
  const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error",
    headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": csrf }, body: JSON.stringify(payload) });
  const body: unknown = await response.json().catch(() => undefined);
  return { response, body };
}

function failure(status: number, body: unknown): Status {
  const reasons = body && typeof body === "object" && Array.isArray((body as { reasons?: unknown }).reasons)
    ? ` (${((body as { reasons: string[] }).reasons).join(", ")})` : "";
  return { tone: "error", text: failureMessages[duplicateFailure(status, body)] + reasons };
}

function AssetCell({ asset }: { asset: Candidate["assets"][number] }) {
  return <div>
    <strong>{asset.asset_id}</strong>
    <div className="muted">{[asset.hostname, asset.primary_ip, asset.mac].filter(Boolean).join(" · ") || "No descriptive fields"}</div>
    {asset.missing && <div className="muted">No longer present in inventory</div>}
  </div>;
}

export function AssetDuplicatesView() {
  const [session, setSession] = useState<OperatorSession>();
  const [site, setSite] = useState<string>();
  const [state, setState] = useState<CandidateState | "all">("open");
  const [candidates, setCandidates] = useState<CandidatePage>();
  const [merges, setMerges] = useState<Merge[]>([]);
  const [selected, setSelected] = useState<Candidate>();
  const [survivor, setSurvivor] = useState<string>();
  const [preview, setPreview] = useState<Preview>();
  const [reason, setReason] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  const [idempotencyKey, setIdempotencyKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<Status>();
  const ids = useId();

  useEffect(() => {
    const controller = new AbortController();
    void readSession(controller.signal).then(result => {
      if (result.kind !== "active") return setStatus({ tone: "error", text: failureMessages.anonymous });
      setSession(result.session);
      const requested = new URLSearchParams(window.location.search).get("site");
      setSite(duplicateSites(result.session, requested).selected);
    });
    return () => controller.abort();
  }, []);

  const entitlement: DuplicateEntitlement = session && site ? duplicateEntitlement(session, site) : "denied";

  const load = useCallback(async () => {
    if (!site) return;
    const [list, history] = await Promise.all([
      getJson({ view: "candidates", site_id: site, state }), getJson({ view: "merges", site_id: site })]);
    if (!list.response.ok) return setStatus(failure(list.response.status, list.body));
    setCandidates(list.body as CandidatePage);
    setMerges(history.response.ok ? (history.body as { items: Merge[] }).items : []);
  }, [site, state]);

  useEffect(() => { void load(); }, [load]);

  function select(candidate: Candidate | undefined) {
    setSelected(candidate);
    setSurvivor(undefined);
    setPreview(undefined);
    setReason("");
    setConfirmation("");
    setAcknowledged(false);
    setIdempotencyKey("");
  }

  async function choose(asset: string) {
    if (!site || !selected) return;
    setSurvivor(asset);
    setPreview(undefined);
    setConfirmation("");
    const { response, body } = await getJson({ view: "preview", site_id: site, candidate_id: selected.candidate_id,
      survivor_asset_id: asset });
    if (!response.ok) return setStatus(failure(response.status, body));
    setPreview(body as Preview);
    // One key per reviewed plan: a retried submission replays instead of merging twice.
    setIdempotencyKey(newIdempotencyKey());
  }

  async function act(payload: Record<string, unknown>, done: string) {
    if (!session || !site) return;
    setBusy(true);
    try {
      const { response, body } = await postJson(session.csrf_token, { site_id: site, ...payload });
      if (!response.ok) return setStatus(failure(response.status, body));
      setStatus({ tone: "info", text: done });
      select(undefined);
      await load();
    } finally {
      setBusy(false);
    }
  }

  async function submitMerge(event: FormEvent) {
    event.preventDefault();
    if (!selected || !preview || !survivor || !mergeReady({ entitlement, candidate: selected, preview, survivor, reason, confirmation, acknowledged })) return;
    await act({ action: "merge", candidate_id: selected.candidate_id, expected_revision: selected.revision, survivor_asset_id: survivor,
      preview_digest: preview.preview_digest, idempotency_key: idempotencyKey, acknowledge_conflicts: acknowledged, reason: reason.trim() },
      `Recorded ${preview.retired_asset_id} as merged into ${survivor} (experimental, record-only: inventory and findings are not yet changed). Evidence was kept; the merge can be reverted.`);
  }

  if (!session) return <main className="shell-loading" aria-busy="true">Loading duplicate review…</main>;
  const { sites } = duplicateSites(session, null);

  return <main className="panel panel-pad" aria-labelledby={`${ids}-title`}>
    <p className="eyebrow">Inventory · Experimental</p>
    <h1 id={`${ids}-title`}>Duplicate assets</h1>
    <p className="muted">Candidates are suggestions built from identity evidence (endpoint agent, hardware address, hostname).
      A shared IP address alone never makes a candidate. Nothing is merged automatically. Merges are experimental and
      record-only: they record lineage and a reconciliation ledger, and inventory, findings and scoring do not yet use them.</p>
    <div role="status" aria-live="polite" className={status?.tone === "error" ? "message critical" : "message"}>{status?.text}</div>

    <form className="workspace-draft-form" onSubmit={event => event.preventDefault()}>
      <label>Site <select value={site ?? ""} disabled={busy} onChange={event =>
        window.location.assign("/asset-duplicates?" + new URLSearchParams({ site: event.currentTarget.value }))}>
        {sites.length === 0 && <option value="">No granted sites</option>}
        {!site && sites.length > 0 && <option value="" disabled>Select an authorized site</option>}
        {sites.map(id => <option key={id} value={id}>{id}</option>)}
      </select></label>
      <label>State <select value={state} onChange={event => { setState(event.target.value as CandidateState | "all"); select(undefined); }}>
        {[...candidateStates, "all"].map(value => <option key={value} value={value}>{value}</option>)}
      </select></label>
      {entitlement === "manage" && <button type="button" className="shell-control" disabled={busy}
        onClick={() => void act({ action: "refresh" }, "Candidates refreshed from current evidence.")}>Refresh candidates</button>}
    </form>
    {entitlement === "read" && <p className="muted">Your access is read-only. Merging and dismissal need an administrator.</p>}
    {entitlement === "denied" && <p className="muted">You do not have inventory access for this site.</p>}

    <table aria-label="Duplicate candidates">
      <thead><tr><th>Assets</th><th>Confidence</th><th>Evidence</th><th>Conflicts</th><th>State</th><th>Actions</th></tr></thead>
      <tbody>
        {candidates?.items.length === 0 && <tr><td colSpan={6} className="muted">No duplicate candidates in this state.</td></tr>}
        {candidates?.items.map(candidate => {
          const actions = candidateActions(candidate, entitlement);
          return <tr key={candidate.candidate_id} aria-selected={selected?.candidate_id === candidate.candidate_id}>
            <td><AssetCell asset={candidate.assets[0]} /><AssetCell asset={candidate.assets[1]} /></td>
            <td>{candidate.confidence} ({candidate.score})</td>
            <td><ul>{candidate.signals.map(s => <li key={s.code}>{s.code}: {s.value}</li>)}</ul></td>
            <td>{candidate.conflicts.length ? <ul>{candidate.conflicts.map(c =>
              <li key={c.code}>{c.code}{c.blocking ? " (blocks merge)" : " (needs acknowledgement)"}</li>)}</ul> : "None"}</td>
            <td>{candidate.state}{candidate.dismissed_reason ? ` — ${candidate.dismissed_reason}` : ""}</td>
            <td>
              {actions.preview && <button type="button" className="shell-control" onClick={() => select(candidate)}>Review</button>}
              {actions.dismiss && <button type="button" className="shell-control" disabled={busy} onClick={() => {
                const note = window.prompt("Why are these assets distinct?");
                if (note?.trim()) void act({ action: "dismiss", candidate_id: candidate.candidate_id, expected_revision: candidate.revision,
                  reason: note.trim() }, "Kept separate.");
              }}>Keep separate</button>}
              {actions.restore && <button type="button" className="shell-control" disabled={busy}
                onClick={() => void act({ action: "restore", candidate_id: candidate.candidate_id, expected_revision: candidate.revision },
                  "Returned to review.")}>Return to review</button>}
            </td>
          </tr>;
        })}
      </tbody>
    </table>

    {selected && <section className="panel panel-pad" aria-label="Merge review">
      <h2>Review {selected.assets[0].asset_id} and {selected.assets[1].asset_id}</h2>
      <fieldset>
        <legend>Choose the surviving asset (required)</legend>
        {selected.assets.map(asset => <label key={asset.asset_id}>
          <input type="radio" name={`${ids}-survivor`} checked={survivor === asset.asset_id} onChange={() => void choose(asset.asset_id)} />
          {asset.asset_id}</label>)}
      </fieldset>
      {preview && <>
        <ul>{preview.effects.map(effect => <li key={effect}>{effect}</li>)}</ul>
        <h3>Field differences (survivor values are kept)</h3>
        <dl className="details-list">{preview.field_differences.map(d => <div className="workspace-detail" key={d.field}>
          <dt>{d.field}</dt><dd>{d.survivor ?? "—"} (survivor) · {d.retired ?? "—"} (retired)</dd></div>)}</dl>
        <h3>References reconciled</h3>
        <dl className="details-list">{Object.entries(preview.reference_counts).map(([kind, buckets]) =>
          <div className="workspace-detail" key={kind}><dt>{kind}</dt>
            <dd>{Object.entries(buckets).map(([disposition, n]) => `${n} ${disposition}`).join(", ")}</dd></div>)}</dl>
        {preview.references_truncated && <p className="muted">Only the first 500 references are listed; all are recorded.</p>}
        {preview.blocking.length > 0 && <p className="message critical">This merge cannot proceed: {preview.blocking.join(", ")}.</p>}
        {entitlement === "manage" && preview.blocking.length === 0 && <form className="workspace-draft-form" onSubmit={submitMerge}>
          <label>Reason <textarea required maxLength={500} value={reason} onChange={event => setReason(event.target.value)} /></label>
          {preview.requires_acknowledgement && <label><input type="checkbox" checked={acknowledged}
            onChange={event => setAcknowledged(event.target.checked)} /> I reviewed the conflicting evidence and these records describe one device.</label>}
          <label>Type <code>{preview.retired_asset_id}</code> to confirm which asset is retired
            <input value={confirmation} onChange={event => setConfirmation(event.target.value)} autoComplete="off" /></label>
          <button className="shell-control" disabled={busy || !mergeReady({ entitlement, candidate: selected, preview, survivor,
            reason, confirmation, acknowledged })}>Merge into {survivor}</button>
        </form>}
      </>}
      <button type="button" className="shell-control" onClick={() => select(undefined)}>Close review</button>
    </section>}

    <section aria-label="Merge history">
      <h2>Merge history</h2>
      {merges.length === 0 ? <p className="muted">No merges recorded for this site.</p> : <ul className="activity-list">
        {merges.map(m => <li key={m.merge_id} className="activity-item">
          {m.retired_asset_id} → {m.survivor_asset_id} · {m.state} · <time dateTime={m.merged_at}>{new Date(m.merged_at).toLocaleString()}</time>
          {m.state === "merged" && entitlement === "manage" && <button type="button" className="shell-control" disabled={busy} onClick={() => {
            const note = window.prompt("Why is this merge being reverted?");
            if (note?.trim()) void act({ action: "revert", merge_id: m.merge_id, expected_revision: m.revision, reason: note.trim() },
              "Merge reverted; the pair is back in review.");
          }}>Revert</button>}
        </li>)}
      </ul>}
    </section>
  </main>;
}
