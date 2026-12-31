"use client";

import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey, advisorEntitlement } from "../../lib/advisor";
import {
  buildMaskingPolicy, maskingClasses, maskingPreviewFailure, maskingTermLimits, readMaskingPreview,
  type MaskingClassId, type MaskingPreview, type MaskingPreviewFailure,
} from "../../lib/ai-masking";
import type { OperatorSession } from "../../lib/operator-access";
import { readSession, type SessionState } from "../workspaces/operator-settings";

// Shows what the Advisor's model input for one site would look like once masked (EXPERIMENTAL). Nothing is sent
// to a model and the placeholder mapping is discarded by the backend. The form belongs to one operator authority:
// a different operator, sign-in or grant discards it. Every preview re-reads the session first and uses its CSRF
// token; a reply is shown only if it is still the latest request for the same authority and site.

const failures: Record<MaskingPreviewFailure, string> = {
  anonymous: "Your operator session has ended. Sign in again to preview masking.",
  expired: "Your operator session expired. Sign in again to preview masking.",
  csrf: "The request could not be verified for this session. Reload the page and try again.",
  denied: "Your access does not include the Advisor for this site.",
  "not-found": "The selected site was not found.",
  policy: "The masking settings were refused. Check the switches and terms and try again.",
  incomplete: "The site record could not be read, so nothing was prepared.",
  unverified: "Masking could not be verified, so nothing was shown.",
  invalid: "The preview could not be requested. Check the question and terms and try again.",
  unavailable: "The masking preview is unavailable. Try again.",
  offline: "You appear to be offline. Reconnect and try again.",
};

const checkRow = { display: "flex", alignItems: "center", gap: 8 } as const;
const checkBox = { width: 18, height: 18, minHeight: 0, padding: 0, flex: "none", accentColor: "var(--accent)" } as const;
// Masked text keeps its line breaks but wraps inside the panel, so nothing is cut off on a narrow screen and nothing
// needs sideways scrolling to read.
const wrapped = { whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxWidth: "100%" } as const;

type Phase = { kind: "idle" } | { kind: "busy" } | { kind: "failed"; failure: MaskingPreviewFailure }
  | { kind: "shown"; preview: MaskingPreview };

// With a site from the page link, only that site is offered, and only if the session may ask the Advisor about it.
export function MaskingPreviewView({ site }: { site?: string }) {
  const [session, setSession] = useState<SessionState>({ kind: "loading" });
  useEffect(() => {
    const local = new AbortController();
    void readSession(local.signal).then(next => { if (!local.signal.aborted) setSession(next); });
    return () => local.abort();
  }, []);
  if (session.kind === "loading") return <p className="muted" role="status">Checking operator access…</p>;
  if (session.kind !== "active") {
    return <p className="message workspace-access-message" role="status">Sign in with an operator account that can ask the
      Advisor to preview masking.</p>;
  }
  const sites = session.session.sites.filter(item => (site === undefined || item.site_id === site)
    && advisorEntitlement(session.session, item.site_id) === "entitled");
  if (!sites.length) {
    return <p className="message workspace-access-message" role="status">Your access does not include the Advisor for
      {site === undefined ? " any site" : " this site"}.</p>;
  }
  const authority = advisorAuthorityKey(session.session);
  // A different requested site is a different form: nothing selected or shown for one site carries to another.
  return <MaskingPreviewForm key={JSON.stringify([authority, site ?? null])} authority={authority} session={session.session}
    sites={sites.map(item => ({ id: item.site_id, name: item.name }))} />;
}

function MaskingPreviewForm({ authority, session, sites }: {
  authority: string; session: OperatorSession; sites: { id: string; name: string }[];
}) {
  const ids = { question: useId(), terms: useId(), status: useId() };
  const [site, setSite] = useState(sites[0].id);
  const [question, setQuestion] = useState("");
  const [terms, setTerms] = useState("");
  const [switches, setSwitches] = useState<Partial<Record<MaskingClassId, boolean>>>({});
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });
  const generation = useRef(0);
  const controller = useRef<AbortController | undefined>(undefined);

  const discard = useCallback(() => {
    controller.current?.abort();
    generation.current += 1;
    setPhase({ kind: "idle" });
  }, []);
  useEffect(() => () => { controller.current?.abort(); generation.current += 1; }, []);

  async function preview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (phase.kind === "busy") return;
    const trimmed = question.trim();
    if (trimmed.length < 3) {
      setPhase({ kind: "failed", failure: "invalid" });
      return;
    }
    controller.current?.abort();
    const request = new AbortController();
    controller.current = request;
    const mine = ++generation.current;
    const requestedSite = site;
    setPhase({ kind: "busy" });
    const current = () => !request.signal.aborted && mine === generation.current;
    const fresh = await readSession(request.signal);
    if (!current()) return;
    if (fresh.kind !== "active" || advisorAuthorityKey(fresh.session) !== authority
        || advisorEntitlement(fresh.session, requestedSite) !== "entitled") {
      setPhase({ kind: "failed", failure: fresh.kind === "anonymous" ? "anonymous" : "denied" });
      return;
    }
    try {
      const response = await fetch("/ai-masking/bridge", {
        method: "POST", cache: "no-store", redirect: "error", signal: request.signal,
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token },
        body: JSON.stringify({ question: trimmed, site_id: requestedSite, policy: buildMaskingPolicy(switches, terms) }),
      });
      const body: unknown = await response.json().catch(() => undefined);
      if (!current()) return;
      if (response.ok) {
        const read = readMaskingPreview(body, requestedSite);
        setPhase(read ? { kind: "shown", preview: read } : { kind: "failed", failure: "unavailable" });
        return;
      }
      setPhase({ kind: "failed", failure: maskingPreviewFailure(response.status, body) });
    } catch {
      if (current()) setPhase({ kind: "failed", failure: "offline" });
    } finally {
      if (controller.current === request) controller.current = undefined;
    }
  }

  const busy = phase.kind === "busy";
  return <section className="panel panel-pad" aria-label="AI data masking preview">
    <h1>AI data masking preview</h1>
    <p className="muted">Experimental. Shows what the Advisor&apos;s model input for one site would look like with
      identifying values replaced by placeholders. Nothing is sent to a model, and masking is not yet applied to
      Advisor answers. Signed in as {session.account.display_name}.</p>
    <form className="workspace-draft-form" noValidate onSubmit={preview} aria-describedby={ids.status}>
      <label><span>Site</span>
        <select value={site} disabled={busy} onChange={event => { setSite(event.currentTarget.value); discard(); }}>
          {sites.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select></label>
      <label><span>Question</span>
        <textarea id={ids.question} rows={3} maxLength={500} required value={question} readOnly={busy}
          onChange={event => { setQuestion(event.currentTarget.value); discard(); }} /></label>
      <fieldset disabled={busy}>
        <legend>Mask these values</legend>
        {/* The form's field styling is for text fields: a switch stays a compact box beside its label. */}
        {maskingClasses.map(item => <label key={item.id} style={checkRow}>
          <input type="checkbox" style={checkBox} checked={item.locked || switches[item.id] !== false} disabled={item.locked}
            onChange={event => { const checked = event.currentTarget.checked; setSwitches(previous => ({ ...previous, [item.id]: checked })); discard(); }} />
          <span>{item.label}{item.locked ? " (always masked)" : ""}</span>
        </label>)}
      </fieldset>
      <label><span>Masked terms, one per line</span>
        <textarea id={ids.terms} rows={3} value={terms} readOnly={busy}
          aria-describedby={`${ids.terms}-hint`}
          onChange={event => { setTerms(event.currentTarget.value); discard(); }} /></label>
      <small id={`${ids.terms}-hint`}>Up to {maskingTermLimits.count} terms of {maskingTermLimits.minimum} to
        {" "}{maskingTermLimits.maximum} characters, such as a customer or project name. Terms are not stored.</small>
      {phase.kind === "failed" && <p role="alert">{failures[phase.failure]}</p>}
      <button type="submit" className="shell-control" disabled={busy}>Preview</button>
    </form>
    {/* Outside the form, whose status style marks success: this line only reports progress. */}
    <p id={ids.status} className="muted" role="status">{busy ? "Preparing the masked input…" : ""}</p>
    {phase.kind === "shown" && <PreviewResult preview={phase.preview} />}
  </section>;
}

function PreviewResult({ preview }: { preview: MaskingPreview }) {
  return <article aria-label="What the model would get">
    <h2>What the model would get</h2>
    <p className="muted">Nothing was sent to a model. The placeholder mapping was discarded.
      {preview.within_provider_limit ? "" : " This input is larger than the Advisor accepts and would be refused."}</p>
    <h3>Question</h3>
    <pre style={wrapped}>{preview.question}</pre>
    <h3>Evidence ({preview.context_chars.toLocaleString()} of {preview.provider_context_limit.toLocaleString()} characters)</h3>
    <pre tabIndex={0} style={wrapped}>{preview.context}</pre>
    <h3>Placeholders</h3>
    {preview.placeholders.length ? <table>
      <thead><tr><th scope="col">Placeholder</th><th scope="col">Class</th><th scope="col">Kind</th></tr></thead>
      <tbody>{preview.placeholders.map(item => <tr key={item.token}>
        <td><code>{item.token}</code></td><td>{item.masking_class}</td><td>{item.kind ?? ""}</td></tr>)}</tbody>
    </table> : <p className="muted">No value needed masking.</p>}
    <h3>Masking settings</h3>
    <ul>{preview.policy.classes.map(item => <li key={item.masking_class}>{item.masking_class}: {item.masked ? "masked" : "readable"}
      {item.locked ? " (always)" : ""}</li>)}</ul>
    <p className="muted">{preview.policy.operator_term_count} masked terms. Evidence tools: {preview.tools_used.join(", ")}.</p>
    <h3>Limitations</h3>
    <ul>{preview.limitations.map(text => <li key={text}>{text}</li>)}</ul>
  </article>;
}
