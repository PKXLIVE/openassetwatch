"use client";

import Link from "next/link";
import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey, advisorEntitlement, advisorQueryFailure, advisorReplyIsCurrent, advisorSequence, readAdvisorFindings,
  readAdvisorResponse, type AdvisorFailure, type AdvisorFindingOption, type AdvisorReading, type AdvisorRequestKey } from "../../lib/advisor";
import type { Scope } from "../../lib/dashboard";
import type { OperatorSession } from "../../lib/operator-access";
import { checkWorkflowDraft, workflowDrafts } from "../../lib/workflow-drafts";
import { workspaceHref } from "../../lib/workspaces";
import { AdvisorAnswer, providerLabel } from "../advisor-answer";
import { OperatorReadFailure, readSession, type SessionState } from "./operator-settings";

// Asks the deterministic local Advisor about the one selected site. The view is remounted when the site changes.
// The form holds everything operator-specific (question, selection, finding options, answer) and is keyed by the
// operator's authority, so a different operator, a new sign-in, or any change to the administrator flag, global
// permissions or site grants discards it, aborts its request in flight and loads the findings again.

type Phase = { kind: "idle" } | { kind: "asking" } | { kind: "answer"; reading: AdvisorReading } | { kind: "failed"; failure: AdvisorFailure };
type Findings = { kind: "loading" } | { kind: "ready"; options: AdvisorFindingOption[] } | { kind: "failed" };

const failures: Record<AdvisorFailure, string> = {
  anonymous: "Your operator session has ended. Sign in again to ask the Advisor.",
  expired: "Your operator session expired. Sign in again to ask the Advisor.",
  csrf: "The request could not be verified for this session. Reload the page and ask again.",
  denied: "Your access does not include asking the Advisor for this site.",
  "not-found": "The selected site or finding was not found. Choose another finding and ask again.",
  invalid: "The question could not be sent. Check it and ask again.",
  unavailable: "The Advisor is unavailable right now. No answer is shown.",
  offline: "You appear to be offline. No answer is shown; recorded findings stay available when you reconnect.",
};

type Refresh = (signal?: AbortSignal) => Promise<SessionState | undefined>;

export function AdvisorQuery({ scope }: { scope: Scope }) {
  const site = scope.site;
  const [session, setSession] = useState<SessionState>({ kind: "loading" });
  const sequence = useRef(advisorSequence());
  const loaded = useRef(false);

  const accept = useCallback((next: SessionState) => {
    // An unreachable session check (offline, backend down) keeps the last known state; the next question re-checks.
    if (next.kind === "unavailable" && loaded.current) return;
    loaded.current = true;
    setSession(next);
  }, []);

  // Every session read goes through one sequence: a read that a later one overtook never applies its result.
  const refresh = useCallback<Refresh>(async (signal) => {
    const token = sequence.current.begin();
    const next = await readSession(signal);
    if (signal?.aborted || !sequence.current.isLatest(token)) return undefined;
    accept(next);
    return next;
  }, [accept]);

  useEffect(() => {
    const local = new AbortController();
    const current = sequence.current;
    const onFocus = () => { if (document.visibilityState === "visible") void refresh(local.signal); };
    onFocus();
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onFocus);
    return () => {
      local.abort();
      current.invalidate();
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onFocus);
    };
  }, [refresh]);

  const entitlement = session.kind === "active" ? advisorEntitlement(session.session, site) : undefined;
  if (!site) return <p className="message workspace-access-message" role="status">Select one site to ask the Advisor. Answers use evidence recorded for that site only.</p>;
  if (session.kind === "loading") return <p className="muted" role="status">Checking operator access…</p>;
  if (session.kind === "unavailable") return <p className="message workspace-access-message" role="status">Operator access could not be checked. Reload the page to try again.</p>;
  if (session.kind === "anonymous") return <OperatorReadFailure status={401} scope={scope} fallback="" />;
  if (entitlement === "password-change") return <div className="message workspace-access-message" role="status"><p>Change your password before asking the Advisor.</p>
    <Link className="text-link" href={workspaceHref(scope, "settings", "account")} prefetch={false}>Open operator account</Link></div>;
  if (entitlement !== "entitled" || session.kind !== "active") return <OperatorReadFailure status={403} scope={scope} fallback="" />;
  const authority = advisorAuthorityKey(session.session);
  return <AdvisorQueryForm key={JSON.stringify([authority, scope.finding])} authority={authority} session={session.session} scope={scope} refresh={refresh} accept={accept} />;
}

function AdvisorQueryForm({ authority, session, scope, refresh, accept }: {
  authority: string; session: OperatorSession; scope: Scope; refresh: Refresh; accept: (next: SessionState) => void;
}) {
  const site = scope.site;
  const ids = { question: useId(), hosted: useId(), status: useId() };
  const [findings, setFindings] = useState<Findings>({ kind: "loading" });
  const [selection, setFinding] = useState<string | undefined>();
  const requested = scope.finding;
  const unavailable = !!requested && selection === undefined &&
    (findings.kind !== "ready" || !findings.options.some(option => option.id === requested));
  const finding = selection ?? (unavailable ? "" : requested ?? "");
  const [question, setQuestion] = useState("");
  const [error, setError] = useState<string>();
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });
  const current = useRef<AdvisorRequestKey | undefined>(undefined);
  const controller = useRef<AbortController | undefined>(undefined);
  const generation = useRef(0);
  const result = useRef<HTMLDivElement>(null);

  // Disregard any reply in flight and clear what was shown.
  const discard = useCallback(() => {
    controller.current?.abort();
    current.current = undefined;
    generation.current += 1;
    setPhase({ kind: "idle" });
  }, []);

  // This form belongs to one authority; leaving it (unmount) abandons whatever it was waiting for.
  useEffect(() => () => {
    controller.current?.abort();
    current.current = undefined;
    generation.current += 1;
  }, []);

  // The authorized findings for this operator and site, loaded afresh for every authority.
  useEffect(() => {
    const local = new AbortController();
    fetch(`/api/dashboard/findings-list?${new URLSearchParams({ site })}`, { cache: "no-store", redirect: "error", signal: local.signal })
      .then(async response => {
        const options = response.ok ? readAdvisorFindings(await response.json(), site) : undefined;
        if (!local.signal.aborted) setFindings(options ? { kind: "ready", options } : { kind: "failed" });
      })
      .catch(() => { if (!local.signal.aborted) setFindings({ kind: "failed" }); });
    return () => local.abort();
  }, [site]);

  useEffect(() => { if (phase.kind === "answer" || phase.kind === "failed") result.current?.focus(); }, [phase]);

  async function ask(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (unavailable) return;
    const problem = checkWorkflowDraft(workflowDrafts.advisor, { question });
    setError(problem);
    if (problem) return;
    discard();
    const request = new AbortController();
    controller.current = request;
    const mine = generation.current;
    setPhase({ kind: "asking" });
    // A fresh session read supplies the current CSRF token and confirms the authority before anything is sent.
    const fresh = await refresh(request.signal);
    if (request.signal.aborted || mine !== generation.current) return;
    if (!fresh || fresh.kind === "unavailable") {
      setPhase(fresh ? { kind: "failed", failure: navigator.onLine ? "unavailable" : "offline" } : { kind: "idle" });
      return;
    }
    // A different authority remounts this form through the parent; nothing is sent under the old one.
    if (fresh.kind !== "active" || advisorAuthorityKey(fresh.session) !== authority) return;
    const key = { generation: mine, site, authority };
    current.current = key;
    const reply = (status: number, body: unknown) => {
      if (!advisorReplyIsCurrent(key, current.current)) return;
      if (status === 200) {
        const reading = readAdvisorResponse(body, { site });
        // Only the deterministic local provider is requested; a reply from any other provider is not shown.
        setPhase({ kind: "answer", reading: reading.kind === "answer" && reading.response.mode === "external" ? { kind: "rejected", reason: "invalid" } : reading });
        return;
      }
      const failure = advisorQueryFailure(status, body);
      if (failure === "anonymous" || failure === "expired") accept({ kind: "anonymous", expired: failure === "expired" });
      setPhase({ kind: "failed", failure });
    };
    try {
      const response = await fetch("/api/operator/advisor-query", {
        method: "POST", cache: "no-store", redirect: "error", signal: request.signal,
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token },
        body: JSON.stringify({ question: question.trim(), site_id: site, ...(finding ? { finding_id: finding } : {}) }),
      });
      reply(response.status, await response.json().catch(() => undefined));
    } catch {
      if (!request.signal.aborted) reply(0, undefined);
    }
  }

  const answer = phase.kind === "answer" && phase.reading.kind === "answer" ? phase.reading.response : undefined;
  return <section className="panel panel-pad advisor-query" aria-label="Ask the Advisor">
    <form className="workspace-draft-form advisor-query-form" noValidate onSubmit={ask} aria-describedby={ids.status}>
      {unavailable && <p role="status">{findings.kind === "loading" ? "Checking this finding..." :
        "This finding is unavailable in the current site list."}
        <button type="button" className="quiet-button" onClick={() => setFinding("")}>Ask about the site instead</button></p>}
      <label><span>Finding (optional)</span>
      <select value={finding} onChange={event => { setFinding(event.currentTarget.value); discard(); }}
        disabled={findings.kind !== "ready"}>
        <option value="">No finding: ask about the site</option>
        {findings.kind === "ready" && findings.options.map(option => <option key={option.id} value={option.id}>
          {[option.title, option.subject, option.severity].filter(Boolean).join(" · ")}</option>)}
      </select></label>
      {findings.kind === "failed" && <p className="muted">Findings could not be loaded; you can still ask about the site.</p>}
      {findings.kind === "ready" && !findings.options.length && <p className="muted">No findings are recorded for this site.</p>}
      <label><span>Question</span>
      <textarea name="question" rows={3} maxLength={500} required value={question}
        aria-invalid={error ? true : undefined} aria-describedby={error ? `${ids.question}-error` : undefined}
        onChange={event => { setQuestion(event.currentTarget.value); setError(undefined); }} /></label>
      {error && <p id={`${ids.question}-error`} role="alert">{error}</p>}
      <fieldset className="advisor-provider">
        <legend>Provider</legend>
        <label><input type="radio" name="provider" value="local" checked readOnly /> Deterministic local · no language model</label>
        <label><input type="radio" name="provider" value="hosted" disabled aria-describedby={ids.hosted} /> Hosted provider</label>
        <p id={ids.hosted} className="muted">Unavailable: hosted providers need a separate owner approval. Questions stay in this deployment.</p>
      </fieldset>
      <div className="workspace-controls">
        <button type="submit" className="shell-control workspace-button" disabled={unavailable || phase.kind === "asking"}>Ask Advisor</button>
      </div>
    </form>
    <p id={ids.status} className="muted" role="status">{phase.kind === "asking" ? "Asking the Advisor…" : "Answers are advisory and cite recorded evidence for this site."}</p>
    {(phase.kind === "answer" || phase.kind === "failed") && <div ref={result} tabIndex={-1} className="advisor-result">
      {phase.kind === "failed" ? <div className="message advisor-rejected" role="alert">{failures[phase.failure]}
        {(phase.failure === "anonymous" || phase.failure === "expired") && <> <Link className="text-link" href={workspaceHref(scope, "settings", "account")} prefetch={false}>Open operator account</Link></>}</div>
        : <>
          {answer && <dl className="advisor-provenance">
            <div><dt>Requested provider</dt><dd>Deterministic local</dd></div>
            <div><dt>Effective provider</dt><dd>{providerLabel(answer)}</dd></div>
            <div><dt>Fallback</dt><dd>None</dd></div>
          </dl>}
          <AdvisorAnswer reading={phase.reading} scope={scope} />
        </>}
    </div>}
  </section>;
}
