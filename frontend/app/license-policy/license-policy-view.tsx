"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey } from "../../lib/advisor";
import { licenseFallback, licenseInScope, licenseMessages as messages, licensePermissions, licensePolicyHref,
  licenseReauthentication, licenseRefusal, licenseSignInHref, licenseWriteInScope, nextExpectedRevision, parseRuleLines, readLicenseEvaluation,
  readLicenseFindings, readLicensePolicy, type LicenseFinding, type LicensePolicy, type LicenseRefusal,
  type LicenseScope, type LicenseWrite } from "../../lib/license-policy";
import { readSession } from "../workspaces/operator-settings";

// EXPERIMENTAL. Review and evaluate a site's license policy and its findings. Findings come only from the backend's
// deterministic evaluation of protected declarations under the approved policy. Nothing here closes a finding
// automatically: closure is a reviewed action the backend accepts only when current evidence no longer shows it.
// Everything shown is bound to one site and one session: a refusal, a different session or another site removes it.
// A management write refused for missing recent authentication offers an in-place password confirmation. The refused
// action is not kept: after the backend confirms the password and rotates the session, the administrator chooses it again.
const endpoint = "/license-policy/bridge";
const fallback = licenseFallback;
type Gate =
  | { kind: "checking" }
  | { kind: "signin"; message: string }
  | { kind: "denied"; message: string }
  | { kind: "ready"; scope: LicenseScope; read: boolean; close: boolean; manage: boolean };
type Loaded = { site: string; value: { policy: LicensePolicy; findings: { findings: LicenseFinding[]; more: boolean } } };

export function LicensePolicyView({ site }: { site: string }) {
  const [access, setAccess] = useState<Gate>({ kind: "checking" });
  const [loaded, setLoaded] = useState<Loaded>();
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [deny, setDeny] = useState("");
  const [allow, setAllow] = useState("");
  const [rejection, setRejection] = useState("");
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [confirming, setConfirming] = useState(false);
  // The password lives only in the uncontrolled field: never in React state, cleared on submit, completion and unmount.
  const password = useRef<HTMLInputElement>(null);
  const router = useRouter();
  const alive = useRef(new AbortController());
  const ids = useId();
  const current = licenseInScope(loaded, site);
  const policy = current?.policy;
  const findings = current?.findings;

  // A refusal that ends this page's authority removes everything it showed before the message appears.
  const end = useCallback((refusal: LicenseRefusal) => {
    if (refusal.kind === "retry") return false;
    setLoaded(undefined);
    setAccess({ kind: refusal.kind, message: refusal.message });
    return true;
  }, []);

  const send = useCallback(async (write: LicenseWrite, csrf: string) => {
    const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error",
      signal: alive.current.signal, headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": csrf },
      body: JSON.stringify(write) });
    const body: unknown = await response.json().catch(() => undefined);
    const code = body && typeof body === "object" && typeof (body as { code?: unknown }).code === "string"
      ? (body as { code: string }).code : "";
    return { ok: response.ok, status: response.status, body, code };
  }, []);

  const load = useCallback(async (csrf: string) => {
    const [p, f] = await Promise.all([send({ op: "policy", site_id: site }, csrf), send({ op: "findings", site_id: site }, csrf)]);
    const readPolicy = p.ok ? readLicensePolicy(p.body, site) : undefined;
    const readFindings = f.ok ? readLicenseFindings(f.body, site) : undefined;
    if (readPolicy && readFindings) {
      setLoaded({ site, value: { policy: readPolicy, findings: readFindings } });
      return true;
    }
    setLoaded(undefined);
    const refused = !p.ok ? p : f;
    if (!refused.ok && end(licenseRefusal(refused.status, refused.code))) return false;
    setMessage(fallback);
    return false;
  }, [send, site, end]);

  useEffect(() => {
    const controller = new AbortController();
    alive.current = controller;
    setLoaded(undefined);
    setAccess({ kind: "checking" });
    void (async () => {
      const state = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (state.kind !== "active") {
        setAccess({ kind: "signin", message: "Sign in with an operator account to review license policy." });
        return;
      }
      const allowed = licensePermissions(state.session, site);
      if (!allowed.read) { setAccess({ kind: "denied", message: "Your access does not include license findings for this site." }); return; }
      setAccess({ kind: "ready", scope: { site, authority: advisorAuthorityKey(state.session) }, ...allowed });
      await load(state.session.csrf_token);
    })().catch(() => { if (!controller.signal.aborted) setMessage(fallback); });
    return () => controller.abort();
  }, [site, load]);

  useEffect(() => {
    const field = password.current;
    return () => { if (field) field.value = ""; };
  }, [confirming]);

  // Every write re-reads the session: a different operator, sign-in, grant or site never writes with this page's state.
  async function act(write: LicenseWrite, done: string | ((body: unknown) => string)) {
    if (busy || access.kind !== "ready") return;
    setBusy(true);
    setMessage("Working...");
    try {
      const fresh = await readSession(alive.current.signal);
      if (fresh.kind !== "active") {
        end({ kind: "signin", message: messages.authentication_required });
        return;
      }
      if (!licenseWriteInScope(write, access.scope, site, advisorAuthorityKey(fresh.session))) {
        end({ kind: "denied", message: "Your session changed. Reload to check access before continuing." });
        return;
      }
      const reply = await send(write, fresh.session.csrf_token);
      if (alive.current.signal.aborted) return;
      if (!reply.ok && end(licenseRefusal(reply.status, reply.code))) return;
      if (!reply.ok && reply.code === "recent_authentication_required" && access.manage) setConfirming(true);
      const reloaded = await load(fresh.session.csrf_token);
      setMessage(reply.ok ? (reloaded ? (typeof done === "string" ? done : done(reply.body)) : fallback)
        : messages[reply.code] ?? fallback);
    } catch {
      if (!alive.current.signal.aborted) setMessage("Status unknown. Reload to check the current state.");
    } finally {
      setBusy(false);
    }
  }

  // Confirms the password for this same session. Success adopts the rotated session for this page and refreshes the
  // server gate so the guard follows it; nothing is retried automatically.
  async function confirmPassword(event: FormEvent) {
    event.preventDefault();
    if (busy || access.kind !== "ready" || !access.manage) return;
    const value = password.current?.value ?? "";
    if (password.current) password.current.value = "";
    if (!value) { setMessage(messages.password_required); return; }
    setBusy(true);
    setMessage("Confirming...");
    try {
      const fresh = await readSession(alive.current.signal);
      if (alive.current.signal.aborted) return;
      if (fresh.kind !== "active") {
        end({ kind: "signin", message: messages.authentication_required });
        return;
      }
      if (advisorAuthorityKey(fresh.session) !== access.scope.authority) {
        end({ kind: "denied", message: messages.session_changed });
        return;
      }
      const response = await fetch("/api/operator/reauthenticate", { method: "POST", cache: "no-store", redirect: "error",
        signal: alive.current.signal, headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token },
        body: JSON.stringify({ password: value }) });
      const body: unknown = await response.json().catch(() => undefined);
      if (alive.current.signal.aborted) return;
      const result = licenseReauthentication({ status: response.status, body, retryAfter: response.headers.get("Retry-After") },
        fresh.session, site);
      if (result.kind === "confirmed") {
        setConfirming(false);
        setAccess({ kind: "ready", scope: { site, authority: advisorAuthorityKey(result.session) },
          ...licensePermissions(result.session, site) });
        router.refresh();
        const reloaded = await load(result.session.csrf_token);
        setMessage(reloaded ? result.message : fallback);
        return;
      }
      if (result.kind === "signin" || result.kind === "denied") {
        end({ kind: result.kind, message: result.message });
        return;
      }
      setMessage(result.message);
    } catch {
      if (!alive.current.signal.aborted) setMessage("Status unknown. Reload to check the current state.");
    } finally {
      if (password.current) password.current.value = "";
      setBusy(false);
    }
  }

  function propose(event: FormEvent) {
    event.preventDefault();
    const denied = parseRuleLines(deny), allowed = parseRuleLines(allow);
    if (!denied?.length || !allowed) { setMessage(messages.invalid_rules); return; }
    if (!policy) return;
    void act({ op: "propose", site_id: site, expected_revision: nextExpectedRevision(policy), deny: denied, allow: allowed },
      "Proposal recorded. It does not apply until reviewed and approved.");
  }

  const chooser = <p><a className="text-link" href={licensePolicyHref()}>Choose another site</a></p>;
  if (access.kind === "checking") return <main className="workspace-detail"><p role="status">Checking operator access...</p></main>;
  if (access.kind === "signin") return <main className="workspace-detail"><p role="status">{access.message}</p>
    <p><a className="text-link" href={licenseSignInHref(site)}>Sign in to continue</a></p></main>;
  if (access.kind === "denied") return <main className="workspace-detail"><p role="status">{access.message}</p>{chooser}</main>;
  const proposed = policy?.proposed;
  return <main className="workspace-detail" aria-busy={busy}>
    <h1>License policy <span className="status-pill">Experimental</span></h1>
    <p>Site <code>{site}</code></p>
    {chooser}
    <p>Findings are opened from declared software evidence when every license choice of a component is denied by
      the approved policy. Missing, unlisted or unresolvable licenses never open or close a finding.</p>
    <p className="message" role="status" aria-live="polite">{message}</p>

    {access.manage && confirming && <form onSubmit={event => void confirmPassword(event)} aria-labelledby={`${ids}-confirm`}>
      <h2 id={`${ids}-confirm`}>Confirm your password</h2>
      <p>Policy changes need a recent sign-in. Confirming does not repeat the refused action.</p>
      <label htmlFor={`${ids}-password`}>Password</label>
      <input id={`${ids}-password`} ref={password} type="password" name="password" autoComplete="current-password"
        maxLength={1024} required autoFocus disabled={busy} />
      <button type="submit" disabled={busy}>Confirm password</button>
      <button type="button" disabled={busy} onClick={() => setConfirming(false)}>Cancel</button>
    </form>}

    <section aria-labelledby={`${ids}-policy`}>
      <h2 id={`${ids}-policy`}>Approved policy</h2>
      {policy?.approved ? <dl className="details-list">
        <dt>Revision</dt><dd>{policy.approved.revision}</dd>
        <dt>Denied</dt><dd>{policy.approved.rules.deny.join(", ")}</dd>
        <dt>Allowed</dt><dd>{policy.approved.rules.allow.join(", ") || "None listed"}</dd>
      </dl> : <p>No policy is approved for this site.</p>}
      {access.manage && policy?.approved && <button type="button" disabled={busy}
        onClick={() => void act({ op: "evaluate", site_id: site }, body => {
          const result = readLicenseEvaluation(body, site);
          return result ? `Evaluated ${result.declarations} declarations under policy revision ${result.policy_revision}: `
            + `${result.opened} opened, ${result.reopened} reopened, ${result.updated} updated, `
            + `${result.not_current} no longer in current declarations. Components: ${result.verdicts.denied} denied, `
            + `${result.verdicts.review} need a license choice, ${result.verdicts.allowed} allowed, `
            + `${result.verdicts["not-covered"]} not covered, ${result.verdicts.unresolved} unresolved.` : "Evaluation complete.";
        })}>Evaluate current declarations</button>}
    </section>

    {proposed && <section aria-labelledby={`${ids}-proposal`}>
      <h2 id={`${ids}-proposal`}>Proposal awaiting review (revision {proposed.revision})</h2>
      <dl className="details-list"><dt>Denied</dt><dd>{proposed.rules.deny.join(", ")}</dd><dt>Allowed</dt><dd>{proposed.rules.allow.join(", ") || "None listed"}</dd>
        <dt>Digest</dt><dd><code>{proposed.digest}</code></dd></dl>
      {access.manage && <>
        <button type="button" disabled={busy} onClick={() => void act({ op: "approve", site_id: site,
          revision: proposed.revision, digest: proposed.digest }, "Policy approved.")}>Approve these rules</button>
        <label htmlFor={`${ids}-rejection`}>Rejection reason</label>
        <input id={`${ids}-rejection`} maxLength={500} value={rejection} onChange={e => setRejection(e.target.value)} />
        <button type="button" disabled={busy || !rejection.trim()} onClick={() => void act({ op: "reject", site_id: site,
          revision: proposed.revision, digest: proposed.digest, reason: rejection.trim() }, "Proposal rejected.")}>Reject</button>
      </>}
    </section>}

    {access.manage && <form onSubmit={propose} aria-labelledby={`${ids}-propose`}>
      <h2 id={`${ids}-propose`}>Propose rules</h2>
      <label htmlFor={`${ids}-deny`}>Denied license identities, one per line</label>
      <textarea id={`${ids}-deny`} value={deny} onChange={e => setDeny(e.target.value)} rows={4} required />
      <label htmlFor={`${ids}-allow`}>Allowed license identities, one per line</label>
      <textarea id={`${ids}-allow`} value={allow} onChange={e => setAllow(e.target.value)} rows={4} />
      <button type="submit" disabled={busy}>Submit for review</button>
    </form>}

    <section aria-labelledby={`${ids}-findings`}>
      <h2 id={`${ids}-findings`}>License findings</h2>
      {findings?.more && <p>Only the first 500 findings are shown.</p>}
      {findings && !findings.findings.length && <p>No license findings for this site.</p>}
      {!!findings?.findings.length && <table>
        <caption className="visually-hidden">License findings for site {site}</caption>
        <thead><tr><th scope="col">Asset</th><th scope="col">Component</th><th scope="col">Denied licenses</th>
          <th scope="col">Versions</th><th scope="col">Status</th><th scope="col">Evidence</th><th scope="col">Review</th></tr></thead>
        <tbody>{findings.findings.map(f => <tr key={f.finding_key}>
          <td>{f.asset_id}</td><td>{f.component}</td><td>{f.denied_licenses.join(", ")}</td><td>{f.versions.join(", ")}</td>
          <td>{f.status}{f.close_reason ? `: ${f.close_reason}` : ""}</td>
          <td>{f.evidence_state === "current" ? "In current declarations" : "Not in current declarations"}</td>
          <td>{access.close && f.status === "open" && f.evidence_state === "not_current" ? <form onSubmit={event => {
            event.preventDefault();
            const reason = (reasons[f.finding_key] ?? "").trim();
            if (!reason) { setMessage("Enter a reason to close this finding."); return; }
            void act({ op: "close", site_id: site, finding_key: f.finding_key, expected_revision: f.revision, reason },
              "Finding closed.");
          }}>
            <label htmlFor={`${ids}-${f.finding_key}`}>Closure reason</label>
            <input id={`${ids}-${f.finding_key}`} maxLength={500} value={reasons[f.finding_key] ?? ""}
              onChange={e => setReasons(r => ({ ...r, [f.finding_key]: e.target.value }))} />
            <button type="submit" disabled={busy}>Close after review</button>
          </form> : "—"}</td>
        </tr>)}</tbody>
      </table>}
    </section>
  </main>;
}
