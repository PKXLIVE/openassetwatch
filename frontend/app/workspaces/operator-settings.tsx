"use client";

import Link from "next/link";
import { useEffect, useId, useState, type FormEvent, type MouseEvent } from "react";
import type { Scope } from "../../lib/dashboard";
import { operatorErrorCode, operatorReadFailure, operatorSessionExpiry, readOperatorSession, type OperatorSession } from "../../lib/operator-access";
import { operatorSignInHref, workspaceHref } from "../../lib/workspaces";
import { DetailDrawer } from "../detail-drawer";
import { currentOperatorRoute, leaveOperatorSession, postOperator } from "../operator-session.ts";

export type SessionState = { kind: "loading" | "unavailable" } | { kind: "anonymous"; expired: boolean }
  | { kind: "active"; session: OperatorSession; remainingMs: number };

export async function readSession(signal?: AbortSignal): Promise<SessionState> {
  try {
    const response = await fetch("/api/operator/session", { cache: "no-store", redirect: "error", signal });
    const body: unknown = await response.json();
    const code = operatorErrorCode(body);
    if (response.status === 401 && (code === "authentication_required" || code === "session_expired")) {
      return { kind: "anonymous", expired: code === "session_expired" };
    }
    const session = response.ok ? readOperatorSession(body) : undefined;
    return session ? activeSession(session, response) : { kind: "unavailable" };
  } catch {
    return { kind: "unavailable" };
  }
}

// Expiry is measured against the server's clock (the response Date), so a skewed workstation clock cannot expire a
// session the server still accepts.
function activeSession(session: OperatorSession, response: Response): SessionState {
  const served = Date.parse(response.headers.get("Date") ?? "");
  const remainingMs = operatorSessionExpiry(session) - (Number.isFinite(served) ? served : Date.now());
  return remainingMs > 0 ? { kind: "active", session, remainingMs } : { kind: "anonymous", expired: true };
}

function expiryTime(value: string) {
  return <time dateTime={value}>{new Date(value).toLocaleString()}</time>;
}

export function OperatorReadFailure({ status, scope, fallback }: { status: number; scope: Scope; fallback: string }) {
  const failure = operatorReadFailure(status);
  const href = failure ? workspaceHref(scope, "settings", failure.tab) : undefined;

  async function openAccount(event: MouseEvent<HTMLAnchorElement>) {
    if (!href || status !== 401 || event.defaultPrevented || event.button !== 0 ||
      event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const route = currentOperatorRoute();
    const state = await readSession();
    // The session is gone: leave the workspace for the standalone entry gate, never a client transition.
    if (currentOperatorRoute() === route) leaveOperatorSession(operatorSignInHref(href, route, state.kind === "anonymous" && state.expired));
  }

  return <div className="message workspace-access-message" role="status">
    <p>{failure?.message ?? fallback}</p>
    {failure && href && <Link className="text-link" href={href} onClick={openAccount} prefetch={false}>{failure.link}</Link>}
  </div>;
}

// Settings for a signed-in operator. Signing in happens only at the standalone entry gate: whenever this panel finds
// no session, it returns to that gate rather than offering a second sign-in inside the workspace.
export function OperatorSettings({ tab, scope }: { tab: "account" | "access"; scope: Scope }) {
  const heading = useId();
  const reason = useId();
  const account = tab === "account";
  const [state, setState] = useState<SessionState>({ kind: "loading" });
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [retryUntil, setRetryUntil] = useState(0);
  const [confirmSignOut, setConfirmSignOut] = useState(false);
  const [changePassword, setChangePassword] = useState(false);
  const session = state.kind === "active" ? state.session : undefined;

  useEffect(() => {
    if (state.kind === "anonymous") leaveOperatorSession(currentOperatorRoute());
  }, [state.kind]);

  useEffect(() => {
    const controller = new AbortController();
    void readSession(controller.signal).then(value => { if (!controller.signal.aborted) setState(value); });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (state.kind !== "active") return;
    // Server-relative lifetime (see activeSession): a skewed workstation clock cannot expire the session early.
    const timer = window.setTimeout(() => setState({ kind: "anonymous", expired: true }), Math.max(0, state.remainingMs));
    return () => window.clearTimeout(timer);
  }, [state]);

  useEffect(() => {
    if (!retryUntil) return;
    const timer = window.setTimeout(() => setRetryUntil(0), Math.max(0, retryUntil - Date.now()));
    return () => window.clearTimeout(timer);
  }, [retryUntil]);

  async function submit(operation: "logout" | "password", fields?: Record<string, string>) {
    if (busy || retryUntil || !session) return;
    setBusy(true);
    setNotice("");
    try {
      const response = await postOperator(operation, session.csrf_token, fields);
      if (operation === "logout" && response.status === 204) {
        // Leave by full navigation so no workspace state, cache or in-flight read survives the session.
        leaveOperatorSession("/");
        return;
      }
      const body: unknown = await response.json();
      const nextSession = response.ok ? readOperatorSession(body) : undefined;
      if (nextSession && operation === "password") {
        setChangePassword(false);
        setState(activeSession(nextSession, response));
        setNotice("Password changed.");
        return;
      }
      const code = operatorErrorCode(body);
      if (response.status === 429) {
        const seconds = Number(response.headers.get("Retry-After"));
        if (Number.isInteger(seconds) && seconds > 0) {
          setRetryUntil(Date.now() + Math.min(seconds * 1000, 2_147_483_647));
          setNotice(`Authentication is temporarily busy. Wait ${seconds} seconds before trying again.`);
        } else setNotice("Authentication is temporarily busy. Try again later.");
      } else if (code === "invalid_credentials") {
        setNotice("The current password was incorrect.");
      } else if (code === "password_policy") {
        setNotice("Use a new password between 12 and 256 characters.");
      } else if (code === "csrf_failed") {
        setState(await readSession());
        setNotice("The authorization request could not be verified. Try the action again.");
      } else if (code === "session_expired" || code === "authentication_required") {
        setState({ kind: "anonymous", expired: code === "session_expired" });
      } else {
        setNotice("The operator service could not confirm the operation.");
      }
    } catch {
      setNotice("The operator service could not confirm the operation.");
    } finally {
      setBusy(false);
    }
  }

  function changePasswordSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || retryUntil) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const fields = { current_password: String(data.get("current_password")), new_password: String(data.get("new_password")) };
    for (const input of form.querySelectorAll<HTMLInputElement>('input[type="password"]')) input.value = "";
    void submit("password", fields);
  }

  const blocked = busy || !!retryUntil;
  const unavailable = state.kind !== "active";

  return <section className="panel panel-pad operator-settings" aria-labelledby={heading}>
    {account && <p className="eyebrow">Secure workspace access</p>}
    <h2 id={heading}>{account ? "Operator account" : "Site access"}</h2>
    {unavailable && <p id={reason} className="muted" role="status">{state.kind === "unavailable"
      ? "The operator authentication service is unavailable." : "Checking operator authentication…"}</p>}
    {account && session && <dl className="details-list">
      <dt>Operator</dt><dd>{session.account.display_name}</dd>
      <dt>Username</dt><dd>{session.account.username}</dd>
      <dt>Idle session expiry</dt><dd>{expiryTime(session.idle_expires_at)}</dd>
      <dt>Absolute session expiry</dt><dd>{expiryTime(session.expires_at)}</dd>
    </dl>}
    {account && session && changePassword && <form method="post" className="workspace-draft-form operator-credentials" onSubmit={changePasswordSubmit}>
      <label><span>Current password</span><input name="current_password" type="password" autoComplete="current-password" required maxLength={256} /></label>
      <label><span>New password</span><input name="new_password" type="password" autoComplete="new-password" required minLength={12} maxLength={256} /></label>
      <button type="submit" className="primary-button workspace-button" disabled={blocked} aria-busy={busy}>Save new password</button>
    </form>}
    {!account && session && <>
      <h3>Authorized site grants</h3>
      {session.sites.length ? <ul className="operator-grants">{session.sites.map(site => <li key={site.site_id}>
        <strong>{site.name}</strong> <span className="muted">{site.role}</span>
        {site.permissions.length > 0 && <p>{site.permissions.join(", ")}</p>}
      </li>)}</ul> : <p>The session returned no explicit site grants.</p>}
      {session.global_permissions.length > 0 && <><h3>Global permissions</h3><p>{session.global_permissions.join(", ")}</p></>}
    </>}
    {notice && !confirmSignOut && <p className="operator-notice" role="status">{notice}</p>}
    <div className="workspace-controls">
      {state.kind === "unavailable" && <button type="button" className="shell-control workspace-button"
        onClick={() => { setState({ kind: "loading" }); void readSession().then(setState); }}>Retry</button>}
      {account && unavailable && <button type="button" className="shell-control workspace-button" disabled aria-describedby={reason}>Sign out</button>}
      {account && session && <>
        {!changePassword && <button type="button" className="shell-control workspace-button" disabled={blocked} onClick={() => setChangePassword(true)}>Change password</button>}
        <button type="button" className="shell-control workspace-button" disabled={blocked} onClick={() => setConfirmSignOut(true)}>Sign out</button>
      </>}
      {!account && <><button type="button" className="shell-control workspace-button" disabled aria-describedby={`${reason}-manage`}>Manage access</button>
        <p className="muted" id={`${reason}-manage`}>Operator administration is pending.</p></>}
      <Link className="text-link" href={workspaceHref(scope, "settings", account ? "access" : "account")} prefetch={false}>
        {account ? "Review site access" : "Open operator account"}
      </Link>
    </div>
    {confirmSignOut && session && <DetailDrawer title="Sign out?" subtitle="This will end the current operator session."
      eyebrow="Operator account" close={() => { if (!busy) setConfirmSignOut(false); }}>
      <div className="workspace-controls operator-credentials">
        <button type="button" className="primary-button workspace-button" disabled={blocked} aria-busy={busy} onClick={() => { void submit("logout"); }}>Confirm sign-out</button>
        <button type="button" className="shell-control workspace-button" disabled={busy} onClick={() => setConfirmSignOut(false)}>Cancel</button>
      </div>
      {notice && <p role="status">{notice}</p>}
    </DetailDrawer>}
  </section>;
}
