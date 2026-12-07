"use client";

import Image from "next/image";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useId, useState, type FormEvent, type MouseEvent } from "react";
import type { Scope } from "../../lib/dashboard";
import { operatorErrorCode, operatorReadFailure, operatorSessionExpiry, readLoginChallenge, readOperatorSession, type OperatorSession } from "../../lib/operator-access";
import { operatorReturnFromSearch, operatorSignInHref, workspaceHref } from "../../lib/workspaces";
import { DetailDrawer } from "../detail-drawer";

export type SessionState = { kind: "loading" | "unavailable" } | { kind: "anonymous"; expired: boolean }
  | { kind: "active"; session: OperatorSession; pendingReturn?: string };

export async function readSession(signal?: AbortSignal): Promise<SessionState> {
  try {
    const response = await fetch("/api/operator/session", { cache: "no-store", redirect: "error", signal });
    const body: unknown = await response.json();
    const code = operatorErrorCode(body);
    if (response.status === 401 && (code === "authentication_required" || code === "session_expired")) {
      return { kind: "anonymous", expired: code === "session_expired" };
    }
    const session = response.ok ? readOperatorSession(body) : undefined;
    return session ? activeSession(session) : { kind: "unavailable" };
  } catch {
    return { kind: "unavailable" };
  }
}

function activeSession(session: OperatorSession): SessionState {
  return operatorSessionExpiry(session) > Date.now() ? { kind: "active", session } : { kind: "anonymous", expired: true };
}

async function postOperator(operation: "login" | "logout" | "password", csrf: string, fields?: Record<string, string>) {
  const headers = new Headers({ "X-OpenAssetWatch-CSRF": csrf });
  if (fields) headers.set("Content-Type", "application/json");
  return fetch(`/api/operator/${operation}`, { method: "POST", headers, body: fields ? JSON.stringify(fields) : undefined,
    cache: "no-store", redirect: "error" });
}

function expiryTime(value: string) {
  return <time dateTime={value}>{new Date(value).toLocaleString()}</time>;
}

function currentRoute() {
  const { pathname, search, hash } = window.location;
  return pathname + search + hash;
}

export function OperatorReadFailure({ status, scope, fallback }: { status: number; scope: Scope; fallback: string }) {
  const router = useRouter();
  const failure = operatorReadFailure(status);
  const href = failure ? workspaceHref(scope, "settings", failure.tab) : undefined;

  async function openAccount(event: MouseEvent<HTMLAnchorElement>) {
    if (!href || status !== 401 || event.defaultPrevented || event.button !== 0 ||
      event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const route = currentRoute();
    const state = await readSession();
    if (currentRoute() === route) {
      router.push(operatorSignInHref(href, route, state.kind === "anonymous" && state.expired));
    }
  }

  return <div className="message workspace-access-message" role="status">
    <p>{failure?.message ?? fallback}</p>
    {failure && href && <Link className="text-link" href={href} onClick={openAccount} prefetch={false}>{failure.link}</Link>}
  </div>;
}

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
    const controller = new AbortController();
    void readSession(controller.signal).then(value => { if (!controller.signal.aborted) setState(value); });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (!session) return;
    const timer = window.setTimeout(() => {
      setState({ kind: "anonymous", expired: true });
      setConfirmSignOut(false);
      setChangePassword(false);
      setNotice("");
    }, Math.max(0, operatorSessionExpiry(session) - Date.now()));
    return () => window.clearTimeout(timer);
  }, [session]);

  useEffect(() => {
    if (!retryUntil) return;
    const timer = window.setTimeout(() => setRetryUntil(0), Math.max(0, retryUntil - Date.now()));
    return () => window.clearTimeout(timer);
  }, [retryUntil]);

  async function submit(operation: "login" | "logout" | "password", fields?: Record<string, string>) {
    if (busy || retryUntil) return;
    setBusy(true);
    setNotice("");
    try {
      let csrf = session?.csrf_token;
      if (operation === "login") {
        const challenge = await fetch("/api/operator/login-challenge", { cache: "no-store", redirect: "error" });
        csrf = challenge.ok ? readLoginChallenge(await challenge.json()) : undefined;
        if (!csrf) {
          setNotice("Unable to begin sign-in. Try again when operator authentication is available.");
          return;
        }
      }
      if (!csrf) return;
      const response = await postOperator(operation, csrf, fields);
      if (operation === "logout" && response.status === 204) {
        setState({ kind: "anonymous", expired: false });
        setConfirmSignOut(false);
        setChangePassword(false);
        setNotice("Signed out.");
        return;
      }
      const body: unknown = await response.json();
      const nextSession = response.ok ? readOperatorSession(body) : undefined;
      if (nextSession && operation !== "logout") {
        const confirmed = activeSession(nextSession);
        setChangePassword(false);
        if (confirmed.kind === "active") {
          const destination = operation === "login" ? operatorReturnFromSearch(window.location.search)
            : state.kind === "active" && session?.account.must_change_password ? state.pendingReturn : undefined;
          if (confirmed.session.account.must_change_password) {
            setState({ ...confirmed, pendingReturn: destination });
          } else {
            setState(confirmed);
            if (destination) window.location.replace(destination);
            else setNotice(operation === "password" ? "Password changed." : "Signed in.");
          }
        } else {
          setState(confirmed);
        }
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
        setNotice(operation === "login" ? "The username or password was incorrect." : "The current password was incorrect.");
      } else if (code === "password_policy") {
        setNotice("Use a new password between 12 and 256 characters.");
      } else if (code === "csrf_failed") {
        if (operation !== "login") {
          const refreshed = await readSession();
          if (state.kind === "active" && refreshed.kind === "active" && refreshed.session.account.must_change_password &&
            refreshed.session.account.operator_id === state.session.account.operator_id) {
            refreshed.pendingReturn = state.pendingReturn;
          }
          setState(refreshed);
        }
        setNotice("The authorization request could not be verified. Try the action again.");
      } else if (code === "session_expired" || code === "authentication_required") {
        setState({ kind: "anonymous", expired: code === "session_expired" });
        setConfirmSignOut(false);
        setChangePassword(false);
      } else {
        if (operation === "login" && response.ok) setState({ kind: "unavailable" });
        setNotice("The operator service could not confirm the operation.");
      }
    } catch {
      setNotice("The operator service could not confirm the operation.");
    } finally {
      setBusy(false);
    }
  }

  function handleForm(event: FormEvent<HTMLFormElement>, operation: "login" | "password") {
    event.preventDefault();
    if (busy || retryUntil) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const fields: Record<string, string> = operation === "login"
      ? { username: String(data.get("username")), password: String(data.get("password")) }
      : { current_password: String(data.get("current_password")), new_password: String(data.get("new_password")) };
    for (const input of form.querySelectorAll<HTMLInputElement>('input[type="password"]')) input.value = "";
    void submit(operation, fields);
  }

  const blocked = busy || !!retryUntil;
  const unavailable = state.kind === "loading" || state.kind === "unavailable";
  const accountPassword = !!session && (session.account.must_change_password || changePassword);

  // Until a session is active, Account is the operator sign-in screen and carries the brand presentation.
  const signIn = account && !session;
  const content = <>
    {account && <p className="eyebrow">Secure workspace access</p>}
    <h2 id={heading}>{account ? "Operator account" : "Site access"}</h2>
    {unavailable && <p id={reason} className="muted" role="status">{state.kind === "loading"
      ? "Checking operator authentication…" : "The operator authentication service is unavailable."}</p>}
    {state.kind === "anonymous" && <p role="status">{state.expired ? "Your operator session expired. Sign in again." : "Sign in to view your operator account and site access."}</p>}
    {account && state.kind === "anonymous" && <form method="post" className="workspace-draft-form operator-credentials" onSubmit={event => handleForm(event, "login")}>
      <label><span>Username</span><input name="username" autoComplete="username" required /></label>
      <label><span>Password</span><input name="password" type="password" autoComplete="current-password" required maxLength={256} /></label>
      <button type="submit" className="primary-button workspace-button" disabled={blocked} aria-busy={busy}>{busy ? "Signing in…" : "Sign in"}</button>
    </form>}
    {account && session && <dl className="details-list">
      <dt>Operator</dt><dd>{session.account.display_name}</dd>
      <dt>Username</dt><dd>{session.account.username}</dd>
      <dt>Idle session expiry</dt><dd>{expiryTime(session.idle_expires_at)}</dd>
      <dt>Absolute session expiry</dt><dd>{expiryTime(session.expires_at)}</dd>
    </dl>}
    {account && accountPassword && <form method="post" className="workspace-draft-form operator-credentials" onSubmit={event => handleForm(event, "password")}>
      {session?.account.must_change_password && <p>You must change your temporary password before using protected features.</p>}
      <label><span>Current password</span><input name="current_password" type="password" autoComplete="current-password" required maxLength={256} /></label>
      <label><span>New password</span><input name="new_password" type="password" autoComplete="new-password" required minLength={12} maxLength={256} /></label>
      <button type="submit" className="primary-button workspace-button" disabled={blocked} aria-busy={busy}>Save new password</button>
    </form>}
    {!account && session && (session.account.must_change_password ? <p>Change your temporary password in Account to continue.</p> : <>
      <h3>Authorized site grants</h3>
      {session.sites.length ? <ul className="operator-grants">{session.sites.map(site => <li key={site.site_id}>
        <strong>{site.name}</strong> <span className="muted">{site.role}</span>
        {site.permissions.length > 0 && <p>{site.permissions.join(", ")}</p>}
      </li>)}</ul> : <p>The session returned no explicit site grants.</p>}
      {session.global_permissions.length > 0 && <><h3>Global permissions</h3><p>{session.global_permissions.join(", ")}</p></>}
    </>)}
    {notice && !confirmSignOut && <p className="operator-notice" role="status">{notice}</p>}
    <div className="workspace-controls">
      {account && unavailable && <>
        <button type="button" className="shell-control workspace-button" disabled aria-describedby={reason}>Sign in</button>
        <button type="button" className="shell-control workspace-button" disabled aria-describedby={reason}>Sign out</button>
      </>}
      {account && session && <>
        {!accountPassword && <button type="button" className="shell-control workspace-button" disabled={blocked} onClick={() => setChangePassword(true)}>Change password</button>}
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
  </>;

  if (!signIn) return <section className="panel panel-pad operator-settings" aria-labelledby={heading}>{content}</section>;
  return <section className="panel operator-settings operator-signin" aria-labelledby={heading}>
    <div className="signin-story">
      <div className="signin-brand"><Image src="/brand/openassetwatch-icon.png" alt="" width={44} height={44} /><span>OpenAssetWatch</span></div>
      <div>
        <p className="signin-kicker">Asset intelligence workspace</p>
        <p className="signin-display">Discover assets. See risk. <em>Stay ahead.</em></p>
        <p className="signin-lede">Assets, exposure and owners in one workspace.</p>
      </div>
    </div>
    <div className="signin-panel">{content}</div>
  </section>;
}
