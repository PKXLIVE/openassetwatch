"use client";

import Image from "next/image";
import { useEffect, useId, useState, type FormEvent } from "react";
import { operatorErrorCode, readLoginChallenge, readOperatorSession } from "../lib/operator-access.ts";
import { authorizedOperatorTarget, type OperatorSignInReason } from "../lib/operator-entry.ts";
import { leaveOperatorSession, onOperatorSessionChange, postOperator } from "./operator-session.ts";
import { readSession } from "./workspaces/operator-settings";

const reasons: Record<OperatorSignInReason, string> = {
  anonymous: "Sign in to open the OpenAssetWatch workspace.",
  expired: "Your operator session expired. Sign in again.",
  password: "You must change your temporary password before using protected features.",
  unavailable: "The operator authentication service is unavailable.",
};

// The entry stands at the requested route when path and query parameters match, whatever their encoding.
function atRequestedRoute(target: string) {
  const requested = new URL(target, window.location.href);
  const here = new URL(window.location.href);
  const entries = (url: URL) => [...url.searchParams].map(pair => pair.join("=")).sort();
  return requested.pathname === here.pathname && JSON.stringify(entries(requested)) === JSON.stringify(entries(here));
}

// The only screen an unauthenticated visitor sees at a protected route. It renders no workspace shell, site or data;
// a confirmed session leaves by full navigation so the server entry gate renders the workspace from scratch.
export function OperatorSignIn({ target, reason: initialReason }: { target: string; reason: OperatorSignInReason }) {
  const heading = useId();
  const [reason, setReason] = useState(initialReason);
  const [csrf, setCsrf] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [retryUntil, setRetryUntil] = useState(0);
  const password = reason === "password";

  useEffect(() => {
    if (!password || csrf) return;
    const controller = new AbortController();
    void readSession(controller.signal).then(state => {
      if (controller.signal.aborted) return;
      if (state.kind === "active" && state.session.account.must_change_password) setCsrf(state.session.csrf_token);
      else setReason(state.kind === "anonymous" ? (state.expired ? "expired" : "anonymous") : "unavailable");
    });
    return () => controller.abort();
  }, [password, csrf]);

  // Another tab signed in or out: let the server entry gate decide this route again instead of opening a second session.
  useEffect(() => onOperatorSessionChange(() => window.location.reload()), []);

  useEffect(() => {
    if (!retryUntil) return;
    const timer = window.setTimeout(() => setRetryUntil(0), Math.max(0, retryUntil - Date.now()));
    return () => window.clearTimeout(timer);
  }, [retryUntil]);

  async function submit(operation: "login" | "password", fields: Record<string, string>) {
    let departed = false;
    setBusy(true);
    setNotice("");
    try {
      let token = operation === "password" ? csrf : undefined;
      if (operation === "login") {
        const challenge = await fetch("/api/operator/login-challenge", { cache: "no-store", redirect: "error" });
        token = challenge.ok ? readLoginChallenge(await challenge.json()) : undefined;
      }
      if (!token) {
        setNotice("Unable to begin sign-in. Try again when operator authentication is available.");
        return;
      }
      const response = await postOperator(operation, token, fields);
      const body: unknown = await response.json().catch(() => undefined);
      const session = response.ok ? readOperatorSession(body) : undefined;
      if (session) {
        if (session.account.must_change_password) {
          setCsrf(session.csrf_token);
          setReason("password");
        } else {
          const destination = authorizedOperatorTarget(target, session);
          // The server never sees the fragment; keep it when the entry stands at the requested route itself.
          departed = true;
          leaveOperatorSession(destination === target && atRequestedRoute(target) ? destination + window.location.hash : destination);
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
        if (operation === "password") setCsrf(undefined);
        setNotice("The authorization request could not be verified. Try the action again.");
      } else if (code === "session_expired" || code === "authentication_required") {
        setCsrf(undefined);
        setReason(code === "session_expired" ? "expired" : "anonymous");
      } else {
        setNotice("The operator service could not confirm the operation.");
      }
    } catch {
      setNotice("The operator service could not confirm the operation.");
    } finally {
      // After a departure the form stays busy until the document is replaced.
      if (!departed) setBusy(false);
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

  const blocked = busy || !!retryUntil || reason === "unavailable" || (password && !csrf);

  return <main className="operator-entry" id="main-content">
    <section className="panel operator-settings operator-signin" aria-labelledby={heading}>
      <div className="signin-story">
        <div className="signin-brand"><Image src="/brand/openassetwatch-icon.png" alt="" width={44} height={44} /><span>OpenAssetWatch</span></div>
        <div>
          <p className="signin-kicker">Asset intelligence workspace</p>
          <p className="signin-display">Discover assets. See risk. <em>Stay ahead.</em></p>
          <p className="signin-lede">Assets, exposure and owners in one workspace.</p>
        </div>
      </div>
      <div className="signin-panel">
        <p className="eyebrow">Secure workspace access</p>
        <h1 id={heading}>{password ? "Change password" : "Operator sign-in"}</h1>
        <p role="status">{reasons[reason]}</p>
        {/* Distinct keys keep React from reusing the sign-in inputs, and their values, in the password form. */}
        {password ? <form key="password" method="post" className="workspace-draft-form operator-credentials" onSubmit={event => handleForm(event, "password")}>
          <label><span>Current password</span><input name="current_password" type="password" autoComplete="current-password" required maxLength={256} /></label>
          <label><span>New password</span><input name="new_password" type="password" autoComplete="new-password" required minLength={12} maxLength={256} /></label>
          <button type="submit" className="primary-button workspace-button" disabled={blocked} aria-busy={busy}>Save new password</button>
        </form> : <form key="login" method="post" className="workspace-draft-form operator-credentials" onSubmit={event => handleForm(event, "login")}>
          <label><span>Username</span><input name="username" autoComplete="username" required /></label>
          <label><span>Password</span><input name="password" type="password" autoComplete="current-password" required maxLength={256} /></label>
          <button type="submit" className="primary-button workspace-button" disabled={blocked} aria-busy={busy}>{busy ? "Signing in…" : "Sign in"}</button>
        </form>}
        {reason === "unavailable" && <div className="workspace-controls">
          {/* The entry gate validates the session again on a fresh request. */}
          <button type="button" className="shell-control workspace-button" onClick={() => window.location.reload()}>Retry</button>
        </div>}
        {notice && <p className="operator-notice" role="alert">{notice}</p>}
      </div>
    </section>
  </main>;
}
