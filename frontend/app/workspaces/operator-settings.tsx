"use client";

import Link from "next/link";
import { useId } from "react";
import type { Scope } from "../../lib/dashboard";
import { operatorReadFailure } from "../../lib/operator-access";
import { workspaceHref } from "../../lib/workspaces";

export function OperatorReadFailure({ status, scope, fallback }: { status: number; scope: Scope; fallback: string }) {
  const failure = operatorReadFailure(status);
  return <div className="message workspace-access-message" role="status">
    <p>{failure?.message ?? fallback}</p>
    {failure && <Link className="text-link" href={workspaceHref(scope, "settings", failure.tab)} prefetch={false}>{failure.link}</Link>}
  </div>;
}

export function OperatorSettings({ tab, scope }: { tab: "account" | "access"; scope: Scope }) {
  const heading = useId();
  const reason = useId();
  const account = tab === "account";

  return <section className="panel panel-pad operator-settings" aria-labelledby={heading}>
    <h2 id={heading}>{account ? "Operator account" : "Site access"}</h2>
    <p id={reason} className="muted">{account
      ? "Sign-in, sign-out and session details require the operator authentication service."
      : "Authorized sites and effective permissions require the operator authorization service."}</p>
    <dl className="details-list">
      <dt>{account ? "Operator identity" : "Authorized sites"}</dt><dd>Unavailable</dd>
      <dt>{account ? "Session expiry" : "Effective permissions"}</dt><dd>Unavailable</dd>
    </dl>
    <div className="workspace-controls">
      <button type="button" className="shell-control workspace-button" disabled aria-describedby={reason}>{account ? "Sign in" : "Manage access"}</button>
      {account && <button type="button" className="shell-control workspace-button" disabled aria-describedby={reason}>Sign out</button>}
      <Link className="text-link" href={workspaceHref(scope, "settings", account ? "access" : "account")} prefetch={false}>
        {account ? "Review site access" : "Open operator account"}
      </Link>
    </div>
  </section>;
}
