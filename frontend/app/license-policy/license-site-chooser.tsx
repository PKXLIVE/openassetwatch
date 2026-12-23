"use client";

import { useEffect, useState } from "react";
import { licensePolicyHref, licenseSignInHref, licenseSiteChoices, type LicenseSite } from "../../lib/license-policy";
import { readSession } from "../workspaces/operator-settings";

// EXPERIMENTAL. Lists only the sites this session may review; the backend checks every read again.
type State = { kind: "checking" | "signin" | "unavailable" } | { kind: "ready"; sites: LicenseSite[] };

export function LicenseSiteChooser() {
  const [state, setState] = useState<State>({ kind: "checking" });

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      const session = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (session.kind !== "active") { setState({ kind: session.kind === "anonymous" ? "signin" : "unavailable" }); return; }
      const response = await fetch("/api/dashboard/sites", { cache: "no-store", redirect: "error", signal: controller.signal });
      const sites = response.ok ? licenseSiteChoices(session.session, await response.json().catch(() => undefined)) : undefined;
      if (!controller.signal.aborted) setState(sites ? { kind: "ready", sites } : { kind: "unavailable" });
    })().catch(() => { if (!controller.signal.aborted) setState({ kind: "unavailable" }); });
    return () => controller.abort();
  }, []);

  return <main className="workspace-detail">
    <h1>License policy <span className="status-pill">Experimental</span></h1>
    {state.kind === "checking" && <p role="status">Checking operator access...</p>}
    {state.kind === "signin" && <p role="status">Sign in with an operator account to review license policy.{" "}
      <a className="text-link" href={licenseSignInHref()}>Sign in to continue</a></p>}
    {state.kind === "unavailable" && <p role="status">Sites could not be loaded. Try again shortly.</p>}
    {state.kind === "ready" && (state.sites.length
      ? <nav aria-label="Sites with license policy access"><p>Select one site to review its license policy.</p>
        <ul>{state.sites.map(site => <li key={site.site_id}>
          <a className="text-link" href={licensePolicyHref(site.site_id)}>{site.name}</a>
          {site.name !== site.site_id && <> <code>{site.site_id}</code></>}
        </li>)}</ul></nav>
      : <p role="status">Your access does not include license findings for any site.</p>)}
  </main>;
}
