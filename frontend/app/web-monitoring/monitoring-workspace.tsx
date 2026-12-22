"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey } from "../../lib/advisor";
import { initialMonitoringSite, monitoringEntitlement, monitoringFailure, readMutationWatch, readWatchList, readWatchView, sameView,
  severityRank, summarizeChange, type MonitoringFailure, type ViewKey, type Watch, type WatchView } from "../../lib/web-monitoring";
import { readSession } from "../workspaces/operator-settings";

// Web page monitoring (EXPERIMENTAL): watched pages of one site, their capture history and the changes between
// captures. Every value is untrusted imported text and is rendered as plain text; no URL becomes a link. Each load
// carries a generation, so a slow reply for an earlier selection is never shown. Each pause or resume re-reads the
// session, writes only under the authority the view was loaded with, and is dropped if the selection changed.
const endpoint = "/web-monitoring/bridge";
const failures: Record<MonitoringFailure, string> = {
  anonymous: "Your operator session has ended. Sign in again to view web monitoring.",
  expired: "Your operator session expired. Sign in again to view web monitoring.",
  csrf: "The request could not be verified for this session. Reload the page and try again.",
  denied: "Your access does not include web monitoring for this site.",
  "not-found": "This watch is not available in the selected site.",
  conflict: "This watch changed in another session. The latest state is shown; review it and try again.",
  inconsistent: "This watch disagrees with its audit history. Nothing is concluded from it and changes are refused.",
  invalid: "The change could not be sent. Check the reason and try again.",
  unavailable: "Web monitoring is unavailable. Try again shortly.",
};
const stateText: Record<WatchView["result"]["watch_state"], string> = {
  "no-captures": "No captures yet",
  baseline: "Baseline recorded",
  unchanged: "Unchanged since the previous capture",
  changed: "Changed since the previous capture",
  "no-content": "Latest reply carried no page content",
  "fetch-failed": "Latest fetch failed",
  "redirected-off-subject": "Latest fetch left the watched page",
  unknown: "Unknown",
};

type Access = { authority: string; manage: boolean; sites: string[] };

// requestedSite comes from the page link and is only a preselection: a site the session may not monitor is ignored.
export function MonitoringWorkspace({ requestedSite }: { requestedSite?: string }) {
  const [access, setAccess] = useState<Access | string>("Checking operator access...");
  const [site, setSite] = useState("");
  const [watches, setWatches] = useState<{ items: Watch[]; truncated: boolean }>();
  const [selected, setSelected] = useState("");
  const [view, setView] = useState<WatchView>();
  const [message, setMessage] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const generation = useRef(0);
  const current = useRef<ViewKey>({ site: "", watch: "", generation: 0 });
  const saving = useRef<ViewKey | undefined>(undefined);

  // Invalidate outstanding callbacks synchronously at the user action, not in the next effect.
  const chooseSite = useCallback((nextSite: string) => {
    if (current.current.site === nextSite) return;
    current.current = { site: nextSite, watch: "", generation: ++generation.current };
    saving.current = undefined;
    setWatches(undefined); setSelected(""); setView(undefined); setMessage(""); setReason(""); setBusy(false);
    setAccess(previous => typeof previous === "string" ? previous : { ...previous, manage: false });
    setSite(nextSite);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      const state = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (state.kind !== "active") { setAccess("Sign in with an operator account to view web monitoring."); return; }
      const sites = state.session.administrator ? state.session.sites.map(entry => entry.site_id)
        : state.session.sites.filter(entry => monitoringEntitlement(state.session, entry.site_id) !== "denied").map(entry => entry.site_id);
      if (state.session.account.must_change_password) { setAccess("Change your password before viewing web monitoring."); return; }
      if (!sites.length) { setAccess("Your access does not include web monitoring for any site."); return; }
      setAccess({ authority: advisorAuthorityKey(state.session), manage: false, sites });
      chooseSite(initialMonitoringSite(sites, requestedSite));
    })().catch(() => { if (!controller.signal.aborted) setAccess(failures.unavailable); });
    return () => controller.abort();
  }, [chooseSite, requestedSite]);

  const loadView = useCallback(async (key: ViewKey) => {
    const response = await fetch(`${endpoint}?${new URLSearchParams({ site_id: key.site, watch_id: key.watch })}`, { cache: "no-store", redirect: "error" });
    const body: unknown = await response.json().catch(() => undefined);
    if (!sameView(key, current.current)) return false;
    if (!response.ok) { setView(undefined); setMessage(failures[monitoringFailure(response.status, body)]); return false; }
    const parsed = readWatchView(body, key.site, key.watch);
    if (!parsed) { setView(undefined); setMessage(failures.unavailable); return false; }
    setView(parsed);
    return true;
  }, []);

  const authority = typeof access === "string" ? "" : access.authority;
  useEffect(() => {
    if (!site || !authority) return;
    const key = current.current;
    if (key.site !== site || key.watch) return;
    void (async () => {
      const state = await readSession();
      if (!sameView(key, current.current)) return;
      const manage = state.kind === "active" && advisorAuthorityKey(state.session) === authority
        && monitoringEntitlement(state.session, site) === "manage";
      setAccess(previous => typeof previous === "string" ? previous : { ...previous, manage });
      const response = await fetch(`${endpoint}?${new URLSearchParams({ site_id: site })}`, { cache: "no-store", redirect: "error" });
      const body: unknown = await response.json().catch(() => undefined);
      if (!sameView(key, current.current)) return;
      if (!response.ok) { setMessage(failures[monitoringFailure(response.status, body)]); return; }
      const listing = readWatchList(body, site);
      if (!listing) { setMessage(failures.unavailable); return; }
      setWatches({ items: listing.items, truncated: listing.truncated });
    })().catch(() => { if (sameView(key, current.current)) setMessage(failures.unavailable); });
    // Keyed by authority, not the whole access state: a manage flag change must not reload the list.
  }, [site, authority]);

  function choose(watch: string) {
    if (current.current.site !== site) return;
    const key = { site, watch, generation: ++generation.current };
    current.current = key;
    saving.current = undefined;
    setSelected(watch); setView(undefined); setMessage(""); setReason(""); setBusy(false);
    void loadView(key).catch(() => { if (sameView(key, current.current)) setMessage(failures.unavailable); });
  }

  async function toggle(event: FormEvent) {
    event.preventDefault();
    if (busy || typeof access === "string" || !access.manage || !view || !reason.trim()) return;
    const key = current.current;
    const shown = view.watch;
    if (shown.site_id !== key.site || shown.watch_id !== key.watch || saving.current) return;
    saving.current = key;
    setBusy(true);
    setMessage("Saving...");
    try {
      const fresh = await readSession();
      if (!sameView(key, current.current)) return;
      // A different operator, sign-in or grant must never write with the state this view was loaded under.
      if (fresh.kind !== "active" || advisorAuthorityKey(fresh.session) !== access.authority
        || monitoringEntitlement(fresh.session, key.site) !== "manage") {
        setAccess("Your session changed. Reload to check access before changing a watch.");
        setView(undefined);
        return;
      }
      const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error",
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token },
        body: JSON.stringify({ action: shown.enabled ? "pause" : "resume", site_id: key.site, watch_id: key.watch,
          expected_revision: shown.revision, reason: reason.trim() }) });
      const reply: unknown = await response.json().catch(() => undefined);
      if (!sameView(key, current.current)) return;
      if (response.ok && readMutationWatch(reply, key.site, key.watch)) {
        setReason("");
        if (await loadView(key) && sameView(key, current.current)) setMessage(shown.enabled ? "Watch paused." : "Watch resumed.");
        return;
      }
      const failure = response.ok ? "unavailable" : monitoringFailure(response.status, reply);
      if (failure === "conflict" || failure === "inconsistent") await loadView(key);
      if (sameView(key, current.current)) setMessage(failures[failure]);
    } catch {
      if (sameView(key, current.current)) setMessage("Save status unknown. Reload to check the current watch.");
    } finally {
      if (sameView(key, current.current)) {
        saving.current = undefined;
        setBusy(false);
      }
    }
  }

  if (typeof access === "string") return <section className="panel panel-pad"><h2>Web monitoring</h2><p role="status">{access}</p></section>;
  const result = view?.result;
  const changes = result ? [...result.changes].sort((a, b) => severityRank(b.severity) - severityRank(a.severity)
    || b.detected_at.localeCompare(a.detected_at)) : [];

  return <section className="panel panel-pad" aria-label="Web monitoring">
    <p><Link href={site ? `/?${new URLSearchParams({ site })}` : "/"} prefetch={false}>Back to Overview</Link></p>
    <h2>Web monitoring <span className="muted">(experimental)</span></h2>
    <p className="muted">Changes come from imported capture metadata. A capture never shows that a service is reachable,
      and a script host other than the page host is unattributed: it is not presumed to be yours or anyone else&apos;s.</p>
    <label>Site<select value={site} onChange={event => chooseSite(event.currentTarget.value)}>
      {access.sites.map(entry => <option key={entry} value={entry}>{entry}</option>)}</select></label>
    {message && <p role="status">{message}</p>}
    {watches && (watches.items.length ? <ul className="details-list" aria-label="Watched pages">
      {watches.items.map(item => <li key={item.watch_id} className="workspace-detail">
        <button className="shell-control" aria-pressed={item.watch_id === selected} onClick={() => choose(item.watch_id)}>
          {item.url}</button> <span className="muted">{item.enabled ? "active" : "paused"} · source {item.source}</span></li>)}
    </ul> : <p className="muted">No pages are watched in this site.</p>)}
    {watches?.truncated && <p className="muted">Only the first 200 watches are listed.</p>}
    {view && result && <article aria-label="Watch detail">
      <h3>{view.watch.url}</h3>
      <dl className="details-list">
        <div className="workspace-detail"><dt>State</dt><dd>{stateText[result.watch_state]}{result.dynamic ? " (changes on every check: muted)" : ""}</dd></div>
        <div className="workspace-detail"><dt>Reasons</dt><dd>{result.reason_codes.join(", ")}</dd></div>
        <div className="workspace-detail"><dt>Scope</dt><dd>{view.scope.current ? "Current" : `Not current (${view.scope.reason_code})`}</dd></div>
        {result.withheld_captures > 0 && <div className="workspace-detail"><dt>Withheld</dt><dd>
          {result.withheld_captures} capture(s) recorded outside the current scope approval are not shown.</dd></div>}
        <div className="workspace-detail"><dt>History</dt><dd>{view.integrity_state === "consistent" ? "Agrees with its audit chain"
          : "Disagrees with its audit chain: nothing is concluded"}</dd></div>
        <div className="workspace-detail"><dt>Unattributed script hosts</dt><dd>{result.unattributed_script_hosts.join(", ") || "None"}</dd></div>
        <div className="workspace-detail"><dt>Latest scripts</dt><dd>{result.latest_scripts.length
          ? result.latest_scripts.map(item => item.src ?? item.identity).join(", ") : "None"}</dd></div>
        <div className="workspace-detail"><dt>Reviewed exposure</dt><dd>{view.exposure_context
          ? view.exposure_context.available ? `${view.exposure_context.exposure_state} for ${view.exposure_context.service_key} (from reviewed exposure evidence, not from captures)`
            : "Reviewed exposure evidence is unavailable" : view.watch.asset_id ? "Linked asset exposure is withheld or unverified" : "No asset linked"}</dd></div>
        <div className="workspace-detail"><dt>Watch</dt><dd>{view.watch.enabled ? "Active" : "Paused"} · revision {view.watch.revision}</dd></div>
      </dl>
      {access.manage && <form className="workspace-draft-form" onSubmit={toggle}>
        <label>Reason<input maxLength={500} value={reason} disabled={busy} onChange={event => setReason(event.currentTarget.value)} /></label>
        <button className="shell-control" disabled={busy || !reason.trim()}>{view.watch.enabled ? "Pause watch" : "Resume watch"}</button>
      </form>}
      <h4>Changes</h4>
      {changes.length ? <ul>{changes.map(change => <li key={change.capture_id}>
        <time dateTime={change.detected_at}>{change.detected_at}</time> {summarizeChange(change)}</li>)}</ul>
        : <p className="muted">No changes.</p>}
      <h4>Captures</h4>
      {result.captures.length ? <table><thead><tr><th>Captured</th><th>Outcome</th><th>Status</th><th>Comparison</th><th>State</th></tr></thead>
        <tbody>{[...result.captures].reverse().map(item => <tr key={item.capture_id}>
          <td><time dateTime={item.captured_at}>{item.captured_at}</time></td><td>{item.outcome}</td><td>{item.status_code}</td>
          <td>{item.comparison}</td><td>{item.state_at_cutoff}</td></tr>)}</tbody></table>
        : <p className="muted">No captures are shown.</p>}
      {result.history_truncated && <p className="muted">Showing the latest {result.captures.length} of {result.capture_count} captures
        and {result.changes.length} of {result.change_count} changes.</p>}
    </article>}
  </section>;
}
