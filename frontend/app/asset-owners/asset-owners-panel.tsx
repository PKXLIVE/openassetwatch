"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey } from "../../lib/advisor";
import { newIdempotencyKey, ownerEntitlement, ownerFailure, ownerRoles, readCandidates, readOwnerDetail, readOwnerHistory, readOwnerList,
  responsibilityText, roleText, type Candidate, type Identity, type OwnerDetail, type OwnerEvent, type OwnerFailure, type OwnerLink,
  type OwnerRole } from "../../lib/asset-owners";
import type { OperatorSession } from "../../lib/operator-access";
import { assetOwnersHref } from "../../lib/workspaces";
import { readSession } from "../workspaces/operator-settings";

// Owners of one asset on one site, or the site's owner links. Ownership records accountability only: it grants no
// access and changes no asset, finding or remediation. The actor is always the signed-in operator.

const endpoint = "/asset-owners/bridge";
const failures: Record<OwnerFailure, string> = {
  anonymous: "Sign in with an operator account to view asset owners.",
  expired: "Your operator session expired. Sign in again.",
  csrf: "The request could not be verified for this session. Reload the page and try again.",
  denied: "Your access does not include this ownership action for this site.",
  "not-found": "The site, asset or owner was not found.",
  conflict: "The owners changed since you loaded them. The current owners are shown; review them and try again.",
  ineligible: "That operator cannot own assets on this site: the account is inactive or has no access to this site.",
  duplicate: "That change conflicts with the current owners: the operator already owns the asset, an accountable owner exists, the role is unchanged, or the owner limit is reached.",
  invalid: "The request was refused. Check the reason and try again.",
  unavailable: "Asset ownership is unavailable. Try again.",
};

type Access = string | { authority: string; manage: boolean; session: OperatorSession };

function name(identity: Identity | null) {
  if (!identity) return "—";
  return identity.display_name ?? `Operator without current site access (${identity.operator_id.slice(0, 12)}…)`;
}

async function get(params: Record<string, string>, signal: AbortSignal) {
  const response = await fetch(`${endpoint}?${new URLSearchParams(params)}`, { cache: "no-store", redirect: "error", signal });
  const body: unknown = await response.json().catch(() => undefined);
  return { response, body };
}

export function AssetOwnersPanel({ site, asset }: { site: string | null; asset: string | null }) {
  const [access, setAccess] = useState<Access>("Checking operator access…");
  const [sites, setSites] = useState<{ site_id: string; name: string }[]>([]);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      const state = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (state.kind !== "active") { setAccess(failures.anonymous); return; }
      setSites(state.session.sites.map(s => ({ site_id: s.site_id, name: s.name })));
      if (!site) { setAccess(""); return; }
      const entitlement = ownerEntitlement(state.session, site);
      if (entitlement === "password-change") { setAccess("Change your password before viewing asset owners."); return; }
      if (entitlement === "denied") { setAccess("Your access does not include this site's inventory."); return; }
      setAccess({ authority: advisorAuthorityKey(state.session), manage: entitlement === "manage", session: state.session });
    })().catch(() => { if (!controller.signal.aborted) setAccess(failures.unavailable); });
    return () => controller.abort();
  }, [site]);

  return <main className="panel panel-pad" aria-label="Asset owners">
    <h2>Asset owners</h2>
    <p className="muted">Owners record who is accountable for an asset on this site. Ownership grants no access, and it never changes
      the asset, its findings or any remediation. Only operators with access to the site can be named.</p>
    {typeof access === "string" ? <>
      {access && <p role="status">{access}</p>}
      {!site && sites.length > 0 && <nav aria-label="Sites"><ul>{sites.map(s =>
        <li key={s.site_id}><a href={assetOwnersHref(s.site_id)}>{s.name}</a></li>)}</ul></nav>}
    </> : site && (asset
      ? <AssetOwners key={`${access.authority}|${site}|${asset}`} site={site} asset={asset} access={access} />
      : <SiteOwners key={`${access.authority}|${site}`} site={site} access={access} />)}
  </main>;
}

function SiteOwners({ site, access }: { site: string; access: Exclude<Access, string> }) {
  const [mine, setMine] = useState(false);
  const [role, setRole] = useState<OwnerRole | "">("");
  const [items, setItems] = useState<OwnerLink[] | undefined>();
  const [message, setMessage] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    const params: Record<string, string> = { view: "list", site_id: site };
    if (mine) params.owner_id = access.session.account.operator_id;
    if (role) params.role = role;
    setItems(undefined);
    setMessage("Loading owners…");
    get(params, controller.signal).then(({ response, body }) => {
      if (controller.signal.aborted) return;
      const page = response.ok ? readOwnerList(body, site, { owner_id: params.owner_id, role: params.role }) : undefined;
      setItems(page?.items);
      setMessage(page ? (page.total > page.items.length ? `Showing ${page.items.length} of ${page.total} owner links.` : "")
        : failures[response.ok ? "unavailable" : ownerFailure(response.status, body)]);
    }).catch(() => { if (!controller.signal.aborted) setMessage(failures.unavailable); });
    return () => controller.abort();
  }, [site, mine, role, access]);

  return <section aria-label="Owner links on this site">
    <form className="workspace-draft-form" onSubmit={e => e.preventDefault()}>
      <label><input type="checkbox" checked={mine} onChange={e => setMine(e.currentTarget.checked)} /> Only assets I own</label>
      <label>Role<select value={role} onChange={e => setRole(e.currentTarget.value as OwnerRole | "")}>
        <option value="">Any role</option>{ownerRoles.map(r => <option key={r} value={r}>{r}</option>)}</select></label>
    </form>
    {items && (items.length === 0 ? <p className="muted">No matching owner links on this site.</p> : <table>
      <thead><tr><th scope="col">Asset</th><th scope="col">Owner</th><th scope="col">Role</th><th scope="col">Access</th></tr></thead>
      <tbody>{items.map(link => <tr key={link.link_id}>
        <td><a href={assetOwnersHref(site, link.asset_id)}>{link.asset_id}</a></td>
        <td>{name(link.owner)}</td><td>{link.role}</td><td>{link.eligibility === "eligible" ? "Has site access" : "No longer has site access"}</td>
      </tr>)}</tbody></table>)}
    <p role="status">{message}</p>
  </section>;
}

function AssetOwners({ site, asset, access }: { site: string; asset: string; access: Exclude<Access, string> }) {
  const [detail, setDetail] = useState<OwnerDetail | undefined>();
  const [history, setHistory] = useState<OwnerEvent[]>([]);
  const [candidates, setCandidates] = useState<Candidate[]>([]);
  const [owner, setOwner] = useState("");
  const [role, setRole] = useState<OwnerRole>("responsible");
  const [addReason, setAddReason] = useState("");
  const [roles, setRoles] = useState<Record<string, OwnerRole>>({});
  // At most one row change is open at a time, with its own reason, so a reason is only ever sent with the change
  // it was written for.
  const [rowChange, setRowChange] = useState<{ link_id: string; kind: "role" | "remove"; role?: OwnerRole } | null>(null);
  const [rowReason, setRowReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const alive = useRef(new AbortController());
  // One key per intended change: retrying the same change after an unknown outcome reuses it.
  const pending = useRef<{ intent: string; key: string } | null>(null);

  const load = useCallback(async () => {
    const { signal } = alive.current;
    const [one, events, people] = await Promise.all([
      get({ view: "asset", site_id: site, asset_id: asset }, signal),
      get({ view: "history", site_id: site, asset_id: asset }, signal),
      access.manage ? get({ view: "candidates", site_id: site }, signal) : Promise.resolve(undefined),
    ]);
    if (signal.aborted) return false;
    const current = one.response.ok ? readOwnerDetail(one.body, site, asset) : undefined;
    if (!current) {
      setDetail(undefined);
      setMessage(failures[one.response.ok ? "unavailable" : ownerFailure(one.response.status, one.body)]);
      return false;
    }
    setDetail(current);
    setHistory(events.response.ok ? readOwnerHistory(events.body, site, asset)?.items ?? [] : []);
    setCandidates(people?.response.ok ? readCandidates(people.body, site)?.items ?? [] : []);
    setRoles(Object.fromEntries(current.owners.map(o => [o.link_id, o.role])));
    return true;
  }, [site, asset, access.manage]);

  useEffect(() => {
    const controller = new AbortController();
    alive.current = controller;
    setMessage("");
    load().catch(() => { if (!controller.signal.aborted) setMessage(failures.unavailable); });
    return () => controller.abort();
  }, [load]);

  function openRowChange(change: { link_id: string; kind: "role" | "remove"; role?: OwnerRole } | null) {
    setRowChange(change);
    setRowReason("");
  }

  async function send(event: FormEvent | null, write: Record<string, unknown>, reason: string) {
    event?.preventDefault();
    if (busy || !detail || !access.manage) return;
    if (!reason.trim()) { setMessage("Give a reason for this ownership change."); return; }
    const { signal } = alive.current;
    const body = { ...write, site_id: site, reason: reason.trim(), expected_revision: detail.revision };
    const intent = JSON.stringify(body);
    if (pending.current?.intent !== intent) pending.current = { intent, key: newIdempotencyKey() };
    const key = pending.current.key;
    setBusy(true);
    setMessage("Saving…");
    try {
      const fresh = await readSession(signal);
      if (signal.aborted) return;
      // A different operator, sign-in or grant must never write with the state this panel was loaded under.
      if (fresh.kind !== "active" || advisorAuthorityKey(fresh.session) !== access.authority) {
        setMessage("Your session changed. Reload to check access before changing owners.");
        setDetail(undefined);
        return;
      }
      const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error", signal, body: intent,
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token, "Idempotency-Key": key } });
      const reply: unknown = await response.json().catch(() => undefined);
      if (signal.aborted) return;
      if (response.status < 500) pending.current = null;
      if (response.ok) {
        setAddReason("");
        setOwner("");
        openRowChange(null);
        if (await load()) setMessage("Owners saved.");
        return;
      }
      const failure = ownerFailure(response.status, reply);
      if (failure === "conflict" || failure === "duplicate" || failure === "ineligible") await load();
      if (failure === "anonymous" || failure === "expired" || failure === "denied") setDetail(undefined);
      setMessage(failures[failure]);
    } catch {
      if (!signal.aborted) setMessage("Save status unknown. Press the same button again to retry safely, or reload to check the owners.");
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  const assigned = new Set(detail?.owners.map(o => o.owner.operator_id));
  const available = candidates.filter(c => !assigned.has(c.operator_id));

  return <section aria-label={`Owners of ${asset}`}>
    <h3>{asset}</h3>
    {detail && <>
      <p role="note">{responsibilityText(detail.responsibility)}</p>
      {detail.owners.length === 0 ? <p className="muted">No owners are assigned.</p> : <table>
        <thead><tr><th scope="col">Owner</th><th scope="col">Role</th><th scope="col">Assigned</th><th scope="col">Access</th>
          {access.manage && <th scope="col">Change</th>}</tr></thead>
        <tbody>{detail.owners.map(link => <tr key={link.link_id}>
          <td>{name(link.owner)}</td>
          <td title={roleText[link.role]}>{link.role}</td>
          <td>by {name(link.assigned_by)} on {new Date(link.assigned_at).toLocaleString()}<br /><span className="muted">{link.reason}</span></td>
          <td>{link.eligibility === "eligible" ? "Has site access" : "No longer has site access"}</td>
          {access.manage && <td>
            {rowChange?.link_id === link.link_id ? <form className="workspace-draft-form" onSubmit={e => send(e, rowChange.kind === "role"
              ? { action: "role", link_id: link.link_id, role: rowChange.role } : { action: "remove", link_id: link.link_id }, rowReason)}>
              {rowChange.kind === "role" && <label>New role<select value={rowChange.role} disabled={busy}
                onChange={e => setRowChange({ ...rowChange, role: e.currentTarget.value as OwnerRole })}>
                {ownerRoles.map(r => <option key={r} value={r}>{r}</option>)}</select></label>}
              <label>Reason<input maxLength={500} required disabled={busy} value={rowReason} onChange={e => setRowReason(e.currentTarget.value)} /></label>
              <button className="shell-control" disabled={busy || (rowChange.kind === "role" && rowChange.role === link.role)}>
                {rowChange.kind === "role" ? "Confirm role change" : "Confirm removal"}</button>
              <button className="shell-control" type="button" disabled={busy} onClick={() => openRowChange(null)}>Cancel</button>
            </form> : <span>
              {link.eligibility === "eligible" && <button className="shell-control" type="button" disabled={busy}
                onClick={() => openRowChange({ link_id: link.link_id, kind: "role", role: roles[link.link_id] ?? link.role })}>Change role</button>}
              <button className="shell-control" type="button" disabled={busy}
                onClick={() => openRowChange({ link_id: link.link_id, kind: "remove" })}>Remove</button>
            </span>}
          </td>}
        </tr>)}</tbody></table>}
      {access.manage ? <>
        <form className="workspace-draft-form" onSubmit={e => send(e, { action: "assign", asset_id: asset, owner_id: owner, role }, addReason)}>
          <label>Operator<select value={owner} disabled={busy} required onChange={e => setOwner(e.currentTarget.value)}>
            <option value="">Choose an operator with access to this site</option>
            {available.map(c => <option key={c.operator_id} value={c.operator_id}>{c.display_name} ({c.site_role})</option>)}</select></label>
          <label>Role<select value={role} disabled={busy} onChange={e => setRole(e.currentTarget.value as OwnerRole)}>
            {ownerRoles.map(r => <option key={r} value={r}>{roleText[r]}</option>)}</select></label>
          <label>Reason<input maxLength={500} required disabled={busy} value={addReason} onChange={e => setAddReason(e.currentTarget.value)} /></label>
          <button className="shell-control" disabled={busy || !owner}>Add owner</button>
        </form>
        {candidates.length > 0 && available.length === 0 && <p className="muted">Every operator with access to this site already owns this asset.</p>}
      </> : <p className="muted">Your access is read-only for ownership on this site.</p>}
      {history.length > 0 && <><h4>History</h4><ol className="details-list">{history.map(e => <li key={e.event_id}>
        <strong>{e.action.replace("_", " ")}</strong> {name(e.owner)} as {e.role}{e.previous_role && e.action === "role_changed" ? ` (was ${e.previous_role})` : ""}
        {" "}by {name(e.actor)} ({e.actor_role}) at {new Date(e.occurred_at).toLocaleString()} — revision {e.revision}
        <p>{e.reason}</p></li>)}</ol></>}
    </>}
    <p role="status">{message}</p>
  </section>;
}
