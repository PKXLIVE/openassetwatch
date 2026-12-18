"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey } from "../../../lib/advisor";
import type { OperatorSession } from "../../../lib/operator-access";
import { deliveryStatuses, eventTypeLabels, notificationEntitlement, notificationEventTypes, notificationFailure,
  type AuditEntry, type Delivery, type DeliveryStatus, type NotificationAccess, type NotificationEvent,
  type NotificationEventType, type NotificationFailure, type NotificationSettings, type Preview, type Recipient } from "../../../lib/remediation-notification";
import { readSession } from "../../workspaces/operator-settings";
import styles from "./notifications.module.css";

// Operator view for remediation notifications (EXPERIMENTAL). Viewers with work.read see settings, history and the
// outbox; administrators also manage settings, recipients, retries and fake-transport dispatch. Every write re-reads
// the session for its CSRF token and authority and sends the revision it was shown. Rendered previews are shown as
// text: their HTML is displayed as source, never inserted as markup.
const endpoint = "/remediation/notifications/bridge";
const failures: Record<NotificationFailure, string> = {
  anonymous: "Your operator session has ended. Sign in again.",
  expired: "Your operator session expired. Sign in again.",
  csrf: "The request could not be verified for this session. Reload the page and try again.",
  denied: "Your access does not include this notification action for the selected site.",
  reauthenticate: "Confirm your password in Settings, then try again.",
  "not-found": "The site or notification record is not available.",
  stale: "The notification settings changed in another session. The latest state is shown; review it and try again.",
  conflict: "This change is not allowed in the current state. The latest state is shown.",
  disabled: "No notification transport is enabled. Deliveries stay queued and visible here.",
  invalid: "The request could not be sent. Check the fields and try again.",
  unavailable: "Remediation notifications are unavailable. Try again shortly.",
};
const when = (value: string | null) => value ? new Date(value).toLocaleString() : "-";
const words = (value: string) => value.replaceAll("_", " ");

type Loaded = {
  settings: NotificationSettings; events: NotificationEvent[]; deliveries: Delivery[]; recipients?: { revision: number; items: Recipient[] };
  audit?: AuditEntry[]; partial: boolean;
};

async function getView<T>(site: string, view: string, signal: AbortSignal, extra: Record<string, string> = {}) {
  const response = await fetch(`${endpoint}?${new URLSearchParams({ site_id: site, view, ...extra })}`, { cache: "no-store", redirect: "error", signal });
  const body: unknown = await response.json().catch(() => undefined);
  return response.ok ? { ok: true as const, value: body as T } : { ok: false as const, failure: notificationFailure(response.status, body) };
}

export function NotificationsPanel({ initialSite }: { initialSite: string }) {
  const [session, setSession] = useState<OperatorSession>();
  const [site, setSite] = useState(initialSite);
  const [access, setAccess] = useState<NotificationAccess | "checking">("checking");
  const [data, setData] = useState<Loaded>();
  const [filter, setFilter] = useState<DeliveryStatus | "">("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [types, setTypes] = useState<NotificationEventType[]>([]);
  const [operatorId, setOperatorId] = useState("");
  const [preview, setPreview] = useState<Preview>();
  const alive = useRef(new AbortController());
  const operation = useRef<AbortController | null>(null);
  const authority = useRef<string | undefined>(undefined);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => () => operation.current?.abort(), []);

  const denyAuthority = useCallback((detail: string) => {
    alive.current.abort();
    setSession(undefined);
    setData(undefined);
    setPreview(undefined);
    setOperatorId("");
    setAccess("denied");
    setMessage(detail);
  }, []);

  const load = useCallback(async (selected: string, entitlement: NotificationAccess, status: DeliveryStatus | "",
    expectedAuthority: string, signal: AbortSignal) => {
    const [settings, events, deliveries] = await Promise.all([
      getView<NotificationSettings>(selected, "settings", signal),
      getView<{ items: NotificationEvent[]; truncated: boolean }>(selected, "events", signal),
      getView<{ items: Delivery[]; truncated: boolean }>(selected, "deliveries", signal, status ? { status } : {}),
    ]);
    if (signal.aborted) return;
    const refused = [settings, events, deliveries].find(reply => !reply.ok);
    if (refused && !refused.ok) { setData(undefined); setMessage(failures[refused.failure]); return; }
    if (!settings.ok || !events.ok || !deliveries.ok) return;
    const loaded: Loaded = { settings: settings.value, events: events.value.items, deliveries: deliveries.value.items,
      partial: events.value.truncated || deliveries.value.truncated };
    if (entitlement === "manage") {
      const [recipients, audit] = await Promise.all([
        getView<{ revision: number; items: Recipient[] }>(selected, "recipients", signal),
        getView<{ items: AuditEntry[] }>(selected, "audit", signal),
      ]);
      if (signal.aborted) return;
      if (recipients.ok) loaded.recipients = recipients.value;
      if (audit.ok) loaded.audit = audit.value.items;
    }
    const current = await readSession(signal);
    if (signal.aborted) return;
    if (current.kind !== "active" || advisorAuthorityKey(current.session) !== expectedAuthority) {
      denyAuthority("Your session changed. Reload to check access before continuing.");
      return;
    }
    setData(loaded);
    setEnabled(loaded.settings.enabled);
    setTypes(loaded.settings.event_types);
  }, [denyAuthority]);

  useEffect(() => {
    const controller = new AbortController();
    alive.current = controller;
    setData(undefined);
    setPreview(undefined);
    (async () => {
      const state = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (state.kind !== "active") {
        denyAuthority("Sign in with an operator account to view notifications.");
        return;
      }
      const currentAuthority = advisorAuthorityKey(state.session);
      if (authority.current !== undefined && currentAuthority !== authority.current) {
        denyAuthority("Your session changed. Reload to check access before continuing.");
        return;
      }
      authority.current = currentAuthority;
      setSession(state.session);
      const selected = site || state.session.sites.find(grant => { const permission = notificationEntitlement(state.session, grant.site_id); return permission === "read" || permission === "manage"; })?.site_id || "";
      if (!selected) { setAccess("denied"); setMessage("Your account has no site access."); return; }
      if (selected !== site) { setSite(selected); return; }
      const entitlement = notificationEntitlement(state.session, selected);
      setAccess(entitlement);
      if (entitlement === "password-change") { setMessage("Change your password before viewing notifications."); return; }
      if (entitlement === "denied") { setMessage("Your access does not include remediation work for this site."); return; }
      await load(selected, entitlement, filter, currentAuthority, controller.signal);
    })().catch(() => { if (!controller.signal.aborted) setMessage(failures.unavailable); });
    return () => controller.abort();
  }, [site, filter, refresh, load, denyAuthority]);

  async function send(body: Record<string, unknown>, done: (value: unknown) => string) {
    if (operation.current || !session || (access !== "manage" && !(access === "read" && body.action === "preview"))) return;
    const controller = new AbortController();
    operation.current = controller;
    const { signal } = controller;
    setBusy(true);
    setMessage("Working...");
    try {
      const fresh = await readSession(signal);
      if (signal.aborted) return;
      // A different operator, sign-in or grant must never act with the state this panel was loaded under.
      if (fresh.kind !== "active" || advisorAuthorityKey(fresh.session) !== advisorAuthorityKey(session)) {
        denyAuthority("Your session changed. Reload to check access before continuing.");
        return;
      }
      const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error", signal,
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token },
        body: JSON.stringify({ ...body, site_id: site }) }).catch(() => undefined);
      const reply: unknown = await response?.json().catch(() => undefined);
      if (signal.aborted) return;
      const current = await readSession(signal);
      if (signal.aborted) return;
      if (current.kind !== "active" || advisorAuthorityKey(current.session) !== advisorAuthorityKey(session)) {
        denyAuthority("Your session changed. Reload to check access before continuing.");
        return;
      }
      if (!response || (response.ok && reply === undefined) || (body.action === "dispatch" && response.status >= 500)) {
        setMessage(body.action === "dispatch"
          ? "The dispatch response was lost. Review the refreshed outbox before sending another request."
          : body.action === "preview" ? failures.unavailable
            : "The response was lost. Review the refreshed notifications before trying again.");
      } else if (response.ok) setMessage(done(reply));
      else setMessage(failures[notificationFailure(response.status, reply)]);
      if (body.action !== "preview") setRefresh(value => value + 1);
    } catch {
      if (!signal.aborted) setMessage(failures.unavailable);
    } finally {
      if (operation.current === controller) operation.current = null;
      if (!signal.aborted) setBusy(false);
    }
  }

  function saveSettings(event: FormEvent) {
    event.preventDefault();
    if (!data) return;
    void send({ action: "settings", enabled, event_types: types, expected_revision: data.settings.revision }, () => "Notification settings saved.");
  }

  function addRecipient(event: FormEvent) {
    event.preventDefault();
    if (!data?.recipients || !/^opr_[0-9a-f]{32}$/.test(operatorId.trim())) { setMessage("Enter an operator ID such as opr_ followed by 32 hex characters."); return; }
    void send({ action: "add-recipient", operator_id: operatorId.trim(), expected_revision: data.recipients.revision }, () => {
      setOperatorId("");
      return "Recipient added.";
    });
  }

  const manage = access === "manage";
  const sites = session?.sites.filter(grant => {
    const permission = notificationEntitlement(session, grant.site_id);
    return permission === "read" || permission === "manage";
  }) ?? [];

  return <main className={styles.page} aria-busy={busy}>
    <header className={styles.header}>
      <div>
        <h1>Remediation notifications</h1>
        <p className="muted">Experimental. Only an in-memory test transport exists; external channels are off and no message leaves this system.</p>
      </div>
      {sites.length > 0 && <label className={styles.field}>Site
        <select value={sites.some(item => item.site_id === site) ? site : ""} onChange={event => {
          if (operation.current || !sites.some(item => item.site_id === event.target.value)) return;
          const url = new URL(window.location.href);
          url.searchParams.set("site", event.target.value);
          window.history.replaceState(null, "", url);
          setMessage("");
          setData(undefined);
          setSite(event.target.value);
        }} disabled={busy}>
          {!sites.some(item => item.site_id === site) && <option value="" disabled>Select an authorized site</option>}
          {sites.map(item => <option key={item.site_id} value={item.site_id}>{item.name}</option>)}
        </select>
      </label>}
    </header>
    <p role="status" aria-live="polite" className={styles.message}>{message}</p>
    {data && <>
      <section className="panel panel-pad" aria-labelledby="rn-settings">
        <div className="panel-head"><div><h2 id="rn-settings">Settings</h2>
          <p>Revision {data.settings.revision}. Transport: {data.settings.transport === "fake" ? "test transport" : "disabled"}. External channels: off.</p></div>
          <span className={`status-pill ${data.settings.enabled ? "status-healthy" : "status-disabled"}`}><i />{data.settings.enabled ? "On" : "Off"}</span></div>
        <form onSubmit={saveSettings}>
          <fieldset disabled={!manage || busy} className={styles.fieldset}>
            <legend>Notify recipients about</legend>
            <label><input type="checkbox" checked={enabled} onChange={event => setEnabled(event.target.checked)} /> Notifications on for this site</label>
            {notificationEventTypes.map(type => <label key={type}><input type="checkbox" checked={types.includes(type)}
              onChange={event => setTypes(current => event.target.checked ? [...current, type].sort() : current.filter(item => item !== type))} /> {eventTypeLabels[type]}</label>)}
            {manage && <button type="submit" className="panel-action">Save settings</button>}
          </fieldset>
        </form>
        {!manage && <p className="muted">Only an administrator can change notification settings.</p>}
      </section>

      {manage && data.recipients && <section className="panel panel-pad" aria-labelledby="rn-recipients">
        <div className="panel-head"><div><h2 id="rn-recipients">Recipients</h2>
          <p>Operator accounts only. A recipient must be able to read remediation work on this site, checked again before each delivery.</p></div></div>
        <table className={styles.table}><thead><tr><th>Operator</th><th>Status</th><th>Eligible</th><th>Added</th><th /></tr></thead>
          <tbody>{data.recipients.items.map(item => <tr key={item.recipient_id}>
            <td>{item.display_name} <span className="muted">{item.operator_id}</span></td><td>{item.status}</td>
            <td>{item.eligible ? "yes" : "no"}</td><td>{when(item.added_at)}</td>
            <td>{item.status === "active" && <button type="button" className="panel-action" disabled={busy}
              onClick={() => void send({ action: "remove-recipient", recipient_id: item.recipient_id, expected_revision: data.recipients!.revision },
                () => "Recipient removed. Their pending deliveries were cancelled.")}>Remove</button>}</td>
          </tr>)}</tbody></table>
        <form onSubmit={addRecipient} className={styles.inline}>
          <label className={styles.field}>Operator ID<input value={operatorId} maxLength={36} onChange={event => setOperatorId(event.target.value)} /></label>
          <button type="submit" className="panel-action" disabled={busy}>Add recipient</button>
        </form>
      </section>}

      <section className="panel panel-pad" aria-labelledby="rn-preview">
        <div className="panel-head"><div><h2 id="rn-preview">Preview</h2><p>Sample previews use synthetic facts. Untrusted text is redacted before storage.</p></div></div>
        <div className={styles.inline}>{notificationEventTypes.map(type => <button key={type} type="button" className="panel-action" disabled={busy}
          onClick={() => void send({ action: "preview", event_type: type }, value => { setPreview(value as Preview); return "Preview ready."; })}>{eventTypeLabels[type]}</button>)}</div>
        {preview && <div className={styles.preview}>
          <p><strong>{preview.subject}</strong> <span className="muted">({preview.source}, {preview.template_version}{preview.eligible_recipients === null ? "" : `, ${preview.eligible_recipients} eligible recipients`})</span></p>
          <p>{preview.text}</p>
          <details><summary>Escaped HTML body</summary><pre>{preview.html}</pre></details>
          {preview.redactions.length > 0 && <p className="muted">Redacted: {preview.redactions.map(item => `${item.field} (${item.kinds.join(", ")})`).join("; ")}</p>}
        </div>}
      </section>

      <section className="panel panel-pad" aria-labelledby="rn-outbox">
        <div className="panel-head"><div><h2 id="rn-outbox">Outbox</h2><p>One delivery per recipient and event, with every attempt kept.</p></div>
          <div className={styles.inline}>
            <label className={styles.field}>Status<select value={filter} onChange={event => setFilter(event.target.value as DeliveryStatus | "")}>
              <option value="">All</option>{deliveryStatuses.map(status => <option key={status} value={status}>{status}</option>)}</select></label>
            {manage && <button type="button" className="panel-action" disabled={busy}
              onClick={() => void send({ action: "dispatch", limit: 20 }, value => {
                const summary = value as { state: string; delivered: number; failed: number; dead: number; cancelled: number };
                return summary.state === "disabled" ? "Notifications are off for this site; nothing was sent."
                  : `Dispatch done: ${summary.delivered} delivered, ${summary.failed} will retry, ${summary.dead} exhausted, ${summary.cancelled} cancelled.`;
              })}>Dispatch due (test transport)</button>}
          </div></div>
        <table className={styles.table}><thead><tr><th>Delivery</th><th>Recipient</th><th>Status</th><th>Attempts</th><th>Next attempt</th><th>Last error</th><th>Attempt history</th><th /></tr></thead>
          <tbody>{data.deliveries.map(item => <tr key={item.delivery_id}>
            <td className="muted">{item.delivery_id}</td><td className="muted">{item.operator_id ?? "(administrators only)"}</td>
            <td>{item.status}{item.outcome_reason ? ` (${words(item.outcome_reason)})` : ""}</td>
            <td>{item.attempts} / {item.max_attempts}</td><td>{when(item.next_attempt_at)}</td><td>{item.last_error_code ? words(item.last_error_code) : "-"}</td>
            <td>{item.history.map(attempt => `#${attempt.attempt_number} ${words(attempt.outcome)}${attempt.error_code ? ` (${words(attempt.error_code)})` : ""}`).join(", ") || "-"}</td>
            <td>{manage && item.status === "dead" && item.outcome_reason === "retries_exhausted" && <button type="button" className="panel-action" disabled={busy}
              onClick={() => void send({ action: "retry", delivery_id: item.delivery_id, expected_attempts: item.attempts }, () => "Delivery queued for one more attempt.")}>Retry once</button>}</td>
          </tr>)}</tbody></table>
        {data.deliveries.length === 0 && <p className="muted">No deliveries.</p>}
      </section>

      <section className="panel panel-pad" aria-labelledby="rn-history">
        <div className="panel-head"><div><h2 id="rn-history">Event history</h2><p>Each remediation change is recorded once; replays are counted, not repeated.</p></div></div>
        <table className={styles.table}><thead><tr><th>Recorded</th><th>Event</th><th>Source</th><th>Outcome</th><th>Replays</th><th>Deliveries</th></tr></thead>
          <tbody>{data.events.map(item => <tr key={item.event_id}>
            <td>{when(item.recorded_at)}</td><td>{eventTypeLabels[item.event_type]}</td><td className="muted">{item.source_id} r{item.source_revision}</td>
            <td>{words(item.disposition)}</td><td>{item.replay_count}</td>
            <td>{deliveryStatuses.filter(status => item.deliveries[status] > 0).map(status => `${item.deliveries[status]} ${status}`).join(", ") || "-"}</td>
          </tr>)}</tbody></table>
        {data.events.length === 0 && <p className="muted">No events recorded.</p>}
        {data.partial && <p className="muted">Showing the most recent 50 entries.</p>}
      </section>

      {manage && data.audit && <section className="panel panel-pad" aria-labelledby="rn-audit">
        <div className="panel-head"><div><h2 id="rn-audit">Audit</h2><p>Append-only record of notification administration.</p></div></div>
        <table className={styles.table}><thead><tr><th>When</th><th>Action</th><th>Operator</th><th>Revision</th><th>Target</th></tr></thead>
          <tbody>{data.audit.map(item => <tr key={item.audit_id}><td>{when(item.occurred_at)}</td><td>{words(item.action)}</td>
            <td className="muted">{item.principal}</td><td>{item.settings_revision}</td><td className="muted">{item.target_id ?? "-"}</td></tr>)}</tbody></table>
      </section>}
    </>}
  </main>;
}
