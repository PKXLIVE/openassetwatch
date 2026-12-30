"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { advisorAuthorityKey } from "../../lib/advisor";
import { codePattern, connectorEntitlement, connectorFailure, flag, readConnector, readConnectorDetail, readConnectorList,
  readNetworks, readProviders, statusLabel, type Connector, type Network, type Provider, type Snapshot } from "../../lib/router-connectors";
import { readSession } from "../workspaces/operator-settings";

// Router connectors (EXPERIMENTAL): connect a router or mesh-network provider account, choose a network and collect
// its read-only inventory. Every value is provider-reported, untrusted text rendered as plain text. The account
// identifier and verification code are cleared from page state as soon as they are sent. Each load carries a
// generation, so a slow reply for an earlier selection is never shown; every change re-reads the session and is sent
// only under the authority the view was loaded with.
const endpoint = "/router-connectors/bridge";

type Access = { authority: string; manage: boolean; sites: string[] };
type Detail = { connector: Connector; latest_snapshot: Snapshot | null };
type Write = Record<string, string>;

function when(value: string | null) {
  return value ? <time dateTime={value}>{new Date(value).toLocaleString()}</time> : "Never";
}

export function ConnectorWorkspace({ requestedSite }: { requestedSite?: string }) {
  const [access, setAccess] = useState<Access | string>("Checking operator access...");
  const [site, setSite] = useState("");
  const [providers, setProviders] = useState<Provider[]>([]);
  const [connectors, setConnectors] = useState<Connector[]>();
  const [selected, setSelected] = useState("");
  const [detail, setDetail] = useState<Detail>();
  const [networks, setNetworks] = useState<Network[]>();
  const [provider, setProvider] = useState("");
  const [login, setLogin] = useState("");
  const [code, setCode] = useState("");
  const [connecting, setConnecting] = useState(false);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const generation = useRef(0);
  const current = useRef({ site: "", connector: "", generation: 0 });
  const same = (key: typeof current.current) => key.generation === current.current.generation && key.site === current.current.site
    && key.connector === current.current.connector;

  const chooseSite = useCallback((nextSite: string) => {
    if (current.current.site === nextSite) return;
    current.current = { site: nextSite, connector: "", generation: ++generation.current };
    setConnectors(undefined); setSelected(""); setDetail(undefined); setNetworks(undefined); setMessage(""); setBusy(false);
    setLogin(""); setCode(""); setConnecting(false);
    setSite(nextSite);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      const state = await readSession(controller.signal);
      if (controller.signal.aborted) return;
      if (state.kind !== "active") { setAccess("Sign in with an operator account to view router connectors."); return; }
      if (state.session.account.must_change_password) { setAccess("Change your password before viewing router connectors."); return; }
      const sites = state.session.administrator ? state.session.sites.map(entry => entry.site_id)
        : state.session.sites.filter(entry => connectorEntitlement(state.session, entry.site_id) !== "denied").map(entry => entry.site_id);
      if (!sites.length) { setAccess("Your access does not include router connectors for any site."); return; }
      setAccess({ authority: advisorAuthorityKey(state.session), manage: false, sites });
      const response = await fetch(`${endpoint}?view=providers`, { cache: "no-store", redirect: "error", signal: controller.signal });
      const body: unknown = await response.json().catch(() => undefined);
      if (response.ok) setProviders(readProviders((body as { providers?: unknown }) ?? {}) ?? []);
      chooseSite(requestedSite && sites.includes(requestedSite) ? requestedSite : sites[0]);
    })().catch(() => { if (!controller.signal.aborted) setAccess("Router connectors are unavailable. Try again shortly."); });
    return () => controller.abort();
  }, [chooseSite, requestedSite]);

  const authority = typeof access === "string" ? "" : access.authority;

  const loadList = useCallback(async (key: typeof current.current) => {
    const response = await fetch(`${endpoint}?${new URLSearchParams({ site_id: key.site })}`, { cache: "no-store", redirect: "error" });
    const body: unknown = await response.json().catch(() => undefined);
    if (key.site !== current.current.site) return;
    if (!response.ok) { setMessage(connectorFailure(response.status, body)); return; }
    const list = readConnectorList(body, key.site);
    if (!list) { setMessage(connectorFailure(502, body)); return; }
    setConnectors(list);
  }, []);

  const loadDetail = useCallback(async (key: typeof current.current) => {
    const response = await fetch(`${endpoint}?${new URLSearchParams({ site_id: key.site, connector_id: key.connector })}`,
      { cache: "no-store", redirect: "error" });
    const body: unknown = await response.json().catch(() => undefined);
    if (!same(key)) return;
    if (!response.ok) { setDetail(undefined); setMessage(connectorFailure(response.status, body)); return; }
    const parsed = readConnectorDetail(body, key.site, key.connector);
    if (!parsed) { setMessage(connectorFailure(502, body)); return; }
    setDetail(parsed);
  }, []);

  useEffect(() => {
    if (!site || !authority) return;
    const key = current.current;
    if (key.site !== site || key.connector) return;
    void (async () => {
      const state = await readSession();
      if (key.site !== current.current.site) return;
      const manage = state.kind === "active" && advisorAuthorityKey(state.session) === authority
        && connectorEntitlement(state.session, site) === "manage";
      setAccess(previous => typeof previous === "string" ? previous : { ...previous, manage });
      await loadList(key);
    })().catch(() => { if (key.site === current.current.site) setMessage("Router connectors are unavailable. Try again shortly."); });
  }, [site, authority, loadList]);

  function choose(connector: string) {
    if (current.current.site !== site) return;
    const key = { site, connector, generation: ++generation.current };
    current.current = key;
    setSelected(connector); setDetail(undefined); setNetworks(undefined); setMessage(""); setCode(""); setLogin(""); setBusy(false);
    void loadDetail(key).catch(() => { if (same(key)) setMessage("Router connectors are unavailable. Try again shortly."); });
  }

  // Sends one change under the authority the view was loaded with. Returns the parsed reply, or undefined after
  // showing why it was refused.
  async function send(body: Write, pending: string): Promise<unknown> {
    if (busy || typeof access === "string" || !access.manage) return;
    const key = current.current;
    setBusy(true);
    setMessage(pending);
    try {
      const fresh = await readSession();
      if (!same(key)) return;
      if (fresh.kind !== "active" || advisorAuthorityKey(fresh.session) !== access.authority
        || connectorEntitlement(fresh.session, key.site) !== "manage") {
        setAccess("Your session changed. Reload to check access before changing a router connector.");
        return;
      }
      const response = await fetch(endpoint, { method: "POST", cache: "no-store", redirect: "error",
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": fresh.session.csrf_token },
        body: JSON.stringify({ ...body, site_id: key.site }) });
      const reply: unknown = await response.json().catch(() => undefined);
      if (!same(key)) return;
      if (!response.ok) {
        setMessage(connectorFailure(response.status, reply));
        if (key.connector) await loadDetail(key);
        return;
      }
      setMessage("");
      return reply;
    } catch {
      if (same(key)) setMessage("The result is unknown. Reload to check the connector.");
    } finally {
      if (same(key)) setBusy(false);
    }
  }

  async function refresh(connectorId: string) {
    const key = current.current;
    await loadList({ ...key, connector: "" });
    if (current.current.connector === connectorId) await loadDetail(current.current);
  }

  async function start(event: FormEvent) {
    event.preventDefault();
    const sentLogin = login.trim();
    if (!provider || !sentLogin) return;
    setLogin("");  // The identifier is not kept once sent.
    const reply = await send({ action: "start", provider, login: sentLogin }, "Requesting a verification code...");
    const connector = reply === undefined ? undefined : readConnector((reply as { connector?: unknown }).connector, site);
    if (connector) {
      setConnecting(false);
      await loadList(current.current);
      choose(connector.connector_id);
      setMessage("A verification code was sent. Enter it below.");
    }
  }

  async function reconnect(event: FormEvent) {
    event.preventDefault();
    const sentLogin = login.trim();
    if (!detail || !sentLogin) return;
    setLogin("");
    const id = detail.connector.connector_id;
    if (await send({ action: "reconnect", connector_id: id, login: sentLogin }, "Requesting a verification code...")) {
      await refresh(id);
      setMessage("A verification code was sent. Enter it below.");
    }
  }

  async function verify(event: FormEvent) {
    event.preventDefault();
    const sentCode = code.trim();
    if (!detail || !codePattern.test(sentCode)) return;
    setCode("");  // The code is not kept once sent.
    const id = detail.connector.connector_id;
    const reply = await send({ action: "verify", connector_id: id, code: sentCode }, "Verifying...");
    const connector = reply === undefined ? undefined : readConnector((reply as { connector?: unknown }).connector, site, id);
    if (!connector) return;
    await refresh(id);
    if (connector.status === "network_selection") await listNetworks(id);
    else if (connector.status === "active") setMessage("Signed in again. Collection resumes on the selected network.");
  }

  async function listNetworks(id: string) {
    const reply = await send({ action: "networks", connector_id: id }, "Loading networks...");
    const found = reply === undefined ? undefined : readNetworks(reply);
    if (found) setNetworks(found);
  }

  async function selectNetwork(networkRef: string) {
    if (!detail) return;
    const id = detail.connector.connector_id;
    if (await send({ action: "network", connector_id: id, network_ref: networkRef }, "Selecting network...")) {
      setNetworks(undefined);
      if (await send({ action: "sync", connector_id: id }, "Collecting inventory...")) setMessage("Inventory collected.");
      await refresh(id);
    }
  }

  async function act(action: "sync" | "disconnect", pending: string, done: string) {
    if (!detail) return;
    const id = detail.connector.connector_id;
    if (await send({ action, connector_id: id }, pending)) {
      await refresh(id);
      setMessage(done);
    }
  }

  if (typeof access === "string") return <section className="panel panel-pad"><h2>Router connectors</h2><p role="status">{access}</p></section>;
  const chosenProvider = providers.find(item => item.provider_id === provider);
  const connector = detail?.connector;
  const snapshot = detail?.latest_snapshot;
  const descriptor = connector && providers.find(item => item.provider_id === connector.provider);

  return <section className="panel panel-pad" aria-label="Router connectors">
    <p><Link href={site ? `/?${new URLSearchParams({ site })}` : "/"} prefetch={false}>Back to Overview</Link></p>
    <h2>Router connectors <span className="muted">(experimental)</span></h2>
    <p className="muted">A router connector signs in to your router provider account and collects its network inventory, read-only.
      It never changes router settings. Everything shown is reported by the provider and is not verified; values the provider
      does not report are shown as unknown.</p>
    <label>Site<select value={site} onChange={event => chooseSite(event.currentTarget.value)}>
      {access.sites.map(entry => <option key={entry} value={entry}>{entry}</option>)}</select></label>
    {message && <p role="status">{message}</p>}

    {connectors && (connectors.length ? <ul className="details-list" aria-label="Router connectors">
      {connectors.map(item => <li key={item.connector_id} className="workspace-detail">
        <button className="shell-control" aria-pressed={item.connector_id === selected} onClick={() => choose(item.connector_id)}>
          {(providers.find(p => p.provider_id === item.provider)?.display_name ?? item.provider)}{item.network_name ? ` · ${item.network_name}` : ""}
        </button> <span className="muted">{statusLabel[item.status]} · {item.device_count ?? "no"} devices · last success {item.last_success_at
          ? new Date(item.last_success_at).toLocaleString() : "never"}</span></li>)}
    </ul> : <p className="muted">No router is connected in this site.</p>)}

    {access.manage && !connecting && <button className="shell-control" disabled={busy || !providers.length}
      onClick={() => { setConnecting(true); setProvider(providers[0]?.provider_id ?? ""); setMessage(""); }}>Connect router</button>}
    {access.manage && !providers.length && <p className="muted">No router provider is enabled on this Control Tower.</p>}
    {access.manage && connecting && <form className="workspace-draft-form" onSubmit={start} aria-label="Connect router" autoComplete="off">
      <label>Provider<select value={provider} disabled={busy} onChange={event => setProvider(event.currentTarget.value)}>
        {providers.map(item => <option key={item.provider_id} value={item.provider_id}>{item.display_name}</option>)}</select></label>
      {chosenProvider && <p className="muted">{chosenProvider.login_hint} {chosenProvider.limitations.join(" ")}</p>}
      <label>Account email or mobile number<input type="text" inputMode="email" autoComplete="off" spellCheck={false} maxLength={254}
        value={login} disabled={busy} onChange={event => setLogin(event.currentTarget.value)} /></label>
      <button className="shell-control" disabled={busy || !login.trim() || !provider}>Send verification code</button>{" "}
      <button type="button" className="shell-control" disabled={busy} onClick={() => { setConnecting(false); setLogin(""); }}>Cancel</button>
    </form>}

    {connector && <article aria-label="Router connector detail">
      <h3>{descriptor?.display_name ?? connector.provider}{connector.network_name ? ` · ${connector.network_name}` : ""}</h3>
      <dl className="details-list">
        <div className="workspace-detail"><dt>Status</dt><dd>{statusLabel[connector.status]}{connector.last_error_code
          ? ` (last problem: ${connectorFailure(0, { code: connector.last_error_code })})` : ""}</dd></div>
        <div className="workspace-detail"><dt>Account</dt><dd>{connector.account_hint ?? "Unknown"}</dd></div>
        <div className="workspace-detail"><dt>Last successful sync</dt><dd>{when(connector.last_success_at)}</dd></div>
        <div className="workspace-detail"><dt>Next scheduled sync</dt><dd>{connector.status === "active" ? when(connector.next_sync_at) : "Not scheduled"}</dd></div>
        <div className="workspace-detail"><dt>Devices discovered</dt><dd>{connector.device_count ?? "None yet"}</dd></div>
        <div className="workspace-detail"><dt>Router and mesh nodes</dt><dd>{connector.node_count ?? "None yet"}</dd></div>
        {descriptor && <div className="workspace-detail"><dt>Provider support</dt><dd>{descriptor.support_status}
          {descriptor.unsupported.length ? ` · not available from this provider: ${descriptor.unsupported.join(", ")}` : ""}</dd></div>}
      </dl>

      {access.manage && connector.status === "verification_pending" && <form className="workspace-draft-form" onSubmit={verify}
        aria-label="Verification code" autoComplete="off">
        <label>Verification code<input type="text" inputMode="numeric" autoComplete="one-time-code" maxLength={10} value={code}
          disabled={busy} onChange={event => setCode(event.currentTarget.value.replace(/\D/g, ""))} /></label>
        <button className="shell-control" disabled={busy || !codePattern.test(code)}>Verify</button>
        {connector.challenge_expires_at && <p className="muted">The code request expires at {when(connector.challenge_expires_at)}.</p>}
      </form>}

      {access.manage && connector.status === "network_selection" && !networks &&
        <button className="shell-control" disabled={busy} onClick={() => void listNetworks(connector.connector_id)}>Choose network</button>}
      {access.manage && networks && <div aria-label="Networks"><h4>Select the network to collect</h4>
        {networks.length ? <ul>{networks.map(network => <li key={network.network_ref}>
          <button className="shell-control" disabled={busy} onClick={() => void selectNetwork(network.network_ref)}>{network.name}</button></li>)}</ul>
          : <p className="muted">This account has no networks.</p>}</div>}

      {access.manage && <p>
        {connector.status === "active" && <button className="shell-control" disabled={busy}
          onClick={() => void act("sync", "Collecting inventory...", "Inventory collected.")}>Synchronize now</button>}{" "}
        {(connector.status === "reauthorization_required" || connector.status === "active") && !connecting &&
          <button className="shell-control" disabled={busy} onClick={() => setConnecting(true)}>Reconnect</button>}{" "}
        <button className="shell-control" disabled={busy}
          onClick={() => void act("disconnect", "Disconnecting...", "Disconnected. The stored provider session was erased.")}>Disconnect</button>
      </p>}
      {access.manage && connecting && (connector.status === "reauthorization_required" || connector.status === "active") &&
        <form className="workspace-draft-form" onSubmit={reconnect} aria-label="Reconnect" autoComplete="off">
          <label>Account email or mobile number<input type="text" autoComplete="off" spellCheck={false} maxLength={254} value={login}
            disabled={busy} onChange={event => setLogin(event.currentTarget.value)} /></label>
          <button className="shell-control" disabled={busy || !login.trim()}>Send verification code</button>{" "}
          <button type="button" className="shell-control" disabled={busy} onClick={() => { setConnecting(false); setLogin(""); }}>Cancel</button>
        </form>}

      {snapshot && <SnapshotView snapshot={snapshot} />}
    </article>}
  </section>;
}

function SnapshotView({ snapshot }: { snapshot: Snapshot }) {
  const net = snapshot.network;
  const online = snapshot.devices.filter(d => d.online === true).length;
  return <section aria-label="Latest collection">
    <h4>Network <span className="muted">collected {when(snapshot.collected_at)}</span></h4>
    <dl className="details-list">
      <div className="workspace-detail"><dt>Gateway</dt><dd>{net.gateway_ip ?? "Unknown"}</dd></div>
      <div className="workspace-detail"><dt>Firmware</dt><dd>{net.firmware.current ?? "Unknown"}{net.firmware.update_available
        ? ` (update available${net.firmware.target ? `: ${net.firmware.target}` : ""})` : ""}</dd></div>
      <div className="workspace-detail"><dt>UPnP</dt><dd>{flag(net.upnp_enabled, "Enabled", "Disabled")}</dd></div>
      <div className="workspace-detail"><dt>Guest network</dt><dd>{flag(net.guest_network.enabled, "Enabled", "Disabled")}</dd></div>
      <div className="workspace-detail"><dt>WPA3</dt><dd>{flag(net.wpa3_enabled, "Enabled", "Disabled")}</dd></div>
      <div className="workspace-detail"><dt>IPv6</dt><dd>{flag(net.ipv6_enabled, "Enabled", "Disabled")}</dd></div>
      <div className="workspace-detail"><dt>Not reported</dt><dd>{snapshot.unsupported.join(", ") || "Nothing"}</dd></div>
    </dl>
    <h4>Router and mesh nodes ({snapshot.nodes.length})</h4>
    {snapshot.nodes.length ? <table><thead><tr><th>Location</th><th>Model</th><th>Role</th><th>IP</th><th>Firmware</th><th>Backhaul</th><th>State</th></tr></thead>
      <tbody>{snapshot.nodes.map((node, index) => <tr key={node.node_ref ?? node.mac ?? index}>
        <td>{node.location ?? "Unknown"}</td><td>{node.model ?? "Unknown"}</td><td>{flag(node.gateway, "Gateway", "Node")}</td>
        <td>{node.ip ?? "Unknown"}</td><td>{node.firmware ?? "Unknown"}</td><td>{flag(node.wired_backhaul, "Wired", "Wireless")}</td>
        <td>{flag(node.online, "Online", "Offline")}</td></tr>)}</tbody></table> : <p className="muted">No nodes reported.</p>}
    <h4>Devices ({snapshot.devices.length}, {online} online)</h4>
    {snapshot.devices.length ? <table><thead><tr><th>Name</th><th>IP</th><th>MAC</th><th>Type</th><th>Connection</th><th>Guest</th>
      <th>Location</th><th>State</th><th>Last seen</th></tr></thead>
      <tbody>{snapshot.devices.map((device, index) => <tr key={device.mac ?? `${device.ip}-${index}`}>
        <td>{device.nickname ?? device.hostname ?? "Unknown"}</td><td>{device.ip ?? "Unknown"}</td><td>{device.mac ?? "Unknown"}</td>
        <td>{device.device_type ?? device.manufacturer ?? "Unknown"}</td><td>{device.connection_type ?? "Unknown"}{device.band ? ` (${device.band})` : ""}</td>
        <td>{flag(device.guest)}</td><td>{device.node_location ?? "Unknown"}</td><td>{flag(device.online, "Online", "Offline")}</td>
        <td>{device.last_seen ? when(device.last_seen) : "Unknown"}</td></tr>)}</tbody></table>
      : <p className="muted">No devices reported.</p>}
    {snapshot.port_forwards.length > 0 && <><h4>Port forwarding ({snapshot.port_forwards.length})</h4>
      <table><thead><tr><th>External</th><th>Internal</th><th>Protocol</th><th>Target</th><th>Enabled</th></tr></thead>
        <tbody>{snapshot.port_forwards.map((rule, index) => <tr key={index}><td>{rule.external_port ?? "Unknown"}</td>
          <td>{rule.internal_port ?? "Unknown"}</td><td>{rule.protocol ?? "Unknown"}</td><td>{rule.ip ?? "Unknown"}</td>
          <td>{flag(rule.enabled)}</td></tr>)}</tbody></table></>}
  </section>;
}
