import type { OperatorSession } from "./operator-access.ts";

// Router connectors (EXPERIMENTAL). A connector signs in to a router or mesh-network provider account and collects
// that network's read-only inventory. Every value shown here is provider-reported and untrusted: it is rendered as
// plain text, never as a link or markup. Parsers accept only the closed vocabulary the backend defines and only
// records of the requested site and connector, and they are idempotent so the page accepts exactly what the bridge
// returns. Account identifiers and verification codes are sent once and never kept in page state after sending.

export const siteIdPattern = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}$/;
export const connectorIdPattern = /^rtc_[0-9a-f]{32}$/;
export const providerIdPattern = /^[a-z][a-z0-9-]{1,31}$/;
export const networkRefPattern = /^[A-Za-z0-9._:-]{1,64}$/;
export const codePattern = /^[0-9]{4,10}$/;
const errorCodePattern = /^[a-z0-9_]{1,64}$/;
const snapshotIdPattern = /^rsn_[0-9a-f]{32}$/;
const collectionIdPattern = /^col_[0-9a-f]{32}$/;
const macPattern = /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/;

export const statuses = ["verification_pending", "network_selection", "active", "reauthorization_required", "disconnected"] as const;
export type ConnectorStatus = (typeof statuses)[number];
export const routerConnectorsPath = "/router-connectors";
export function routerConnectorsHref(site: string) {
  return siteIdPattern.test(site) ? `${routerConnectorsPath}?${new URLSearchParams({ site })}` : routerConnectorsPath;
}

export type Provider = { provider_id: string; display_name: string; sign_in: "verification-code"; login_hint: string;
  capabilities: string[]; unsupported: string[]; support_status: string; limitations: string[] };
export type Connector = {
  connector_id: string; site_id: string; provider: string; status: ConnectorStatus; account_hint: string | null;
  network_ref: string | null; network_name: string | null; challenge_expires_at: string | null; sync_interval_seconds: number;
  next_sync_at: string | null; last_attempt_at: string | null; last_success_at: string | null; last_error_code: string | null;
  consecutive_failures: number; device_count: number | null; node_count: number | null; created_at: string; updated_at: string;
};
export type Device = { mac: string | null; ip: string | null; ips: string[]; hostname: string | null; nickname: string | null;
  manufacturer: string | null; device_type: string | null; online: boolean | null; connection_type: "wired" | "wireless" | null;
  guest: boolean | null; node_location: string | null; band: string | null; first_seen: string | null; last_seen: string | null };
export type Node = { node_ref: string | null; mac: string | null; ip: string | null; model: string | null; location: string | null;
  firmware: string | null; gateway: boolean | null; wired_backhaul: boolean | null; online: boolean | null; connected_clients: number | null };
export type Forward = { ip: string | null; external_port: number | null; internal_port: number | null; protocol: string | null;
  enabled: boolean | null; description: string | null };
export type NetworkFacts = { network_ref: string; name: string | null; status: string | null; gateway_ip: string | null;
  wan_ip: string | null; upnp_enabled: boolean | null; ipv6_enabled: boolean | null; wpa3_enabled: boolean | null;
  band_steering_enabled: boolean | null; dns_mode: string | null; guest_network: { enabled: boolean | null; name: string | null };
  firmware: { current: string | null; target: string | null; update_available: boolean | null } };
export type Snapshot = { snapshot_id: string; collected_at: string; device_count: number; node_count: number;
  canonical_collection_id: string | null; network: NetworkFacts; nodes: Node[]; devices: Device[]; port_forwards: Forward[];
  unsupported: string[] };
export type Network = { network_ref: string; name: string };

type R = Record<string, unknown>;
const record = (value: unknown): value is R => typeof value === "object" && value !== null && !Array.isArray(value);
const text = (value: unknown, max = 255): value is string => typeof value === "string" && value.length <= max && !/[\x00-\x1f\x7f]/.test(value);
const optText = (value: unknown, max = 255) => value === null || text(value, max);
const optBool = (value: unknown) => value === null || typeof value === "boolean";
const count = (value: unknown) => Number.isInteger(value) && (value as number) >= 0 && (value as number) <= 1_000_000;
const optCount = (value: unknown) => value === null || count(value);
const time = (value: unknown) => typeof value === "string" && value.length <= 40 && Number.isFinite(Date.parse(value));
const optTime = (value: unknown) => value === null || time(value);
const texts = (value: unknown, max = 64) => Array.isArray(value) && value.length <= 64 && value.every(item => text(item, max));

export function readProviders(value: unknown): Provider[] | undefined {
  if (!record(value) || !Array.isArray(value.providers) || value.providers.length > 32) return;
  const providers: Provider[] = [];
  for (const p of value.providers) {
    if (!record(p) || !text(p.provider_id, 32) || !providerIdPattern.test(p.provider_id) || !text(p.display_name, 80)
      || p.sign_in !== "verification-code" || !text(p.login_hint, 200) || !texts(p.capabilities) || !texts(p.unsupported)
      || !text(p.support_status, 40) || !texts(p.limitations, 300)) return;
    providers.push({ provider_id: p.provider_id, display_name: p.display_name, sign_in: "verification-code", login_hint: p.login_hint,
      capabilities: [...p.capabilities as string[]], unsupported: [...p.unsupported as string[]], support_status: p.support_status,
      limitations: [...p.limitations as string[]] });
  }
  return providers;
}

export function readConnector(value: unknown, site: string, id?: string): Connector | undefined {
  if (!record(value)) return;
  const c = value;
  if (!text(c.connector_id, 40) || !connectorIdPattern.test(c.connector_id) || (id !== undefined && c.connector_id !== id)
    || c.site_id !== site || !text(c.provider, 32) || !providerIdPattern.test(c.provider)
    || !statuses.includes(c.status as ConnectorStatus) || !optText(c.account_hint, 80) || !optText(c.network_ref, 64)
    || !optText(c.network_name, 120) || !optTime(c.challenge_expires_at) || !count(c.sync_interval_seconds)
    || !optTime(c.next_sync_at) || !optTime(c.last_attempt_at) || !optTime(c.last_success_at)
    || !(c.last_error_code === null || (text(c.last_error_code, 64) && errorCodePattern.test(c.last_error_code)))
    || !count(c.consecutive_failures) || !optCount(c.device_count) || !optCount(c.node_count) || !time(c.created_at) || !time(c.updated_at)) return;
  return {
    connector_id: c.connector_id, site_id: site, provider: c.provider, status: c.status as ConnectorStatus,
    account_hint: c.account_hint as string | null, network_ref: c.network_ref as string | null, network_name: c.network_name as string | null,
    challenge_expires_at: c.challenge_expires_at as string | null, sync_interval_seconds: c.sync_interval_seconds as number,
    next_sync_at: c.next_sync_at as string | null, last_attempt_at: c.last_attempt_at as string | null,
    last_success_at: c.last_success_at as string | null, last_error_code: c.last_error_code as string | null,
    consecutive_failures: c.consecutive_failures as number, device_count: c.device_count as number | null,
    node_count: c.node_count as number | null, created_at: c.created_at as string, updated_at: c.updated_at as string,
  };
}

export function readConnectorList(value: unknown, site: string): Connector[] | undefined {
  if (!record(value) || value.site_id !== site || !Array.isArray(value.connectors) || value.connectors.length > 16) return;
  const items = value.connectors.map(item => readConnector(item, site));
  return items.every(item => item !== undefined) ? items as Connector[] : undefined;
}

function readDevice(d: unknown): Device | undefined {
  if (!record(d) || !(d.mac === null || (text(d.mac, 17) && macPattern.test(d.mac))) || !optText(d.ip, 64)
    || !Array.isArray(d.ips) || d.ips.length > 16 || !d.ips.every(ip => text(ip, 64)) || !optText(d.hostname, 120)
    || !optText(d.nickname, 120) || !optText(d.manufacturer, 80) || !optText(d.device_type, 60) || !optBool(d.online)
    || !(d.connection_type === null || d.connection_type === "wired" || d.connection_type === "wireless") || !optBool(d.guest)
    || !optText(d.node_location, 60) || !optText(d.band, 20) || !optTime(d.first_seen) || !optTime(d.last_seen)) return;
  return { mac: d.mac as string | null, ip: d.ip as string | null, ips: [...d.ips as string[]], hostname: d.hostname as string | null,
    nickname: d.nickname as string | null, manufacturer: d.manufacturer as string | null, device_type: d.device_type as string | null,
    online: d.online as boolean | null, connection_type: d.connection_type as Device["connection_type"], guest: d.guest as boolean | null,
    node_location: d.node_location as string | null, band: d.band as string | null, first_seen: d.first_seen as string | null,
    last_seen: d.last_seen as string | null };
}

function readNode(n: unknown): Node | undefined {
  if (!record(n) || !optText(n.node_ref, 64) || !(n.mac === null || (text(n.mac, 17) && macPattern.test(n.mac))) || !optText(n.ip, 64)
    || !optText(n.model, 60) || !optText(n.location, 60) || !optText(n.firmware, 60) || !optBool(n.gateway)
    || !optBool(n.wired_backhaul) || !optBool(n.online) || !optCount(n.connected_clients)) return;
  return { node_ref: n.node_ref as string | null, mac: n.mac as string | null, ip: n.ip as string | null, model: n.model as string | null,
    location: n.location as string | null, firmware: n.firmware as string | null, gateway: n.gateway as boolean | null,
    wired_backhaul: n.wired_backhaul as boolean | null, online: n.online as boolean | null, connected_clients: n.connected_clients as number | null };
}

function readForward(f: unknown): Forward | undefined {
  const port = (v: unknown) => v === null || (Number.isInteger(v) && (v as number) >= 1 && (v as number) <= 65535);
  if (!record(f) || !optText(f.ip, 64) || !port(f.external_port) || !port(f.internal_port)
    || !(f.protocol === null || f.protocol === "tcp" || f.protocol === "udp" || f.protocol === "both") || !optBool(f.enabled)
    || !optText(f.description, 80)) return;
  return { ip: f.ip as string | null, external_port: f.external_port as number | null, internal_port: f.internal_port as number | null,
    protocol: f.protocol as string | null, enabled: f.enabled as boolean | null, description: f.description as string | null };
}

function readNetworkFacts(n: unknown): NetworkFacts | undefined {
  if (!record(n) || !text(n.network_ref, 64) || !optText(n.name, 120) || !optText(n.status, 40) || !optText(n.gateway_ip, 64)
    || !optText(n.wan_ip, 64) || !optBool(n.upnp_enabled) || !optBool(n.ipv6_enabled) || !optBool(n.wpa3_enabled)
    || !optBool(n.band_steering_enabled) || !optText(n.dns_mode, 40) || !record(n.guest_network) || !optBool(n.guest_network.enabled)
    || !optText(n.guest_network.name, 120) || !record(n.firmware) || !optText(n.firmware.current, 60) || !optText(n.firmware.target, 60)
    || !optBool(n.firmware.update_available)) return;
  return { network_ref: n.network_ref, name: n.name as string | null, status: n.status as string | null, gateway_ip: n.gateway_ip as string | null,
    wan_ip: n.wan_ip as string | null, upnp_enabled: n.upnp_enabled as boolean | null, ipv6_enabled: n.ipv6_enabled as boolean | null,
    wpa3_enabled: n.wpa3_enabled as boolean | null, band_steering_enabled: n.band_steering_enabled as boolean | null,
    dns_mode: n.dns_mode as string | null,
    guest_network: { enabled: n.guest_network.enabled as boolean | null, name: n.guest_network.name as string | null },
    firmware: { current: n.firmware.current as string | null, target: n.firmware.target as string | null,
      update_available: n.firmware.update_available as boolean | null } };
}

function readSnapshot(value: unknown): Snapshot | null | undefined {
  if (value === null) return null;
  if (!record(value) || !text(value.snapshot_id, 40) || !snapshotIdPattern.test(value.snapshot_id) || !time(value.collected_at)
    || !count(value.device_count) || !count(value.node_count)
    || !(value.canonical_collection_id === null || (text(value.canonical_collection_id, 40) && collectionIdPattern.test(value.canonical_collection_id)))
    || !record(value.snapshot)) return;
  const s = value.snapshot;
  const network = readNetworkFacts(s.network);
  if (!network || !Array.isArray(s.devices) || s.devices.length > 2000 || !Array.isArray(s.nodes) || s.nodes.length > 64
    || !Array.isArray(s.port_forwards) || s.port_forwards.length > 256 || !texts(s.unsupported)) return;
  const devices = s.devices.map(readDevice);
  const nodes = s.nodes.map(readNode);
  const forwards = s.port_forwards.map(readForward);
  if (devices.some(d => !d) || nodes.some(n => !n) || forwards.some(f => !f)) return;
  return { snapshot_id: value.snapshot_id, collected_at: value.collected_at as string, device_count: value.device_count as number,
    node_count: value.node_count as number, canonical_collection_id: value.canonical_collection_id as string | null, network,
    devices: devices as Device[], nodes: nodes as Node[], port_forwards: forwards as Forward[], unsupported: [...s.unsupported as string[]] };
}

export function readConnectorDetail(value: unknown, site: string, id: string): { connector: Connector; latest_snapshot: Snapshot | null } | undefined {
  if (!record(value)) return;
  const connector = readConnector(value.connector, site, id);
  const snapshot = readSnapshot(value.latest_snapshot);
  if (!connector || snapshot === undefined) return;
  return { connector, latest_snapshot: snapshot };
}

export function readNetworks(value: unknown): Network[] | undefined {
  if (!record(value) || !Array.isArray(value.networks) || value.networks.length > 32) return;
  const items: Network[] = [];
  for (const n of value.networks) {
    if (!record(n) || !text(n.network_ref, 64) || !networkRefPattern.test(n.network_ref) || !text(n.name, 120)) return;
    items.push({ network_ref: n.network_ref, name: n.name });
  }
  return items;
}

// The writes the bridge forwards, rebuilt from an allowlist. Nothing else (no actor, no extra field) passes.
export type ConnectorWrite =
  | { action: "start"; site_id: string; provider: string; login: string }
  | { action: "verify"; site_id: string; connector_id: string; code: string }
  | { action: "networks" | "sync" | "disconnect"; site_id: string; connector_id: string }
  | { action: "network"; site_id: string; connector_id: string; network_ref: string }
  | { action: "reconnect"; site_id: string; connector_id: string; login: string };

const loginOk = (value: unknown): value is string => typeof value === "string" && value.trim().length >= 3 && value.length <= 254
  && !/[\x00-\x1f\x7f]/.test(value);

export function readConnectorWrite(value: unknown): ConnectorWrite | undefined {
  if (!record(value) || typeof value.site_id !== "string" || !siteIdPattern.test(value.site_id)) return;
  const site_id = value.site_id;
  const keys = Object.keys(value).sort().join(",");
  const id = typeof value.connector_id === "string" && connectorIdPattern.test(value.connector_id) ? value.connector_id : undefined;
  switch (value.action) {
    case "start":
      return keys === "action,login,provider,site_id" && typeof value.provider === "string" && providerIdPattern.test(value.provider)
        && loginOk(value.login) ? { action: "start", site_id, provider: value.provider, login: value.login.trim() } : undefined;
    case "verify":
      return keys === "action,code,connector_id,site_id" && id && typeof value.code === "string" && codePattern.test(value.code.trim())
        ? { action: "verify", site_id, connector_id: id, code: value.code.trim() } : undefined;
    case "networks": case "sync": case "disconnect":
      return keys === "action,connector_id,site_id" && id ? { action: value.action, site_id, connector_id: id } : undefined;
    case "network":
      return keys === "action,connector_id,network_ref,site_id" && id && typeof value.network_ref === "string"
        && networkRefPattern.test(value.network_ref) ? { action: "network", site_id, connector_id: id, network_ref: value.network_ref } : undefined;
    case "reconnect":
      return keys === "action,connector_id,login,site_id" && id && loginOk(value.login)
        ? { action: "reconnect", site_id, connector_id: id, login: value.login.trim() } : undefined;
    default:
      return;
  }
}

// The backend path and body for an allowed write. Bodies carry only the fields the backend contract names.
export function upstreamWrite(write: ConnectorWrite): { path: string; body: Record<string, string> } {
  const base = `/api/v1/sites/${encodeURIComponent(write.site_id)}/router-connectors`;
  switch (write.action) {
    case "start": return { path: base, body: { provider: write.provider, login: write.login } };
    case "verify": return { path: `${base}/${write.connector_id}/verify`, body: { code: write.code } };
    case "network": return { path: `${base}/${write.connector_id}/network`, body: { network_ref: write.network_ref } };
    case "reconnect": return { path: `${base}/${write.connector_id}/reconnect`, body: { login: write.login } };
    default: return { path: `${base}/${write.connector_id}/${write.action}`, body: {} };
  }
}

export type ConnectorEntitlement = "manage" | "read" | "denied" | "password-change";
export function connectorEntitlement(session: OperatorSession, site: string): ConnectorEntitlement {
  if (session.account.must_change_password) return "password-change";
  if (session.administrator) return "manage";
  const permissions = session.sites.find(entry => entry.site_id === site)?.permissions ?? [];
  if (!permissions.includes("inventory.read")) return "denied";
  return permissions.includes("ingestion.manage") ? "manage" : "read";
}

// Operator-facing explanations for backend refusal codes; an unknown code falls back to the HTTP status meaning.
const codeText: Record<string, string> = {
  sign_in_refused: "The provider did not accept this account identifier. Check it and try again.",
  verification_refused: "The verification code was not accepted. Check the latest code and try again.",
  invalid_code: "Enter the numeric verification code exactly as received.",
  invalid_login: "Enter the account email address or mobile number.",
  code_expired: "The verification request expired. Request a new code.",
  too_many_attempts: "Too many attempts. Request a new code.",
  not_awaiting_code: "This connector is not waiting for a verification code. Reload to see its state.",
  rate_limited: "The provider is limiting requests. Wait a few minutes and try again.",
  provider_unreachable: "The provider could not be reached. Try again later.",
  provider_error: "The provider returned an unexpected response. Try again later.",
  session_rejected: "The provider ended this session. Reconnect the router connector.",
  session_unreadable: "The stored session can no longer be used. Reconnect the router connector.",
  network_not_found: "That network is no longer available to this account.",
  sync_too_soon: "A synchronization ran within the last minute. Wait a moment and try again.",
  connector_not_active: "Select a network before synchronizing.",
  connector_not_ready: "Complete sign-in first.",
  connector_changed: "This connector changed in another session. The latest state is shown.",
  connector_limit: "This site already has the maximum number of router connectors.",
  connector_key_unavailable: "Router connectors are not configured on this Control Tower (no sealing key).",
  provider_unavailable: "This router provider is not available on this Control Tower.",
  ingestion_failed: "Inventory was collected but could not be stored. Try again shortly.",
  router_connectors_unavailable: "Router connectors are not available until the Control Tower database is upgraded.",
  bridge_unavailable: "The Control Tower did not answer in time, so the result is unknown. Reload to check the connector.",
  csrf_failed: "The request could not be verified for this session. Reload the page and try again.",
  session_expired: "Your operator session expired. Sign in again.",
  authentication_required: "Sign in with an operator account.",
  permission_denied: "Your access does not include managing router connectors for this site.",
};
const statusText: Record<number, string> = {
  400: "The request was refused.", 401: "Sign in with an operator account.", 403: "Access denied.",
  404: "The site or connector was not found.", 409: "This connector changed. Reload and try again.",
  413: "The request is too large.", 415: "The request must be JSON.", 422: "The request was refused. Check the values entered.",
  429: "Too many requests. Wait a moment and try again.",
};
export function connectorFailure(status: number, body: unknown): string {
  const code = record(body) && typeof body.code === "string" ? body.code : undefined;
  if (code && codeText[code]) return codeText[code];
  return statusText[status] ?? "Router connectors are unavailable. Try again shortly.";
}

export const statusLabel: Record<ConnectorStatus, string> = {
  verification_pending: "Waiting for verification code",
  network_selection: "Signed in: select a network",
  active: "Connected",
  reauthorization_required: "Sign-in required again",
  disconnected: "Disconnected",
};

export function flag(value: boolean | null, yes = "Yes", no = "No") {
  return value === null ? "Unknown" : value ? yes : no;
}
