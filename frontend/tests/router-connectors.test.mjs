import assert from "node:assert/strict";
import test from "node:test";
import { GET, POST } from "../app/router-connectors/bridge/route.ts";
import { connectorEntitlement, connectorFailure, readConnector, readConnectorDetail, readConnectorList, readConnectorWrite,
  readNetworks, readProviders, routerConnectorsHref, upstreamWrite } from "../lib/router-connectors.ts";
import { operatorEntryTarget } from "../lib/operator-entry.ts";

const session = "__Host-oaw_session=" + "s".repeat(43);
const id = "rtc_" + "a".repeat(32);
const base = "https://oaw.test/router-connectors/bridge";
const login = "person@example.com";

const connector = (site = "site-a", extra = {}) => ({ connector_id: id, site_id: site, provider: "synthetic-mesh", status: "active",
  account_hint: "p***@example.com", network_ref: "net-1001", network_name: "Home", challenge_expires_at: null, sync_interval_seconds: 900,
  next_sync_at: "2026-12-30T01:00:00Z", last_attempt_at: "2026-12-30T00:45:00Z", last_success_at: "2026-12-30T00:45:00Z",
  last_error_code: null, consecutive_failures: 0, device_count: 2, node_count: 1, created_at: "2026-12-30T00:00:00Z",
  updated_at: "2026-12-30T00:45:00Z", ...extra });
const device = (extra = {}) => ({ mac: "02:00:5e:10:00:10", ip: "192.0.2.10", ips: ["192.0.2.10"], hostname: "laptop", nickname: null,
  manufacturer: "Example", device_type: null, online: true, connection_type: "wireless", guest: false, node_location: "Office", band: null,
  first_seen: null, last_seen: null, ...extra });
const snapshot = (extra = {}) => ({ snapshot_id: "rsn_" + "b".repeat(32), collected_at: "2026-12-30T00:45:00Z", snapshot_sha256: "c".repeat(64),
  device_count: 1, node_count: 0, canonical_collection_id: "col_" + "d".repeat(32), snapshot: { schema_version: "oaw.router-snapshot.v1",
    network: { network_ref: "net-1001", name: "Home", status: null, gateway_ip: "192.0.2.1", wan_ip: null, upnp_enabled: null,
      ipv6_enabled: null, wpa3_enabled: null, band_steering_enabled: null, dns_mode: null, guest_network: { enabled: null, name: null },
      firmware: { current: null, target: null, update_available: null } },
    nodes: [], devices: [device()], port_forwards: [], reservations: [], upnp_mappings: null, unsupported: ["upnp-mappings"], ...extra } });
const provider = { provider_id: "synthetic-mesh", display_name: "Synthetic", sign_in: "verification-code", login_hint: "hint",
  capabilities: ["devices"], unsupported: [], support_status: "synthetic", limitations: [] };

function post(body, headers = {}) {
  return new Request(base, { method: "POST", body: JSON.stringify(body), headers: { Cookie: session, Origin: "https://oaw.test",
    "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": "csrf-token", "Sec-Fetch-Site": "same-origin", ...headers } });
}
function get(query, headers = {}) {
  return new Request(`${base}?${query}`, { headers: { Cookie: session, "Sec-Fetch-Site": "same-origin", ...headers } });
}

test("parsers accept the closed vocabulary for the requested site only", () => {
  assert.equal(readConnector(connector(), "site-a").connector_id, id);
  assert.equal(readConnector(connector("site-b"), "site-a"), undefined);
  assert.equal(readConnector(connector(), "site-a", "rtc_" + "f".repeat(32)), undefined);
  assert.equal(readConnector(connector("site-a", { status: "rebooting" }), "site-a"), undefined);
  assert.equal(readConnector(connector("site-a", { network_name: "bad\u0000" }), "site-a"), undefined);
  assert.equal(readConnectorList({ site_id: "site-a", connectors: [connector()] }, "site-a").length, 1);
  assert.equal(readConnectorList({ site_id: "site-b", connectors: [] }, "site-a"), undefined);
  const detail = readConnectorDetail({ connector: connector(), latest_snapshot: snapshot() }, "site-a", id);
  assert.equal(detail.latest_snapshot.devices[0].hostname, "laptop");
  assert.equal(detail.latest_snapshot.network.upnp_enabled, null);
  assert.equal(readConnectorDetail({ connector: connector(), latest_snapshot: null }, "site-a", id).latest_snapshot, null);
  assert.equal(readConnectorDetail({ connector: connector(), latest_snapshot: snapshot({ devices: [device({ mac: "zz" })] }) }, "site-a", id), undefined);
  assert.deepEqual(readNetworks({ networks: [{ network_ref: "net-1", name: "Home" }] }), [{ network_ref: "net-1", name: "Home" }]);
  assert.equal(readNetworks({ networks: [{ network_ref: "../x", name: "Home" }] }), undefined);
  assert.equal(readProviders({ providers: [provider] }).length, 1);
  assert.equal(readProviders({ providers: [{ ...provider, sign_in: "password" }] }), undefined);
});

test("writes are rebuilt from an allowlist and never carry extra fields", () => {
  assert.deepEqual(readConnectorWrite({ action: "start", site_id: "site-a", provider: "synthetic-mesh", login: ` ${login} ` }),
    { action: "start", site_id: "site-a", provider: "synthetic-mesh", login });
  assert.equal(readConnectorWrite({ action: "start", site_id: "site-a", provider: "synthetic-mesh", login, actor: "x" }), undefined);
  assert.equal(readConnectorWrite({ action: "verify", site_id: "site-a", connector_id: id, code: "12ab" }), undefined);
  assert.equal(readConnectorWrite({ action: "reboot", site_id: "site-a", connector_id: id }), undefined);
  assert.equal(readConnectorWrite({ action: "sync", site_id: "../x", connector_id: id }), undefined);
  assert.deepEqual(upstreamWrite({ action: "verify", site_id: "site-a", connector_id: id, code: "123456" }),
    { path: `/api/v1/sites/site-a/router-connectors/${id}/verify`, body: { code: "123456" } });
  assert.deepEqual(upstreamWrite({ action: "disconnect", site_id: "site-a", connector_id: id }),
    { path: `/api/v1/sites/site-a/router-connectors/${id}/disconnect`, body: {} });
});

test("entitlement, failures, link and entry route", () => {
  const sessionWith = (permissions, administrator = false) => ({ administrator, account: { must_change_password: false },
    sites: [{ site_id: "site-a", permissions }] });
  assert.equal(connectorEntitlement(sessionWith([], true), "site-a"), "manage");
  assert.equal(connectorEntitlement(sessionWith(["inventory.read"]), "site-a"), "read");
  assert.equal(connectorEntitlement(sessionWith(["findings.read"]), "site-a"), "denied");
  assert.match(connectorFailure(400, { code: "verification_refused" }), /verification code was not accepted/);
  assert.match(connectorFailure(418, {}), /unavailable/);
  assert.match(connectorFailure(502, { code: "bridge_unavailable" }), /result is unknown/);
  assert.equal(routerConnectorsHref("site-a"), "/router-connectors?site=site-a");
  assert.equal(operatorEntryTarget("/router-connectors", "?site=site-a"), "/router-connectors?site=site-a");
  assert.equal(operatorEntryTarget("/router-connectors/bridge", ""), "/");
});

test("GET forwards only the session and parses the reply for the requested site", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async url => Response.json(String(url).includes(id)
    ? { connector: connector(), latest_snapshot: snapshot() } : { site_id: "site-a", connectors: [connector()] }));
  const list = await GET(get("site_id=site-a", { Authorization: "Bearer x", "X-OpenAssetWatch-CSRF": "x" }));
  assert.equal(list.status, 200);
  assert.equal(list.headers.get("Cache-Control"), "no-store");
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.match(String(url), /\/api\/v1\/sites\/site-a\/router-connectors$/);
  assert.deepEqual(options.headers, { Accept: "application/json", Cookie: session });
  assert.equal((await GET(get(`site_id=site-a&connector_id=${id}`))).status, 200);
  assert.equal((await GET(get("site_id=site-a&extra=1"))).status, 400);
  assert.equal((await GET(get("site_id=site-a", { "Sec-Fetch-Site": "cross-site" }))).status, 403);
  assert.equal(upstream.mock.callCount(), 2);
});

test("GET refuses a reply for another site", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ site_id: "site-b", connectors: [connector("site-b")] }));
  const reply = await GET(get("site_id=site-a"));
  assert.equal(reply.status, 502);
  assert.equal((await reply.json()).code, "bridge_unavailable");
});

test("POST forwards the rebuilt body with origin and CSRF, and keeps the refusal code", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({ connector: connector("site-a", { status: "verification_pending" }) },
    { status: 201 }));
  const reply = await POST(post({ action: "start", site_id: "site-a", provider: "synthetic-mesh", login }));
  assert.equal(reply.status, 201);
  const text = await reply.text();
  assert.ok(!text.includes(login), "the identifier is never echoed");
  const [url, options] = upstream.mock.calls[0].arguments;
  assert.match(String(url), /\/api\/v1\/sites\/site-a\/router-connectors$/);
  assert.deepEqual(JSON.parse(options.body), { provider: "synthetic-mesh", login });
  assert.equal(options.headers["X-OpenAssetWatch-CSRF"], "csrf-token");
  t.mock.restoreAll();
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "internal detail", code: "verification_refused" }, { status: 400 }));
  const refused = await POST(post({ action: "verify", site_id: "site-a", connector_id: id, code: "123456" }));
  assert.equal(refused.status, 400);
  const body = await refused.json();
  assert.equal(body.code, "verification_refused");
  assert.ok(!JSON.stringify(body).includes("internal detail"));
  assert.ok(!JSON.stringify(body).includes("123456"));
  t.mock.restoreAll();
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "x", code: "provider_unreachable" }, { status: 502 }));
  const unreachable = await POST(post({ action: "sync", site_id: "site-a", connector_id: id }));
  assert.equal((await unreachable.json()).code, "provider_unreachable");
});

test("POST refuses without CSRF, from another site, with unknown actions or oversized bodies", async t => {
  const upstream = t.mock.method(globalThis, "fetch", async () => Response.json({}));
  const sync = { action: "sync", site_id: "site-a", connector_id: id };
  assert.equal((await POST(post(sync, { "X-OpenAssetWatch-CSRF": "" }))).status, 403);
  assert.equal((await POST(post(sync, { "Sec-Fetch-Site": "cross-site" }))).status, 403);
  assert.equal((await POST(post({ ...sync, action: "reboot" }))).status, 400);
  assert.equal((await POST(post({ ...sync, login: "x".repeat(5000) }))).status, 413);
  assert.equal((await POST(new Request(base, { method: "POST", body: "{}", headers: { Origin: "https://oaw.test" } }))).status, 401);
  assert.equal(upstream.mock.callCount(), 0);
});
