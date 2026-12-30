import { apiOrigin } from "../../../lib/api-origin.ts";
import { operatorSessionCookie } from "../../../lib/operator-access.ts";
import { connectorIdPattern, readConnector, readConnectorDetail, readConnectorList, readConnectorWrite, readNetworks, readProviders,
  siteIdPattern, upstreamWrite } from "../../../lib/router-connectors.ts";

// Same-origin bridge for router connectors (EXPERIMENTAL). It forwards only the operator session cookie and, for
// writes, the request origin and session CSRF token. Write bodies are rebuilt from an allowlist without any actor;
// the backend derives the actor from the session and authorizes ingestion.manage for the site. Account identifiers
// and verification codes pass through to the backend once and are never logged, echoed or cached here. Replies are
// parsed for the requested site and connector; anything else is refused.
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxBodyBytes = 4096;
const maxReplyBytes = 4 * 1024 * 1024;
// Provider calls (sign-in, network listing, collection) can take tens of seconds; reads cannot.
const readTimeoutMs = 10_000;
const writeTimeoutMs = 90_000;

const refusals: Record<number, string> = {
  400: "The router connector request was refused",
  401: "Sign in to manage router connectors",
  403: "Access denied for this router connector request",
  404: "The site or router connector was not found",
  409: "The router connector changed or the change is not allowed",
  410: "The verification request expired",
  413: "The router connector request is too large",
  415: "The router connector request must be JSON",
  422: "The router connector request was refused",
  429: "Too many router connector requests",
  502: "The router provider returned an error",
  503: "Router connectors are unavailable",
};

function refuse(status: number, code?: string) {
  return Response.json({ detail: refusals[status] ?? refusals[400], ...(code ? { code } : {}) }, { status, headers: noStore });
}
function unavailable() {
  // Not the backend's own code: this answer means the bridge got no usable reply (timeout, transport or parse failure).
  return Response.json({ detail: "Router connectors did not answer", code: "bridge_unavailable" }, { status: 502, headers: noStore });
}

async function readLimited(stream: ReadableStream<Uint8Array> | null, limit: number) {
  const reader = stream?.getReader();
  if (!reader) return new Uint8Array();
  const body = new Uint8Array(limit);
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return body.slice(0, size);
      if (size + value.byteLength > limit) {
        void reader.cancel().catch(() => undefined);
        return undefined;
      }
      body.set(value, size);
      size += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
}

function json(bytes: Uint8Array) {
  try {
    return { value: JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown };
  } catch {
    return undefined;
  }
}

function crossSite(request: Request) {
  const fetchSite = request.headers.get("Sec-Fetch-Site");
  return fetchSite !== null && fetchSite !== "same-origin";
}

type Upstream = { status: number; value?: unknown; code?: string };
async function call(path: string, init: RequestInit, timeoutMs: number): Promise<Upstream | undefined> {
  const upstream = await fetch(`${apiOrigin().origin}${path}`, { ...init, cache: "no-store", redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
  if (upstream.headers.get("Content-Type")?.split(";", 1)[0].trim() !== "application/json" || upstream.status >= 504) {
    void upstream.body?.cancel().catch(() => undefined);
    return;
  }
  const bytes = await readLimited(upstream.body, maxReplyBytes);
  const reply = bytes && json(bytes);
  if (!reply) return;
  const body = reply.value as { code?: unknown } | null;
  const code = body && typeof body === "object" && typeof body.code === "string" && /^[a-z0-9_]{1,64}$/.test(body.code) ? body.code : undefined;
  return { status: upstream.status, value: reply.value, code };
}

// A provider or storage refusal keeps its status and code so the page can explain it; any other status is generic.
const clientStatus = (status: number) => (refusals[status] && status !== 200 && status !== 201 ? status : 400);

export async function GET(request: Request) {
  const url = new URL(request.url);
  const keys = [...url.searchParams.keys()];
  const view = url.searchParams.get("view");
  const site = url.searchParams.get("site_id");
  const connector = url.searchParams.get("connector_id");
  if (keys.some(key => key !== "view" && key !== "site_id" && key !== "connector_id") || keys.length !== new Set(keys).size) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  if (crossSite(request)) return refuse(403, "csrf_failed");
  const headers = { Accept: "application/json", Cookie: session };
  try {
    if (view === "providers" && site === null && connector === null) {
      const reply = await call("/api/v1/router-connectors/providers", { headers }, readTimeoutMs);
      if (!reply) return unavailable();
      if (reply.status !== 200) return refuse(clientStatus(reply.status), reply.code);
      const providers = readProviders(reply.value);
      return providers ? Response.json({ providers }, { headers: noStore }) : unavailable();
    }
    if (view !== null || site === null || !siteIdPattern.test(site) || (connector !== null && !connectorIdPattern.test(connector))) return refuse(400);
    const path = `/api/v1/sites/${encodeURIComponent(site)}/router-connectors${connector ? `/${connector}` : ""}`;
    const reply = await call(path, { headers }, readTimeoutMs);
    if (!reply) return unavailable();
    if (reply.status !== 200) return refuse(clientStatus(reply.status), reply.code);
    // A reply for another site or connector is never shown under the selected one.
    if (connector) {
      const detail = readConnectorDetail(reply.value, site, connector);
      return detail ? Response.json(detail, { headers: noStore }) : unavailable();
    }
    const connectors = readConnectorList(reply.value, site);
    return connectors ? Response.json({ site_id: site, connectors }, { headers: noStore }) : unavailable();
  } catch {
    return unavailable();
  }
}

export async function POST(request: Request) {
  if (new URL(request.url).search) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  const csrf = request.headers.get("X-OpenAssetWatch-CSRF");
  const origin = request.headers.get("Origin");
  if (!csrf || !/^[\x21-\x7e]{1,256}$/.test(csrf) || !origin || crossSite(request)) return refuse(403, "csrf_failed");
  if (request.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json") return refuse(415);
  const raw = await readLimited(request.body, maxBodyBytes).catch(() => undefined);
  if (!raw) return refuse(413);
  const parsed = json(raw);
  const write = parsed && readConnectorWrite(parsed.value);
  if (!write) return refuse(400);
  const { path, body } = upstreamWrite(write);
  try {
    const reply = await call(path, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json", Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf },
      body: JSON.stringify(body),
    }, writeTimeoutMs);
    if (!reply) return unavailable();
    if (reply.status !== 200 && reply.status !== 201) return refuse(clientStatus(reply.status), reply.code);
    if (write.action === "networks") {
      const networks = readNetworks(reply.value);
      return networks ? Response.json({ networks }, { headers: noStore }) : unavailable();
    }
    const value = reply.value as { connector?: unknown } | null;
    const connector = value && typeof value === "object" ? readConnector(value.connector, write.site_id,
      write.action === "start" ? undefined : write.connector_id) : undefined;
    return connector ? Response.json({ connector }, { status: reply.status, headers: noStore }) : unavailable();
  } catch {
    return unavailable();
  }
}
