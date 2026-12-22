import { apiOrigin } from "../../../lib/api-origin.ts";
import { operatorSessionCookie } from "../../../lib/operator-access.ts";
import { readMutationWatch, readToggleWrite, readWatchList, readWatchView, siteIdPattern, watchIdPattern } from "../../../lib/web-monitoring.ts";

// Same-origin bridge for web page monitoring (EXPERIMENTAL). It forwards only the operator session cookie and, for
// writes, the request origin and session CSRF token. Write bodies are rebuilt from an allowlist without any actor;
// the backend derives the actor from the session, authorizes exposure.manage and scope.read for the site and checks
// expected_revision. Replies are parsed for the requested site and watch; anything else is refused. Recording
// captures and creating watches are API-only.
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxBodyBytes = 4096;
const maxReplyBytes = 4 * 1024 * 1024;

const refusals: Record<number, string> = {
  400: "The monitoring request was refused",
  401: "Sign in to view web monitoring",
  403: "Access denied for this monitoring request",
  404: "The site or watch was not found",
  409: "The watch changed or the change is not allowed",
  413: "The monitoring request is too large",
  415: "The monitoring request must be JSON",
  422: "The monitoring request was refused",
};

function refuse(status: number, code?: string) {
  return Response.json({ detail: refusals[status] ?? refusals[400], ...(code ? { code } : {}) }, { status, headers: noStore });
}
function unavailable() {
  return Response.json({ detail: "Web monitoring is unavailable", code: "web_monitoring_unavailable" }, { status: 502, headers: noStore });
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
async function call(path: string, init: RequestInit): Promise<Upstream | undefined> {
  const upstream = await fetch(`${apiOrigin().origin}${path}`, { ...init, cache: "no-store", redirect: "error", signal: AbortSignal.timeout(10_000) });
  if (upstream.status >= 500 || upstream.headers.get("Content-Type")?.split(";", 1)[0].trim() !== "application/json") {
    void upstream.body?.cancel().catch(() => undefined);
    return;
  }
  const bytes = await readLimited(upstream.body, maxReplyBytes);
  const reply = bytes && json(bytes);
  if (!reply) return;
  const body = reply.value as { code?: unknown } | null;
  const code = body && typeof body === "object" && typeof body.code === "string" && /^[a-z_]{1,64}$/.test(body.code) ? body.code : undefined;
  return { status: upstream.status, value: reply.value, code };
}

const clientStatus = (status: number) => (status >= 400 && status < 500 && refusals[status] ? status : 400);

export async function GET(request: Request) {
  const url = new URL(request.url);
  const keys = [...url.searchParams.keys()];
  const site = url.searchParams.get("site_id") ?? "";
  const watch = url.searchParams.get("watch_id");
  if (keys.some(key => key !== "site_id" && key !== "watch_id") || keys.length !== new Set(keys).size || !siteIdPattern.test(site)
    || (watch !== null && !watchIdPattern.test(watch))) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  if (crossSite(request)) return refuse(403, "csrf_failed");
  const headers = { Accept: "application/json", Cookie: session };
  const path = `/api/v1/sites/${encodeURIComponent(site)}/web-monitoring/watches`;
  try {
    const reply = await call(watch === null ? `${path}?limit=200` : `${path}/${watch}`, { headers });
    if (!reply) return unavailable();
    if (reply.status !== 200) return refuse(clientStatus(reply.status), reply.code);
    const parsed = watch === null ? readWatchList(reply.value, site) : readWatchView(reply.value, site, watch);
    // A reply for another site or watch is never shown under the selected one.
    if (!parsed) return unavailable();
    return Response.json(parsed, { headers: noStore });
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
  const write = parsed && readToggleWrite(parsed.value);
  if (!write) return refuse(400);
  try {
    const reply = await call(`/api/v1/sites/${encodeURIComponent(write.site_id)}/web-monitoring/watches/${write.watch_id}/${write.action}`, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json", Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf },
      body: JSON.stringify({ expected_revision: write.expected_revision, reason: write.reason }),
    });
    if (!reply) return unavailable();
    if (reply.status !== 200) return refuse(clientStatus(reply.status), reply.code);
    const watch = readMutationWatch(reply.value, write.site_id, write.watch_id);
    if (!watch) return unavailable();
    return Response.json({ watch }, { headers: noStore });
  } catch {
    return unavailable();
  }
}
