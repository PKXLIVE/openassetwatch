import { apiOrigin } from "../../../../lib/api-origin.ts";
import { operatorSessionCookie } from "../../../../lib/operator-access.ts";
import { findingIdPattern, readRetest, readRetestEvents, readRetestList, readRetestWrite, retestUpstream,
  siteIdPattern } from "../../../../lib/remediation-retest.ts";

// Same-origin bridge for the remediation retest queue (EXPERIMENTAL). It forwards only the operator session cookie, the
// request origin and the session CSRF token. Bodies are rebuilt from an allowlist without any actor; the backend derives
// the actor from the session, authorizes the site and checks revisions and leases. Every answer is re-validated for the
// selected site before it is returned, and upstream refusal text is never passed through.
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxBodyBytes = 8192;
const maxReplyBytes = 512 * 1024;

const refusals: Record<number, string> = {
  400: "The retest request was refused",
  401: "Sign in to use the retest queue",
  403: "Access denied for this retest request",
  404: "The finding or retest was not found",
  409: "The retest changed or the change is not allowed",
  413: "The retest request is too large",
  415: "The retest request must be JSON",
  422: "The retest request was refused",
  429: "Too many retest requests",
};

function refuse(status: number, code?: string) {
  return Response.json({ detail: refusals[status] ?? refusals[400], ...(code ? { code } : {}) }, { status, headers: noStore });
}
function unavailable() {
  return Response.json({ detail: "The retest queue is unavailable", code: "retest_unavailable" }, { status: 502, headers: noStore });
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

const count = (value: unknown) => Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) <= 10_000;

// Rebuild the answer for the selected site, or report the queue unavailable.
function answer(action: string, site: string, request: string | undefined, value: unknown) {
  const body = value && typeof value === "object" ? value as Record<string, unknown> : {};
  if (action === "query") {
    const page = readRetestList(value, site);
    return page && { site_id: site, ...page };
  }
  if (action === "reconcile") {
    if (body.site_id !== site || !count(body.lease_expired) || !count(body.exhausted) || !count(body.superseded)) return;
    return { site_id: site, lease_expired: body.lease_expired, exhausted: body.exhausted, superseded: body.superseded };
  }
  if (action === "claim" && body.request === null) return { request: null };
  const item = readRetest(body.request, site);
  if (!item || (request && item.request_id !== request)) return;
  if (action === "view") {
    const events = readRetestEvents(body.events, site, item.request_id);
    const total = body.events_total;
    if (!events || !Number.isSafeInteger(total) || (total as number) < events.length || typeof body.events_truncated !== "boolean"
      || body.events_truncated !== (total as number) > events.length) return;
    return { request: item, events, events_total: total, events_truncated: body.events_truncated };
  }
  if (action === "create") return typeof body.replayed === "boolean" ? { request: item, replayed: body.replayed } : undefined;
  return { request: item };
}

// The finding guard: the status and update time a new request must name, read for the selected site only.
export async function GET(request: Request) {
  const url = new URL(request.url);
  const site = url.searchParams.get("site_id") ?? "";
  const finding = url.searchParams.get("finding_id") ?? "";
  if ([...url.searchParams.keys()].some(key => key !== "site_id" && key !== "finding_id") || url.searchParams.getAll("site_id").length !== 1
    || url.searchParams.getAll("finding_id").length !== 1 || !siteIdPattern.test(site) || !findingIdPattern.test(finding)) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  if (crossSite(request)) return refuse(403, "csrf_failed");
  try {
    const reply = await call(`/api/v1/findings/${finding}`, { headers: { Accept: "application/json", Cookie: session } });
    if (!reply) return unavailable();
    if (reply.status !== 200) return reply.status >= 400 && reply.status < 500 ? refuse(reply.status, reply.code) : unavailable();
    const f = reply.value as Record<string, unknown> | null;
    if (!f || f.site_id !== site) return refuse(404);
    if (f.finding_id !== finding || typeof f.status !== "string" || typeof f.updated_at !== "string" || !Number.isFinite(Date.parse(f.updated_at))
      || typeof f.title !== "string") return unavailable();
    return Response.json({ finding: { finding_id: finding, site_id: site, status: f.status, updated_at: f.updated_at, title: f.title.slice(0, 300) } },
      { headers: noStore });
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
  const write = parsed && readRetestWrite(parsed.value);
  if (!write) return refuse(400);
  const { path, payload } = retestUpstream(write);
  try {
    const reply = await call(path, { method: "POST", body: JSON.stringify(payload),
      headers: { Accept: "application/json", "Content-Type": "application/json", Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf } });
    if (!reply) return unavailable();
    if (reply.status === 200 || reply.status === 201) {
      const result = answer(write.action, write.site_id, write.request_id, reply.value);
      return result ? Response.json(result, { status: reply.status, headers: noStore }) : unavailable();
    }
    return reply.status >= 400 && reply.status < 500 ? refuse(reply.status, reply.code) : unavailable();
  } catch {
    return unavailable();
  }
}
