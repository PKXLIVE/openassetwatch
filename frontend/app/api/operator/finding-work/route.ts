import { apiOrigin } from "../../../../lib/api-origin.ts";
import { findingIdPattern, readWorkEvents, readWorkItem, readWorkWrite, siteIdPattern, workUpstream } from "../../../../lib/finding-work.ts";
import { operatorSessionCookie } from "../../../../lib/operator-access.ts";

// Same-origin bridge for one finding's remediation work item. It forwards only the operator session cookie, the
// request origin and, for writes, the session CSRF token. Bodies are rebuilt from an allowlist without any actor:
// the backend derives the actor from the session, authorizes work.update for the site and checks expected_revision.
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxBodyBytes = 4096;
const maxReplyBytes = 256 * 1024;

const refusals: Record<number, string> = {
  400: "The work request was refused",
  401: "Sign in to manage remediation work",
  403: "Access denied for this work request",
  404: "The finding or work item was not found",
  409: "The work item changed or the change is not allowed",
  413: "The work request is too large",
  415: "The work request must be JSON",
  422: "The work request was refused",
  429: "Too many work requests",
};

function refuse(status: number, code?: string) {
  return Response.json({ detail: refusals[status] ?? refusals[400], ...(code ? { code } : {}) }, { status, headers: noStore });
}
function unavailable() {
  return Response.json({ detail: "Work tracking is unavailable", code: "work_unavailable" }, { status: 502, headers: noStore });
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

export async function GET(request: Request) {
  const url = new URL(request.url);
  const site = url.searchParams.get("site_id") ?? "";
  const finding = url.searchParams.get("finding_id") ?? "";
  if ([...url.searchParams.keys()].some(key => key !== "site_id" && key !== "finding_id") || url.searchParams.getAll("site_id").length !== 1
    || url.searchParams.getAll("finding_id").length !== 1 || !siteIdPattern.test(site) || !findingIdPattern.test(finding)) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  if (crossSite(request)) return refuse(403, "csrf_failed");
  const headers = { Accept: "application/json", Cookie: session };
  try {
    const item = await call(`/api/v1/findings/${finding}/work-item`, { headers });
    if (!item) return unavailable();
    if (item.status === 404) return Response.json({ item: null, events: [] }, { headers: noStore });
    if (item.status !== 200) return refuse(item.status >= 400 && item.status < 500 ? item.status : 400, item.code);
    const work = readWorkItem(item.value, site, finding);
    // A work item recorded for another site is never shown under the selected one.
    if (!work) return refuse(404);
    const events = await call(`/api/v1/findings/${finding}/work-item/events?limit=50`, { headers });
    const history = events?.status === 200 ? readWorkEvents(events.value, site, finding) : undefined;
    const page = events?.value as { total?: unknown; truncated?: unknown; offset?: unknown } | undefined;
    if (!history || history.some(e => e.work_item_id !== work.work_item_id) || page?.offset !== 0 ||
        typeof page.total !== "number" || !Number.isSafeInteger(page.total) || page.total < history.length ||
        typeof page.truncated !== "boolean") return unavailable();
    return Response.json({ item: work, events: history, partial: page.truncated || page.total > history.length }, { headers: noStore });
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
  const write = parsed && readWorkWrite(parsed.value);
  if (!write) return refuse(400);
  const { path, payload } = workUpstream(write);
  try {
    const reply = await call(path, { method: "POST", body: JSON.stringify(payload),
      headers: { Accept: "application/json", "Content-Type": "application/json", Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf } });
    if (!reply) return unavailable();
    if (reply.status === 200 || reply.status === 201) {
      const item = readWorkItem(reply.value, write.site_id, write.finding_id);
      return item ? Response.json({ item }, { status: reply.status, headers: noStore }) : unavailable();
    }
    return reply.status >= 400 && reply.status < 500 ? refuse(reply.status, reply.code) : unavailable();
  } catch {
    return unavailable();
  }
}
