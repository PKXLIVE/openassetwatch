import { apiOrigin } from "../../../../lib/api-origin.ts";
import { operatorSessionCookie } from "../../../../lib/operator-access.ts";
import { notificationReadPath, notificationUpstream, readNotificationRead, readNotificationReply, readNotificationWrite,
  readNotificationWriteReply } from "../../../../lib/remediation-notification.ts";

// Same-origin bridge for remediation notifications (EXPERIMENTAL). It forwards only the operator session cookie, the
// request origin and, for writes, the session CSRF token. Write bodies are rebuilt from an allowlist without any
// actor, channel or address; the backend authorizes the site, session, CSRF and revision. Replies are passed on only
// after they are checked to belong to the selected site.
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxBodyBytes = 4096;
const maxReplyBytes = 512 * 1024;

const refusals: Record<number, string> = {
  400: "The notification request was refused",
  401: "Sign in to manage remediation notifications",
  403: "Access denied for this notification request",
  404: "The site or notification record was not found",
  409: "The notification settings changed or the action is not allowed",
  413: "The notification request is too large",
  415: "The notification request must be JSON",
  422: "The notification request was refused",
  429: "Too many notification requests",
};

function refuse(status: number, code?: string) {
  return Response.json({ detail: refusals[status] ?? refusals[400], ...(code ? { code } : {}) }, { status, headers: noStore });
}
function unavailable() {
  return Response.json({ detail: "Remediation notifications are unavailable", code: "notifications_unavailable" }, { status: 502, headers: noStore });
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

function relay(reply: Upstream) {
  return reply.status >= 400 && reply.status < 500 ? refuse(reply.status, reply.code) : unavailable();
}

export async function GET(request: Request) {
  const read = readNotificationRead(new URL(request.url).searchParams);
  if (!read) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  if (crossSite(request)) return refuse(403, "csrf_failed");
  try {
    const reply = await call(notificationReadPath(read), { headers: { Accept: "application/json", Cookie: session } });
    if (!reply) return unavailable();
    if (reply.status !== 200) return relay(reply);
    const value = readNotificationReply(read, reply.value);
    // A record from another site, or one in an unexpected shape, is never shown under the selected site.
    return value ? Response.json(value, { headers: noStore }) : unavailable();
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
  const write = parsed && readNotificationWrite(parsed.value);
  if (!write) return refuse(400);
  const { path, payload } = notificationUpstream(write);
  try {
    const reply = await call(path, { method: "POST", body: JSON.stringify(payload),
      headers: { Accept: "application/json", "Content-Type": "application/json", Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf } });
    if (!reply) return unavailable();
    if (reply.status !== 200 && reply.status !== 201) return relay(reply);
    const value = readNotificationWriteReply(write, reply.value);
    return value ? Response.json(value, { status: reply.status, headers: noStore }) : unavailable();
  } catch {
    return unavailable();
  }
}
