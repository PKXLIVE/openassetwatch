import { apiOrigin } from "../../../lib/api-origin.ts";
import { operatorSessionCookie } from "../../../lib/operator-access.ts";
import { maxWriteBodyBytes, readFindingView, readHistory, readList, readPreview, readRecord, readReviewRead, readReviewWrite,
  reviewUpstream } from "../../../lib/suppression-review.ts";

// Same-origin bridge for reviewed false-positive suppression. It forwards only the operator session cookie, the
// request origin and, for writes, the session CSRF token and Idempotency-Key. Bodies are rebuilt from an allowlist
// without any actor; replies are rebuilt by strict readers and anything recorded for another site is never shown.
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
// Exactly the largest valid write (see maxWriteBodyBytes); this bridge's only. No other route's limit changes.
const maxBodyBytes = maxWriteBodyBytes;
const maxReplyBytes = 512 * 1024;

const refusals: Record<number, string> = {
  400: "The suppression review request was refused",
  401: "Sign in to review suppressions",
  403: "Access denied for this suppression review",
  404: "The finding or suppression review was not found",
  409: "The suppression review changed or the change is not allowed",
  413: "The suppression review request is too large",
  415: "The suppression review request must be JSON",
  422: "The suppression review request was refused",
  429: "Too many suppression review requests",
};

function refuse(status: number, code?: string) {
  return Response.json({ detail: refusals[status] ?? refusals[400], ...(code ? { code } : {}) }, { status, headers: noStore });
}
function unavailable() {
  return Response.json({ detail: "Suppression review is unavailable", code: "review_unavailable" }, { status: 502, headers: noStore });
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

// The flat field stays for compatibility; the nested one is what the page's preview reader requires.
function limitedPreview(value: ReturnType<typeof readPreview>) {
  return value && { ...value, limits: { max_lifetime_days: value.max_lifetime_days } };
}
function scopedHistory(value: ReturnType<typeof readHistory>, site: string) {
  return value && { items: value.items.map(item => ({ ...item, site_id: site })), total: value.total };
}
function scopedList(value: ReturnType<typeof readList>, site: string) {
  return value && { ...value, site_id: site };
}

export async function GET(request: Request) {
  const read = readReviewRead(new URL(request.url).searchParams);
  if (!read) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  if (crossSite(request)) return refuse(403, "csrf_failed");
  try {
    const reply = await call(read.path, { headers: { Accept: "application/json", Cookie: session } });
    if (!reply) return unavailable();
    if (reply.status !== 200) return relay(reply);
    const site = read.site_id;
    // Each reply is rebuilt by its strict reader, then given back only the verified context that same reader requires
    // when the page decodes it again: the nested lifetime limit, the requested site on each history event, and the
    // requested site on a list. Nothing else from upstream crosses the bridge.
    const value = read.op === "list" ? scopedList(readList(reply.value, site), site)
      : read.op === "finding" ? readFindingView(reply.value, site, read.finding_id!)
      : read.op === "preview" ? limitedPreview(readPreview(reply.value, site, read.finding_id!))
      : read.op === "detail" ? readRecord(reply.value, site)
      : scopedHistory(readHistory(reply.value, site, read.review_id!), site);
    if (!value || (read.op === "detail" && (value as { review_id: string }).review_id !== read.review_id)) return unavailable();
    return Response.json(value, { headers: noStore });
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
  const write = parsed && readReviewWrite(parsed.value);
  if (!write) return refuse(400);
  const { path, key, payload } = reviewUpstream(write);
  try {
    const reply = await call(path, { method: "POST", body: JSON.stringify(payload), headers: { Accept: "application/json",
      "Content-Type": "application/json", Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf, "Idempotency-Key": key } });
    if (!reply) return unavailable();
    if (reply.status !== 200) return relay(reply);
    const body = reply.value as { review?: unknown; replayed?: unknown } | null;
    const finding = typeof write.fields.finding_id === "string" ? write.fields.finding_id : undefined;
    const review = readRecord(body?.review, write.site_id, finding);
    if (!review || typeof body?.replayed !== "boolean" || (write.review_id && review.review_id !== write.review_id)) return unavailable();
    return Response.json({ review, replayed: body.replayed }, { headers: noStore });
  } catch {
    return unavailable();
  }
}
