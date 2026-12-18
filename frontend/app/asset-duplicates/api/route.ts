import { apiOrigin } from "../../../lib/api-origin.ts";
import {
  duplicateReadPath, duplicateUpstream, readCandidateItem, readCandidatePage, readDuplicateQuery, readDuplicateWrite, readEvents,
  readMerge, readMergePage, readPreview, type DuplicateRead, type DuplicateWrite,
} from "../../../lib/asset-duplicates.ts";
import { operatorSessionCookie } from "../../../lib/operator-access.ts";

// Same-origin bridge for duplicate asset review. It forwards only the operator session cookie, the request origin and,
// for writes, the session CSRF token. Bodies are rebuilt from an allowlist without any actor; the backend authorizes
// the site, derives the actor from the session and checks revisions, preview digests and idempotency keys. Every
// reply is re-validated against the requested site before it is shown.
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxBodyBytes = 4096;
const maxReplyBytes = 1024 * 1024;

const refusals: Record<number, string> = {
  400: "The duplicate review request was refused",
  401: "Sign in to review duplicate assets",
  403: "Access denied for this duplicate review request",
  404: "The candidate or merge was not found",
  409: "The candidate changed or the merge is not allowed",
  413: "The request is too large",
  415: "The request must be JSON",
  422: "The duplicate review request was refused",
  429: "Too many requests",
};

function refuse(status: number, code?: string, reasons?: string[]) {
  return Response.json({ detail: refusals[status] ?? refusals[400], ...(code ? { code } : {}), ...(reasons ? { reasons } : {}) },
    { status: refusals[status] ? status : 400, headers: noStore });
}
function unavailable() {
  return Response.json({ detail: "Duplicate review is unavailable", code: "duplicates_unavailable" }, { status: 502, headers: noStore });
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

type Upstream = { status: number; value?: unknown; code?: string; reasons?: string[] };
async function call(path: string, init: RequestInit): Promise<Upstream | undefined> {
  const upstream = await fetch(`${apiOrigin().origin}${path}`, { ...init, cache: "no-store", redirect: "error", signal: AbortSignal.timeout(15_000) });
  if (upstream.status >= 500 || upstream.headers.get("Content-Type")?.split(";", 1)[0].trim() !== "application/json") {
    void upstream.body?.cancel().catch(() => undefined);
    return;
  }
  const bytes = await readLimited(upstream.body, maxReplyBytes);
  const reply = bytes && json(bytes);
  if (!reply) return;
  const body = reply.value as { code?: unknown; reasons?: unknown } | null;
  const code = body && typeof body === "object" && typeof body.code === "string" && /^[a-z_]{1,64}$/.test(body.code) ? body.code : undefined;
  const reasons = body && typeof body === "object" && Array.isArray(body.reasons)
    && body.reasons.length <= 16 && body.reasons.every(r => typeof r === "string" && /^[a-z0-9-]{1,64}$/.test(r))
    ? body.reasons as string[] : undefined;
  return { status: upstream.status, value: reply.value, code, reasons };
}

function shapeRead(read: DuplicateRead, value: unknown) {
  if (read.view === "candidates") return readCandidatePage(value, read.site_id);
  if (read.view === "preview") return readPreview(value, read.site_id, read.candidate_id, read.survivor_asset_id);
  if (read.view === "merges") return readMergePage(value, read.site_id);
  if (read.view === "merge") {
    const merge = readMerge(value, read.site_id);
    return merge && merge.merge_id === read.merge_id ? merge : undefined;
  }
  const events = readEvents(value, read.site_id);
  return events && { items: events };
}

function shapeWrite(write: DuplicateWrite, value: unknown) {
  if (write.action === "refresh") {
    const v = value as Record<string, unknown> | null;
    const counts = ["detected", "evidence_changed", "reopened", "superseded", "unchanged", "retired_reobserved"];
    return v && typeof v === "object" && v.site_id === write.site_id && counts.every(k => Number.isSafeInteger(v[k]))
      ? Object.fromEntries(counts.map(k => [k, v[k]])) : undefined;
  }
  if (write.action === "merge" || write.action === "revert") {
    const merge = readMerge(value, write.site_id);
    if (!merge) return;
    if (write.action === "revert" && merge.merge_id !== write.merge_id) return;
    if (write.action === "merge" && (merge.candidate_id !== write.candidate_id || merge.survivor_asset_id !== write.survivor_asset_id)) return;
    return merge;
  }
  const candidate = readCandidateItem(value, write.site_id);
  return candidate && candidate.candidate_id === write.candidate_id ? candidate : undefined;
}

export async function GET(request: Request) {
  const read = readDuplicateQuery(new URL(request.url).searchParams);
  if (!read) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  if (crossSite(request)) return refuse(403, "csrf_failed");
  try {
    const reply = await call(duplicateReadPath(read), { headers: { Accept: "application/json", Cookie: session } });
    if (!reply) return unavailable();
    if (reply.status !== 200) return reply.status >= 400 && reply.status < 500 ? refuse(reply.status, reply.code) : unavailable();
    // A reply for another site, candidate or survivor is never shown under the requested one.
    const shaped = shapeRead(read, reply.value);
    return shaped ? Response.json(shaped, { headers: noStore }) : unavailable();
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
  const write = parsed && readDuplicateWrite(parsed.value);
  if (!write) return refuse(400);
  const { path, payload } = duplicateUpstream(write);
  const headers: Record<string, string> = { Accept: "application/json", Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf };
  if (payload) headers["Content-Type"] = "application/json";
  try {
    const reply = await call(path, { method: "POST", headers, ...(payload ? { body: JSON.stringify(payload) } : {}) });
    if (!reply) return unavailable();
    if (reply.status === 200) {
      const shaped = shapeWrite(write, reply.value);
      return shaped ? Response.json(shaped, { headers: noStore }) : unavailable();
    }
    return reply.status >= 400 && reply.status < 500 ? refuse(reply.status, reply.code, reply.reasons) : unavailable();
  } catch {
    return unavailable();
  }
}
