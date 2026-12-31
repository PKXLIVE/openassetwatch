import { apiOrigin } from "../../../lib/api-origin.ts";
import { operatorSessionCookie } from "../../../lib/operator-access.ts";
import { readValuesReply, readValuesRequest, valuesUpstreamPath } from "../../../lib/scoped-query-values.ts";

// Same-origin bridge for scoped value completion (EXPERIMENTAL; proposed route, not yet linked from navigation).
// It forwards only the operator session cookie and a query rebuilt from the allowlist. The backend proves the
// operator's current site grants for every request; nothing is cached here or upstream.
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxReplyBytes = 64 * 1024;

const refusals: Record<number, string> = {
  400: "The value request was refused",
  401: "Sign in to see filter values",
  403: "Access denied for this value request",
  404: "Filter values were not found",
  429: "Too many value requests",
};

function refuse(status: number, code?: string) {
  const known = Object.hasOwn(refusals, status) ? status : 400;
  return Response.json({ detail: refusals[known], ...(code ? { code } : {}) }, { status: known, headers: noStore });
}
function unavailable() {
  return Response.json({ detail: "Filter values are unavailable", code: "values_unavailable" }, { status: 502, headers: noStore });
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

function crossSite(request: Request) {
  const fetchSite = request.headers.get("Sec-Fetch-Site");
  return fetchSite !== null && fetchSite !== "same-origin";
}

export async function GET(request: Request) {
  const asked = readValuesRequest(new URL(request.url).searchParams);
  if (!asked) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  if (crossSite(request)) return refuse(403, "csrf_failed");
  try {
    const upstream = await fetch(`${apiOrigin().origin}${valuesUpstreamPath(asked)}`, {
      headers: { Accept: "application/json", Cookie: session }, cache: "no-store", redirect: "error", signal: AbortSignal.timeout(5_000),
    });
    if (upstream.status >= 500 || upstream.headers.get("Content-Type")?.split(";", 1)[0].trim() !== "application/json") {
      void upstream.body?.cancel().catch(() => undefined);
      return unavailable();
    }
    const bytes = await readLimited(upstream.body, maxReplyBytes);
    if (!bytes) return unavailable();
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      return unavailable();
    }
    if (upstream.status !== 200) {
      const body = parsed as { code?: unknown } | null;
      const code = body && typeof body === "object" && typeof body.code === "string" && /^[a-z_]{1,64}$/.test(body.code) ? body.code : undefined;
      return upstream.status >= 400 && upstream.status < 500 ? refuse(upstream.status, code) : unavailable();
    }
    const answer = readValuesReply(parsed, asked);
    if (!answer) return unavailable();
    return Response.json({ entity: asked.entity, field: asked.field, prefix: answer.prefix, limit: asked.limit, filters: asked.filters, values: answer.values,
      counted: answer.counted, truncated: answer.truncated, matched_total: answer.matchedTotal }, { headers: noStore });
  } catch {
    return unavailable();
  }
}
