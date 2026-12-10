import { readAdvisorQueryBody } from "../../../../lib/advisor.ts";
import { apiOrigin } from "../../../../lib/api-origin.ts";
import { operatorSessionCookie } from "../../../../lib/operator-access.ts";

// The one same-origin operation that asks the Advisor. It forwards only the operator session cookie, the
// request origin and the session CSRF token, with a body rebuilt from the allowlisted question, selected site
// and optional finding. The backend authorizes the site and answers with its deterministic local provider.
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxBodyBytes = 4096;
const maxReplyBytes = 256 * 1024;

const refusals: Record<number, string> = {
  400: "The Advisor request was refused",
  401: "Sign in to ask the Advisor",
  403: "Access denied for this Advisor request",
  404: "The selected site or finding was not found",
  413: "The Advisor request is too large",
  415: "The Advisor request must be JSON",
  422: "The Advisor request was refused",
  429: "Too many Advisor requests",
};

function refuse(status: number, code?: string) {
  return Response.json({ detail: refusals[status] ?? refusals[400], ...(code ? { code } : {}) }, { status, headers: noStore });
}

function unavailable() {
  return Response.json({ detail: "The Advisor is unavailable", code: "advisor_unavailable" }, { status: 502, headers: noStore });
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

export async function POST(request: Request) {
  if (new URL(request.url).search) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  const csrf = request.headers.get("X-OpenAssetWatch-CSRF");
  const requestOrigin = request.headers.get("Origin");
  const fetchSite = request.headers.get("Sec-Fetch-Site");
  if (!csrf || !/^[\x21-\x7e]{1,256}$/.test(csrf) || !requestOrigin || (fetchSite !== null && fetchSite !== "same-origin")) {
    return refuse(403, "csrf_failed");
  }
  if (request.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json") return refuse(415);
  const raw = await readLimited(request.body, maxBodyBytes).catch(() => undefined);
  if (!raw) return refuse(413);
  const parsed = json(raw);
  const body = parsed && readAdvisorQueryBody(parsed.value);
  if (!body) return refuse(400);

  try {
    const origin = apiOrigin().origin;
    const upstream = await fetch(`${origin}/api/v1/ai/advisor/query`, {
      method: "POST", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(15_000),
      headers: { Accept: "application/json", "Content-Type": "application/json", Cookie: session, Origin: requestOrigin,
        "X-OpenAssetWatch-CSRF": csrf },
      body: JSON.stringify(body),
    });
    if (upstream.status >= 500 || upstream.headers.get("Content-Type")?.split(";", 1)[0].trim() !== "application/json") {
      void upstream.body?.cancel().catch(() => undefined);
      return unavailable();
    }
    const bytes = await readLimited(upstream.body, maxReplyBytes);
    const reply = bytes && json(bytes);
    if (!reply) return unavailable();
    if (upstream.status === 200) return Response.json(reply.value, { headers: noStore });
    const code = reply.value && typeof reply.value === "object" && typeof (reply.value as { code?: unknown }).code === "string"
      && /^[a-z_]{1,64}$/.test((reply.value as { code: string }).code) ? (reply.value as { code: string }).code : undefined;
    if (upstream.status >= 400 && upstream.status < 500) return refuse(upstream.status, code);
    return unavailable();
  } catch {
    return unavailable();
  }
}
