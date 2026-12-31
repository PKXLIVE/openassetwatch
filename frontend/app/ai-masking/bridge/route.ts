import { readMaskingPreview, readMaskingPreviewBody } from "../../../lib/ai-masking.ts";
import { apiOrigin } from "../../../lib/api-origin.ts";
import { operatorSessionCookie } from "../../../lib/operator-access.ts";

// The one same-origin operation that previews masked Advisor input (EXPERIMENTAL). It forwards only the operator
// session cookie, the request origin and the session CSRF token, with a body rebuilt from the allowlisted question,
// selected site, optional asset or finding, and a strictly checked masking policy. The backend authorizes the site
// and sends nothing to a model. A reply is passed on only if it is a preview for the requested site with
// placeholders and classes alone; anything else, such as a mapping or a value, is withheld.
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
// The largest valid request: 200 terms of 128 four-byte characters plus the question.
const maxBodyBytes = 128 * 1024;
const maxReplyBytes = 1024 * 1024;

const refusals: Record<number, string> = {
  400: "The masking preview request was refused",
  401: "Sign in to preview masking",
  403: "Access denied for this masking preview",
  404: "The selected site, asset or finding was not found",
  413: "The masking preview request is too large",
  415: "The masking preview request must be JSON",
  422: "The masking preview request was refused",
  429: "Too many masking preview requests",
};

function refuse(status: number, code?: string) {
  return Response.json({ detail: refusals[status] ?? refusals[400], ...(code ? { code } : {}) },
    { status: refusals[status] ? status : 400, headers: noStore });
}

function unavailable(code = "preview_unavailable") {
  const detail = code === "masking_verification_failed" ? "Masking could not be verified; nothing was shown"
    : "The masking preview is unavailable";
  return Response.json({ detail, code }, { status: 502, headers: noStore });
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

function replyCode(value: unknown) {
  const code = value && typeof value === "object" && !Array.isArray(value) ? (value as { code?: unknown }).code : undefined;
  return typeof code === "string" && /^[a-z_]{1,64}$/.test(code) ? code : undefined;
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
  const body = parsed && readMaskingPreviewBody(parsed.value);
  if (!body) return refuse(400);

  try {
    const origin = apiOrigin().origin;
    const upstream = await fetch(`${origin}/api/v1/ai/masking/preview`, {
      method: "POST", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(15_000),
      headers: { Accept: "application/json", "Content-Type": "application/json", Cookie: session, Origin: requestOrigin,
        "X-OpenAssetWatch-CSRF": csrf },
      body: JSON.stringify(body),
    });
    if (upstream.headers.get("Content-Type")?.split(";", 1)[0].trim() !== "application/json") {
      void upstream.body?.cancel().catch(() => undefined);
      return unavailable();
    }
    const bytes = await readLimited(upstream.body, maxReplyBytes);
    const reply = bytes && json(bytes);
    if (!reply) return unavailable();
    if (upstream.status === 200) {
      return readMaskingPreview(reply.value, body.site_id) ? Response.json(reply.value, { headers: noStore }) : unavailable();
    }
    const code = replyCode(reply.value);
    if (upstream.status >= 400 && upstream.status < 500) return refuse(upstream.status, code);
    return unavailable(code === "masking_verification_failed" ? code : undefined);
  } catch {
    return unavailable();
  }
}
