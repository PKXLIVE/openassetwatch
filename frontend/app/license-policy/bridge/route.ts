import { apiOrigin } from "../../../lib/api-origin.ts";
import { licenseUpstream, readLicenseEvaluation, readLicenseFinding, readLicenseFindings, readLicensePolicy,
  readLicenseRevision, readLicenseWrite, type LicenseWrite } from "../../../lib/license-policy.ts";
import { operatorSessionCookie } from "../../../lib/operator-access.ts";

// EXPERIMENTAL same-origin bridge for license policy review and findings. It forwards only the operator session
// cookie, the request origin and the session CSRF token. Request bodies are rebuilt from an allowlist without any
// actor or evidence; replies are validated against the selected site and projected before they reach the browser.
const noStore = { "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" };
const maxBodyBytes = 16 * 1024;
const maxReplyBytes = 4 * 1024 * 1024;
const passed = [400, 401, 403, 404, 409, 413, 415, 422, 429];

function refuse(status: number, code?: string) {
  return Response.json({ detail: "License policy request refused", ...(code ? { code } : {}) }, { status, headers: noStore });
}
const unavailable = () => Response.json({ detail: "License policy is unavailable", code: "unavailable" },
  { status: 502, headers: noStore });

async function readLimited(stream: ReadableStream<Uint8Array> | null, limit: number) {
  const reader = stream?.getReader();
  if (!reader) return new Uint8Array();
  const parts: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) { void reader.cancel().catch(() => undefined); return undefined; }
      parts.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.byteLength; }
  return out;
}

function decode(bytes: Uint8Array) {
  try {
    return { value: JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown };
  } catch {
    return undefined;
  }
}

function project(write: LicenseWrite, value: unknown) {
  switch (write.op) {
    case "policy": return readLicensePolicy(value, write.site_id);
    case "findings": return readLicenseFindings(value, write.site_id);
    case "evaluate": return readLicenseEvaluation(value, write.site_id);
    case "close": return readLicenseFinding(value, write.site_id);
    default: return readLicenseRevision(value, write.site_id);
  }
}

export async function POST(request: Request) {
  if (new URL(request.url).search) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  const csrf = request.headers.get("X-OpenAssetWatch-CSRF");
  const origin = request.headers.get("Origin");
  const fetchSite = request.headers.get("Sec-Fetch-Site");
  if (!csrf || !/^[\x21-\x7e]{1,256}$/.test(csrf) || !origin || (fetchSite !== null && fetchSite !== "same-origin")) {
    return refuse(403, "csrf_failed");
  }
  if (request.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json") return refuse(415);
  const raw = await readLimited(request.body, maxBodyBytes).catch(() => undefined);
  if (!raw) return refuse(413);
  const parsed = decode(raw);
  const write = parsed && readLicenseWrite(parsed.value);
  if (!write) return refuse(400);
  const { path, payload } = licenseUpstream(write);
  try {
    const upstream = await fetch(new URL(path, apiOrigin()), {
      method: "POST", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(30_000),
      headers: { Accept: "application/json", Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf,
        ...(payload ? { "Content-Type": "application/json" } : {}) },
      body: payload ? JSON.stringify(payload) : undefined,
    });
    const type = upstream.headers.get("Content-Type")?.split(";", 1)[0].trim();
    if (upstream.status >= 500 || type !== "application/json") {
      void upstream.body?.cancel().catch(() => undefined);
      return unavailable();
    }
    const bytes = await readLimited(upstream.body, maxReplyBytes);
    const reply = bytes && decode(bytes);
    if (!reply) return unavailable();
    if (upstream.status !== 200) {
      const body = reply.value as { code?: unknown } | null;
      const code = body && typeof body === "object" && typeof body.code === "string" && /^[a-z_]{1,64}$/.test(body.code)
        ? body.code : undefined;
      return passed.includes(upstream.status) ? refuse(upstream.status, code) : unavailable();
    }
    const view = project(write, reply.value);
    return view ? Response.json(view, { headers: noStore }) : unavailable();
  } catch {
    return unavailable();
  }
}
