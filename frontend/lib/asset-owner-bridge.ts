import { apiOrigin } from "./api-origin.ts";

// Server-side helpers for the asset ownership bridge: bounded bodies, strict JSON, same-origin checks and a
// no-redirect, no-cache upstream call whose server detail never reaches the browser.

export const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
export const maxBodyBytes = 4096;
const maxReplyBytes = 512 * 1024;

const refusals: Record<number, string> = {
  400: "The ownership request was refused",
  401: "Sign in to view asset owners",
  403: "Access denied for this ownership request",
  404: "The site, asset or owner was not found",
  409: "The owners changed or the change is not allowed",
  413: "The ownership request is too large",
  415: "The ownership request must be JSON",
  422: "The ownership request was refused",
  429: "Too many ownership requests",
};

export function refuse(status: number, code?: string) {
  return Response.json({ detail: refusals[status] ?? refusals[400], ...(code ? { code } : {}) }, { status, headers: noStore });
}

export function unavailable() {
  return Response.json({ detail: "Asset ownership is unavailable", code: "ownership_unavailable" }, { status: 502, headers: noStore });
}

export async function readLimited(stream: ReadableStream<Uint8Array> | null, limit: number) {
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

export function json(bytes: Uint8Array) {
  try {
    return { value: JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown };
  } catch {
    return undefined;
  }
}

export function crossSite(request: Request) {
  const fetchSite = request.headers.get("Sec-Fetch-Site");
  return fetchSite !== null && fetchSite !== "same-origin";
}

export type Upstream = { status: number; value?: unknown; code?: string };

export async function call(path: string, init: RequestInit): Promise<Upstream | undefined> {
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

// A refusal relayed by status and machine code only; anything else from the server stays behind.
export function relay(reply: Upstream) {
  return reply.status >= 400 && reply.status < 500 ? refuse(reply.status, reply.code) : unavailable();
}
