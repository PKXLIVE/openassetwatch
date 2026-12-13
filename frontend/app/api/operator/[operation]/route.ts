import { apiOrigin } from "../../../../lib/api-origin.ts";

const operations = {
  "login-challenge": "GET",
  session: "GET",
  "advisor-configuration": "GET",
  login: "POST",
  logout: "POST",
  password: "POST",
} as const;

const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxBodyBytes = 4096;

function failure(status: number, detail: string) {
  return Response.json({ detail }, { status, headers: noStore });
}

async function readBody(request: Request) {
  const reader = request.body?.getReader();
  if (!reader) return new Uint8Array();
  const body = new Uint8Array(maxBodyBytes);
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return body.slice(0, size);
      if (size + value.byteLength > maxBodyBytes) {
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

async function proxy(request: Request, { params }: { params: Promise<{ operation: string }> }) {
  const { operation } = await params;
  const configuration = operation === "advisor-configuration";
  const writeConfig = configuration && request.method === "POST";
  if (!Object.hasOwn(operations, operation) || (!writeConfig && request.method !== operations[operation as keyof typeof operations])) {
    return failure(404, "Unknown operator operation");
  }
  if (new URL(request.url).search) return failure(400, "Operator operations do not take query parameters");

  try {
    const headers = new Headers({ Accept: "application/json" });
    for (const name of ["Cookie", "Origin", "X-OpenAssetWatch-CSRF"]) {
      const value = request.headers.get(name);
      if (value !== null) headers.set(name, value);
    }
    let body: Uint8Array<ArrayBuffer> | undefined;
    if (writeConfig || operation === "login" || operation === "password") {
      if (request.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json") {
        return failure(415, "Operator credentials must be sent as JSON");
      }
      body = await readBody(request);
      if (!body) return failure(413, "Operator request is too large");
      headers.set("Content-Type", "application/json");
    } else if (request.method === "POST") {
      const contents = await readBody(request);
      if (!contents) return failure(413, "Operator request is too large");
      if (contents.byteLength) return failure(400, "This operation does not accept a request body");
    }
    const upstream = await fetch(new URL(`/api/v1/auth/${operation}`, apiOrigin()), {
      method: request.method, cache: "no-store", redirect: "error", headers, body,
      signal: AbortSignal.timeout(10_000),
    });
    if (configuration) {
      if (!upstream.ok) return failure(upstream.status >= 500 ? 502 : upstream.status, "Configuration request refused");
      const { provider, model, revision } = await upstream.json();
      if (!Number.isSafeInteger(revision) || revision < 1 ||
          !(provider === "demo" && model === null || provider === "openai-compatible" &&
            typeof model === "string" && /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$/.test(model))) {
        return failure(502, "Invalid configuration response");
      }
      return Response.json({ provider, model, revision }, { headers: noStore });
    }
    const responseHeaders = new Headers(noStore);
    for (const cookie of upstream.headers.getSetCookie()) responseHeaders.append("Set-Cookie", cookie);
    // A session that ends or changes hands must not leave the previous operator's pages in the browser cache.
    if ((operation === "logout" || operation === "login") && upstream.ok) responseHeaders.set("Clear-Site-Data", '"cache"');
    const retryAfter = upstream.headers.get("Retry-After");
    if (upstream.status === 429 && retryAfter && /^\d{1,9}$/.test(retryAfter)) responseHeaders.set("Retry-After", retryAfter);
    if (upstream.status === 204) return new Response(null, { status: 204, headers: responseHeaders });
    if (upstream.headers.get("Content-Type")?.split(";", 1)[0] !== "application/json" || upstream.status >= 500) {
      return Response.json({ detail: "Operator authentication is unavailable" }, { status: 502, headers: responseHeaders });
    }
    responseHeaders.set("Content-Type", "application/json");
    return new Response(upstream.body, { status: upstream.status, headers: responseHeaders });
  } catch {
    return failure(502, "Operator authentication is unavailable");
  }
}

export { proxy as GET, proxy as POST };
