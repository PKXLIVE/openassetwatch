import { apiOrigin } from "../../../../lib/api-origin.ts";
import { operatorSessionCookie, readOperatorSession } from "../../../../lib/operator-access.ts";

const operations = {
  "login-challenge": "GET",
  session: "GET",
  "advisor-configuration": "GET",
  login: "POST",
  logout: "POST",
  password: "POST",
  reauthenticate: "POST",
} as const;

const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxBodyBytes = 4096;
// The backend's bound on a submitted password (operator_access.MAX_PASSWORD_INPUT).
const maxPasswordInput = 1024;
// Refusal codes a password confirmation may report; anything else becomes a fixed refusal without detail.
const reauthenticationCodes = new Set(["invalid_credentials", "session_expired", "authentication_required", "csrf_failed",
  "rate_limited", "authentication_busy", "ambiguous_principal"]);
const reauthenticationPassed = [400, 401, 403, 409, 413, 415, 422, 429];

function failure(status: number, detail: string) {
  return Response.json({ detail }, { status, headers: noStore });
}

function refusal(status: number, code?: string, headers: HeadersInit = noStore) {
  return Response.json({ detail: "Password confirmation refused", ...(code ? { code } : {}) }, { status, headers });
}

// Exactly {"password": "<1 to 1024 characters>"} as strict UTF-8 JSON; the password is rebuilt, never forwarded as sent.
function readPasswordConfirmation(bytes: Uint8Array) {
  try {
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
    const keys = Object.keys(value);
    const password = (value as { password?: unknown }).password;
    return keys.length === 1 && keys[0] === "password" && typeof password === "string" && password.length > 0
      && password.length <= maxPasswordInput ? password : undefined;
  } catch {
    return undefined;
  }
}

// Step-up password confirmation for the current session. Forwards only the one session cookie, the request origin and
// the session CSRF token, rebuilds the body from the password alone and returns only a validated session view (with
// the rotated cookie) or a refusal code. Neither the password nor upstream refusal text is ever echoed or logged.
async function reauthenticate(request: Request) {
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refusal(401, "authentication_required");
  const csrf = request.headers.get("X-OpenAssetWatch-CSRF");
  const origin = request.headers.get("Origin");
  const fetchSite = request.headers.get("Sec-Fetch-Site");
  if (!csrf || !/^[\x21-\x7e]{1,256}$/.test(csrf) || !origin || (fetchSite !== null && fetchSite !== "same-origin")) {
    return refusal(403, "csrf_failed");
  }
  if (request.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json") return refusal(415);
  const raw = await readBody(request).catch(() => undefined);
  if (!raw) return refusal(413);
  const password = readPasswordConfirmation(raw);
  if (password === undefined) return refusal(400, "invalid_request");
  try {
    const upstream = await fetch(new URL("/api/v1/auth/reauthenticate", apiOrigin()), {
      method: "POST", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(10_000),
      headers: new Headers({ Accept: "application/json", "Content-Type": "application/json", Cookie: session, Origin: origin,
        "X-OpenAssetWatch-CSRF": csrf }),
      body: new TextEncoder().encode(JSON.stringify({ password })),
    });
    const headers = new Headers(noStore);
    for (const cookie of upstream.headers.getSetCookie()) headers.append("Set-Cookie", cookie);
    const retryAfter = upstream.headers.get("Retry-After");
    if (upstream.status === 429 && retryAfter && /^\d{1,9}$/.test(retryAfter)) headers.set("Retry-After", retryAfter);
    const json = upstream.headers.get("Content-Type")?.split(";", 1)[0].trim() === "application/json";
    const body: unknown = json && upstream.status < 500 ? await upstream.json().catch(() => undefined) : undefined;
    if (upstream.status === 200) {
      const view = readOperatorSession(body);
      return view ? Response.json(view, { headers }) : refusal(502, undefined, headers);
    }
    if (body === undefined || !reauthenticationPassed.includes(upstream.status)) return refusal(502, undefined, headers);
    const code = (body as { code?: unknown } | null)?.code;
    return refusal(upstream.status, typeof code === "string" && reauthenticationCodes.has(code) ? code : undefined, headers);
  } catch {
    return refusal(502);
  }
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
  if (operation === "reauthenticate") return reauthenticate(request);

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
