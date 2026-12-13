import { apiOrigin } from "../../../lib/api-origin.ts";

export const dynamic = "force-dynamic";

function readiness(ready: boolean) {
  return Response.json({ status: ready ? "ready" : "unready" }, {
    status: ready ? 200 : 503,
    headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
  });
}

export async function GET() {
  try {
    const upstream = await fetch(new URL("/ready", apiOrigin()), {
      headers: { Accept: "application/json" },
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(3000),
    });
    if (upstream.status !== 200) return readiness(false);
    const body = await upstream.json();
    return readiness(body?.service === "openassetwatch-control-tower" && body?.status === "ready" && body?.schema_state === "ready");
  } catch {
    return readiness(false);
  }
}
