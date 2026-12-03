import { maxWorkspaceOffset, workspaceLimit } from "../../../../lib/workspaces.ts";

const sources = {
  assets: "/api/v1/control-tower/assets",
  sites: "/api/v1/sites",
  collectors: "/api/v1/agents",
  active: "/api/v1/findings?status=active&limit=200",
  acknowledged: "/api/v1/findings?status=acknowledged&limit=200",
} as const;

const workspaceSources: Record<string, { path: string; paged?: true; requiresSite?: true }> = {
  software: { path: "/api/v1/components", paged: true },
  "findings-list": { path: "/api/v1/findings", paged: true },
  vulnerabilities: { path: "/api/v1/vulnerabilities", paged: true },
  decisions: { path: "/api/v1/decisions/findings", paged: true },
  "external-scopes": { path: "/api/v1/admin/external-scopes", paged: true, requiresSite: true },
  "work-items": { path: "/api/v1/finding-work-items", paged: true },
  unverified: { path: "/api/v1/verification/unverified-work", paged: true },
  sensors: { path: "/api/v1/hub/sensors" },
  "metric-catalog": { path: "/api/v1/metrics/catalog" },
};

const noCache = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };

function apiOrigin() {
  const origin = new URL(process.env.OAW_API_ORIGIN ?? "http://127.0.0.1:8000");
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(origin.hostname);
  if (origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash ||
      (origin.protocol !== "https:" && !(origin.protocol === "http:" && loopback))) {
    throw new Error("Invalid Control Tower API origin");
  }
  return origin;
}

export async function GET(request: Request, { params }: { params: Promise<{ source: string }> }) {
  const { source } = await params;
  const workspace = Object.hasOwn(workspaceSources, source) ? workspaceSources[source] : undefined;
  const metricRead = source === "metric-result";
  if (!workspace && !metricRead && !Object.hasOwn(sources, source)) {
    return Response.json({ error: "Unknown dashboard data source" }, { status: 404, headers: noCache });
  }

  try {
    const query = new URL(request.url).searchParams;
    const metricId = metricRead ? query.get("metric") : null;
    const site = query.get("site");
    const hasInvalidSite = site !== null && !/^[A-Za-z0-9._-]{1,128}$/.test(site);
    if (metricRead && (!metricId || metricId.length > 80 || !/^[a-z]+(\.[a-z][a-z0-9-]*)+$/.test(metricId))) {
      return Response.json({ error: "Invalid metric identifier" }, { status: 400, headers: noCache });
    }
    const upstreamUrl = new URL(metricRead ? `/api/v1/metrics/${metricId}` : workspace?.path ?? sources[source as keyof typeof sources], apiOrigin());
    const headers = new Headers({ Accept: "application/json" });
    if (metricRead) {
      const start = query.get("start");
      const end = query.get("end");
      const utc = (value: string) => /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value)
        && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
      if ([...query.keys()].length !== new Set(query.keys()).size
        || [...query.keys()].some(key => !["metric", "site", "start", "end"].includes(key))
        || hasInvalidSite || ((start !== null || end !== null) && (!start || !end || !utc(start) || !utc(end) || start >= end))) {
        return Response.json({ error: "Invalid metric filters" }, { status: 400, headers: noCache });
      }
      if (site) upstreamUrl.searchParams.set("site_id", site);
      if (start && end) {
        upstreamUrl.searchParams.set("start", start);
        upstreamUrl.searchParams.set("end", end);
      }
    } else if (workspace) {
      const rawOffset = query.get("offset") ?? "0";
      const offset = Number(rawOffset);
      if ([...query.keys()].length !== new Set(query.keys()).size
        || [...query.keys()].some(key => !workspace.paged || (key !== "site" && key !== "offset"))
        || (workspace.requiresSite && !site)
        || hasInvalidSite
        || !/^\d{1,5}$/.test(rawOffset) || offset > maxWorkspaceOffset || offset % workspaceLimit !== 0) {
        return Response.json({ error: "Invalid workspace filters" }, { status: 400, headers: noCache });
      }
      if (workspace.paged) {
        if (site) upstreamUrl.searchParams.set("site_id", site);
        upstreamUrl.searchParams.set("limit", String(workspaceLimit));
        upstreamUrl.searchParams.set("offset", String(offset));
      }
    } else if (source === "active" || source === "acknowledged") {
      if (site) upstreamUrl.searchParams.set("site_id", site);
    }
    const upstream = await fetch(upstreamUrl, {
      cache: "no-store",
      redirect: "error",
      headers,
      signal: AbortSignal.timeout(10_000),
    });
    if (!upstream.ok) {
      return Response.json({ error: "Control Tower API request failed" }, { status: upstream.status, headers: noCache });
    }
    return Response.json(await upstream.json(), { headers: noCache });
  } catch {
    return Response.json({ error: "Control Tower API unavailable" }, { status: 502, headers: noCache });
  }
}
