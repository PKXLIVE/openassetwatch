import { maxWorkspaceOffset, workspaceLimit } from "../../../../lib/workspaces.ts";
import { workspaceFilters } from "../../../../lib/workspace-filters.ts";
import { apiOrigin } from "../../../../lib/api-origin.ts";

const sources = {
  assets: "/api/v1/control-tower/assets",
  sites: "/api/v1/sites",
  collectors: "/api/v1/agents",
  active: "/api/v1/findings?status=active&limit=200",
  acknowledged: "/api/v1/findings?status=acknowledged&limit=200",
} as const;

type WorkspaceSource = {
  path: string;
  paged?: true;
  requiresSite?: true;
  siteQuery?: true;
  projection?: { key: string; fields: string[] };
};

const workspaceSources: Record<string, WorkspaceSource> = {
  "workspace-assets": {
    path: "/api/v1/control-tower/assets",
    projection: { key: "assets", fields: ["asset_key", "asset_id", "site_id", "hostname", "primary_ip", "platform", "last_seen_at"] },
  },
  "workspace-collectors": {
    path: "/api/v1/agents",
    projection: { key: "agents", fields: ["agent_id", "site_id", "agent_type", "display_name", "last_seen_at", "identity_status", "credential_status"] },
  },
  software: { path: "/api/v1/components", paged: true },
  "findings-list": { path: "/api/v1/findings", paged: true },
  vulnerabilities: { path: "/api/v1/vulnerabilities", paged: true },
  decisions: { path: "/api/v1/decisions/findings", paged: true },
  "external-scopes": { path: "/api/v1/admin/external-scopes", paged: true, requiresSite: true },
  "work-items": { path: "/api/v1/finding-work-items", paged: true },
  unverified: { path: "/api/v1/verification/unverified-work", paged: true },
  sensors: {
    path: "/api/v1/hub/sensors",
    projection: { key: "sensors", fields: ["sensor_id", "site_id", "sensor_name", "sensor_status", "last_seen_at"] },
  },
  "metric-catalog": { path: "/api/v1/metrics/catalog", siteQuery: true },
};

const noCache = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const sessionCookie = "__Host-oaw_session";

// The one operator session the backend authorizes. Any other cookie or header stays behind;
// a duplicate, empty or malformed session value sends no credential at all.
function operatorSession(request: Request) {
  const values = (request.headers.get("Cookie") ?? "").split(";").flatMap(part => {
    const separator = part.indexOf("=");
    return separator > 0 && part.slice(0, separator).trim() === sessionCookie ? [part.slice(separator + 1).trim()] : [];
  });
  return values.length === 1 && /^[A-Za-z0-9_-]{1,512}$/.test(values[0]) ? `${sessionCookie}=${values[0]}` : undefined;
}

function projectSiteRows(body: unknown, projection: NonNullable<WorkspaceSource["projection"]>, site: string | null) {
  const source = body && typeof body === "object" ? (body as Record<string, unknown>)[projection.key] : undefined;
  if (!Array.isArray(source)) throw new Error("Invalid upstream collection");
  const records: Record<string, unknown>[] = [];
  for (const item of source) {
    if (!item || typeof item !== "object" || typeof item.site_id !== "string") throw new Error("Invalid upstream site binding");
    if (site && item.site_id !== site) continue;
    const known = projection.fields.flatMap(field => {
      if (!Object.hasOwn(item, field)) return [];
      const value: unknown = item[field];
      return value === null || typeof value === "string" || typeof value === "number" || typeof value === "boolean"
        ? [[field, value]] : [];
    });
    records.push(Object.fromEntries(known));
  }
  return { [projection.key]: records };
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
    const session = operatorSession(request);
    if (session) headers.set("Cookie", session);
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
      const filters = workspaceFilters(source);
      const baseKeys = workspace.paged ? ["site", "offset"] : workspace.projection || workspace.siteQuery ? ["site"] : [];
      if ([...query.keys()].length !== new Set(query.keys()).size
        || [...query].some(([key, value]) => !baseKeys.includes(key) && !filters.some(filter => filter.key === key && filter.values.includes(value)))
        || (workspace.requiresSite && !site)
        || hasInvalidSite
        || !/^\d{1,5}$/.test(rawOffset) || offset > maxWorkspaceOffset || offset % workspaceLimit !== 0) {
        return Response.json({ error: "Invalid workspace filters" }, { status: 400, headers: noCache });
      }
      if (workspace.siteQuery && site) upstreamUrl.searchParams.set("site_id", site);
      if (workspace.paged) {
        if (site) upstreamUrl.searchParams.set("site_id", site);
        upstreamUrl.searchParams.set("limit", String(workspaceLimit));
        upstreamUrl.searchParams.set("offset", String(offset));
        for (const { key } of filters) {
          const value = query.get(key);
          if (value !== null) upstreamUrl.searchParams.set(key, value);
        }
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
    const body: unknown = await upstream.json();
    return Response.json(workspace?.projection ? projectSiteRows(body, workspace.projection, site) : body, { headers: noCache });
  } catch {
    return Response.json({ error: "Control Tower API unavailable" }, { status: 502, headers: noCache });
  }
}
