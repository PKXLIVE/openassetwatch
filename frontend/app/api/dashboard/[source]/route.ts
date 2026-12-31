import { maxWorkspaceOffset, workspaceLimit } from "../../../../lib/workspaces.ts";
import { workspaceFilterAccepts, workspaceFilters } from "../../../../lib/workspace-filters.ts";
import { apiOrigin } from "../../../../lib/api-origin.ts";
import { operatorSessionCookie } from "../../../../lib/operator-access.ts";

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

import { evaluationSummary } from "../../../../lib/software-coverage.ts";

const workspaceSources: Record<string, WorkspaceSource> = {
  "evaluation-summary": { path: "/api/v1/vulnerabilities/evaluation-obligations", siteQuery: true, requiresSite: true },
  "workspace-assets": {
    path: "/api/v1/control-tower/assets",
    siteQuery: true,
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
    siteQuery: true,
    requiresSite: true,
    projection: { key: "sensors", fields: ["sensor_id", "site_id", "sensor_name", "sensor_status", "last_seen_at"] },
  },
  "metric-catalog": { path: "/api/v1/metrics/catalog", siteQuery: true },
};

const noCache = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };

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
    const row = Object.fromEntries(known);
    if (projection.key === "agents" && item.agent_type === "endpoint-agent") {
      // The upstream bounds this list to 32 sources. Never imply complete fleet coverage.
      const sources: unknown[] = Array.isArray(item.software_sources) ? item.software_sources.slice(0, 32) : [];
      let oldest = Infinity;
      let incomplete = 0;
      for (const source of sources) {
        if (!source || typeof source !== "object" || !("last_successful_complete_at" in source)) {
          incomplete++;
          continue;
        }
        const value = source.last_successful_complete_at;
        const time = typeof value === "string" && /(?:Z|[+-]\d{2}:\d{2})$/.test(value) ? Date.parse(value) : NaN;
        if (!Number.isFinite(time) || time > Date.now()) incomplete++;
        else {
          oldest = Math.min(oldest, time);
          if (!("status" in source) || source.status !== "complete" ||
              !("truncated" in source) || source.truncated !== false) incomplete++;
        }
      }
      row.inventory_check = sources.length ? String(incomplete) + " of " + sources.length + " incomplete or uncertain" : "No source evidence";
      row.oldest_complete = Number.isFinite(oldest) ? new Date(oldest).toISOString() : null;
    }
    records.push(row);
  }
  return { [projection.key]: records };
}

export async function GET(request: Request, { params }: { params: Promise<{ source: string }> }) {
  const { source } = await params;
  const workspace = Object.hasOwn(workspaceSources, source) ? workspaceSources[source] : undefined;
  const metricRead = source === "metric-result";
  const verification = source === "finding-verification";
  if (!verification && !workspace && !metricRead && !Object.hasOwn(sources, source)) {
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
    const finding = query.get("finding");
    if (verification && (!site || hasInvalidSite || !finding || !/^fnd_[0-9a-f]{32}$/.test(finding)
      || [...query.keys()].length !== 2)) {
      return Response.json({ error: "Invalid finding scope" }, { status: 400, headers: noCache });
    }
    const upstreamUrl = new URL(verification ? `/api/v1/findings/${finding}/verification` : metricRead ? `/api/v1/metrics/${metricId}` : workspace?.path ?? sources[source as keyof typeof sources], apiOrigin());
    const headers = new Headers({ Accept: "application/json" });
    const session = operatorSessionCookie(request.headers.get("Cookie"));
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
        || [...query].some(([key, value]) => !baseKeys.includes(key) && !filters.some(filter => filter.key === key && workspaceFilterAccepts(filter, value)))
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
      }
      // Only the source's own typed filters, validated above; the server applies them as exact equality.
      for (const { key } of filters) {
        const value = query.get(key);
        if (value !== null) upstreamUrl.searchParams.set(key, value);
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
    if (verification) {
      if (!body || typeof body !== "object" || !("site_id" in body) || body.site_id !== site ||
          !("finding_id" in body) || body.finding_id !== finding) {
        return Response.json({ error: "Verification unavailable" }, { status: 404, headers: noCache });
      }
      const data = body as Record<string, unknown>;
      const guidance = data.guidance;
      if (data.schema_version !== "oaw.verification.v1" || typeof data.verification_state !== "string" ||
          typeof data.verified !== "boolean" || data.verified !== (data.verification_state === "verified") ||
          typeof data.finding_evidence_freshness !== "string" || typeof data.collection_completeness !== "string" ||
          !guidance || typeof guidance !== "object" || !("recommendation" in guidance) ||
          typeof guidance.recommendation !== "string" || !("comparable_evidence" in guidance) ||
          typeof guidance.comparable_evidence !== "string") throw Error("Invalid verification");
      return Response.json({ site, finding, state: data.verification_state, freshness: data.finding_evidence_freshness,
        completeness: data.collection_completeness, recommendation: guidance.recommendation,
        evidence: guidance.comparable_evidence }, { headers: noCache });
    }
    if (source === "evaluation-summary") return Response.json(evaluationSummary(body, site ?? ""), { headers: noCache });
    return Response.json(workspace?.projection ? projectSiteRows(body, workspace.projection, site) : body, { headers: noCache });
  } catch {
    return Response.json({ error: "Control Tower API unavailable" }, { status: 502, headers: noCache });
  }
}
