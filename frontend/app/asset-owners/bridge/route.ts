import { call, crossSite, json, maxBodyBytes, noStore, readLimited, refuse, relay, unavailable } from "../../../lib/asset-owner-bridge.ts";
import { assetIdPattern, operatorIdPattern, ownerRoles, ownerUpstream, readCandidates, readOwnerDetail, readOwnerHistory, readOwnerList,
  readOwnerWrite, siteIdPattern, validIdempotencyKey } from "../../../lib/asset-owners.ts";
import { operatorSessionCookie } from "../../../lib/operator-access.ts";

// Same-origin bridge for site-scoped asset ownership. It forwards only the operator session cookie and, for writes,
// the request origin, the session CSRF token and the Idempotency-Key. Bodies are rebuilt from an allowlist without
// any actor: the backend derives the actor from the session, authorizes the site and checks expected_revision.
// Every answer is re-read for the requested site (and asset) before it is shown.

const views = ["asset", "list", "history", "candidates"] as const;
const viewKeys: Record<(typeof views)[number], { required: string[]; optional: string[] }> = {
  asset: { required: ["asset_id"], optional: [] },
  history: { required: ["asset_id"], optional: [] },
  list: { required: [], optional: ["asset_id", "owner_id", "role", "include_removed"] },
  candidates: { required: [], optional: [] },
};

function readQuery(url: URL) {
  const params = url.searchParams;
  const keys = [...params.keys()];
  if (new Set(keys).size !== keys.length) return;
  const view = views.find(v => v === params.get("view"));
  const site = params.get("site_id") ?? "";
  if (!view || !siteIdPattern.test(site)) return;
  const { required, optional } = viewKeys[view];
  if (!keys.every(k => ["view", "site_id", ...required, ...optional].includes(k)) || !required.every(k => params.has(k))) return;
  const asset = params.get("asset_id");
  const owner = params.get("owner_id");
  const role = params.get("role");
  const removed = params.get("include_removed");
  if ((asset !== null && !assetIdPattern.test(asset)) || (owner !== null && !operatorIdPattern.test(owner))
    || (role !== null && !ownerRoles.includes(role as never)) || (removed !== null && removed !== "true" && removed !== "false")) return;
  const forward = new URLSearchParams();
  for (const [k, v] of [["asset_id", asset], ["owner_id", owner], ["role", role], ["include_removed", removed]] as const) if (v !== null) forward.set(k, v);
  if (view === "list") forward.set("limit", "100");
  const suffix = { asset: "/asset", history: "/history", candidates: "/candidates", list: "" }[view];
  const query = forward.toString();
  return { view, site, asset, owner, role, removed, path: `/api/v1/sites/${encodeURIComponent(site)}/asset-owners${suffix}${query ? `?${query}` : ""}` };
}

export async function GET(request: Request) {
  const query = readQuery(new URL(request.url));
  if (!query) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  if (crossSite(request)) return refuse(403, "csrf_failed");
  try {
    const reply = await call(query.path, { headers: { Accept: "application/json", Cookie: session } });
    if (!reply) return unavailable();
    if (reply.status !== 200) return relay(reply);
    const parsed = query.view === "asset" ? readOwnerDetail(reply.value, query.site, query.asset as string)
      : query.view === "history" ? readOwnerHistory(reply.value, query.site, query.asset as string)
      : query.view === "list" ? readOwnerList(reply.value, query.site, { asset_id: query.asset ?? undefined, owner_id: query.owner ?? undefined, role: query.role ?? undefined, include_removed: query.removed === "true" })
      : readCandidates(reply.value, query.site);
    // An answer for another site or asset, or with unexpected fields, is never shown. Otherwise the reader's
    // site-bound projection is sent as is, which is exactly what the page reads back with the same reader.
    if (!parsed) return unavailable();
    return Response.json(parsed, { headers: noStore });
  } catch {
    return unavailable();
  }
}

export async function POST(request: Request) {
  if (new URL(request.url).search) return refuse(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return refuse(401, "authentication_required");
  const csrf = request.headers.get("X-OpenAssetWatch-CSRF");
  const origin = request.headers.get("Origin");
  if (!csrf || !/^[\x21-\x7e]{1,256}$/.test(csrf) || !origin || crossSite(request)) return refuse(403, "csrf_failed");
  const key = request.headers.get("Idempotency-Key");
  if (!validIdempotencyKey(key)) return refuse(400, "idempotency_key_required");
  if (request.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json") return refuse(415);
  const raw = await readLimited(request.body, maxBodyBytes).catch(() => undefined);
  if (!raw) return refuse(413);
  const parsed = json(raw);
  const write = parsed && readOwnerWrite(parsed.value);
  if (!write) return refuse(400);
  const { path, payload } = ownerUpstream(write);
  try {
    const reply = await call(path, { method: "POST", body: JSON.stringify(payload), headers: { Accept: "application/json",
      "Content-Type": "application/json", Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf, "Idempotency-Key": key } });
    if (!reply) return unavailable();
    if (reply.status !== 200) return relay(reply);
    const body = reply.value as { replayed?: unknown; asset?: { asset_id?: unknown } } | null;
    const assetId = body?.asset?.asset_id;
    const asset = typeof assetId === "string" ? readOwnerDetail(body?.asset, write.site_id, assetId) : undefined;
    if (!asset || typeof body?.replayed !== "boolean" || (write.action === "assign" && asset.asset_id !== write.asset_id)) return unavailable();
    return Response.json({ replayed: body.replayed, asset }, { headers: noStore });
  } catch {
    return unavailable();
  }
}
