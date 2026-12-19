import { call, crossSite, json, maxBodyBytes, noStore, readLimited, refuse, relay, unavailable } from "../../../lib/my-work-bridge.ts";
import { assignmentFilters, myWorkMaxOffset, myWorkPageSize, myWorkUpstream, operatorIdPattern, readCandidates, readHistory, readMyWorkPage, readMyWorkWrite, readQueue,
  readBoundReceipt, readSummary, severities, siteIdPattern, validIdempotencyKey, workItemIdPattern, workStates } from "../../../lib/my-work.ts";
import { operatorSessionCookie } from "../../../lib/operator-access.ts";

// Same-origin bridge for My Work. It forwards only the operator session cookie and, for writes, the request origin,
// the session CSRF token and the Idempotency-Key. Reads go to fixed paths built from an allowlist: no view can name
// an operator for "my" work, because the backend derives the caller from the session. Write bodies are rebuilt
// without any actor. Every answer is re-read for the requested site and work item before it is shown.

const views = ["mine", "summary", "queue", "history", "candidates"] as const;
type View = (typeof views)[number];
const viewKeys: Record<View, { required: string[]; optional: string[] }> = {
  mine: { required: [], optional: ["site_id", "state", "severity", "offset"] },
  summary: { required: [], optional: [] },
  queue: { required: ["site_id"], optional: ["assignment", "assignee_id", "state", "severity", "offset"] },
  history: { required: ["site_id", "work_item_id"], optional: ["offset"] },
  candidates: { required: ["site_id"], optional: [] },
};
const checks: Record<string, (value: string) => boolean> = {
  site_id: v => siteIdPattern.test(v),
  work_item_id: v => workItemIdPattern.test(v),
  assignee_id: v => operatorIdPattern.test(v),
  state: v => (workStates as readonly string[]).includes(v),
  severity: v => (severities as readonly string[]).includes(v),
  assignment: v => (assignmentFilters as readonly string[]).includes(v),
  offset: v => /^(0|[1-9][0-9]{0,4})$/.test(v) && Number(v) <= myWorkMaxOffset,
};

function readQuery(url: URL) {
  const params = url.searchParams;
  const keys = [...params.keys()];
  if (new Set(keys).size !== keys.length) return;
  const view = views.find(v => v === params.get("view"));
  if (!view) return;
  const { required, optional } = viewKeys[view];
  const named = keys.filter(k => k !== "view");
  if (!named.every(k => required.includes(k) || optional.includes(k)) || !required.every(k => params.has(k))) return;
  if (!named.every(k => checks[k](params.get(k) as string))) return;
  const site = params.get("site_id") ?? undefined;
  const work = params.get("work_item_id") ?? undefined;
  const forward = new URLSearchParams();
  // Only optional filters travel as query parameters; the site and work item are path segments (or, for "mine", the
  // site filter). The page size is fixed here so no view can ask for more.
  for (const k of optional) if (params.has(k)) forward.set(k, params.get(k) as string);
  const paged = view === "mine" || view === "queue" || view === "history";
  if (paged) forward.set("limit", String(myWorkPageSize));
  const offset = paged ? Number(params.get("offset") ?? "0") : undefined;
  const query = forward.toString() ? `?${forward}` : "";
  const siteBase = site ? `/api/v1/sites/${encodeURIComponent(site)}/work-assignments` : "";
  const path = view === "mine" ? `/api/v1/my-work${query}`
    : view === "summary" ? "/api/v1/my-work/summary"
    : view === "queue" ? `${siteBase}${query}`
    : view === "history" ? `${siteBase}/${work}/history${query}`
    : `${siteBase}/candidates`;
  return { view, site, work, path, offset };
}

function parse(view: View, value: unknown, site?: string, work?: string) {
  if (view === "mine") return readMyWorkPage(value, site);
  if (view === "summary") return readSummary(value);
  if (view === "queue") return readQueue(value, site as string);
  if (view === "history") return readHistory(value, site as string, work as string);
  const items = readCandidates(value, site as string);
  return items && { site_id: site, items };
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
    const parsed = parse(query.view, reply.value, query.site, query.work);
    // An answer for another site, work item or page, or with unexpected fields, is never shown.
    if (!parsed || (query.offset !== undefined && (!("offset" in parsed) || parsed.offset !== query.offset || parsed.limit !== myWorkPageSize))) return unavailable();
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
  const write = parsed && readMyWorkWrite(parsed.value);
  if (!write) return refuse(400);
  const { path, payload } = myWorkUpstream(write);
  try {
    const reply = await call(path, { method: "POST", body: JSON.stringify(payload), headers: { Accept: "application/json",
      "Content-Type": "application/json", Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf, "Idempotency-Key": key } });
    if (!reply) return unavailable();
    if (reply.status !== 200) return relay(reply);
    const receipt = readBoundReceipt(reply.value, write);
    return receipt ? Response.json(receipt, { headers: noStore }) : unavailable();
  } catch {
    return unavailable();
  }
}
