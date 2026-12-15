import { apiOrigin } from "../../../../lib/api-origin.ts";
import { sbomUploadBytes } from "../../../workspaces/sbom-subject.ts";
import { operatorSessionCookie } from "../../../../lib/operator-access.ts";

const headers = { "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" };
const refuse = (status: number) => Response.json({ error: "SBOM request unavailable" }, { status, headers });
const sha = /^[a-f0-9]{64}$/;
const safe = (s: string) => s !== "." && s !== ".." && /^[A-Za-z0-9._:-]{1,160}$/.test(s);
const generation = (s: string) => /^[1-9]\d{0,15}$/.test(s) && Number.isSafeInteger(Number(s));

async function bounded(stream: ReadableStream<Uint8Array> | null, max: number) {
  const reader = stream?.getReader();
  if (!reader) return new ArrayBuffer(0);
  const parts: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > max) { await reader.cancel(); throw new RangeError(); }
      parts.push(chunk.value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const part of parts) { bytes.set(part, offset); offset += part.length; }
    return bytes.buffer;
  } finally { reader.releaseLock(); }
}

function check(ok: unknown): asserts ok {
  if (!ok) throw new Error("Invalid upstream data");
}

function lines(value: unknown, max: number) {
  check(Array.isArray(value) && value.length <= max);
  return value;
}
function label(value: unknown) {
  check(typeof value === "string" && value.length <= 4096);
  return value;
}
function hash(value: unknown) {
  const s = label(value);
  check(sha.test(s));
  return s;
}
function number(value: unknown) {
  check(typeof value === "number" && Number.isSafeInteger(value) && value >= 0);
  return value;
}

// Rebuild browser-visible data. Never forward raw payloads, actor IDs or upstream headers.
function project(value: Record<string, unknown>, op: string, site: string, asset: string, artifact: string) {
  if (op !== "preview") check(value.site_id === site && value.asset_id === (op === "export-site" ? null : asset));
  if (op === "export" || op === "export-site") {
    check(value.more === undefined || value.more === false);
    check(value.truncated === undefined || value.truncated === false);
    const rows = lines(value.components, 10000);
    check(value.total === undefined || value.total === rows.length);
    return { components: rows.map(row => {
      const name = label(row.name), freshness = label(row.freshness);
      const purl = row.purl === null ? null : label(row.purl);
      check(name.trim() && ["fresh", "aging", "stale"].includes(freshness));
      if (purl !== null) {
        check(row.version !== null && /^pkg:[^\s/?#]+\/[^\s?#]+$/.test(purl));
        const leaf = purl.slice(purl.lastIndexOf("/") + 1);
        if (leaf.includes("@")) check(decodeURIComponent(leaf.slice(leaf.lastIndexOf("@") + 1)) === row.version);
      }
      return { name, freshness, purl, version: row.version === null ? null : label(row.version) };
    }) };
  }
  if (op === "history") {
    check(typeof value.more === "boolean");
    return { more: value.more, events: lines(value.events, 50).map(e => {
      check(e.action === "rollback" || e.action === "import");
      return { action: e.action, artifact: hash(e.artifact_sha256), digest: hash(e.digest),
        generation: number(e.generation), at: label(e.recorded_at), format: label(e.format),
        revision: e.revision === null ? null : label(e.revision) };
    }) };
  }
  check(value.evidence_type === "declared-only" && value.installation_status === "unknown" &&
    value.applicability === "unknown");
  if (op !== "preview") check(value.artifact_sha256 === artifact);
  const version = op === "preview" ? null : number(value.generation);
  if (op === "import" || op === "rollback") return { generation: version };
  const g = value.graph as Record<string, unknown>;
  check(g.site_id === site && (op === "preview" || g.artifact_sha256 === artifact));
  check(value.correlation_scope === "approved-imports" || value.correlation_scope === "no-approved-imports");
  return { generation: version, digest: hash(g.digest), artifact: hash(g.artifact_sha256),
    format: label(g.format), created: label(g.created), root: label(g.root), scope: value.correlation_scope,
    packages: lines(g.packages, 4097).map(p => ({ purl: label(p.purl),
      declared: lines(p.declared, 64).map(label), concluded: lines(p.concluded, 64).map(label),
      unspecified: p.unspecified === undefined ? [] : lines(p.unspecified, 64).map(label) })),
    edges: lines(g.edges, 16384).map(pair => { check(Array.isArray(pair) && pair.length === 2); return pair.map(label); }),
    correlations: lines(value.correlations, 4096).map(c => {
      check(["identity-only", "declared-version-in-range", "exact-version-listed"].includes(c.basis));
      return { purl: label(c.purl), advisory: label(c.advisory_id), basis: c.basis,
        source: label(c.source), catalog: label(c.catalog_import_id), checksum: hash(c.advisory_checksum),
        depth: c.dependency_depth === null ? null : number(c.dependency_depth), ranges: lines(c.range_ids, 4096).map(label) };
    }) };
}

export async function POST(request: Request) {
  const session = operatorSessionCookie(request.headers.get("cookie"));
  if (!session) return refuse(401);
  const origin = request.headers.get("origin"), csrf = request.headers.get("X-OpenAssetWatch-CSRF");
  const fetchSite = request.headers.get("sec-fetch-site");
  if (!origin || (fetchSite !== null && fetchSite !== "same-origin") ||
      !csrf || !/^[\x21-\x7e]{1,256}$/.test(csrf)) return refuse(403);
  if (request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json") return refuse(415);
  const q = new URL(request.url).searchParams;
  const site = q.get("site") ?? "", asset = q.get("asset") ?? "", op = q.get("op") ?? "";
  const artifact = q.get("artifact") ?? "", gen = q.get("generation") ?? "";
  const cursor = op === "history" && q.has("artifact");
  const upload = op === "preview" || op === "import";
  const siteReport = op === "export-site";
  const needsHash = cursor || !["preview", "history", "export", "export-site"].includes(op);
  const needsGen = cursor || op === "rollback";
  if (!["export-site", "export", "history", "preview", "import", "current", "rollback"].includes(op) ||
      !safe(site) || !/^[A-Za-z0-9._-]{1,128}$/.test(site) || (siteReport ? q.has("asset") : !safe(asset)) ||
      q.size !== (siteReport ? 2 : 3) + Number(needsHash) + Number(needsGen) ||
      (needsHash && !sha.test(artifact)) || (needsGen && !generation(gen))) return refuse(400);
  let body;
  try { body = await bounded(request.body, upload ? sbomUploadBytes : 0); }
  catch { return refuse(413); }
  if (upload && !body.byteLength) return refuse(400);
  try {
    const suffix = siteReport ? "export-site" : op === "preview" ? "preview" : (op === "history" || op === "export") ? asset + "/" + op :
      [asset, artifact, op, ...(needsGen ? [gen] : [])].join("/");
    const url = new URL("/api/v1/sites/" + site + "/sbom/" + suffix, apiOrigin());
    if (cursor) url.search = new URLSearchParams({ before_artifact: artifact, before_generation: gen }).toString();
    const res = await fetch(url, { method: "POST", cache: "no-store", redirect: "error",
      headers: { Cookie: session, Origin: origin, "X-OpenAssetWatch-CSRF": csrf, "Content-Type": "application/json" },
      body: upload ? body : undefined, signal: AbortSignal.any([request.signal, AbortSignal.timeout(30000)]) });
    if (res.status !== 200 || res.headers.get("content-type")?.split(";")[0] !== "application/json") {
      await res.body?.cancel();
      return refuse([400,401,403,404,409,413,415,422,429].includes(res.status) ? res.status : 502);
    }
    const data = JSON.parse(new TextDecoder("utf8", { fatal: true }).decode(await bounded(res.body, 16 << 20)));
    return Response.json(project(data, op, site, asset, artifact), { headers });
  } catch { return refuse(502); }
}
