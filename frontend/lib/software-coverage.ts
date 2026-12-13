import { workspaceLimit, type WorkspaceRow } from "./workspaces.ts";

type Item = Record<string, unknown>;
const object = (x: unknown): x is Item => !!x && typeof x === "object" && !Array.isArray(x);
const text = (x: unknown): x is string => typeof x === "string" && x.trim().length > 0;

export function evaluationSummary(data: unknown, site: string) {
  if (!site || !object(data) || data.site_id !== site || !object(data.coverage) || !object(data.outstanding))
    throw Error("Invalid site evaluation summary");
  const total = data.outstanding_total;
  const counts = data.outstanding;
  const states = ["pending", "running", "failed", "stopped", "exhausted"];
  const values = states.map(k => counts[k]);
  if (typeof total !== "number" || !Number.isSafeInteger(total) || total < 0 ||
      !values.every((n): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0) ||
      values.reduce((n, value) => n + value, 0) !== total) throw Error("Invalid outstanding counts");
  const { state, reason } = data.coverage;
  if (state === "complete" && reason === "newest-obligation-settled" && total === 0)
    return { site, label: "Latest finding evaluation settled. This does not establish advisory coverage for every product." };
  if (state === "incomplete" && total > 0)
    return { site, label: `Finding evaluation incomplete. Outstanding units ${total}. Failed, stopped or exhausted ${values[2]+values[3]+values[4]}.` };
  return { site, label: "Finding evaluation status unknown." };
}

export function scopedPage(body: unknown, site: string, id: "match_id" | "finding_id" | "work_item_id") {
  if (!site || !object(body) || !Array.isArray(body.items) || body.items.length > workspaceLimit ||
      !Number.isSafeInteger(body.total) || Number(body.total) < body.items.length ||
      body.offset !== 0 || typeof body.truncated !== "boolean") throw Error("Invalid assessment page");
  const seen = new Set<string>();
  const items: Item[] = body.items.map((row: unknown) => {
    if (!object(row) || row.site_id !== site || !text(row[id]) || seen.has(row[id])) throw Error("Invalid assessment identity");
    seen.add(row[id]);
    return row;
  });
  return { items, partial: body.truncated || Number(body.total) > items.length };
}

export function assessments(row: WorkspaceRow, matches: Item[]) {
  const { site_id, asset_id, version } = row.cells;
  if (!text(site_id) || !text(asset_id) || !text(version)) return [];
  return matches.filter(m => m.site_id === site_id && m.asset_id === asset_id && m.component_id === row.key &&
    m.component_active === true && m.installed_version === version && text(m.match_id) && text(m.advisory_id));
}

function currentDecision(m: Item) {
  return m.advisory_evidence_state === "verified" && m.advisory_current === true &&
    (m.component_freshness === "fresh" || m.component_freshness === "aging") &&
    (m.match_status === "affected" || m.match_status === "fixed" || m.match_status === "not-affected");
}

export function coverageCounts(rows: WorkspaceRow[], matches: Item[]) {
  let assessed = 0, inconclusive = 0, stale = 0;
  for (const row of rows) {
    const linked = assessments(row, matches);
    const freshness = row.cells.freshness;
    if (freshness === "stale") stale++;
    if (!linked.length) continue;
    if ((freshness === "fresh" || freshness === "aging") && linked.some(currentDecision)) assessed++;
    else inconclusive++;
  }
  return { assessed, inconclusive, missing: rows.length - assessed - inconclusive, stale };
}

export function assessmentLabel(m: Item) {
  if (m.advisory_evidence_state === "pending-reevaluation") return "Reevaluation pending";
  if (m.advisory_evidence_state !== "verified" || m.advisory_current !== true) return "Advisory evidence unavailable";
  if (m.component_freshness !== "fresh" && m.component_freshness !== "aging") return "Observation needs verification";
  switch (m.match_status) {
    case "unsupported-comparison": return "Unsupported version comparison";
    case "version-unknown": return "Installed version unknown";
    case "identity-uncertain": return "Ambiguous identity";
    case "affected": return "Affected";
    case "fixed": return "Fixed for this advisory";
    case "not-affected": return "Not affected by this advisory";
    case "advisory-withdrawn": return "Advisory withdrawn";
    default: return "Insufficient evidence";
  }
}

export function findingLinks(match: Item, findings: Item[]) {
  if (!text(match.match_id) || !text(match.site_id) || !text(match.asset_id)) return [];
  return findings.flatMap(f => f.site_id === match.site_id && f.asset_id === match.asset_id &&
    text(f.finding_id) && Array.isArray(f.evidence) && f.evidence.some(e => object(e) &&
      e.evidence_type === "vulnerability-match" && e.evidence_ref === match.match_id)
    ? [{ id: f.finding_id, title: text(f.title) ? f.title : f.finding_id, status: text(f.status) ? f.status : "Unknown" }] : []);
}

export function workflowSummary(site: string, asset: unknown, id: string, status: string, decisions: Item[], work: Item[]) {
  const same = (r: Item) => text(site) && text(id) && r.site_id === site && r.finding_id === id && r.finding_status === status;
  const priority = decisions.find(r => same(r) && text(asset) && r.asset_id === asset &&
    r.decision_state === "current" && text(r.action_band) && text(r.urgency));
  return {
    action: priority ? [priority.action_band, priority.urgency].join(" / ") : undefined,
    remediation: work.filter(r => same(r) && text(r.work_item_id) && text(r.work_status)).map(r => String(r.work_status)),
  };
}
