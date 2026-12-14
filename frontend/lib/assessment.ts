export function coveragePercent(assessed:number, eligible:number) {
  if (!eligible) return "Unavailable";
  const value = (100 * assessed / eligible).toFixed(1);
  if (assessed < eligible && value === "100.0") return "<100%";
  if (assessed > 0 && value === "0.0") return "<0.1%";
  return value + "%";
}

const outcomes = ["assessed","unassessed","failed","unsupported","excluded"] as const;
function check(ok: unknown): asserts ok {
  if (!ok) throw Error("Invalid site coverage");
}
function record(value: unknown): Record<string, unknown> {
  check(value && typeof value === "object" && !Array.isArray(value));
  return value as Record<string, unknown>;
}
function number(n: unknown) {
  check(typeof n === "number" && Number.isSafeInteger(n) && n >= 0);
  return n;
}
function label(v: unknown) {
  check(typeof v === "string" && v.trim() && v.length <= 1024);
  return v;
}
function counts(v: unknown) {
  const r = record(v);
  return Object.fromEntries(outcomes.map(k => [k,number(r[k])])) as Record<typeof outcomes[number],number>;
}
export const cursorPattern = /^[a-f0-9]{64}\.[1-9]\d{0,7}$/;
export function coverage(body: unknown, site: string, cursor: string | null) {
  const r = record(body);
  check(site && r.site_id === site && r.schema_version === "oaw.vulnerability-coverage.v1");
  const components = number(r.components), fully = number(r.fully_assessed_components);
  const eligible = number(r.eligible_pairs), unknown = number(r.unknown_scope_pairs);
  const totals = counts(r.totals), pairs = number(r.pair_count);
  check(fully <= number(r.eligible_components) && number(r.eligible_components) <= components);
  check(unknown <= totals.unassessed && eligible === totals.assessed + totals.failed + totals.unassessed - unknown);
  check(r.assessment_rate === (eligible ? totals.assessed / eligible : null));
  check(Array.isArray(r.by_source) && r.by_source.length * components === pairs);
  check(r.source_state === (r.by_source.length ? "active" : "no-active-source"));
  const sources = r.by_source.map((value: unknown) => {
    const s = record(value), freshness = label(s.freshness), revision = label(s.revision_checksum);
    check(["fresh","stale","unknown"].includes(freshness) && /^sha256:[a-f0-9]{64}$/.test(revision));
    const stats = counts(s.outcomes);
    check(Object.values(stats).reduce((a,b)=>a+b,0) === components);
    return { id:label(s.source_id), revision, version:label(s.catalog_version), freshness, stats };
  });
  const index = new Map(sources.map(s=>[s.id,s]));
  check(index.size === sources.length);
  for (const k of outcomes) check(sources.reduce((a,s)=>a+s.stats[k],0) === totals[k]);
  const recovery = record(r.source_recovery), obs = record(record(r.staleness).observations);
  check(["fresh","aging","stale","unknown"].reduce((n,k)=>n+number(obs[k]),0) === components);
  const offset = cursor ? Number(cursor.split(".")[1]) : 0;
  check(Array.isArray(r.details) && r.details.length === Math.min(50,pairs-offset));
  const seen = new Set<string>();
  const details = r.details.map((value: unknown) => {
    const d = record(value), component = label(d.component_id), source = label(d.source_id);
    const s = index.get(source), key = JSON.stringify([component,source]);
    check(s && !seen.has(key) && Array.isArray(d.evidence) && d.evidence.includes("component:"+component)
      && d.evidence.includes("revision:"+s.revision));
    seen.add(key);
    const reason = label(d.reason);
    let state: string;
    if (d.outcome === "assessed") {
      check(reason === "evaluated-current-revision" && d.evidence.some((x:unknown)=>typeof x==="string" && /^run:.+/.test(x)));
      check(d.attempt_reason === "compared" || d.attempt_reason === "no-candidate");
      state = d.attempt_reason === "compared" ? "Advisory comparison completed" : "Search completed · no candidate advisory";
    } else if (d.outcome === "failed") state = "Evaluation failed";
    else if (d.outcome === "unassessed") {
      switch (reason) {
        case "source-scope-unknown": state = "Source scope unknown"; break;
        case "no-current-advisories": state = "Missing advisory intelligence"; break;
        case "not-evaluated": case "evaluation-superseded": state = "Evaluation outstanding"; break;
        default: state = "Inconclusive · " + reason.replaceAll("-"," ");
      }
    } else {
      check(d.outcome === "unsupported" || d.outcome === "excluded");
      state = d.outcome === "excluded" ? "Excluded" : "Unsupported";
    }
    return {component,source,state,freshness:s.freshness};
  });
  const next = r.next_cursor;
  if (offset+details.length < pairs) {
    check(typeof next === "string" && cursorPattern.test(next) && Number(next.split(".")[1]) === offset+details.length
      && (!cursor || next.split(".")[0] === cursor.split(".")[0]));
  } else check(next === null);
  const at = label(r.generated_at);
  check(Number.isFinite(Date.parse(at)));
  return {site, at, components, fully, eligible, unknown, totals, sources, details, next,
    pending:number(recovery.pending), exhausted:number(recovery.exhausted),
    stale:number(obs.stale), uncertain:number(obs.unknown)};
}
export type CoveragePage = ReturnType<typeof coverage>;
