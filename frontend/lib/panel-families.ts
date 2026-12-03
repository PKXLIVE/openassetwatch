import type { Finding } from "./contracts.ts";
import { dashboardUrl, filterFindings, findingIntervals, hour, inSite, ranges, readScope, type Scope } from "./dashboard.ts";

export type PanelState = "loading" | "ready" | "empty" | "missing" | "stale" | "partial" | "unavailable" | "error";

export type PanelDrilldownTarget = { site?: string } & (
  | { view: "findings"; severity?: NonNullable<Scope["severity"]>; bucket?: number; finding?: string }
  | { view: "assets"; asset?: string; category?: string; newAssets?: true }
  | { view: "evidence"; asset?: string }
  | { view: "collectors"; collector?: NonNullable<Scope["collector"]> }
  | { view: "sites" }
);

const filterKeys = ["severity", "bucket", "finding", "asset", "category", "newAssets", "collector"] as const;
export const panelDrilldownParam = "panel";

export function panelDrilldownUrl(scope?: Scope, target?: PanelDrilldownTarget) {
  if (!scope || !target || scope.asOf === null || !Number.isFinite(new Date(scope.asOf).getTime())) return;
  const { view, site = scope.site, ...filters } = target;
  if (scope.site && site !== scope.site) return;
  if (Object.keys(filters).some((key) => !filterKeys.some((filterKey) => filterKey === key))) return;

  const selected = { ...scope, ...filters, view, site, drawer: true };
  const href = dashboardUrl(selected);
  const destination = readScope(new URLSearchParams(href.slice(2)));
  if (destination.view !== view || destination.site !== site ||
      destination.range !== scope.range || destination.asOf !== scope.asOf || !destination.drawer) return;

  // Reject replaced filters and dimensions the chosen view cannot carry.
  if (filterKeys.some((key) => {
    const active = scope[key] !== null && scope[key] !== false;
    return destination[key] !== selected[key] || (active && destination[key] !== scope[key]);
  })) return;

  return `${href}&${panelDrilldownParam}=1`;
}

export function panelFindingResults(findings: Finding[], scope: Scope) {
  if (scope.asOf === null) return [];
  const interval = scope.bucket === null
    ? { start: scope.asOf - ranges[scope.range][1] * hour, end: scope.asOf }
    : findingIntervals([], scope.range, scope.asOf)[scope.bucket];
  if (!interval) return [];
  return filterFindings(inSite(findings, scope.site), scope.severity, interval)
    .filter(({ finding_id }) => scope.finding === null || finding_id === scope.finding);
}

export type SeriesQuality = "late" | "backfilled" | "incomplete";

export type SeriesPoint = {
  label: string;
  value: number | null;
  quality?: readonly SeriesQuality[];
} & ({ id: string; drilldown?: PanelDrilldownTarget } | { id?: never; drilldown?: never });

export interface RankedValue {
  id: string;
  label: string;
  value: number;
  drilldown?: PanelDrilldownTarget;
}

export type OperationalStatus = "unknown" | "late" | "disabled" | "degraded" | "healthy";

export interface StatusMatrixEntry {
  id: string;
  label: string;
  status: OperationalStatus;
  drilldown?: PanelDrilldownTarget;
}

export interface StatusMatrixRow {
  id: string;
  label: string;
  entries: StatusMatrixEntry[];
}

export function formatMetricValue(state: PanelState, value: number | null, format: (value: number) => string = (n) => n.toLocaleString()) {
  if (state === "loading") return "Loading";
  if (state === "missing") return "No measurement";
  if (state === "unavailable") return "Unavailable";
  if (state === "error") return "Could not load";
  if (value === null || !Number.isFinite(value)) return "No measurement";
  return format(value);
}

export interface IndexedSeriesPoint {
  label: string;
  value: number;
  index: number;
}

export function segmentSeries(points: SeriesPoint[], maxPoints = 60): IndexedSeriesPoint[][] {
  return sampleSeries(points, maxPoints).segments;
}

export function sampleSeries(points: SeriesPoint[], maxPoints = 60) {
  if (!Number.isInteger(maxPoints) || maxPoints < 1) throw new RangeError("maxPoints must be a positive integer");
  const runs: IndexedSeriesPoint[][] = [];
  points.forEach((point, index) => {
    const { label, value } = point;
    if (typeof value !== "number" || !Number.isFinite(value)) return;
    const indexed: IndexedSeriesPoint = { label, value, index };
    const last = runs.at(-1);
    if (last && last.at(-1)!.index === index - 1) last.push(indexed);
    else runs.push([indexed]);
  });
  if (!runs.length) return { segments: [], omittedSegments: 0 };

  if (runs.length > maxPoints) {
    const stride = (runs.length - 1) / (maxPoints - 1 || 1);
    const segments = Array.from({ length: maxPoints }, (_, index) => {
      const run = runs[Math.round(index * stride)];
      return [run[Math.floor((run.length - 1) / 2)]];
    });
    return { segments, omittedSegments: runs.length - segments.length };
  }

  const allocations = runs.map(() => 1);
  let remaining = maxPoints - runs.length;
  while (remaining > 0) {
    let candidate = -1;
    let priority = 0;
    for (let index = 0; index < runs.length; index++) {
      const score = runs[index].length / allocations[index];
      if (allocations[index] < runs[index].length && score > priority) {
        candidate = index;
        priority = score;
      }
    }
    if (candidate < 0) break;
    allocations[candidate]++;
    remaining--;
  }

  const segments = runs.map((run, runIndex) => {
    const count = allocations[runIndex];
    if (count >= run.length) return run;
    return Array.from({ length: count }, (_, index) => run[Math.round(index * (run.length - 1) / (count - 1 || 1))]);
  });
  return { segments, omittedSegments: 0 };
}

export function rankValues(values: RankedValue[], limit = 10) {
  if (!Number.isInteger(limit) || limit < 1) throw new RangeError("limit must be a positive integer");
  const valid = values.filter(({ value }) => Number.isFinite(value) && value >= 0)
    .sort((a, b) => b.value - a.value || a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
  return { rows: valid.slice(0, limit), truncated: valid.length > limit, total: valid.length, excluded: values.length - valid.length };
}

export function composeValues(values: RankedValue[], denominator: number, limit = 7) {
  if (!Number.isFinite(denominator) || denominator < 0) throw new RangeError("denominator must be finite and non-negative");
  if (!Number.isInteger(limit) || limit < 1) throw new RangeError("limit must be a positive integer");
  const ranked = rankValues(values, Math.max(limit, values.length));
  const visible: (RankedValue | { id: null; label: string; value: number; drilldown?: never })[] = ranked.rows.slice(0, limit);
  const hidden = ranked.rows.slice(limit);
  const total = ranked.rows.reduce((sum, { value }) => sum + value, 0);
  const tolerance = Number.EPSILON * Math.max(total, denominator) * ranked.rows.length;
  const inconsistentTotal = denominator > 0 && (!Number.isFinite(total) || total - denominator > tolerance);
  const shareAvailable = denominator > 0 && !inconsistentTotal;
  if (hidden.length) {
    visible.push({ id: null, label: "Other", value: hidden.reduce((sum, { value }) => sum + value, 0) });
  }
  return {
    rows: visible.map((row) => ({ ...row, share: shareAvailable ? row.value / denominator * 100 : null })),
    denominator,
    shareAvailable,
    inconsistentTotal,
    truncated: hidden.length > 0,
  };
}

export function formatCompositionValue(value: number, share: number | null) {
  const renderedShare = share === null
    ? "Share unavailable"
    : `${share.toLocaleString(undefined, { maximumFractionDigits: 1 })}%`;
  return `${value.toLocaleString()} (${renderedShare})`;
}

export function boundStatusMatrix(rows: StatusMatrixRow[], maxRows = 25, maxColumns = 12) {
  if (!Number.isInteger(maxRows) || maxRows < 1 || !Number.isInteger(maxColumns) || maxColumns < 1) {
    throw new RangeError("matrix row and column limits must be positive integers");
  }
  const columns = [...new Map(rows.flatMap((row) => row.entries.map((entry) => [entry.id, { id: entry.id, label: entry.label }]))).values()]
    .slice(0, maxColumns);
  const columnIds = new Set(columns.map(({ id }) => id));
  const boundedRows = rows.slice(0, maxRows).map((row) => {
    const entries = new Map(row.entries.filter(({ id }) => columnIds.has(id)).map((entry) => [entry.id, entry]));
    return { ...row, entries: columns.map((column) => entries.get(column.id) ?? { ...column, status: "unknown" as const }) };
  });
  return { columns, rows: boundedRows, truncated: rows.length > maxRows || new Set(rows.flatMap((row) => row.entries.map(({ id }) => id))).size > maxColumns };
}
