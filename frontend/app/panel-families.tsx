import type { ReactNode } from "react";
import { Panel } from "./charts";
import type { Scope } from "../lib/dashboard";
import {
  boundStatusMatrix, composeValues, formatCompositionValue, formatMetricValue, panelDrilldownUrl, rankValues, sampleSeries,
  type OperationalStatus, type PanelDrilldownTarget, type PanelState, type RankedValue, type SeriesPoint, type SeriesQuality, type StatusMatrixRow,
} from "../lib/panel-families";

function showsData(state: PanelState) {
  return state === "ready" || state === "partial" || state === "stale";
}

function StateMessage({ state, empty = false }: { state: PanelState; empty?: boolean }) {
  if (showsData(state) && !empty) return null;
  const messages = { loading: "Loading data…", empty: "No records match this selection.", missing: "No measurement is available.", unavailable: "This source is unavailable.", error: "This panel could not be loaded.", ready: "", partial: "", stale: "" };
  return <p className="message" role={state === "error" ? "alert" : "status"}>{showsData(state) ? messages.empty : messages[state]}</p>;
}

function QualityNote({ state, freshness, note }: { state: PanelState; freshness?: string; note?: string }) {
  const quality = state === "stale" ? "Showing a stale measurement."
    : state === "partial" ? "Partial results. Coverage is incomplete." : undefined;
  if (!quality && !freshness && !note) return null;
  return <p className={`panel-quality ${state}`} role="status">
    {quality && <>{quality} </>}
    {note && <>{note} </>}
    {freshness && <>Measured at <time dateTime={freshness}>{freshness}</time></>}
  </p>;
}

type PanelContext = { scope?: Scope; freshness?: string; note?: string };

function DrilldownLink({ href, label, children }: { href?: string; label?: string; children: ReactNode }) {
  return href ? <a className="text-link family-drilldown" href={href} aria-label={label}>{children}</a> : children;
}

export function MetricSummaryPanel({ title, value, state = "ready", unit, freshness, metricVersion, note, scope, drilldown }: PanelContext & {
  title: string; value: number | null; state?: PanelState; unit?: string; metricVersion?: string; drilldown?: PanelDrilldownTarget;
}) {
  const rendered = formatMetricValue(state, value);
  const hasValue = value !== null && Number.isFinite(value);
  const href = panelDrilldownUrl(scope, drilldown);
  return <Panel title={title}>
    <StateMessage state={state} />
    {showsData(state) && (hasValue
      ? <div className="family-metric"><DrilldownLink href={href} label={`Open ${title} details, ${rendered}${unit ? ` ${unit}` : ""}`}><strong>{rendered}</strong></DrilldownLink>{unit && <span>{unit}</span>}</div>
      : <p className="message">No measurement is available.</p>)}
    <QualityNote state={state} freshness={freshness} note={note} />
    {metricVersion && <small className="family-meta">Metric version {metricVersion}</small>}
  </Panel>;
}

const seriesQualityLabels: Record<SeriesQuality, string> = { late: "Late", backfilled: "Backfilled", incomplete: "Incomplete" };

export function TimeSeriesPanel({ title, points, state = "ready", freshness, note, scope, maxPoints = 60 }: PanelContext & {
  title: string; points: SeriesPoint[]; state?: PanelState; maxPoints?: number;
}) {
  const { segments, omittedSegments } = sampleSeries(points, maxPoints);
  const values = segments.flatMap((segment) => segment.map(({ value }) => value));
  const min = Math.min(0, ...values);
  const max = Math.max(1, ...values);
  const span = max - min || 1;
  const x = (index: number) => points.length < 2 ? 50 : 5 + index / (points.length - 1) * 90;
  const y = (value: number) => 92 - (value - min) / span * 84;
  const hrefs = points.map(({ drilldown }) => panelDrilldownUrl(scope, drilldown));
  return <Panel title={title}>
    <StateMessage state={state} empty={!points.length} />
    {showsData(state) && points.length > 0 && <>
      <div className="family-series">
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" role="img" aria-label={`${values.length} displayed time points. Missing buckets split the chart into separate segments.`}>
          {[10, 40, 70, 99].map((y) => <line key={y} x1="0" x2="100" y1={y} y2={y} className="grid-line" />)}
          {segments.map((segment, index) => segment.length > 1
            ? <polyline key={index} points={segment.map((point) => `${x(point.index)},${y(point.value)}`).join(" ")} fill="none" stroke="var(--trend-middle)" strokeWidth="2" vectorEffect="non-scaling-stroke" />
            : <circle key={index} cx={x(segment[0].index)} cy={y(segment[0].value)} r="1.4" fill="var(--trend-middle)" vectorEffect="non-scaling-stroke" />)}
        </svg>
        {segments.flatMap((segment) => segment.map(({ index, label, value }) => {
          const href = hrefs[index];
          if (!href) return null;
          const reading = value.toLocaleString();
          return <a key={points[index].id} className="trend-point family-series-point" href={href}
            style={{ left: `${x(index)}%`, top: `${y(value)}%` }}
            aria-label={`Open ${label}, ${reading}`}>
            <span aria-hidden="true">{reading}</span>
          </a>;
        }))}
      </div>
      <div className="family-axis"><span>{points[0]?.label}</span><span>{points.at(-1)?.label}</span></div>
      {omittedSegments > 0 && <p className="family-meta" role="status">
        The chart omits {omittedSegments} {omittedSegments === 1 ? "segment" : "segments"} to stay within its point limit. View data for every bucket.
      </p>}
      <details className="chart-data"><summary>View data</summary>
        <div className="table-scroll" role="region" tabIndex={0} aria-label={`${title} values`}>
          <table><thead><tr><th scope="col">Time</th><th scope="col">Value</th><th scope="col">Quality</th></tr></thead>
            <tbody>{points.map(({ id, label, value, quality }, index) => <tr key={id === undefined ? `position:${index}` : `point:${id}`}>
              <td><DrilldownLink href={hrefs[index]}>{label}</DrilldownLink></td>
              <td>{value === null || !Number.isFinite(value) ? "No measurement" : value.toLocaleString()}</td>
              <td>{quality?.map((flag) => seriesQualityLabels[flag]).join(", ") || "—"}</td>
            </tr>)}</tbody>
          </table>
        </div>
      </details>
    </>}
    <QualityNote state={state} freshness={freshness} note={note} />
  </Panel>;
}

export function RankedBarPanel({ title, values, state = "ready", limit = 10, freshness, note, scope }: PanelContext & {
  title: string; values: RankedValue[]; state?: PanelState; limit?: number;
}) {
  const { rows, truncated, total, excluded } = rankValues(values, limit);
  const max = Math.max(1, ...rows.map(({ value }) => value));
  return <Panel title={title}>
    <StateMessage state={state} empty={!rows.length} />
    {showsData(state) && rows.length > 0 && <ol className="family-bars" aria-label={`${rows.length} ranked categories`}>
      {rows.map(({ id, label, value, drilldown }, index) => <li key={id}>
        <span className="family-bar-label"><DrilldownLink href={panelDrilldownUrl(scope, drilldown)} label={`Open ${label}, ${value.toLocaleString()}`}>{label}</DrilldownLink></span>
        <span className="bar-track" aria-hidden="true"><span style={{ width: `${value / max * 100}%`, background: `var(--category-${index % 7 + 1})` }} /></span><strong>{value.toLocaleString()}</strong>
      </li>)}
    </ol>}
    {showsData(state) && truncated && <p className="family-meta" role="status">Showing {rows.length} of {total} categories (top {limit}).</p>}
    {showsData(state) && excluded > 0 && <p className="family-meta" role="status">Excluded {excluded} invalid {excluded === 1 ? "value" : "values"}.</p>}
    <QualityNote state={state} freshness={freshness} note={note} />
  </Panel>;
}

export function CompositionPanel({ title, values, denominator, state = "ready", limit = 7, freshness, note, scope }: PanelContext & {
  title: string; values: RankedValue[]; denominator: number; state?: PanelState; limit?: number;
}) {
  const { rows, truncated, shareAvailable, inconsistentTotal } = composeValues(values, denominator, limit);
  const display = showsData(state) && rows.length > 0;
  const subtitle = display ? (shareAvailable ? `Share of ${denominator.toLocaleString()} total` : "Share unavailable") : undefined;
  return <Panel title={title} subtitle={subtitle}>
    <StateMessage state={state} empty={!rows.length} />
    {display && <ul className="family-composition">
      {rows.map(({ id, label, value, share, drilldown }, index) => {
        const reading = formatCompositionValue(value, share);
        return <li key={id === null ? "remainder" : `category:${id}`}>
          <span className="family-bar-label"><i className="swatch" aria-hidden="true" style={{ background: `var(--category-${index % 7 + 1})` }} />
            <DrilldownLink href={panelDrilldownUrl(scope, drilldown)} label={`Open ${label}, ${reading}`}>{label}</DrilldownLink>
          </span>
          <span>{reading}</span>
        </li>;
      })}
    </ul>}
    {display && inconsistentTotal && <p className="family-meta" role="status">Category counts exceed the supplied total of {denominator.toLocaleString()}.</p>}
    {display && truncated && <p className="family-meta" role="status">Remaining categories are grouped as Other.</p>}
    <QualityNote state={state} freshness={freshness} note={note} />
  </Panel>;
}

type TableDrilldown = { label: string; target: PanelDrilldownTarget };

export interface PanelTableRow {
  id: string;
  cells: { content: ReactNode; drilldown?: TableDrilldown }[];
  drilldown?: TableDrilldown;
}

export function TablePanel({ title, headers, rows, state = "ready", maxRows = 25, freshness, note, scope }: PanelContext & {
  title: string; headers: string[]; rows: PanelTableRow[]; state?: PanelState; maxRows?: number;
}) {
  if (!Number.isInteger(maxRows) || maxRows < 1) throw new RangeError("maxRows must be a positive integer");
  const shown = rows.slice(0, maxRows).map((row) => ({ ...row, href: panelDrilldownUrl(scope, row.drilldown?.target) }));
  const hasActions = shown.some(({ href }) => href);
  return <Panel title={title}>
    <StateMessage state={state} empty={!rows.length} />
    {showsData(state) && shown.length > 0 && <div className="table-scroll" role="region" tabIndex={0} aria-label={`${title} data`}>
      <table><thead><tr>{headers.map((header) => <th key={header} scope="col">{header}</th>)}{hasActions && <th scope="col">Details</th>}</tr></thead>
        <tbody>{shown.map(({ id, cells, drilldown, href }) => <tr key={id}>
          {cells.map(({ content, drilldown: cellAction }, cellIndex) => {
            const cellHref = panelDrilldownUrl(scope, cellAction?.target);
            return <td key={cellIndex}>{content}{cellHref && cellAction && <> <DrilldownLink href={cellHref}>{cellAction.label}</DrilldownLink></>}</td>;
          })}
          {hasActions && <td>{href && drilldown && <DrilldownLink href={href}>{drilldown.label}</DrilldownLink>}</td>}
        </tr>)}</tbody>
      </table>
    </div>}
    {showsData(state) && rows.length > shown.length && <p className="family-meta" role="status">Showing {shown.length} of {rows.length} rows. Refine the filters to see more.</p>}
    <QualityNote state={state} freshness={freshness} note={note} />
  </Panel>;
}

const statusLabels: Record<OperationalStatus, string> = {
  unknown: "Unknown", late: "Late", disabled: "Disabled", degraded: "Degraded", healthy: "Healthy",
};

export function StatusMatrixPanel({ title, rows, state = "ready", maxRows = 25, maxColumns = 12, freshness, note, scope }: PanelContext & {
  title: string; rows: StatusMatrixRow[]; state?: PanelState; maxRows?: number; maxColumns?: number;
}) {
  const matrix = boundStatusMatrix(rows, maxRows, maxColumns);
  return <Panel title={title}>
    <StateMessage state={state} empty={!matrix.rows.length} />
    {showsData(state) && matrix.rows.length > 0 && <div className="table-scroll" role="region" tabIndex={0} aria-label={`${title} status table`}>
      <table className="family-matrix"><caption>Operational status by item and check</caption><thead><tr><th scope="col">Item</th>{matrix.columns.map(({ id, label }) => <th scope="col" key={id}>{label}</th>)}</tr></thead>
        <tbody>{matrix.rows.map(({ id, label, entries }) => <tr key={id}>
          <th scope="row">{label}</th>{entries.map(({ id: entryId, label: check, status, drilldown }) => <td key={entryId}>
            <DrilldownLink href={panelDrilldownUrl(scope, drilldown)} label={`Open ${label}, ${check}, ${statusLabels[status]}`}>
              <span className={`status-pill status-${status}`}><i aria-hidden="true" />{statusLabels[status]}</span>
            </DrilldownLink>
          </td>)}
        </tr>)}</tbody>
      </table>
    </div>}
    {showsData(state) && matrix.truncated && <p className="family-meta" role="status">Status matrix limited to {maxRows} rows and {maxColumns} checks.</p>}
    <QualityNote state={state} freshness={freshness} note={note} />
  </Panel>;
}
