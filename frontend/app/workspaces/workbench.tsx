"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useId, useState } from "react";
import type { Site } from "../../lib/contracts";
import { dashboardUrl, hour, ranges, readScope, timestamp, type Scope } from "../../lib/dashboard";
import { browseRows, exportRows, inventoryPage, maxWorkspaceOffset, metricResult, workspaceHref, workspaceLimit, workspaceSections, type WorkbenchField, type WorkspacePage, type WorkspaceRow } from "../../lib/workspaces";
import { workspaceFilters } from "../../lib/workspace-filters";
import { workflowDrafts } from "../../lib/workflow-drafts";
import { AppShell } from "../app-shell";
import { DetailDrawer } from "../detail-drawer";
import { useSource } from "../data";
import { ThemeToggle } from "../theme-toggle";
import { DraftForm } from "./draft-form";

type Loaded = { key: string; result: ReturnType<typeof inventoryPage> | { error: number } };

function display(field: WorkbenchField, value: WorkspaceRow["cells"][string]) {
  if (value === null || value === undefined || value === "") return "Unknown";
  if (field.format === "date" && typeof value === "string") {
    const time = timestamp(value);
    return time === null ? "Unknown" : <time dateTime={new Date(time).toISOString()}>{new Date(time).toLocaleString()}</time>;
  }
  if (field.format === "status") return <span className="workspace-status">{String(value).replaceAll("-", " ")}</span>;
  return String(value);
}

function UnavailableAction({ blocked }: { blocked: NonNullable<WorkspacePage["blocked"]> }) {
  const reasonId = useId();
  return <div className="workspace-unavailable">
    <button type="button" className="shell-control workspace-button" disabled aria-describedby={reasonId}>{blocked.action}</button>
    <p id={reasonId} className="muted">{blocked.reason}</p>
  </div>;
}

function UtcTime({ milliseconds }: { milliseconds: number }) {
  const date = new Date(milliseconds);
  return <time dateTime={date.toISOString()}>{date.toLocaleString(undefined, { timeZone: "UTC", timeZoneName: "short" })}</time>;
}

function MetricReading({ row, scope }: { row: WorkspaceRow; scope: Scope }) {
  const [snapshot] = useState(Date.now);
  const [result, setResult] = useState<ReturnType<typeof metricResult> | { error: number }>();
  const end = scope.asOf ?? snapshot;
  const start = end - ranges[scope.range][1] * hour;
  useEffect(() => {
    const params = new URLSearchParams({ metric: row.key });
    if (scope.site) params.set("site", scope.site);
    const requestedWindow = row.cells.time_semantics === "window" ? { start, end } : null;
    if (requestedWindow) {
      params.set("start", new Date(start).toISOString());
      params.set("end", new Date(end).toISOString());
    }
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch(`/api/dashboard/metric-result?${params}`, { signal: controller.signal, cache: "no-store" });
        const data = response.ok ? metricResult(await response.json(), row.key, scope.site, requestedWindow) : { error: response.status };
        if (!controller.signal.aborted) setResult(data);
      } catch {
        if (!controller.signal.aborted) setResult({ error: 502 });
      }
    }
    void load();
    return () => controller.abort();
  }, [row, scope.site, start, end]);
  return <section className="workspace-reading" aria-label="Metric result">
    <h3>Metric result</h3>
    {!result ? <p role="status">Loading result…</p> : "error" in result
      ? <p role="status">{result.error === 401 || result.error === 403 ? "This metric requires an authorized session." : `Metric unavailable (HTTP ${result.error}).`}</p>
      : <><p><span className="workspace-status">{result.status.replaceAll("-", " ")}</span>
        {result.value !== null && <> {result.value.toLocaleString()} {result.unit}</>}</p>
        <p className="muted">{result.start === null ? <>Current state as of <UtcTime milliseconds={result.end} /></>
          : <>From <UtcTime milliseconds={result.start} /> through <UtcTime milliseconds={result.end} /> (end excluded)</>}</p>
        <p className="muted">Computed <UtcTime milliseconds={result.computedAt} /></p>
        {result.reasons.length > 0 && <p className="muted">{result.reasons.join(", ")}</p>}</>}
  </section>;
}

function WorkspaceRecords({ page, scope }: { page: WorkspacePage; scope: Scope }) {
  const site = scope.site;
  const [loaded, setLoaded] = useState<Loaded>();
  const [revision, setRevision] = useState(0);
  const [offset, setOffset] = useState(0);
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState({ field: "title", direction: "asc" as "asc" | "desc" });
  const [localStatus, setLocalStatus] = useState("");
  const [remoteFilters, setRemoteFilters] = useState<Record<string, string>>({});
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [detail, setDetail] = useState<WorkspaceRow>();
  const [notice, setNotice] = useState("");
  const read = page.read;
  const required = read?.site === "required" && !site;
  const remoteOffset = read?.paged ? offset : 0;
  const filterQuery = new URLSearchParams(Object.entries(remoteFilters).filter(([, value]) => value)).toString();
  const requestKey = JSON.stringify([page.id, site, remoteOffset, filterQuery, revision]);

  useEffect(() => {
    if (!read || required) return;
    const controller = new AbortController();
    const params = new URLSearchParams(filterQuery);
    if (site && read.site) params.set("site", site);
    if (read.paged) params.set("offset", String(remoteOffset));
    const apply = (result: Loaded["result"]) => {
      if (!controller.signal.aborted) setLoaded({ key: requestKey, result });
    };
    fetch(`/api/dashboard/${read.source}${params.size ? "?" + params.toString() : ""}`, {
      cache: "no-store", signal: controller.signal,
    }).then(async response => {
      if (response.ok) apply(inventoryPage(await response.json(), page, site));
      else apply({ error: response.status });
    }).catch(() => apply({ error: 502 }));
    return () => controller.abort();
  }, [page, read, required, site, remoteOffset, filterQuery, requestKey]);

  if (!read || required) return <p className="message">Select a site to review external scope.</p>;
  const result = loaded?.key === requestKey ? loaded.result : undefined;
  const columns = page.fields.filter(field => !field.detail);
  const status = read.paged ? undefined : columns.find(field => field.format === "status");
  const available = result && "rows" in result ? result : undefined;
  const records = available?.rows ?? [];
  const options = status ? [...new Set(records.map(row => row.cells[status.key]).filter(value => typeof value === "string"))].sort() : [];
  const visibleFilter = options.includes(localStatus) ? localStatus : "";
  const rows = browseRows(visibleFilter && status ? records.filter(row => row.cells[status.key] === visibleFilter) : records, query, sort.field, sort.direction);
  const visible = read.paged ? rows : rows.slice(offset, offset + workspaceLimit);
  const total = available ? (read.paged ? available.total : rows.length) : 0;
  const selectedRows = visible.filter(row => selected.has(row.id));

  function resetSelection() {
    setSelected(new Set());
    setNotice("");
  }

  function paginate(next: number) {
    setOffset(next);
    resetSelection();
  }

  function updateSearch(value: string) {
    setQuery(value);
    if (!read?.paged) setOffset(0);
    resetSelection();
  }

  function sortBy(field: string) {
    setSort({ field, direction: sort.field === field && sort.direction === "asc" ? "desc" : "asc" });
    if (!read?.paged) setOffset(0);
    resetSelection();
  }

  function toggleRow(id: string) {
    setSelected(previous => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function download() {
    const records = selectedRows.length ? selectedRows : visible;
    const url = URL.createObjectURL(new Blob([exportRows(records, page.fields)], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `openassetwatch-${page.id}.csv`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setNotice(`CSV prepared for ${records.length.toLocaleString()} records.`);
  }

  return <section className="panel panel-pad workspace-records" aria-label={page.label}>
    <div className="workspace-controls">
      <label><span>{read.paged ? "Search this page" : "Search records"}</span>
        <input type="search" maxLength={160} value={query} onChange={event => updateSearch(event.currentTarget.value)} /></label>
      {workspaceFilters(read.source).map(({ key, label, values }) => <label key={key}><span>{label}</span>
        <select name={key} value={remoteFilters[key] ?? ""} onChange={event => {
          setRemoteFilters({ ...remoteFilters, [key]: event.currentTarget.value });
          setOffset(0);
          resetSelection();
        }}><option value="">Any</option>{values.map(value => <option key={value} value={value}>
          {value === "true" ? "Yes" : value === "false" ? "No" : value.replace(/[-_]/g, " ")}
        </option>)}</select></label>)}
      {status && <label><span>{status.label}</span><select value={visibleFilter} onChange={event => {
        setLocalStatus(event.currentTarget.value);
        setOffset(0);
        resetSelection();
      }}>
        <option value="">Any</option>{options.map(option => <option key={option} value={option}>{option.replaceAll("-", " ")}</option>)}
      </select></label>}
      <button className="shell-control workspace-button" type="button" onClick={() => { setRevision(revision + 1); resetSelection(); }}>Refresh</button>
      <button className="shell-control workspace-button" type="button" disabled={!query && !localStatus && !filterQuery && sort.field === "title" && sort.direction === "asc" && !offset}
        onClick={() => { setQuery(""); setLocalStatus(""); setRemoteFilters({}); setOffset(0); setSort({ field: "title", direction: "asc" }); resetSelection(); }}>Reset</button>
    </div>
    {!result && <p className="message" role="status">Loading records…</p>}
    {result && "error" in result && <p className="message" role="status">{result.error === 401 || result.error === 403
      ? "This data requires an authorized session."
      : `Records are unavailable (HTTP ${result.error}). Use Refresh to retry.`}</p>}
    {available && <>
      <div className="workspace-controls workspace-actions">
        <p className="muted" role="status">
          {total.toLocaleString()} {total === 1 ? "record" : "records"}{read.paged ? " in scope" : ""} · {visible.length.toLocaleString()} shown
          {selectedRows.length ? ` · ${selectedRows.length} selected` : ""}
        </p>
        {selectedRows.length > 0 && <button className="shell-control workspace-button" type="button" onClick={resetSelection}>Clear selection</button>}
        <button className="shell-control workspace-button" type="button" disabled={!visible.length} onClick={download}>
          {selectedRows.length ? "Export selection" : "Export shown"}
        </button>
      </div>
      {notice && <p className="muted" role="status">{notice}</p>}
      {visible.length ? <div className="table-scroll" tabIndex={0} role="region" aria-label={`${page.label} results`}>
        <table className="workspace-table"><thead><tr>
          <th scope="col"><input type="checkbox" aria-label="Select all shown records" checked={selectedRows.length === visible.length}
            ref={element => { if (element) element.indeterminate = selectedRows.length > 0 && selectedRows.length < visible.length; }}
            onChange={() => setSelected(selectedRows.length === visible.length ? new Set() : new Set(visible.map(({ id }) => id)))} /></th>
          {[{key: "title", label: "Record"}, ...columns].map(({key, label}) => <th key={key} scope="col"
            aria-sort={sort.field === key ? sort.direction === "asc" ? "ascending" : "descending" : undefined}>
            <button type="button" className="workspace-sort" onClick={() => sortBy(key)}>
              {label}<span aria-hidden="true">{sort.field === key ? sort.direction === "asc" ? " ↑" : " ↓" : " ↕"}</span>
            </button>
          </th>)}
        </tr></thead><tbody>{visible.map(row => <tr key={row.id}>
          <td><input type="checkbox" aria-label={`Select ${row.title}`} checked={selected.has(row.id)} onChange={() => toggleRow(row.id)} /></td>
          <td><button className="quiet-button workspace-record-link" type="button" onClick={() => setDetail(row)}>{row.title}</button></td>
          {columns.map(field => <td key={field.key}>{display(field, row.cells[field.key])}</td>)}
        </tr>)}</tbody></table>
      </div> : <p className="message">{query || visibleFilter || filterQuery ? "No records match this filter." : "No records are available on this page."}</p>}
      <div className="workspace-controls workspace-pagination" aria-label="Pagination">
        <button type="button" className="shell-control workspace-button" disabled={!offset} onClick={() => paginate(offset - workspaceLimit)}>Previous</button>
        <span>Page {Math.floor(offset / workspaceLimit) + 1}</span>
        <button type="button" className="shell-control workspace-button"
          disabled={offset + workspaceLimit >= total || (read.paged && offset + workspaceLimit > maxWorkspaceOffset)}
          onClick={() => paginate(offset + workspaceLimit)}>Next</button>
        {read.paged && offset >= maxWorkspaceOffset && <span className="muted">The API page limit was reached.</span>}
      </div>
    </>}
    {detail && <DetailDrawer title={detail.title} subtitle={page.label} eyebrow="Record details" close={() => setDetail(undefined)}>
      <dl className="details-list">
        {page.fields.map(field => <div className="workspace-detail" key={field.key}>
          <dt>{field.label}</dt><dd>{display(field, detail.cells[field.key])}</dd>
        </div>)}
      </dl>
      {page.id === "metrics" && <MetricReading row={detail} scope={scope} />}
      {["findings", "prioritization", "work-items", "verification"].includes(page.id) &&
        <Link className="text-link" href={dashboardUrl(scope, {
          view: "findings", drawer: false,
          site: typeof detail.cells.site_id === "string" ? detail.cells.site_id : site,
          finding: typeof detail.cells.finding_id === "string" ? detail.cells.finding_id : detail.key,
        })} prefetch={false}>Open finding details</Link>}
      {page.blocked && (workflowDrafts[page.id]?.record ? <DraftForm draft={workflowDrafts[page.id]} operation={page.blocked} />
        : <UnavailableAction blocked={page.blocked} />)}
    </DetailDrawer>}
  </section>;
}

export function Workbench({ section }: { section: string }) {
  const params = useSearchParams();
  const router = useRouter();
  const scope = readScope(params);
  const group = workspaceSections.find(entry => entry.id === section)!;
  const page: WorkspacePage = group.pages.find(entry => entry.id === params.get("tab")) ?? group.pages[0];
  const draft = workflowDrafts[page.id];
  const [ready, setReady] = useState(0);
  useEffect(() => { setReady(Date.now()); }, []);
  const sites = useSource<Site[]>("sites", ready, "sites");
  const site = sites?.data?.find(site => site.site_id === scope.site)?.name ?? (scope.site || "All sites");
  const title = `${group.label} / ${page.label}`;

  return <AppShell view="overview" site={site} snapshot="" search={{ scope }} workspace={{ section, tab: page.id, title }}>
    <header className="heading">
      <div><h1>{group.label}</h1><p>{page.description}</p></div>
      <label className="workspace-site"><span>Site scope</span>
        <select value={scope.site} onChange={event => router.push(workspaceHref({ ...scope, site: event.currentTarget.value }, section, page.id))}>
          <option value="">All sites</option>
          {scope.site && !sites?.data?.some(({ site_id }) => site_id === scope.site) && <option value={scope.site}>{scope.site}</option>}
          {sites?.data?.map(site => <option key={site.site_id} value={site.site_id}>{site.name}</option>)}
        </select>
      </label>
    </header>
    <nav className="workspace-tabs" aria-label={`${group.label} pages`}>
      {group.pages.map(entry => <Link key={entry.id} href={workspaceHref(scope, section, entry.id)}
        prefetch={false} aria-current={page.id === entry.id ? "page" : undefined}>{entry.label}</Link>)}
    </nav>
    {page.blocked && (draft && !draft.record ? <DraftForm key={`${page.id}:${scope.site}`} draft={draft} operation={page.blocked} />
      : <UnavailableAction blocked={page.blocked} />)}
    {page.read && page.id !== "metrics" && scope.asOf !== null && <p className="muted">This table shows current records for the selected site scope.</p>}
    {page.read && <WorkspaceRecords key={JSON.stringify([page.id, scope.site, scope.range, scope.asOf])} page={page} scope={scope} />}
    {page.id === "preferences" && <section className="panel panel-pad" aria-label="Appearance"><p>Appearance</p><ThemeToggle /></section>}
  </AppShell>;
}
