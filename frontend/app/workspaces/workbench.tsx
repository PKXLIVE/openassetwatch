"use client";

import { SoftwareEvidence } from "./software-evidence";
import { AssessmentPanel } from "./assessment-panel";
import { SbomPanel } from "./sbom-panel";
import { sbomSubject } from "./sbom-subject";
import { FindingWork } from "./finding-work";
import { findingIdPattern, siteIdPattern } from "../../lib/finding-work";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useId, useState } from "react";
import type { Site } from "../../lib/contracts";
import { dashboardUrl, hour, ranges, readScope, timestamp, type Scope } from "../../lib/dashboard";
import { browseRows, exportRows, inventoryPage, maxWorkspaceOffset, metricResult, workspaceHref, workspaceLimit, workspaceSections, type WorkbenchField, type WorkspacePage, type WorkspaceReview, type WorkspaceRow } from "../../lib/workspaces";
import { workspaceFilterQuery, workspaceFilters, workspaceQuickViews, workspaceViewHref } from "../../lib/workspace-filters";
import { supportsSavedViews } from "../../lib/saved-views";
import { workflowDrafts } from "../../lib/workflow-drafts";
import { AppShell } from "../app-shell";
import { DetailDrawer } from "../detail-drawer";
import { useSource } from "../data";
import { ThemeSelector } from "../theme-toggle";
import { TableSkeleton } from "../table-skeleton";
import { DraftForm } from "./draft-form";
import { SavedViews } from "./saved-views";
import { OperatorReadFailure, OperatorSettings } from "./operator-settings";
import { AdvisorLauncher } from "../advisor-launcher";
import { AdvisorConfiguration } from "./advisor-configuration";
import { AdvisorQuery } from "./advisor-query";
import { WorkspaceValueFilters } from "../scoped-query-values/filter-completion";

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

function EvidenceReview({ review }: { review: WorkspaceReview }) {
  return <details className="workspace-review">
    <summary>Review evidence</summary>
    {review.reasons.length > 0 && <section aria-label="Recorded reasons">
      <h3>Recorded reasons</h3>
      <ul>{review.reasons.map(({ code, explanation }, index) => <li key={`${code}:${index}`}><strong>{code}</strong><p>{explanation}</p></li>)}</ul>
    </section>}
    {review.groups.map(({ label, items }) => <section key={label} aria-label={label}>
      <h3>{label}</h3>
      {items.length === 0 ? <p className="muted">No evidence references were returned.</p> : <ul>
        {items.map(({ reference, type, freshness, observedAt, summary }, index) => <li key={`${reference}:${index}`}>
          <strong>{reference}</strong>
          <p>{type ?? "Type unknown"} · {display({ key: "freshness", label: "Freshness", format: "status" }, freshness)}</p>
          {observedAt && <p>Observed {display({ key: "observed_at", label: "Observed", format: "date" }, observedAt)}</p>}
          {summary && <p>{summary}</p>}
        </li>)}
      </ul>}
    </section>)}
  </details>;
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
      ? <OperatorReadFailure status={result.error} scope={scope} fallback={`Metric unavailable (HTTP ${result.error}).`} />
      : <><p><span className="workspace-status">{result.status.replaceAll("-", " ")}</span>
        {result.value !== null && <> {result.value.toLocaleString()} {result.unit}</>}</p>
        <p className="muted">{result.start === null ? <>Current state as of <UtcTime milliseconds={result.end} /></>
          : <>From <UtcTime milliseconds={result.start} /> through <UtcTime milliseconds={result.end} /> (end excluded)</>}</p>
        <p className="muted">Computed <UtcTime milliseconds={result.computedAt} /></p>
        {result.reasons.length > 0 && <p className="muted">{result.reasons.join(", ")}</p>}</>}
  </section>;
}

function assetDetailsHref(scope: Scope, site: string, asset: string) {
  return workspaceViewHref(workspaceHref({ ...scope, site }, "inventory", "assets"), new URLSearchParams({ asset }).toString());
}

function WorkspaceRecords({ page, scope, baseHref, filterQuery, assetSelection }: {
  page: WorkspacePage; scope: Scope; baseHref: string; filterQuery: string; assetSelection?: string | null;
}) {
  const site = scope.site;
  const router = useRouter();
  const [loaded, setLoaded] = useState<Loaded>();
  const [revision, setRevision] = useState(0);
  const [pagination, setPagination] = useState({ filters: "", offset: 0 });
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState({ field: "title", direction: "asc" as "asc" | "desc" });
  const [localStatus, setLocalStatus] = useState("");
  const [selection, setSelection] = useState<{ requestKey: string; ids: Set<string> }>();
  const [openedRecord, setOpenedRecord] = useState<{ requestKey: string; id: string }>();
  const [assetLinkStatus, setAssetLinkStatus] = useState<"copied" | "unavailable">();
  const [notice, setNotice] = useState("");
  const read = page.read;
  const required = read?.site === "required" && !site;
  const invalidAssetLink = assetSelection === null;
  const offset = pagination.filters === filterQuery ? pagination.offset : 0;
  const remoteOffset = read?.paged ? offset : 0;
  const remoteFilters = new URLSearchParams(filterQuery);
  const requestKey = JSON.stringify([page.id, site, remoteOffset, filterQuery, revision]);

  useEffect(() => {
    if (!read || required || invalidAssetLink) return;
    setOpenedRecord(undefined);
    setSelection(undefined);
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
  }, [page, read, required, invalidAssetLink, site, remoteOffset, filterQuery, requestKey]);

  const inventoryLink = <Link className="text-link" href={baseHref} replace scroll={false} data-return-to-inventory="">Back to Inventory</Link>;
  const unavailableAsset = <p className="message" role="status">Asset details are unavailable for this site. {inventoryLink}</p>;
  if (invalidAssetLink) return <section className="panel panel-pad workspace-records" aria-label={page.label}>{unavailableAsset}</section>;
  if (!read || required) return <p className="message">Select a site to review external scope.</p>;
  const quickViews = workspaceQuickViews(read.source);
  const filterFields = workspaceFilters(read.source);
  const result = loaded?.key === requestKey ? loaded.result : undefined;
  const columns = page.fields.filter(field => !field.detail);
  const status = read.paged ? undefined : columns.find(field => field.format === "status");
  const available = result && "rows" in result ? result : undefined;
  const records = available?.rows ?? [];
  let detail: WorkspaceRow | undefined;
  if (assetSelection !== undefined) detail = records.find(row => row.key === assetSelection && row.cells.site_id === site);
  else if (openedRecord?.requestKey === requestKey) detail = records.find(row => row.id === openedRecord.id);
  const assetSite = detail?.cells.site_id;
  const subject = page.id === "assets" ? sbomSubject(site, detail) : undefined;
  const assetLink = page.id === "assets" && detail && typeof assetSite === "string" && assetSite
    ? assetDetailsHref(scope, assetSite, detail.key)
    : undefined;
  const options = status ? [...new Set(records.map(row => row.cells[status.key]).filter(value => typeof value === "string"))].sort() : [];
  const visibleFilter = options.includes(localStatus) ? localStatus : "";
  const rows = browseRows(visibleFilter && status ? records.filter(row => row.cells[status.key] === visibleFilter) : records, query, sort.field, sort.direction);
  const visible = read.paged ? rows : rows.slice(offset, offset + workspaceLimit);
  const total = available ? (read.paged ? available.total : rows.length) : 0;
  const selected = selection?.requestKey === requestKey ? selection.ids : undefined;
  const selectedRows = visible.filter(row => selected?.has(row.id));

  function setOffset(next: number) {
    setPagination({ filters: filterQuery, offset: next });
  }

  function resetSelection() {
    setSelection(undefined);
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

  function selectFilter(key: string, value: string, source: string) {
    if (value) remoteFilters.set(key, value);
    else remoteFilters.delete(key);
    const nextFilter = workspaceFilterQuery(source, remoteFilters);
    paginate(0);
    router.push(workspaceViewHref(baseHref, nextFilter), { scroll: false });
  }

  async function copyView() {
    try {
      const url = new URL(workspaceViewHref(baseHref, filterQuery), window.location.origin);
      await navigator.clipboard.writeText(url.href);
      setNotice("Filtered view link copied.");
    } catch {
      setNotice("Clipboard unavailable. Copy the view URL from the address bar.");
    }
  }

  function openRecord(row: WorkspaceRow) {
    setAssetLinkStatus(undefined);
    if (page.id === "assets" && site && row.cells.site_id === site) {
      router.push(assetDetailsHref(scope, site, row.key), { scroll: false });
      return;
    }
    setOpenedRecord({ requestKey, id: row.id });
  }

  function closeRecord() {
    setOpenedRecord(undefined);
    setAssetLinkStatus(undefined);
    if (assetSelection !== undefined) router.replace(baseHref, { scroll: false });
  }

  async function copyAssetLink(href: string) {
    try {
      await navigator.clipboard.writeText(new URL(href, window.location.origin).href);
      setAssetLinkStatus("copied");
    } catch {
      setAssetLinkStatus("unavailable");
    }
  }

  function sortBy(field: string) {
    setSort({ field, direction: sort.field === field && sort.direction === "asc" ? "desc" : "asc" });
    if (!read?.paged) setOffset(0);
    resetSelection();
  }

  function toggleRow(id: string) {
    setSelection(previous => {
      const next = new Set(previous?.requestKey === requestKey ? previous.ids : undefined);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return { requestKey, ids: next };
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
    {page.id === "software" && (site ? <AssessmentPanel key={JSON.stringify([site,revision])} site={site} />
      : <p>Select one site to see assessment coverage.</p>)}
    {quickViews.length > 0 && <nav className="workspace-quick-views" aria-label="Quick views">
      {quickViews.map(view => <Link key={view.label} href={workspaceViewHref(baseHref, view.query)}
        prefetch={false} scroll={false} aria-current={filterQuery === view.query ? "true" : undefined}
        onNavigate={() => paginate(0)}>{view.label}</Link>)}
    </nav>}
    <div className="workspace-controls">
      <label><span>{read.paged ? "Search this page" : "Search records"}</span>
        <input type="search" maxLength={160} value={query} onChange={event => updateSearch(event.currentTarget.value)} /></label>
      {filterFields.map(({ key, label, values, text }) => <label key={key}><span>{label}</span>
        <select name={key} value={remoteFilters.get(key) ?? ""} onChange={event => selectFilter(key, event.currentTarget.value, read.source)}>
          <option value="">Any</option>{text ? remoteFilters.has(key) && <option value={remoteFilters.get(key) ?? ""}>{remoteFilters.get(key)}</option>
          : values.map(value => <option key={value} value={value}>
          {value === "true" ? "Yes" : value === "false" ? "No" : value.replace(/[-_]/g, " ")}
        </option>)}</select></label>)}
      {status && <label><span>{status.label}</span><select value={visibleFilter} onChange={event => {
        setLocalStatus(event.currentTarget.value);
        setOffset(0);
        resetSelection();
      }}>
        <option value="">Any</option>{options.map(option => <option key={option} value={option}>{option.replaceAll("-", " ")}</option>)}
      </select></label>}
      <WorkspaceValueFilters source={read.source} typed={filterFields} current={remoteFilters} site={site}
        onSelect={(key, value) => selectFilter(key, value, read.source)} />
      {filterFields.length > 0 && <button className="shell-control workspace-button" type="button" onClick={copyView}>Copy view link</button>}
      <button className="shell-control workspace-button" type="button" onClick={() => { setRevision(revision + 1); resetSelection(); }}>Refresh</button>
      <button className="shell-control workspace-button" type="button" disabled={!query && !localStatus && !filterQuery && sort.field === "title" && sort.direction === "asc" && !offset}
        onClick={() => {
          setQuery(""); setLocalStatus(""); setSort({ field: "title", direction: "asc" }); paginate(0);
          if (filterQuery) router.push(baseHref, { scroll: false });
        }}>Reset</button>
    </div>
    {supportsSavedViews(read.source) && <SavedViews site={site} source={read.source} filterQuery={filterQuery}
      restore={filters => {
        setQuery("");
        setOpenedRecord(undefined);
        paginate(0);
        router.push(workspaceViewHref(baseHref, filters), { scroll: false });
      }} />}
    {!result && <div className="workspace-loading" aria-busy="true">
      <p className="muted" role="status">Loading records…</p>
      <TableSkeleton columns={["", "Record", ...columns.map(({ label }) => label)]} />
    </div>}
    {result && "error" in result && <>
      <OperatorReadFailure status={result.error} scope={scope}
        fallback={`Records are unavailable (HTTP ${result.error}). Use Refresh to retry.`} />
      {assetSelection !== undefined && <p className="muted">{inventoryLink}</p>}
    </>}
    {available && assetSelection !== undefined && !detail && unavailableAsset}
    {available && <>
      {page.id === "software" && <p className="muted">{visible.filter(row => row.cells.freshness === "fresh").length} of {visible.length} shown observations are fresh. Open a component to check advisory coverage.</p>}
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
      {visible.length ? <div className="table-scroll" tabIndex={0} role="region" aria-label={`${page.label} results`}>
        <table className="workspace-table"><thead><tr>
          <th scope="col"><input type="checkbox" aria-label="Select all shown records" checked={selectedRows.length === visible.length}
            ref={element => { if (element) element.indeterminate = selectedRows.length > 0 && selectedRows.length < visible.length; }}
            onChange={() => setSelection(selectedRows.length === visible.length ? undefined
              : { requestKey, ids: new Set(visible.map(({ id }) => id)) })} /></th>
          {[{key: "title", label: "Record"}, ...columns].map(({key, label}) => <th key={key} scope="col"
            aria-sort={sort.field === key ? sort.direction === "asc" ? "ascending" : "descending" : undefined}>
            <button type="button" className="workspace-sort" onClick={() => sortBy(key)}>
              {label}<span aria-hidden="true">{sort.field === key ? sort.direction === "asc" ? " ↑" : " ↓" : " ↕"}</span>
            </button>
          </th>)}
        </tr></thead><tbody>{visible.map(row => <tr key={row.id}>
          <td><input type="checkbox" aria-label={`Select ${row.title}`} checked={selected?.has(row.id) ?? false} onChange={() => toggleRow(row.id)} /></td>
          <td><button className="quiet-button workspace-record-link" type="button" onClick={() => openRecord(row)}>{row.title}</button></td>
          {columns.map(field => <td key={field.key}>{display(field, row.cells[field.key])}</td>)}
        </tr>)}</tbody></table>
      </div> : <p className="message">{query || visibleFilter || filterQuery ? "No records match this filter." : page.id === "sensors" ? "No network sensors are enrolled in this site." : "No records are available on this page."}</p>}
      <div className="workspace-controls workspace-pagination" aria-label="Pagination">
        <button type="button" className="shell-control workspace-button" disabled={!offset} onClick={() => paginate(offset - workspaceLimit)}>Previous</button>
        <span>Page {Math.floor(offset / workspaceLimit) + 1}</span>
        <button type="button" className="shell-control workspace-button"
          disabled={offset + workspaceLimit >= total || (read.paged && offset + workspaceLimit > maxWorkspaceOffset)}
          onClick={() => paginate(offset + workspaceLimit)}>Next</button>
        {read.paged && offset >= maxWorkspaceOffset && <span className="muted">The API page limit was reached.</span>}
      </div>
    </>}
    {notice && <p className="muted" role="status">{notice}</p>}
    {detail && <DetailDrawer title={detail.title} subtitle={page.label} eyebrow={page.id === "assets" ? "Asset details" : "Record details"} close={closeRecord}>
      {page.id === "assets" && scope.asOf !== null && <p className="muted">This detail shows current inventory observations.</p>}
      {subject && <SbomPanel key={JSON.stringify([requestKey, detail.key, subject.asset, scope.asOf])}
        {...subject} historical={scope.asOf !== null} />}
      <dl className="details-list">
        {page.fields.map(field => <div className="workspace-detail" key={field.key}>
          <dt>{field.label}</dt><dd>{display(field, detail.cells[field.key])}</dd>
        </div>)}
      </dl>
      {assetLink && <div className="workspace-controls">
        <button className="shell-control workspace-button" type="button" data-copy-asset-link="" onClick={() => copyAssetLink(assetLink)}>Copy asset link</button>
        {assetSelection !== undefined && inventoryLink}
        {assetLinkStatus === "copied" && <p className="muted" role="status">Asset link copied.</p>}
        {assetLinkStatus === "unavailable" && <p className="muted" role="status">Clipboard unavailable. {assetSelection === undefined
          ? <Link className="text-link" href={assetLink} scroll={false}>Open shareable details</Link>
          : "Copy the asset URL from the address bar."}</p>}
      </div>}
      {page.id === "software" && <SoftwareEvidence key={JSON.stringify([requestKey, detail.id])} scope={scope} rows={visible} selected={detail} />}
      {detail.review && <EvidenceReview review={detail.review} />}
      {page.id === "metrics" && <MetricReading row={detail} scope={scope} />}
      {["findings", "prioritization", "work-items", "verification"].includes(page.id) &&
        <Link className="text-link" href={dashboardUrl(scope, {
          view: "findings", drawer: false,
          site: typeof detail.cells.site_id === "string" ? detail.cells.site_id : site,
          finding: typeof detail.cells.finding_id === "string" ? detail.cells.finding_id : detail.key,
        })} prefetch={false}>Open finding details</Link>}
      {(page.id === "findings" || page.id === "work-items") && typeof detail.cells.site_id === "string" &&
        typeof detail.cells.finding_id === "string" && findingIdPattern.test(detail.cells.finding_id) && siteIdPattern.test(detail.cells.site_id) &&
        <FindingWork key={JSON.stringify([requestKey, detail.cells.site_id, detail.cells.finding_id])}
          site={detail.cells.site_id} finding={detail.cells.finding_id} />}
      {page.id === "findings" && <AdvisorLauncher key={JSON.stringify([site, detail.key])}
          scope={{ ...scope, site: typeof detail.cells.site_id === "string" ? detail.cells.site_id : site,
            finding: typeof detail.cells.finding_id === "string" ? detail.cells.finding_id : detail.key }} />}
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
  const baseHref = workspaceHref(scope, section, page.id);
  const filterQuery = workspaceFilterQuery(page.read?.source, params);
  let assetSelection: string | null | undefined;
  if (page.id === "assets" && params.has("asset")) {
    const assets = params.getAll("asset");
    assetSelection = scope.site.trim() && params.getAll("site").length === 1 && assets.length === 1 && assets[0].trim()
      ? assets[0]
      : null;
  }
  const operatorTab = page.id === "account" || page.id === "access" ? page.id : undefined;

  return <AppShell view="overview" site={site} snapshot="" search={{ scope }} workspace={{ section, tab: page.id, title }}>
    <header className="heading">
      <div><h1>{group.label}</h1><p>{page.description}</p></div>
      {!operatorTab && page.id !== "administration" && <label className="workspace-site"><span>Site scope</span>
        <select value={scope.site} onChange={event => router.push(workspaceHref({ ...scope, site: event.currentTarget.value }, section, page.id))}>
          <option value="">All sites</option>
          {scope.site && !sites?.data?.some(({ site_id }) => site_id === scope.site) && <option value={scope.site}>{scope.site}</option>}
          {sites?.data?.map(site => <option key={site.site_id} value={site.site_id}>{site.name}</option>)}
        </select>
      </label>}
    </header>
    <nav className="workspace-tabs" aria-label={`${group.label} pages`}>
      {group.pages.map(entry => <Link key={entry.id} href={workspaceHref(scope, section, entry.id)}
        prefetch={false} aria-current={page.id === entry.id ? "page" : undefined}>{entry.label}</Link>)}
    </nav>
    {page.blocked && (draft && !draft.record ? <DraftForm key={`${page.id}:${scope.site}`} draft={draft} operation={page.blocked} />
      : <UnavailableAction blocked={page.blocked} />)}
    {page.read && page.id !== "metrics" && scope.asOf !== null && <p className="muted">This table shows current records for the selected site scope.</p>}
    {page.read && <WorkspaceRecords key={JSON.stringify([page.id, scope.site, scope.range, scope.asOf])}
      page={page} scope={scope} baseHref={baseHref} filterQuery={filterQuery} assetSelection={assetSelection} />}
    {page.id === "preferences" && <section className="panel panel-pad workspace-appearance" aria-labelledby="appearance-heading">
      <h2 id="appearance-heading">Appearance</h2>
      <p className="muted">Choose Light, Dark or System. System follows your device setting as it changes.</p>
      <ThemeSelector />
    </section>}
    {page.id === "administration" && <AdvisorConfiguration />}
    {operatorTab && <OperatorSettings tab={operatorTab} scope={scope} />}
    {page.id === "advisor" && <AdvisorQuery key={scope.site} scope={scope} />}
  </AppShell>;
}
