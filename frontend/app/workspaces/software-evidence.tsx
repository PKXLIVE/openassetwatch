"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { dashboardUrl, type Scope } from "../../lib/dashboard";
import { workspaceHref, type WorkspaceRow } from "../../lib/workspaces";
import { coverageCounts, assessments, assessmentLabel, findingLinks, workflowSummary, scopedPage } from "../../lib/software-coverage";
import { AdvisorLauncher } from "../advisor-launcher";

type Page = ReturnType<typeof scopedPage>;
export function SoftwareEvidence({ scope, rows, selected }: { scope: Scope; rows: WorkspaceRow[]; selected?: WorkspaceRow }) {
  const { site } = scope;
  const [evaluation, setEvaluation] = useState<{site: string; label: string}>();
  const [matches, setMatches] = useState<Page | null>();
  const [findings, setFindings] = useState<Page | null>();
  const [decisions, setDecisions] = useState<Page | null>();
  const [work, setWork] = useState<Page | null>();
  useEffect(() => {
    if (!site) return;
    const controller = new AbortController();
    void fetch("/api/dashboard/evaluation-summary?" + new URLSearchParams({ site }), {
      cache: "no-store", signal: controller.signal,
    }).then(async res => {
      if (!res.ok) throw Error("Unavailable");
      const summary = await res.json();
      if (summary?.site !== site || typeof summary.label !== "string") throw Error("Invalid scope");
      if (!controller.signal.aborted) setEvaluation(summary);
    }).catch(() => {
      if (!controller.signal.aborted) setEvaluation({ site, label: "Finding evaluation status unavailable." });
    });
    async function read(source: string, id: "match_id" | "finding_id" | "work_item_id") {
      const res = await fetch("/api/dashboard/" + source + "?" + new URLSearchParams({ site, offset: "0" }),
        { cache: "no-store", signal: controller.signal });
      if (!res.ok) throw Error("Read unavailable");
      return scopedPage(await res.json(), site, id);
    }
    void read("vulnerabilities", "match_id").then(page => {
      if (controller.signal.aborted) return;
      setMatches(page);
      if (!selected || !assessments(selected, page.items).length) return;
      void read("findings-list", "finding_id").then(result => {
        if (controller.signal.aborted) return;
        setFindings(result);
        if (!assessments(selected, page.items).some(m => findingLinks(m, result.items).length)) return;
        void read("decisions", "finding_id").then(p => {
          if (!controller.signal.aborted) setDecisions(p);
        }).catch(() => { if (!controller.signal.aborted) setDecisions(null); });
        void read("work-items", "work_item_id").then(p => {
          if (!controller.signal.aborted) setWork(p);
        }).catch(() => { if (!controller.signal.aborted) setWork(null); });
      }).catch(() => { if (!controller.signal.aborted) setFindings(null); });
    }).catch(() => { if (!controller.signal.aborted) setMatches(null); });
    return () => controller.abort();
  }, [site, selected]);
  if (!site) return <p>Select one site to review advisory evidence.</p>;
  if (!matches) return <p role="status">{matches === null ? "Assessment coverage unavailable. Refresh to retry." : "Loading assessments…"}</p>;
  const counts = coverageCounts(rows, matches.items);
  const linked = selected ? assessments(selected, matches.items) : [];
  return <section aria-label="Advisory coverage">
    <p>Site {site} · {evaluation?.site === site ? evaluation.label : "Checking finding evaluation status…"}</p>
    <p role="status">{counts.assessed} of {rows.length} shown components have a current decision for at least one loaded advisory.{" "}
      {counts.inconclusive} have matches without a conclusive current decision. {counts.missing} have no visible match.{" "}
      {counts.stale} observations are stale.{" "}{" "}
      {matches.partial && "Only the first page of matches is included. "}Missing decisions do not establish safety.</p>
    {selected && <h3>{selected.title} · {selected.cells.version || "Version unknown"}</h3>}
    {selected && !linked.length && <p>No decision visible for this exact installation. Advisory coverage is unconfirmed.</p>}
    {linked.map(m => {
      const links = findingLinks(m, findings?.items ?? []);
      const value = (key: string) => typeof m[key] === "string" ? m[key] : "Unknown";
      return <article key={value("match_id")}>
        <h4>{value("advisory_id")} · {assessmentLabel(m)}</h4>
        <p>Evaluated {value("evaluated_at")} · Catalog {value("catalog_version")} · Observation {value("component_freshness")}</p>
        {!findings ? <p>{findings === null ? "Protected findings unavailable." : "Loading protected findings…"}</p> :
          !links.length && <p>No linked finding on the loaded page.</p>}
        {findings?.partial && <p>Only the first page of findings is included.</p>}
        {links.map(link => {
          const progress = workflowSummary(site, m.asset_id, link.id, link.status, decisions?.items ?? [], work?.items ?? []);
          return <div key={link.id}>
          <Link className="text-link" prefetch={false} href={dashboardUrl(scope, { view: "findings", drawer: false, site, finding: link.id })}>{link.title} · {link.status}</Link>{" "}
          <AdvisorLauncher key={JSON.stringify([site, link.id])} scope={{ ...scope, finding: link.id }} />
          <p>Priority · {decisions === undefined ? "Loading" : decisions === null ? "Unavailable" :
            progress.action ?? "No current decision on this page"}</p>
          <p>Remediation · {work === undefined ? "Loading" : work === null ? "Unavailable" :
            progress.remediation.join(", ") || "No linked work on this page"}</p>
          <Verification key={JSON.stringify([site, link.id])} site={site} finding={link.id} />
          {(decisions?.partial || work?.partial) && <p>Only the first page of each workflow is included.</p>}
        </div>; })}
      </article>;
    })}
    <Link prefetch={false} href={workspaceHref(scope, "findings", "vulnerabilities")}>Vulnerability evidence</Link>{" · "}
    <Link prefetch={false} href={workspaceHref(scope, "exposure", "prioritization")}>Site priorities</Link>{" · "}
    <Link prefetch={false} href={workspaceHref(scope, "work", "work-items")}>Site remediation</Link>
  </section>;
}

function Verification({ site, finding }: { site: string; finding: string }) {
  const [revision, setRevision] = useState(0);
  const [result, setResult] = useState<{
    state: string; freshness: string; completeness: string; recommendation: string; evidence: string;
  } | null>();
  useEffect(() => {
    if (!revision) return;
    const controller = new AbortController();
    void fetch("/api/dashboard/finding-verification?" + new URLSearchParams({ site, finding }), {
      cache: "no-store", signal: controller.signal,
    }).then(async response => {
      if (!response.ok) throw Error("Unavailable");
      const data = await response.json();
      if (data?.site !== site || data.finding !== finding) throw Error("Invalid scope");
      if (!controller.signal.aborted) setResult(data);
    }).catch(() => { if (!controller.signal.aborted) setResult(null); });
    return () => controller.abort();
  }, [site, finding, revision]);
  const loading = revision > 0 && result === undefined;
  return <>
    <button type="button" disabled={loading} onClick={() => {
      setResult(undefined);
      setRevision(n => n + 1);
    }}>{loading ? "Checking evidence…" : "Check remediation evidence"}</button>
    <div role="status">
      {result === null && <p>Verification unavailable for this finding.</p>}
      {result && <>
        <p>Verification · {result.state} · Evidence {result.freshness} · Collection {result.completeness}</p>
        <p>{result.recommendation}</p>
        <p>Evidence needed · {result.evidence}</p>
      </>}
    </div>
  </>;
}
