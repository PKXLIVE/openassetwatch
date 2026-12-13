"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { dashboardUrl, type Scope } from "../../lib/dashboard";
import { workspaceHref, type WorkspaceRow } from "../../lib/workspaces";
import { assessments, assessmentLabel, findingLinks, workflowSummary, scopedPage } from "../../lib/software-coverage";
import { AdvisorLauncher } from "../advisor-launcher";

type Page = ReturnType<typeof scopedPage>;
export function SoftwareEvidence({ scope, rows, selected }: { scope: Scope; rows: WorkspaceRow[]; selected?: WorkspaceRow }) {
  const { site } = scope;
  const [matches, setMatches] = useState<Page | null>();
  const [findings, setFindings] = useState<Page | null>();
  const [decisions, setDecisions] = useState<Page | null>();
  const [work, setWork] = useState<Page | null>();
  useEffect(() => {
    if (!site) return;
    const controller = new AbortController();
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
  const covered = rows.filter(row => assessments(row, matches.items).length).length;
  const linked = selected ? assessments(selected, matches.items) : [];
  return <section aria-label="Advisory coverage">
    <p role="status">{covered} of {rows.length} shown components have recorded decisions in the loaded matches.{" "}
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
          {(decisions?.partial || work?.partial) && <p>Only the first page of each workflow is included.</p>}
        </div>; })}
      </article>;
    })}
    <Link prefetch={false} href={workspaceHref(scope, "findings", "vulnerabilities")}>Vulnerability evidence</Link>{" · "}
    <Link prefetch={false} href={workspaceHref(scope, "exposure", "prioritization")}>Site priorities</Link>{" · "}
    <Link prefetch={false} href={workspaceHref(scope, "work", "work-items")}>Site remediation</Link>
  </section>;
}
