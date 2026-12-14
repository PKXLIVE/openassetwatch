"use client";

import { useEffect, useState } from "react";
import { coveragePercent, type CoveragePage } from "../../lib/assessment";
import styles from "./assessment.module.css";

export function AssessmentPanel({site}:{site:string}) {
  const [position, move] = useState<{cursor:string|null}>({cursor:null});
  const [page, setPage] = useState<CoveragePage>();
  const [error, setError] = useState("");
  function load(cursor:string|null) {
    setPage(undefined);
    setError("");
    move({cursor});
  }
  useEffect(()=>{
    const controller = new AbortController();
    const q = new URLSearchParams({site});
    if (position.cursor) q.set("cursor",position.cursor);
    void fetch("/api/dashboard/assessment?"+q,{cache:"no-store",signal:controller.signal})
      .then(async res=>{
        if (!res.ok) throw Error(String(res.status));
        const data:CoveragePage = await res.json();
        if (data.site !== site) throw Error();
        if (!controller.signal.aborted) setPage(data);
      }).catch(e=>{
        if (!controller.signal.aborted) setError(e.message === "400" && position.cursor
          ? "Evidence changed. Reload the first page."
          : "Site coverage unavailable. Check your session and site access.");
      });
    return ()=>controller.abort();
  },[site,position]);
  if (!page) return <div role="status">{error || "Loading site coverage…"} {error &&
    <button className="quiet-button" onClick={()=>load(null)}>Reload coverage</button>}</div>;
  const start = Number(position.cursor?.split(".")[1] || 0);
  return <section className={styles.panel} aria-label="Site assessment coverage">
    <header><h2>Assessment coverage</h2>
      <button className="quiet-button" onClick={()=>load(null)}>Refresh coverage</button></header>
    <p>{site} · Site totals across all pages · {new Date(page.at).toLocaleString()}</p>
    <div className={styles.metrics}>
      <div><strong>{page.fully} / {page.components}</strong>Components assessed across all required sources</div>
      <div><strong>{coveragePercent(page.totals.assessed,page.eligible)}</strong>
        {page.totals.assessed} of {page.eligible} eligible component and source pairs</div>
      <div><strong>{page.totals.unassessed-page.unknown} unresolved</strong>{page.unknown} pairs with unknown scope</div>
      <div><strong>{page.totals.failed} failed</strong>{page.pending} retries pending · {page.exhausted} exhausted</div>
    </div>
    <p>{page.stale} stale observations · {page.uncertain} with unknown freshness. Coverage measures completed searches.
      Select an installation below for affected or unaffected verdicts by advisory.</p>
    {!page.sources.length && <p role="status">No active advisory source. Applicability is unknown.</p>}
    {page.sources.map(s=><details key={s.id}>
      <summary>{s.id} · {s.freshness} · {s.stats.assessed} assessed · {s.stats.unassessed} unassessed · {s.stats.failed} failed</summary>
      <p>Catalog {s.version} · {s.revision}</p>
      <p>{s.stats.unsupported} unsupported · {s.stats.excluded} excluded</p>
    </details>)}
    {!!page.details.length && <details>
      <summary>Assessment evidence · {start+1}–{start+page.details.length}</summary>
      {page.details.map(d=><div className={styles.row} key={JSON.stringify([d.component,d.source])}>
        <span>{d.component}</span><span>{d.source} · {d.freshness}</span><b>{d.state}</b>
      </div>)}
    </details>}
    <footer>
      {start > 0 && <button className="quiet-button" onClick={()=>load(null)}>First page</button>}
      {page.next && <button className="quiet-button" onClick={()=>load(page.next)}>Next evidence page</button>}
    </footer>
  </section>;
}
