"use client";

import { useEffect, useRef, useState } from "react";
import { advisorAuthorityKey } from "../../lib/advisor";
import { readSession } from "./operator-settings";
import { downloadInventory, type SbomFormat } from "./sbom-export";
import { canRollBack, sbomUploadBytes } from "./sbom-subject";

type Entry = { artifact: string; generation: number; digest: string; revision: string | null;
  action: "import" | "rollback"; format: string; at: string };
type History = { events: Entry[]; more: boolean };
type Graph = { artifact: string; generation: number | null; digest: string; root: string; created: string;
  format: string; scope: string; packages: { purl: string; declared: string[]; concluded: string[]; unspecified: string[] }[];
  edges: string[][]; correlations: { purl: string; source: string; advisory: string; basis: string;
    catalog: string; checksum: string; depth: number | null; ranges: string[] }[] };

function Explorer({ graph }: { graph: Graph }) {
  const [selected, select] = useState(graph.root);
  const [search, find] = useState("");
  const matches = graph.packages.filter(p => p.purl.toLowerCase().includes(search.toLowerCase()));
  const current = graph.packages.find(p => p.purl === selected);
  const correlations = graph.correlations.filter(c => c.purl === selected);
  const links = graph.edges.filter(([a,b]) => a === selected || b === selected);
  const related = new Set(graph.correlations.map(c => c.purl));
  return <>
    <h4>{graph.generation === null ? "Preview" : "Current generation " + graph.generation} · {graph.format}</h4>
    <p>Created {graph.created} · {graph.packages.length} components · {graph.edges.length} dependencies</p>
    <p>Artifact SHA-256 <code>{graph.artifact}</code></p>
    <p>Document SHA-256 <code>{graph.digest}</code></p>
    <p>{graph.scope === "no-approved-imports" ? "No approved intelligence available." :
      related.size + " components linked to approved advisory records. Missing links remain unassessed."}</p>
    <label>Filter package URLs <input type="search" value={search} onChange={e => find(e.target.value)} /></label>
    <ul style={{ maxHeight: "12rem", overflow: "auto" }}>
      {matches.map(p => <li key={p.purl}><button type="button" className="text-link" aria-pressed={selected === p.purl}
        onClick={() => select(p.purl)}>{p.purl}{related.has(p.purl) && " · Advisory"}</button></li>)}
    </ul>
    {current && <>
      <h4>{current.purl}{current.purl === graph.root && " · Root"}</h4>
      {current.unspecified.length > 0 && <p>License IDs without an acknowledgement {current.unspecified.join(", ")}</p>}
      <p>Declared licenses {current.declared.join(", ") || "unknown"} · Concluded {current.concluded.join(", ") || "unknown"}</p>
      <details><summary>Dependency links ({links.length})</summary>
        {links.map(([a,b]) => <p key={JSON.stringify([a,b])}>{a === selected ? "Depends on" : "Required by"}{" "}
          <button type="button" className="text-link" onClick={() => select(a === selected ? b : a)}>
            {a === selected ? b : a}</button></p>)}
      </details>
      {!correlations.length && <p>No linked advisory for this declaration. Applicability unknown.</p>}
      {correlations.map((c,i) => <details key={i}><summary>{c.advisory} · {c.basis}</summary>
        <p>{c.source} · Catalog {c.catalog} · Dependency depth {c.depth ?? "unknown"}</p>
        <p>Range IDs {c.ranges.join(", ") || "none"} · Advisory checksum {c.checksum}</p>
      </details>)}
    </>}
  </>;
}

export function SbomPanel({ site, asset, historical }: { site: string; asset: string; historical: boolean }) {
  const [live, setLive] = useState(!historical);
  if (!live) return <button type="button" className="shell-control workspace-button"
    onClick={() => setLive(true)}>Review current SBOM outside this historical view</button>;
  return <CurrentSbom key={JSON.stringify([site, asset])} site={site} asset={asset} />;
}

function CurrentSbom({ site, asset }: { site: string; asset: string }) {
  const [history, setHistory] = useState<History>();
  const [graph, setGraph] = useState<Graph>();
  const [pending, setPending] = useState<File>();
  const [admin, setAdmin] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, notify] = useState("");
  const authority = useRef("");
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);
  const button = "shell-control workspace-button";
  const rollbackAllowed = admin && graph && history && canRollBack(graph, history.events);

  async function run(op: "preview" | "history" | "current" | "import" | "rollback" | SbomFormat, file?: File, row?: Entry, siteReport = false) {
    if (request.current) return;
    if (op === "rollback" && !rollbackAllowed) return;
    const write = op === "import" || op === "rollback";
    if (write && (!admin || !graph || !window.confirm((op === "import" ? "Import this declaration" :
      "Restore the previous declaration from generation " + graph.generation) + " for " + asset + " at " + site + "?"))) return;
    const controller = new AbortController();
    request.current = controller;
    const signal = controller.signal;
    setBusy(true);
    notify("");
    const exporting = op === "cyclonedx" || op === "spdx";
    if (!exporting) {
      setGraph(undefined);
      setPending(undefined);
    }
    if (write || op === "history") setHistory(undefined);
    try {
      const session = await readSession(signal);
      if (session.kind !== "active" || signal.aborted) throw new Error();
      const key = advisorAuthorityKey(session.session);
      if (authority.current && key !== authority.current) throw new Error();
      authority.current = key;
      setAdmin(session.session.administrator && session.session.global_permissions.includes("ingestion.manage"));
      async function send(action: string, params: Record<string, string>, payload?: File) {
        if (session.kind !== "active") throw new Error();
        const q = new URLSearchParams(action === "export-site" ? { op: action, site } : { op: action, site, asset, ...params });
        const res = await fetch("/api/dashboard/sbom?" + q, {
          method: "POST", cache: "no-store", redirect: "error", signal,
          headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": session.session.csrf_token },
          body: payload,
        });
        if (!res.ok) throw res.status;
        return res.json();
      }
      const params: Record<string, string> = {};
      if (row) {
        params.artifact = row.artifact;
        if (op === "history") params.generation = String(row.generation);
      }
      if (write && graph) {
        params.artifact = graph.artifact;
        if (op === "rollback") params.generation = String(graph.generation);
      }
      if (file && file.size > sbomUploadBytes) throw 413;
      if (file) {
        const bytes = await file.arrayBuffer();
        const digest = await crypto.subtle.digest("SHA-256", bytes);
        const hash = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
        if (write && graph?.digest !== hash) throw 409;
        file = new File([bytes], "declaration.json", { type: "application/json" });
      }
      const result = await send(exporting ? (siteReport ? "export-site" : "export") : op, params, file);
      const page: History | undefined = write ? await send("history", {}) : op === "history" ? result : undefined;
      const fresh = await readSession(signal);
      if (fresh.kind !== "active" || advisorAuthorityKey(fresh.session) !== key || signal.aborted) throw new Error();
      if (exporting) {
        downloadInventory(op, result.components, siteReport);
        notify("Started download for " + result.components.length + " inventory components.");
        return;
      }
      if (page) setHistory(page);
      if (write) notify("Saved generation " + result.generation + ". Open current evidence to review.");
      else if (!page) {
        setGraph(result);
        if (op === "preview") setPending(file);
      }
    } catch (error) {
      setHistory(undefined);
      setAdmin(false);
      notify(exporting && error === 413 ? "Report too large. Export one smaller asset at a time." :
        exporting && error !== 403 ? "Complete inventory unavailable. No download started." :
        error === 413 ? "Browser uploads are limited to 64 KiB." : error === 422 ? "Unsupported declaration." :
        error === 403 ? "Access denied. Check site permissions and recent authentication." :
        error === 409 ? "Declaration conflict. Reload history before continuing." :
        write ? "Write outcome uncertain. Check history before retrying." : "Evidence unavailable. Check your session and reload.");
    } finally {
      request.current = null;
      setBusy(false);
    }
  }

  return <details style={{ overflowWrap: "anywhere" }}>
    <summary>Software bill of materials</summary>
    <p>Declarations for {asset} at {site}. Installation and vulnerability applicability remain unknown.</p>
    <fieldset disabled={busy} style={{ minWidth: 0 }}>
      <legend>Export current asset inventory</legend>
      <p>Inventory report only. It cannot be imported as an artifact declaration. Exports require consistent inventory and at most 10,000 components.</p>
      <button type="button" className={button} onClick={() => run("cyclonedx")}>Download CycloneDX 1.6 JSON</button>
      <button type="button" className={button} onClick={() => run("spdx")}>Download SPDX 2.3 JSON</button>
    </fieldset>
    <fieldset disabled={busy} style={{ minWidth: 0 }}>
      <legend>Export inventory for all assets at {site}</legend>
      <p>Includes each recorded installation across this site. Reports over 10,000 components are refused.</p>
      <button type="button" className={button} onClick={() => run("cyclonedx", undefined, undefined, true)}>Download site CycloneDX 1.6 JSON</button>
      <button type="button" className={button} onClick={() => run("spdx", undefined, undefined, true)}>Download site SPDX 2.3 JSON</button>
    </fieldset>
    <fieldset disabled={busy} style={{ minWidth: 0 }}>
      <legend>Current declarations and history</legend>
      <button type="button" className={button} onClick={() => run("history")}>Load history</button>
      {history && !history.events.length && <p>No declaration events on this page.</p>}
      {history?.events.map(e => <details key={e.artifact + e.generation}>
        <summary>{e.format} · {e.artifact.slice(0,12)}… · {e.action} #{e.generation} · {e.at}</summary>
        <p>Revision {e.revision ?? "unknown"} · Artifact {e.artifact} · Document {e.digest}</p>
        <button type="button" className={button} onClick={() => run("current", undefined, e)}>Open current artifact</button>
      </details>)}
      {history?.more && <button type="button" className={button}
        onClick={() => run("history", undefined, history.events.at(-1))}>Next events</button>}
      <p><label>Preview CycloneDX 1.4-1.7 or SPDX 2.2/2.3 JSON (64 KiB browser limit)
        <input type="file" accept=".json,application/json" style={{ maxWidth: "100%" }} onChange={event => {
          const chosen = event.target.files?.[0];
          event.target.value = "";
          if (chosen) void run("preview", chosen);
        }} /></label></p>
      {graph && <Explorer key={graph.digest} graph={graph} />}
      {admin && pending && <button type="button" className={button} onClick={() => run("import", pending)}>Import declaration</button>}
      {rollbackAllowed &&
        <button type="button" className={button} onClick={() => run("rollback")}>Roll back current generation</button>}
    </fieldset>
    <p role="status">{busy ? "Checking declaration…" : message}</p>
  </details>;
}
