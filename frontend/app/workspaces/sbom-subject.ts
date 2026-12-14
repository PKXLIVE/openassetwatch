// Match the trusted HTTPS gateway for browser traffic only.
export const sbomUploadBytes = 64 * 1024;

type Revision = { artifact: string; digest: string; generation: number | null };
export function canRollBack(graph: Revision, events: (Revision & { action: string })[]) {
  if (graph.generation === null || graph.generation < 2) return false;
  const [head, previous] = events.filter(e => e.artifact === graph.artifact);
  return head?.action === "import" && head.generation === graph.generation &&
    head.digest === graph.digest && previous?.generation === graph.generation - 1;
}

// The inventory key identifies the row. Declaration routes require the asset ID within the selected site.
export function sbomSubject(site: string | null | undefined, row?: { cells: Record<string, unknown> }) {
  const asset = row?.cells.asset_id;
  if (!site || !/^[A-Za-z0-9._-]{1,128}$/.test(site) || site === "." || site === ".." ||
      site !== row?.cells.site_id || typeof asset !== "string" || asset === "." || asset === ".." ||
      !/^[A-Za-z0-9._:-]{1,160}$/.test(asset)) return;
  return { site, asset };
}
