import { redirect } from "next/navigation";
import { assetIdPattern, siteIdPattern } from "../../lib/asset-owners";
import { OperatorSignIn } from "../operator-signin";
import { operatorRoute } from "../operator-route";
import { SessionGuard } from "../session-guard";
import { AssetOwnersPanel } from "./asset-owners-panel";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

// Protected by the shared server entry gate before any markup or data. The gate admits only the canonical
// `/asset-owners[?site=…[&asset_id=…]]` form and sends a session to Overview for a site it was not granted; the
// backend still authorizes every ownership read and change.
export default async function AssetOwnersPage({ searchParams }: Props) {
  const params = await searchParams;
  const entry = await operatorRoute("/asset-owners", params);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  const site = typeof params.site === "string" && siteIdPattern.test(params.site) ? params.site : null;
  const asset = site && typeof params.asset_id === "string" && assetIdPattern.test(params.asset_id) ? params.asset_id : null;
  return <SessionGuard authority={entry.authority} expiresIn={entry.expiresIn}>
    <AssetOwnersPanel site={site} asset={asset} />
  </SessionGuard>;
}
