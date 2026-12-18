import { redirect } from "next/navigation";
import { OperatorSignIn } from "../operator-signin";
import { operatorRoute } from "../operator-route";
import { SessionGuard } from "../session-guard";
import { AssetDuplicatesView } from "./asset-duplicates-view";

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

// Duplicate asset review. The server entry gate decides before any data is requested; until the shared entry route
// list admits this path (proposed integration change), the gate returns operators to Overview.
export default async function AssetDuplicatesPage({ searchParams }: { searchParams: SearchParams }) {
  const entry = await operatorRoute("/asset-duplicates", await searchParams);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  return <SessionGuard authority={entry.authority} expiresIn={entry.expiresIn}><AssetDuplicatesView /></SessionGuard>;
}
