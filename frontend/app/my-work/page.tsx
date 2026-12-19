import { redirect } from "next/navigation";
import { siteIdPattern } from "../../lib/my-work";
import { OperatorSignIn } from "../operator-signin";
import { operatorRoute } from "../operator-route";
import { SessionGuard } from "../session-guard";
import { MyWorkPanel } from "./my-work-panel";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

// Protected by the shared server entry gate before any markup or data. The gate admits `/my-work` only in its exact
// form (at most one valid `site_id`, which must be a site the session holds); anything else goes to Overview.
export default async function MyWorkPage({ searchParams }: Props) {
  const params = await searchParams;
  const entry = await operatorRoute("/my-work", params);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  const site = typeof params.site_id === "string" && siteIdPattern.test(params.site_id) ? params.site_id : null;
  return <SessionGuard authority={entry.authority} expiresIn={entry.expiresIn}>
    <MyWorkPanel key={entry.authority} site={site} admittedAuthority={entry.authority} />
  </SessionGuard>;
}
