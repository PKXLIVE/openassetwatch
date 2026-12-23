import { redirect } from "next/navigation";
import { OperatorSignIn } from "../operator-signin";
import { operatorRoute } from "../operator-route";
import { SessionGuard } from "../session-guard";
import { siteIdPattern } from "../../lib/license-policy";
import { LicensePolicyView } from "./license-policy-view";
import { LicenseSiteChooser } from "./license-site-chooser";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

// EXPERIMENTAL. Server entry gate first: no policy or finding data is requested before the session is admitted.
// The gate returns here after sign-in and redirects a site the session was not granted. Each site gets a fresh view
// (keyed by site), so nothing shown or held for one site survives a move to another.
export default async function LicensePolicyPage({ searchParams }: Props) {
  const params = await searchParams;
  const entry = await operatorRoute("/license-policy", params);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  const site = typeof params.site === "string" && siteIdPattern.test(params.site) ? params.site : undefined;
  return <SessionGuard authority={entry.authority} expiresIn={entry.expiresIn}>
    {site ? <LicensePolicyView key={site} site={site} /> : <LicenseSiteChooser />}
  </SessionGuard>;
}
