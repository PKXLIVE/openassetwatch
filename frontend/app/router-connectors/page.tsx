import { redirect } from "next/navigation";
import { OperatorSignIn } from "../operator-signin";
import { operatorRoute } from "../operator-route";
import { SessionGuard } from "../session-guard";
import { siteIdPattern } from "../../lib/router-connectors";
import { ConnectorWorkspace } from "./connector-workspace";

// Router connectors (EXPERIMENTAL). The server entry gate decides before any data is requested: it renders this
// exact page, returns to it after sign-in, and sends a session to its Overview for a site it does not hold. The
// requested site only preselects; the workspace still opens only on a site the session may read.
type Params = Record<string, string | string[] | undefined>;
type Props = { searchParams: Promise<Params> };

function requestedSite(params: Params) {
  const site = params.site;
  return typeof site === "string" && siteIdPattern.test(site) ? site : undefined;
}

export default async function RouterConnectorsPage({ searchParams }: Props) {
  const params = await searchParams;
  const entry = await operatorRoute("/router-connectors", params);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  return <SessionGuard authority={entry.authority} expiresIn={entry.expiresIn}>
    <main className="shell-main"><ConnectorWorkspace requestedSite={requestedSite(params)} /></main>
  </SessionGuard>;
}
