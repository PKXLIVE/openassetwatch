import Link from "next/link";
import { redirect } from "next/navigation";
import { searchFromParams } from "../../lib/operator-entry";
import { sourceRetirementSite } from "../../lib/workspaces";
import { OperatorSignIn } from "../operator-signin";
import { operatorRoute } from "../operator-route";
import { SessionGuard } from "../session-guard";
import { SourceRetirementPanel } from "./source-retirement-panel";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

// EXPERIMENTAL. Entry to stop using a source in exactly one site. The server entry gate runs first, so an
// ungranted site never renders; the backend stays the authority for every read and change.
export default async function SourceRetirementPage({ searchParams }: Props) {
  const params = await searchParams;
  const entry = await operatorRoute("/source-retirement", params);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  const site = sourceRetirementSite(new URLSearchParams(searchFromParams(params)));
  const back = site ? `/workspaces/operations?${new URLSearchParams({ site })}` : "/workspaces/operations";
  return <SessionGuard authority={entry.authority} expiresIn={entry.expiresIn}>
    <main className="operator-entry" id="main-content">
      <div className="operator-signin">
        <p><Link href={back} prefetch={false}>Back to Operations</Link></p>
        <h1>Source retirement{site ? <span className="muted"> in {site}</span> : null}</h1>
        {site ? <SourceRetirementPanel key={site} site={site} />
          : <p role="status">Select one site in Operations, then open Source retirement from the navigation.</p>}
      </div>
    </main>
  </SessionGuard>;
}
