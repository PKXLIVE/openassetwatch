import { redirect } from "next/navigation";
import { findingIdPattern, siteIdPattern } from "../../lib/suppression-review";
import { OperatorSignIn } from "../operator-signin";
import { operatorRoute } from "../operator-route";
import { SessionGuard } from "../session-guard";
import { SuppressionReviewPanel } from "./suppression-review-panel";

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

// Reviewed false-positive suppression for one finding. The server entry gate decides before any data is requested:
// it admits only the canonical link (suppressionReviewHref: `site`, then optionally `finding_id`) for a site the
// session was granted, and returns every other request to Overview. The backend still decides every read and write.
export default async function SuppressionReviewPage({ searchParams }: { searchParams: SearchParams }) {
  const params = await searchParams;
  const entry = await operatorRoute("/suppression-review", params);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  const site = typeof params.site === "string" && siteIdPattern.test(params.site) ? params.site : undefined;
  const finding = typeof params.finding_id === "string" && findingIdPattern.test(params.finding_id) ? params.finding_id : undefined;
  return <SessionGuard authority={entry.authority} expiresIn={entry.expiresIn}>
    {site ? <SuppressionReviewPanel key={`${site}/${finding ?? ""}`} site={site} finding={finding} />
      : <section className="panel panel-pad"><h2>Suppression review</h2><p role="status">Select a site to review suppressions.</p></section>}
  </SessionGuard>;
}
