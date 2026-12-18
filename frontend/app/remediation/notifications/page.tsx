import { redirect } from "next/navigation";
import { operatorRoute } from "../../operator-route";
import { siteIdPattern } from "../../../lib/remediation-notification";
import { OperatorSignIn } from "../../operator-signin";
import { SessionGuard } from "../../session-guard";
import { NotificationsPanel } from "./notifications-panel";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

// Remediation notifications operator view (EXPERIMENTAL). The session is checked on the server before anything
// renders. The shared entry gate admits only registered routes, and registering this one is a shared change reserved
// for integration, so the gate is consulted for the Overview route; the backend authorizes every site-scoped read
// and write regardless of what this page shows.
export default async function RemediationNotificationsPage({ searchParams }: Props) {
  const params = await searchParams;
  const site = typeof params.site === "string" && siteIdPattern.test(params.site) ? params.site : "";
  const entry = await operatorRoute("/remediation/notifications", params);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  return <SessionGuard authority={entry.authority} expiresIn={entry.expiresIn}>
    <NotificationsPanel initialSite={site} />
  </SessionGuard>;
}
