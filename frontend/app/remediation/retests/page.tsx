import { redirect } from "next/navigation";
import { OperatorSignIn } from "../../operator-signin";
import { operatorRoute } from "../../operator-route";
import { SessionGuard } from "../../session-guard";
import { RetestQueue } from "./retest-queue";

// Remediation retest queue (EXPERIMENTAL). Gated by the same server entry check as Overview before any markup renders.
// Until WORK registers this route in the shared entry allowlist and navigation, the gate is evaluated for "/" and
// sign-in returns to Overview; the backend remains the authority for every site and action.
export default async function RetestQueuePage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const entry = await operatorRoute("/remediation/retests", await searchParams);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  return <SessionGuard authority={entry.authority} expiresIn={entry.expiresIn}><RetestQueue /></SessionGuard>;
}
