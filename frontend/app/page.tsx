import { redirect } from "next/navigation";
import { Suspense } from "react";
import { Dashboard } from "./dashboard";
import { OperatorSignIn } from "./operator-signin";
import { operatorRoute } from "./operator-route";
import { SessionGuard } from "./session-guard";

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

export default async function Home({ searchParams }: { searchParams: SearchParams }) {
  const entry = await operatorRoute("/", await searchParams);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  return <SessionGuard links={entry.links} authority={entry.authority} expiresIn={entry.expiresIn}>
    <Suspense fallback={<main className="shell-loading">Loading Control Tower…</main>}><Dashboard /></Suspense>
  </SessionGuard>;
}
