import { notFound, redirect } from "next/navigation";
import { Suspense } from "react";
import { workspacePages } from "../../../lib/workspaces";
import { OperatorSignIn } from "../../operator-signin";
import { operatorRoute } from "../../operator-route";
import { SessionGuard } from "../../session-guard";
import { Workbench } from "../workbench";

type Props = { params: Promise<{ section: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function WorkspacePage({ params, searchParams }: Props) {
  const { section } = await params;
  if (!workspacePages(section)) notFound();
  const entry = await operatorRoute(`/workspaces/${section}`, await searchParams);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  return <SessionGuard links={entry.links} authority={entry.authority} expiresIn={entry.expiresIn}>
    <Suspense fallback={<main className="shell-loading">Loading workspace…</main>}><Workbench section={section} /></Suspense>
  </SessionGuard>;
}
