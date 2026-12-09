import { notFound } from "next/navigation";
import { Suspense } from "react";
import { workspacePages } from "../../../lib/workspaces";
import { Workbench } from "../workbench";

export default async function WorkspacePage({ params }: { params: Promise<{ section: string }> }) {
  const { section } = await params;
  if (!workspacePages(section)) notFound();
  return <Suspense fallback={<main className="shell-loading">Loading workspace…</main>}><Workbench section={section} /></Suspense>;
}
