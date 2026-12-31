import { redirect } from "next/navigation";
import { aiMaskingPath, aiMaskingSite } from "../../lib/ai-masking";
import { searchFromParams } from "../../lib/operator-entry";
import { OperatorSignIn } from "../operator-signin";
import { operatorRoute } from "../operator-route";
import { SessionGuard } from "../session-guard";
import { MaskingPreviewView } from "./masking-preview";

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

// AI data masking preview (EXPERIMENTAL). The server entry gate decides before anything renders: it admits only
// /ai-masking or its canonical one-site link, and refuses a site the session was not granted. The page then offers
// only sites where the session holds advisor.query; the backend authorizes every preview.
export default async function AiMaskingPage({ searchParams }: { searchParams: SearchParams }) {
  const params = await searchParams;
  const entry = await operatorRoute(aiMaskingPath, params);
  if (entry.kind === "redirect") redirect(entry.target);
  if (entry.kind !== "workspace") return <OperatorSignIn target={entry.target} reason={entry.reason} />;
  const site = aiMaskingSite(new URLSearchParams(searchFromParams(params)));
  return <SessionGuard authority={entry.authority} expiresIn={entry.expiresIn}>
    <main className="shell-main">
      <MaskingPreviewView site={site} />
    </main>
  </SessionGuard>;
}
