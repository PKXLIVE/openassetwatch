import { apiOrigin } from "../../../../lib/api-origin.ts";
import { operatorSessionCookie } from "../../../../lib/operator-access.ts";
import { coverage, cursorPattern } from "../../../../lib/assessment.ts";

const headers = {"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff"};
const fail = (status:number) => Response.json({error:"Coverage unavailable"},{status,headers});

export async function GET(request:Request) {
  const q = new URL(request.url).searchParams;
  const site = q.get("site"), cursor = q.get("cursor");
  if (!site || !/^[A-Za-z0-9._-]{1,128}$/.test(site) || q.size !== (cursor === null ? 1 : 2)
    || (cursor !== null && !cursorPattern.test(cursor))) return fail(400);
  const session = operatorSessionCookie(request.headers.get("Cookie"));
  if (!session) return fail(401);
  try {
    const url = new URL("/api/v1/vulnerabilities/coverage",apiOrigin());
    url.searchParams.set("site_id",site);
    url.searchParams.set("limit","50");
    if (cursor) url.searchParams.set("cursor",cursor);
    const response = await fetch(url,{cache:"no-store",redirect:"error",
      headers:{Accept:"application/json",Cookie:session},
      signal:AbortSignal.any([request.signal,AbortSignal.timeout(10000)])});
    if (!response.ok) return fail([400,401,403,404,503].includes(response.status) ? response.status : 502);
    return Response.json(coverage(await response.json(),site,cursor),{headers});
  } catch { return fail(502); }
}
