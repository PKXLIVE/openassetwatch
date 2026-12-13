import { headers } from "next/headers";
import { operatorEntry, searchFromParams } from "../lib/operator-entry.ts";

// Server entry gate for every protected page: resolved before the page renders any workspace markup or data.
export async function operatorRoute(path: string, params: Record<string, string | string[] | undefined>) {
  const cookie = (await headers()).get("cookie");
  return operatorEntry({ cookie, path, search: searchFromParams(params) });
}
