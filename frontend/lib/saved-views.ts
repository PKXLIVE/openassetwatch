import { workspaceFilterQuery } from "./workspace-filters.ts";

export type SavedView = { name: string; filters: string };

export const viewNameLimit = 80;
export const viewLimit = 20;

export function supportsSavedViews(source: string) {
  return source === "software" || source === "findings-list" || source === "vulnerabilities";
}

export function viewStorageKey(site: string, source: string) {
  // Keep existing Software Inventory preferences under their original key.
  const namespace = source === "software" ? "inventory-views" : "workspace-views";
  return `openassetwatch:${namespace}:v1:${JSON.stringify([site, source])}`;
}

export function viewName(value: unknown) {
  if (typeof value !== "string" || /[\x00-\x1f\x7f]/.test(value)) return "";
  const name = value.trim();
  return name.length <= viewNameLimit ? name : "";
}

export function readSavedViews(raw: string | null, source: string): SavedView[] {
  // Treat local preferences as untrusted and ignore malformed or obsolete entries.
  if (!supportsSavedViews(source) || !raw || raw.length > 32_768) return [];
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(data)) return [];
  const views: SavedView[] = [];
  const names = new Set<string>();
  for (const entry of data) {
    if (!entry || typeof entry !== "object" || typeof entry.filters !== "string") continue;
    const name = viewName(entry.name);
    if (!name || names.has(name.toLowerCase())) continue;
    const filters = workspaceFilterQuery(source, new URLSearchParams(entry.filters));
    if (filters !== entry.filters) continue;
    views.push({ name, filters });
    names.add(name.toLowerCase());
    if (views.length === viewLimit) break;
  }
  return views;
}
