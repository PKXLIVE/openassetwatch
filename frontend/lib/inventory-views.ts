import { workspaceFilterQuery } from "./workspace-filters.ts";

export type InventoryView = { name: string; filters: string };

export const inventoryViewNameLimit = 80;
export const inventoryViewLimit = 20;

export function inventoryViewStorageKey(site: string, source: string) {
  return `openassetwatch:inventory-views:v1:${JSON.stringify([site, source])}`;
}

export function inventoryViewName(value: unknown) {
  if (typeof value !== "string" || /[\x00-\x1f\x7f]/.test(value)) return "";
  const name = value.trim();
  return name.length <= inventoryViewNameLimit ? name : "";
}

export function readInventoryViews(raw: string | null, source: string): InventoryView[] {
  // Treat local preferences as untrusted and ignore malformed or obsolete entries.
  if (!raw || raw.length > 32_768) return [];
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(data)) return [];
  const views: InventoryView[] = [];
  const names = new Set<string>();
  for (const entry of data) {
    if (!entry || typeof entry !== "object" || typeof entry.filters !== "string") continue;
    const name = inventoryViewName(entry.name);
    if (!name || names.has(name.toLowerCase())) continue;
    const filters = workspaceFilterQuery(source, new URLSearchParams(entry.filters));
    if (filters !== entry.filters) continue;
    views.push({ name, filters });
    names.add(name.toLowerCase());
    if (views.length === inventoryViewLimit) break;
  }
  return views;
}
