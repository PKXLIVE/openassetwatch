// Scoped value completion for typed findings and inventory filters (EXPERIMENTAL; not yet wired into navigation).
// The backend authorizes every request against the operator's current site grants and keeps no answer between
// requests. This module only narrows what may be asked and what may be shown: the same allowlist as the backend,
// no free query text, no caller-provided authorization, and strict checks that a reply answers the request.

export const maxValues = 20;
export const defaultValues = 10;
export const maxPrefix = 100;
export const maxFilterValue = 160;
export const maxValueLength = 256;

type FieldSpec = { key: string; label: string; vocabulary?: readonly string[] };
const severity = ["critical", "high", "medium", "low", "informational"] as const;
const status = ["active", "acknowledged", "resolved", "suppressed"] as const;

const entities: Record<string, readonly FieldSpec[]> = {
  findings: [
    { key: "asset_id", label: "Asset" },
    { key: "category", label: "Category" },
    { key: "rule_id", label: "Rule" },
    { key: "sensor_id", label: "Sensor" },
    { key: "severity", label: "Severity", vocabulary: severity },
    { key: "site_id", label: "Site" },
    { key: "status", label: "Status", vocabulary: status },
  ],
  inventory: [
    { key: "delivery_state", label: "Delivery state" },
    { key: "observation_source", label: "Observation source" },
    { key: "os", label: "Operating system" },
    { key: "platform", label: "Platform" },
    { key: "site_id", label: "Site" },
  ],
};
const controls = new Set(["entity", "field", "prefix", "limit"]);

export type ValuesEntity = keyof typeof entities;
export type ValuesRequest = { entity: string; field: string; prefix: string; limit: number; filters: Record<string, string> };
export type ValueOption = { value: string; count: number | null };
export type ValuesReply = { prefix: string; values: ValueOption[]; counted: boolean; truncated: boolean; matchedTotal: number | null };

// Control characters (C0, DEL, C1) and lone surrogates are never accepted or shown.
const unprintable = /[\u0000-\u001f\u007f-\u009f]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const printable = (value: string) => !unprintable.test(value);
// Lengths count characters (code points) as the server does, not UTF-16 code units.
const characters = (value: string) => {
  let size = 0;
  for (const _ of value) size++;
  return size;
};

export function valuesFieldsFor(entity: string): readonly FieldSpec[] {
  return Object.hasOwn(entities, entity) ? entities[entity] : [];
}

function fieldSpec(entity: string, field: string) {
  return valuesFieldsFor(entity).find(spec => spec.key === field);
}

// Validate a filter box request. Returns undefined for anything the backend would refuse.
export function readValuesRequest(params: URLSearchParams): ValuesRequest | undefined {
  const names = [...params.keys()];
  if (new Set(names).size !== names.length) return;
  const entity = params.get("entity") ?? "";
  const fields = valuesFieldsFor(entity);
  if (!fields.length || names.some(name => !controls.has(name) && !fields.some(spec => spec.key === name))) return;
  const field = params.get("field") ?? "";
  if (!fieldSpec(entity, field)) return;
  const rawLimit = params.get("limit");
  let limit = defaultValues;
  if (rawLimit !== null) {
    if (!/^[0-9]{1,2}$/.test(rawLimit)) return;
    limit = Number(rawLimit);
    if (limit < 1 || limit > maxValues) return;
  }
  const rawPrefix = params.get("prefix") ?? "";
  if (!printable(rawPrefix)) return;
  const prefix = rawPrefix.normalize("NFC").trim();
  if (characters(prefix) > maxPrefix) return;
  const filters: Record<string, string> = {};
  for (const spec of fields) {
    const value = params.get(spec.key);
    if (value === null || spec.key === field) continue;
    if (value.length < 1 || characters(value) > maxFilterValue || !printable(value)) return;
    if (spec.vocabulary && !spec.vocabulary.includes(value)) return;
    filters[spec.key] = value;
  }
  return { entity, field, prefix, limit, filters };
}

function query(request: ValuesRequest) {
  const params = new URLSearchParams({ entity: request.entity, field: request.field, limit: String(request.limit) });
  if (request.prefix) params.set("prefix", request.prefix);
  for (const key of Object.keys(request.filters).sort()) params.set(key, request.filters[key]);
  return params.toString();
}

export function valuesUpstreamPath(request: ValuesRequest) {
  return `/api/v1/scoped-query-values?${query(request)}`;
}

export function valuesProxyPath(request: ValuesRequest) {
  return `/scoped-query-values/values?${query(request)}`;
}

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
const count = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;

function sameFilters(value: unknown, expected: Record<string, string>) {
  if (!record(value)) return false;
  const keys = Object.keys(value);
  return keys.length === Object.keys(expected).length && keys.every(key => value[key] === expected[key]);
}

// A reply is shown only when it answers exactly this request and stays within the published bounds.
export function readValuesReply(value: unknown, request: ValuesRequest): ValuesReply | undefined {
  if (!record(value) || value.entity !== request.entity || value.field !== request.field || value.limit !== request.limit
    || value.prefix !== request.prefix || !sameFilters(value.filters, request.filters)
    || typeof value.counted !== "boolean" || typeof value.truncated !== "boolean" || !Array.isArray(value.values)
    || value.values.length > request.limit || (value.truncated && value.values.length !== request.limit)) return;
  const counted = value.counted;
  if (counted ? !count(value.matched_total) : value.matched_total !== null) return;
  const seen = new Set<string>();
  const values: ValueOption[] = [];
  let sum = 0;
  for (const item of value.values) {
    if (!record(item) || Object.keys(item).some(key => key !== "value" && key !== "count")) return;
    const text = item.value;
    if (typeof text !== "string" || !text.length || characters(text) > maxValueLength || !printable(text) || seen.has(text)) return;
    if (counted ? !count(item.count) : item.count !== null) return;
    // Past the budget, the backend can return only matching fixed enum vocabulary, never arbitrary field values.
    if (!counted && !(fieldSpec(request.entity, request.field)?.vocabulary ?? []).some(value => value === text && value.startsWith(request.prefix.toLowerCase()))) return;
    seen.add(text);
    sum += counted ? (item.count as number) : 0;
    values.push({ value: text, count: counted ? (item.count as number) : null });
  }
  if (counted && sum > (value.matched_total as number)) return;
  return { prefix: value.prefix, values, counted, truncated: value.truncated, matchedTotal: counted ? (value.matched_total as number) : null };
}

// Plain text for an option; React renders it as text, never as markup.
export function completionLabel(option: ValueOption) {
  return option.count === null ? option.value : `${option.value} (${option.count})`;
}

export function moveActive(active: number, size: number, key: string) {
  if (size <= 0) return -1;
  if (key === "Home") return 0;
  if (key === "End") return size - 1;
  if (key === "ArrowDown") return Math.min(active + 1, size - 1);
  if (key === "ArrowUp") return active < 0 ? size - 1 : Math.max(active - 1, 0);
  return active;
}
