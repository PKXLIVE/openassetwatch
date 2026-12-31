// Typed mirror of the AI data masking preview contracts (backend/app/ai_masking.py and ai_masking_api.py), strict
// readers for the request and the reply, and the pure rules the preview view and its bridge share. Nothing here
// fetches. EXPERIMENTAL: the preview shows masked Advisor input; masking is not applied to Advisor answers yet.

export const maskingPolicyVersion = "oaw.ai-masking.policy.v1";
export const maskingPreviewVersion = "oaw.ai-masking.preview.v1";
export const maskingPreviewPermission = "advisor.query";

// Same order and names as the backend classes. Secrets are always masked.
export const maskingClasses = [
  { id: "secrets", label: "Secrets: credentials, tokens, keys", locked: true },
  { id: "email_addresses", label: "E-mail addresses", locked: false },
  { id: "ip_addresses", label: "IP addresses and networks", locked: false },
  { id: "hardware_addresses", label: "Hardware (MAC) addresses", locked: false },
  { id: "hostnames", label: "Host names and domains", locked: false },
  { id: "usernames", label: "User names", locked: false },
  { id: "asset_identifiers", label: "Asset and sensor identifiers", locked: false },
  { id: "site_names", label: "Site names", locked: false },
  { id: "operator_terms", label: "Your masked terms", locked: false },
] as const;

export type MaskingClassId = (typeof maskingClasses)[number]["id"];
export type MaskingPolicy = { version: typeof maskingPolicyVersion; classes?: Partial<Record<MaskingClassId, boolean>>;
  operator_terms?: string[] };
export type MaskingPreviewBody = { question: string; previous_question?: string; site_id: string; asset_id?: string;
  finding_id?: string; policy?: MaskingPolicy };

export const maskingTermLimits = { count: 200, minimum: 3, maximum: 128 } as const;
const classIds: readonly string[] = maskingClasses.map(item => item.id);
const placeholderClassIds: readonly string[] = [...classIds, "reserved"];
// A dot-only value is never a site: it would read as a path segment wherever a site is placed in a URL.
const siteIdPattern = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}$/;
const findingIdPattern = /^fnd_[0-9a-f]{32}$/;
const tokenPattern = /^[A-Z]+(?:_[A-Z]+)*_[0-9]+(?:\/[0-9]{1,3})?$/;
// eslint-disable-next-line no-control-regex
const controlCharacters = /[\u0000-\u001f\u007f]/;

// The preview page: one exact path, optionally for one site. The navigation offers it once a site is selected; the
// server entry gate then refuses a site the session is not granted, the page offers only sites where the session
// holds advisor.query, and the backend authorizes every preview.
export const aiMaskingPath = "/ai-masking";

export function aiMaskingHref(site: string) {
  if (siteIdPattern.test(site)) return `${aiMaskingPath}?${new URLSearchParams({ site })}`;
}

// The page's only parameter is exactly one valid site; anything else selects no site.
export function aiMaskingSite(params: URLSearchParams) {
  const sites = params.getAll("site");
  if ([...params.keys()].every(key => key === "site") && sites.length === 1 && siteIdPattern.test(sites[0])) return sites[0];
}

// An entry or return route is admitted only as the bare path or in its one canonical site form: no other keys,
// repeats, fragments, or encoding variants.
export function aiMaskingEntry(value: string) {
  if (value === aiMaskingPath) return value;
  if (!value.startsWith(aiMaskingPath + "?")) return;
  const site = aiMaskingSite(new URLSearchParams(value.slice(aiMaskingPath.length + 1)));
  return site !== undefined && aiMaskingHref(site) === value ? value : undefined;
}

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
}

function onlyKeys(value: Record<string, unknown>, keys: readonly string[]) {
  return Object.keys(value).every(key => keys.includes(key));
}

function own(value: Record<string, unknown>, key: string) {
  return Object.hasOwn(value, key) ? value[key] : undefined;
}

// Lengths count code points, as the backend does.
const codePoints = (value: string) => [...value].length;

function readTerms(value: unknown): string[] | undefined {
  if (!Array.isArray(value) || value.length > maskingTermLimits.count) return;
  const kept: string[] = [];
  const seen = new Set<string>();
  for (const term of value) {
    if (typeof term !== "string") return;
    const cleaned = term.trim();
    const length = codePoints(cleaned);
    if (length < maskingTermLimits.minimum || length > maskingTermLimits.maximum || controlCharacters.test(cleaned)) return;
    const key = cleaned.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      kept.push(cleaned);
    }
  }
  return kept;
}

// Anything the backend would not know is refused here too (fail closed): an unknown version, key or class, a
// non-boolean switch, unmasked secrets, or terms outside the limits.
export function readMaskingPolicy(value: unknown): MaskingPolicy | undefined {
  if (!record(value) || !onlyKeys(value, ["version", "classes", "operator_terms"])) return;
  if (own(value, "version") !== maskingPolicyVersion) return;
  const policy: MaskingPolicy = { version: maskingPolicyVersion };
  const classes = own(value, "classes");
  if (classes !== undefined) {
    if (!record(classes) || !onlyKeys(classes, classIds)) return;
    if (!Object.values(classes).every(flag => typeof flag === "boolean") || classes.secrets === false) return;
    policy.classes = { ...classes } as Partial<Record<MaskingClassId, boolean>>;
  }
  const terms = own(value, "operator_terms");
  if (terms !== undefined) {
    const kept = readTerms(terms);
    if (!kept) return;
    policy.operator_terms = kept;
  }
  return policy;
}

export function readMaskingPreviewBody(value: unknown): MaskingPreviewBody | undefined {
  if (!record(value) || !onlyKeys(value, ["question", "previous_question", "site_id", "asset_id", "finding_id", "policy"])) return;
  const question = own(value, "question");
  const site = own(value, "site_id");
  if (typeof question !== "string" || typeof site !== "string" || !siteIdPattern.test(site)) return;
  const trimmed = question.trim();
  if (codePoints(trimmed) < 3 || codePoints(trimmed) > 500) return;
  const body: MaskingPreviewBody = { question: trimmed, site_id: site };
  const prior = own(value, "previous_question");
  if (prior !== undefined) {
    if (typeof prior !== "string" || codePoints(prior.trim()) < 3 || codePoints(prior.trim()) > 500) return;
    body.previous_question = prior.trim();
  }
  const asset = own(value, "asset_id");
  if (asset !== undefined) {
    if (typeof asset !== "string" || !asset.trim() || codePoints(asset.trim()) > 160 || controlCharacters.test(asset)) return;
    body.asset_id = asset.trim();
  }
  const finding = own(value, "finding_id");
  if (finding !== undefined) {
    if (typeof finding !== "string" || !findingIdPattern.test(finding)) return;
    body.finding_id = finding;
  }
  const policy = own(value, "policy");
  if (policy !== undefined) {
    const read = readMaskingPolicy(policy);
    if (!read) return;
    body.policy = read;
  }
  return body;
}

// The policy the view sends: every class switch, secrets forced on, and one term per line.
export function buildMaskingPolicy(switches: Partial<Record<MaskingClassId, boolean>>, termsText: string): MaskingPolicy {
  const classes = Object.fromEntries(maskingClasses.map(item => [item.id, item.locked ? true : switches[item.id] !== false])) as
    Record<MaskingClassId, boolean>;
  const seen = new Set<string>();
  const operator_terms: string[] = [];
  for (const line of termsText.split(/\r?\n/)) {
    const term = line.trim();
    if (!term || seen.has(term.toLowerCase())) continue;
    seen.add(term.toLowerCase());
    operator_terms.push(term);
  }
  return { version: maskingPolicyVersion, classes, operator_terms };
}

export type MaskingPlaceholder = { token: string; masking_class: string; kind: string | null };
export type MaskingPreview = {
  site_id: string;
  policy: { version: string; classes: { masking_class: string; masked: boolean; locked: boolean }[]; operator_term_count: number };
  question: string;
  context: string;
  context_chars: number;
  provider_context_limit: number;
  within_provider_limit: boolean;
  placeholders: MaskingPlaceholder[];
  class_counts: Record<string, number>;
  tools_used: string[];
  limitations: string[];
};

const count = (value: unknown) => typeof value === "number" && Number.isInteger(value) && value >= 0;
const shortText = (max: number) => (value: unknown) => typeof value === "string" && value.length > 0 && value.length <= max;

function readPlaceholder(value: unknown): MaskingPlaceholder | undefined {
  if (!record(value) || !onlyKeys(value, ["token", "masking_class", "kind"])) return;
  const { token, masking_class, kind } = value;
  if (typeof token !== "string" || !tokenPattern.test(token) || typeof masking_class !== "string"
    || !placeholderClassIds.includes(masking_class)) return;
  if (kind !== null && kind !== undefined && !(typeof kind === "string" && /^[a-z]+(?:-[a-z]+)*$/.test(kind))) return;
  return { token, masking_class, kind: kind ?? null };
}

function readPolicyView(value: unknown): MaskingPreview["policy"] | undefined {
  if (!record(value) || !onlyKeys(value, ["version", "classes", "operator_term_count"])) return;
  if (value.version !== maskingPolicyVersion || !count(value.operator_term_count) || !Array.isArray(value.classes)) return;
  const classes: MaskingPreview["policy"]["classes"] = [];
  for (const item of value.classes) {
    if (!record(item) || !onlyKeys(item, ["masking_class", "masked", "locked"]) || typeof item.masking_class !== "string"
      || !classIds.includes(item.masking_class) || typeof item.masked !== "boolean" || typeof item.locked !== "boolean") return;
    classes.push({ masking_class: item.masking_class, masked: item.masked, locked: item.locked });
  }
  return { version: value.version, classes, operator_term_count: value.operator_term_count as number };
}

const previewKeys = ["preview_version", "status", "site_id", "policy", "question", "context", "context_chars",
  "provider_context_limit", "within_provider_limit", "placeholders", "class_counts", "tools_used", "sent_to_model",
  "mapping_retained", "applied_to_advisor_runs", "limitations"] as const;

// A preview is accepted only for the requested site, only as a preview (never sent, no mapping kept, not applied),
// and only with placeholders that carry a token and a class. Any other key, such as a mapping or a value, refuses it.
export function readMaskingPreview(value: unknown, site: string): MaskingPreview | undefined {
  if (!site || !record(value) || !onlyKeys(value, previewKeys)) return;
  if (value.preview_version !== maskingPreviewVersion || value.status !== "experimental" || value.site_id !== site) return;
  if (value.sent_to_model !== false || value.mapping_retained !== false || value.applied_to_advisor_runs !== false) return;
  const policy = readPolicyView(value.policy);
  if (!policy || typeof value.question !== "string" || typeof value.context !== "string") return;
  if (value.context_chars !== value.context.length || !count(value.provider_context_limit)
    || typeof value.within_provider_limit !== "boolean") return;
  if (!Array.isArray(value.placeholders) || value.placeholders.length > 100_000) return;
  const placeholders: MaskingPlaceholder[] = [];
  for (const item of value.placeholders) {
    const read = readPlaceholder(item);
    if (!read) return;
    placeholders.push(read);
  }
  if (!record(value.class_counts) || !Object.entries(value.class_counts).every(([key, number]) =>
    placeholderClassIds.includes(key) && count(number))) return;
  if (!Array.isArray(value.tools_used) || !value.tools_used.every(shortText(128))) return;
  if (!Array.isArray(value.limitations) || !value.limitations.every(shortText(500))) return;
  return {
    site_id: site, policy, question: value.question, context: value.context, context_chars: value.context_chars,
    provider_context_limit: value.provider_context_limit as number, within_provider_limit: value.within_provider_limit,
    placeholders, class_counts: { ...value.class_counts } as Record<string, number>,
    tools_used: [...value.tools_used] as string[], limitations: [...value.limitations] as string[],
  };
}

export type MaskingPreviewFailure = "anonymous" | "expired" | "csrf" | "denied" | "not-found" | "policy" | "incomplete"
  | "unverified" | "invalid" | "unavailable" | "offline";

// Maps a refusal to a state the view explains in its own words; server detail is never shown.
export function maskingPreviewFailure(status: number, body: unknown): MaskingPreviewFailure {
  const code = record(body) && typeof body.code === "string" ? body.code : undefined;
  if (status === 0) return "offline";
  if (status === 401) return code === "session_expired" ? "expired" : "anonymous";
  if (status === 403) return code === "csrf_failed" ? "csrf" : "denied";
  if (status === 404) return "not-found";
  if (code?.startsWith("masking_policy_")) return "policy";
  if (code === "masking_context_incomplete") return "incomplete";
  if (code === "masking_verification_failed") return "unverified";
  if (status === 400 || status === 413 || status === 415 || status === 422) return "invalid";
  return "unavailable";
}
