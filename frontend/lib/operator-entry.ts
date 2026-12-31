import { apiOrigin } from "./api-origin.ts";
import { operatorErrorCode, operatorSessionCookie, operatorSessionExpiry, readOperatorSession, type OperatorSession } from "./operator-access.ts";
import { operatorReturnFromSearch, operatorReturnPath } from "./workspaces.ts";

export type OperatorSignInReason = "anonymous" | "expired" | "password" | "unavailable";

export type ModuleLink = { section: string; label: string; href: string };

export function moduleLinks(site: string, session: OperatorSession): ModuleLink[] {
  if (!site) return [];
  const query = "?" + new URLSearchParams({ site });
  return [
    { section: "inventory", label: "Duplicate review", href: "/asset-duplicates" + query },
    { section: "work", label: "Retest queue", href: "/remediation/retests" + query },
    { section: "work", label: "Remediation notifications", href: "/remediation/notifications" + query },
    // EXPERIMENTAL: previews masked Advisor input for the site; offered only where the session holds advisor.query.
    { section: "operations", label: "AI data masking preview (experimental)", href: "/ai-masking" + query },
  ].filter(link => authorizedOperatorTarget(link.href, session) === link.href);
}

export type OperatorEntry =
  | { kind: "workspace"; authority: string; expiresIn: number; links: ModuleLink[] }
  | { kind: "redirect"; target: string }
  | { kind: "signin"; reason: OperatorSignInReason; target: string };

// Everything a rendered workspace was authorized with. A change to any of it, including a new session for the same
// operator, means the page must be rendered again by the server entry gate.
export function operatorAuthority(session: OperatorSession) {
  return JSON.stringify([
    session.account.operator_id, session.authenticated_at, session.administrator, [...session.global_permissions].sort(),
    session.sites.map(site => [site.site_id, site.role, [...site.permissions].sort()]).sort((a, b) => String(a[0]).localeCompare(String(b[0]))),
  ]);
}

const internalOrigin = "https://openassetwatch.invalid";

const settingsPath = "/workspaces/settings";
// Web page monitoring (EXPERIMENTAL): one exact page; its bridge and any longer path are not entry routes.
const webMonitoringPath = "/web-monitoring";
// Router connectors (EXPERIMENTAL): likewise one exact page; its bridge is not an entry route.
const routerConnectorsPath = "/router-connectors";

// A protected route the entry gate may render or return to: Overview, a known workspace section, Settings or
// web monitoring.
function entryRoute(value: string) {
  // Settings and web monitoring are validated exactly like Overview, so their query and fragment pass the same
  // character checks.
  const path = value.split(/[?#]/, 1)[0];
  if (path === settingsPath || path === webMonitoringPath || path === routerConnectorsPath) return operatorReturnPath("/" + value.slice(path.length)) && value;
  return operatorReturnPath(value);
}

// The route a protected page returns to after sign-in: the requested route itself. Only the Settings Account tab,
// which older links use as a sign-in page, honours a saved return; it never overrides any other requested route.
export function operatorEntryTarget(path: string, search: string) {
  const params = new URLSearchParams(search);
  if (path === settingsPath && params.get("tab") === "account" && params.has("returnTo")) {
    const saved = operatorReturnFromSearch(search);
    if (saved) return saved;
  }
  return entryRoute(path + search) ?? "/";
}

// The backend stays the authority for every read; this keeps a session off sites it was not granted, falling back
// to that session's Overview.
export function authorizedOperatorTarget(target: string, session: OperatorSession) {
  const internal = entryRoute(target);
  if (!internal) return "/";
  const url = new URL(internal, internalOrigin);
  if (url.origin !== internalOrigin) return "/";
  // My Work names its site filter site_id; every other route names it site.
  const sites = url.searchParams.getAll(url.pathname === "/my-work" ? "site_id" : "site");
  if (sites.length > 1) return "/";
  if (sites.length && !session.administrator && !session.sites.some(site => site.site_id === sites[0])) return "/";
  const permission = url.pathname === "/asset-duplicates" ? "inventory.read"
    : url.pathname === "/remediation/retests" || url.pathname === "/remediation/notifications" ? "work.read"
    : url.pathname === "/ai-masking" ? "advisor.query" : undefined;
  if (permission && !session.administrator && !session.sites.some(site =>
    (!sites.length || site.site_id === sites[0]) && site.permissions.includes(permission))) return "/";
  return internal;
}

export function searchFromParams(params: Record<string, string | string[] | undefined>) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    for (const item of Array.isArray(value) ? value : value === undefined ? [] : [value]) query.append(key, item);
  }
  return query.size ? `?${query}` : "";
}

type EntryRequest = { cookie: string | null; path: string; search: string; fetch?: typeof fetch };

// Decides, on the server and before any workspace data is requested, whether a protected page may render.
export async function operatorEntry({ cookie, path, search, fetch: read = fetch }: EntryRequest): Promise<OperatorEntry> {
  const target = operatorEntryTarget(path, search);
  const signIn = (reason: OperatorSignInReason): OperatorEntry => ({ kind: "signin", reason, target });
  const credential = operatorSessionCookie(cookie);
  if (!credential) return signIn("anonymous");
  try {
    const response = await read(new URL("/api/v1/auth/session", apiOrigin()), {
      cache: "no-store", redirect: "error", headers: new Headers({ Accept: "application/json", Cookie: credential }),
      signal: AbortSignal.timeout(10_000),
    });
    const body: unknown = await response.json().catch(() => undefined);
    if (response.status === 401) {
      const code = operatorErrorCode(body);
      if (code === "session_expired") return signIn("expired");
      if (code === "authentication_required") return signIn("anonymous");
      return signIn("unavailable");
    }
    const session = response.ok ? readOperatorSession(body) : undefined;
    if (!session) return signIn("unavailable");
    const expiresAt = operatorSessionExpiry(session);
    if (expiresAt <= Date.now()) return signIn("expired");
    if (session.account.must_change_password) return signIn("password");
    // Applied to every admitted request, before any shell or data request: an ungranted site never renders.
    const requested = path + search;
    const allowed = authorizedOperatorTarget(requested, session);
    if (allowed !== requested) return { kind: "redirect", target: allowed };
    return { kind: "workspace", authority: operatorAuthority(session), expiresIn: expiresAt - Date.now(),
      links: moduleLinks(new URLSearchParams(search).get("site") ?? "", session) };
  } catch {
    return signIn("unavailable");
  }
}

// Saved views are keyed by site and belong to the operator who made them; the theme is a device preference.
export function purgeOperatorStorage(storage: Pick<Storage, "length" | "key" | "removeItem">) {
  const keys: string[] = [];
  for (let index = 0; index < storage.length; index += 1) {
    const key = storage.key(index);
    if (key?.startsWith("openassetwatch:")) keys.push(key);
  }
  for (const key of keys) storage.removeItem(key);
}

// A navigation to the current document that carries a fragment only scrolls; leaving a session needs a new document.
export function operatorDeparture(current: string, destination: string): { kind: "replace" | "reload"; url: string } {
  const url = new URL(destination, current);
  const sameDocument = url.hash !== "" && url.href.split("#")[0] === current.split("#")[0];
  return { kind: sameDocument ? "reload" : "replace", url: url.href };
}
