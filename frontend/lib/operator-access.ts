export function operatorReadFailure(status: number) {
  if (status === 401) return { tab: "account", message: "An operator session is required.", link: "Open operator account" } as const;
  if (status === 403) return { tab: "access", message: "Access denied for this operation.", link: "Review site access" } as const;
}

const siteRoles = ["viewer", "responder", "reviewer"] as const;

type OperatorSite = { site_id: string; name: string; role: (typeof siteRoles)[number]; permissions: string[] };

export type OperatorSession = {
  account: { operator_id: string; username: string; display_name: string; must_change_password: boolean };
  administrator: boolean;
  global_permissions: string[];
  sites: OperatorSite[];
  csrf_token: string;
  authenticated_at: string;
  idle_expires_at: string;
  expires_at: string;
};

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function text(value: unknown): value is string {
  return typeof value === "string" && !!value.trim();
}

function utc(value: unknown): value is string {
  return typeof value === "string" && /(?:Z|\+00:00)$/.test(value) && Number.isFinite(Date.parse(value));
}

function permissions(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(text);
}

export function readOperatorSession(value: unknown): OperatorSession | undefined {
  if (!object(value) || !object(value.account)) return;
  const { operator_id, username, display_name, must_change_password } = value.account;
  const { administrator, global_permissions, sites, csrf_token, authenticated_at, idle_expires_at, expires_at } = value;
  if (typeof operator_id !== "string" || !/^opr_[0-9a-f]{32}$/.test(operator_id) || !text(username) || !text(display_name)
    || typeof must_change_password !== "boolean" || typeof administrator !== "boolean" || !permissions(global_permissions)
    || !Array.isArray(sites) || !text(csrf_token) || !utc(authenticated_at) || !utc(idle_expires_at) || !utc(expires_at)) return;

  const grants: OperatorSite[] = [];
  const seen = new Set<string>();
  for (const item of sites) {
    if (!object(item) || !text(item.site_id) || !text(item.name) || !permissions(item.permissions) || seen.has(item.site_id)) return;
    const role = siteRoles.find(role => role === item.role);
    if (!role) return;
    seen.add(item.site_id);
    grants.push({ site_id: item.site_id, name: item.name, role, permissions: item.permissions });
  }
  return { account: { operator_id, username, display_name, must_change_password }, administrator, global_permissions, sites: grants,
    csrf_token, authenticated_at, idle_expires_at, expires_at };
}

export function operatorSessionExpiry(session: Pick<OperatorSession, "idle_expires_at" | "expires_at">) {
  return Math.min(Date.parse(session.idle_expires_at), Date.parse(session.expires_at));
}

export function readLoginChallenge(value: unknown) {
  return object(value) && text(value.login_token) && utc(value.expires_at) && Date.parse(value.expires_at) > Date.now()
    ? value.login_token : undefined;
}

export function operatorErrorCode(value: unknown) {
  return object(value) && typeof value.code === "string" ? value.code : undefined;
}
