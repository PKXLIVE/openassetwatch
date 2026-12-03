export function operatorReadFailure(status: number) {
  if (status === 401) return { tab: "account", message: "An operator session is required.", link: "Open operator account" } as const;
  if (status === 403) return { tab: "access", message: "Access denied for this operation.", link: "Review site access" } as const;
}
