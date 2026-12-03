# Operator access integration

This is the frontend handoff for the operator-authentication milestone. The
routes and wire fields below are proposed for backend confirmation. The
current Account and Access views distinguish a missing session from a
permission denial. Session and access-management operations remain unavailable.

## Proposed backend contract

| Operation | Request | Successful result |
| --- | --- | --- |
| Start sign-in | `POST /api/v1/operator/login` with provider-specific input | `200` session view or a typed authentication challenge. The server sets the session cookie on completion. |
| Get session | `GET /api/v1/operator/session` | `200` with `operator: {id, display_name}`, `expires_at` in UTC, `sites: [{site_id, name, permissions}]`, `account_permissions` and the session-bound `csrf_token` |
| Sign out | `POST /api/v1/operator/logout` | `204` after revoking any active server session and clearing its cookie. Repetition after revocation is safe. |
| Confirm sensitive action | `POST /api/v1/operator/reauthenticate` with `challenge_id` and provider-specific proof | `204` after satisfying one active challenge. The backend binds the result to the actor, action, target and site for a short lifetime. |
| Manage site access | A paged server-authorized access list for a single site, followed by scoped grant or revoke commands | Stable membership and role IDs, effective permissions and revision. Successful mutations return the updated membership and an audit reference. |

Use an opaque server session carried in an `HttpOnly`, `Secure`, host-scoped
cookie. The backend defines rotation, expiry, revocation, the login provider,
permission names, and step-up policy. Use HTTPS and same-origin browser entry
points. Authenticated responses use `Cache-Control: no-store`. Keep the
shared administrative token out of the browser and out of any
session-to-permission translation.

| Status | Proposed code | Frontend behavior |
| --- | --- | --- |
| `401` | `session-required` | Clear stale protected data and offer sign-in with an allowlisted local return route. |
| `401` | `session-expired` | Clear session, site permissions and protected data. Explain expiry only when the server identifies it. |
| `403` | `permission-denied` | Keep the session. Show the denial and refresh permissions when appropriate. |
| `403` | `csrf-invalid` | Refresh session metadata before another explicit submission. |
| `409` | `revision-conflict` | Reload access state and ask the operator to review the change again. |
| `428` | `reauthentication-required` | Present `challenge_id`, `expires_at` and method metadata. Confirm the original action after reauthentication. |

## Frontend behaviors after contract confirmation

- Render verified identity, expiry and session actions from the server session.
  Confirm sign-out, clear protected views after revocation, and revalidate on
  return to an expired or changed session.
- Populate the protected site selector from the authorized session list.
  Each protected read and mutation requires server-side site, object, and
  action checks. An all-sites aggregate covers only the authorized population.
- Use effective permissions for menu and action availability. The access
  screen explains denials without exposing resources outside the actor's scope.
  Use revision checks and keyboard-accessible confirmation for changes.
- Send the agreed CSRF value on same-origin mutations. Keep it in memory and
  require the backend to validate it and the request origin as applicable.
  Define pre-session CSRF handling for sign-in separately. Avoid automatic
  replay after expiry, CSRF failure, reauthentication, or a revision conflict.
- Revalidate the session and effective site before resuming a protected
  workflow. Keep session identifiers and credentials out of URLs,
  JavaScript-accessible storage, application logs, and error responses.

Before connecting production requests, confirm the final routes, provider and
challenge payloads, cookie ownership, permission schema, CSRF exchange, and
error envelope with the backend owner. Validate expiration, revocation,
cross-site denial, tampered site IDs, missing CSRF, and sensitive action
reauthentication against the integrated server.
