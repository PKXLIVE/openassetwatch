# Operator access integration

The owner accepted the Operator Access Contracts as the frontend integration
design on December 3, 2026. The accepted artifact has SHA-256
`AC903EB9BA20CC6CBB1720B6546B76DAE4F2982FC20E02D94BD0AA2BCCEC4A5F`.
Backend implementation and integrated validation are pending. This guide
summarizes the frontend integration points.

## Checkpoint 1 frontend

| Browser operation | Backend route | Frontend behavior |
| --- | --- | --- |
| Get operator state | `GET /api/v1/auth/session` | Parse the server `SessionView`. Display operator identity, idle and absolute expiry, site grants and effective permissions. A recognized expiry clears the local view. |
| Start sign-in | `GET /api/v1/auth/login-challenge` | Read the expiring login token in memory. The browser receives the server's HttpOnly login cookie. |
| Sign in | `POST /api/v1/auth/login` | Send username and password with the challenge token in `X-OpenAssetWatch-CSRF`. Show one message for rejected credentials and honor numeric `Retry-After`. |
| Change password | `POST /api/v1/auth/password` | Use the session CSRF token with current and new passwords. Show this form when the server requires a temporary password change. |
| Sign out | `POST /api/v1/auth/logout` | Ask for confirmation, then clear the displayed session after the server returns `204`. |

The Next.js bridge forwards browser Cookie, Origin and CSRF headers to the
fixed backend auth routes and forwards Set-Cookie back unchanged. Its cache
policy is `no-store`. Credentials are never written to browser storage. The
server owns authentication, the `__Host-oaw_login` and `__Host-oaw_session`
cookies, session revocation, and permission enforcement. An unavailable or
unrecognized service leaves the authentication controls unavailable.

The dashboard data bridge (`/api/dashboard/[source]`) forwards only the
`__Host-oaw_session` cookie to its allowlisted backend reads. Every other
cookie and header stays behind: the login cookie, administrative token,
Authorization and forwarding headers. A request with no session, a
duplicate session or a malformed value is sent upstream without a
credential, and the backend decides. The metric catalog sends the one
selected site as `site_id`. With no site, the backend applies its own rule:
administrators read all sites, and others must name a site.

When an operator opens Account from a workspace that returned 401, the
frontend checks the session endpoint before capturing a return route. A
confirmed expired session can resume its internal workspace URL after
sign-in, including the site, filters, range, cutoff and fragment. A required
password change takes precedence. An absent session uses normal sign-in.

Account administration, session list and revocation, audit views, and
reauthentication for protected mutations remain checkpoint 1 frontend
follow-ups. Recent authentication uses `403 recent_authentication_required`
and `POST /api/v1/auth/reauthenticate` with a password. The successful response
rotates session metadata and CSRF. Follow the accepted access administration
routes, use `expected_revision` for concurrency, and explain
`last_administrator` without retrying the refused change.

## Checkpoints 2 and 3

- At checkpoint 2, connect the authorized site selector and existing protected
  reads to the operator session. Keep the site permission checks on the
  backend for every request. Preserve the not-found response for out-of-scope
  records.
- At checkpoint 3, enable protected writes against the approved routes with
  CSRF and backend-derived actor attribution. Use only server-issued
  permissions for action availability. Follow the accepted error treatment for
  expiry, permission denial, stale CSRF, recent authentication, password
  changes, and revision conflicts.
- Keep the shared administrative token out of browser and frontend server
  requests. Shared deployment requires both protected-route checkpoints and
  integrated validation. Internet-facing deployment also requires administrator
  multi-factor authentication.
