# Operator Access

Named operator accounts, server-side sessions, per-site roles and an audit of
every authentication and access-administration event.

## Status

- **Checkpoint 1 is implemented:** every route in the accepted Operator Access
  Contracts exists and is tested against PostgreSQL.
- **Existing routes are not protected by sessions yet.**
  - Checkpoint 2 will bind existing reads to the session and site grants.
  - Checkpoint 3 will bind existing writes to the session, CSRF and
    permissions.
  - Until then, existing routes keep their current administrative-token
    behavior.
- **Shared deployment stays disabled** until checkpoints 2 and 3 are merged and
  validated.
- **Internet-facing deployment** also needs administrator multi-factor
  authentication, which is not implemented.
- **Validation so far:** automated tests only. None of this has been
  operationally validated.

## How it fits

- **Browser path:**
  - The browser talks only to the frontend server.
  - The frontend server forwards `Cookie`, `Origin` and
    `X-OpenAssetWatch-CSRF` to the backend.
  - It returns the backend's `Set-Cookie` headers unchanged.
- **Shared administrative token:**
  - Not accepted on any operator access route.
  - A request carrying both the token and a session cookie gets
    `400 ambiguous_principal`.
- **Unchanged credentials:** agent, sensor and collector credentials are
  untouched.

## Accounts and the first administrator

- **First administrator:** created once, on the backend host:

  ```text
  python -m app.operator_bootstrap --username admin --display-name "Site administrator"
  ```

  - **Password input:** prompted twice without echo, or read from the first
    line of piped input. It never appears in arguments, the environment or
    output.
  - **Schema:** the command applies pending migrations.
  - **Refusal:** it refuses when any active administrator already exists.
- **Later accounts:** an administrator creates them through
  `POST /api/v1/admin/operators` with a temporary password. The new operator
  must replace it before any route other than session, password change and
  logout works.
- **Usernames:**
  - 3 to 64 characters from `a-z`, `0-9`, `.`, `_` and `-`, starting with a
    letter or digit;
  - stored in lowercase and compared case-insensitively.
- **Passwords:**
  - 12 to 256 characters, counted after Unicode canonical composition (NFC);
  - no composition rules.
- **Account lifecycle:**
  - Accounts are disabled, never deleted, so audit events keep their operator.
  - The last active administrator cannot be disabled or lose the
    administrator flag (`409 last_administrator`).

## Sessions

- **Session cookie:** `__Host-oaw_session`.
  - Attributes: `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, no
    `Domain`.
  - `Max-Age` is the 8-hour absolute lifetime.
- **Storage:** only the SHA-256 digest of the cookie is stored.
- **CSRF token:**
  - Derived from the cookie and a per-session random value, so the database
    holds neither.
  - Returned as `csrf_token` in the session view.
- **Timeouts:**
  - Idle timeout is 30 minutes, absolute timeout 8 hours.
  - Activity extends the idle expiry, never past the absolute expiry.
  - Reading `GET /auth/session` is not activity, so a page that polls its timer
    does not keep an idle session alive.
- **Validity:** a session is valid only while it is unrevoked, inside both
  expiries and its account is active. A revocation, a disabled account or a
  lost administrator flag takes effect on the next request.
- **Rotation:**
  - Reauthentication and a password change issue a new cookie and CSRF token.
  - Both restart the 5-minute recent-authentication clock.
  - A password change ends the operator's other sessions.
  - An administrator's password reset or disable ends all of that operator's
    sessions.
- **Session cap:** each operator has at most 20 active sessions. A further
  login ends the oldest.

## Request protection

- **Trusted origins:** every POST needs an `Origin` listed exactly in
  `OPENASSETWATCH_TRUSTED_ORIGINS`.
  - The value is a comma-separated list of `scheme://host[:port]` entries.
  - Wildcards, `null` and paths are ignored.
  - When the variable is unset, every POST is refused with
    `403 csrf_failed`.
- **Session POSTs** also need the session's CSRF token in
  `X-OpenAssetWatch-CSRF`.
- **Login** is protected the same way by a login challenge:
  - `GET /auth/login-challenge` sets the 10-minute `__Host-oaw_login` cookie.
  - It returns a `login_token` derived from that cookie, which must be sent as
    `X-OpenAssetWatch-CSRF`.
  - Nothing is stored for a challenge.
- **Access administration:**
  - every route needs `operators.manage`, and the audit route needs
    `audit.read`;
  - every POST also needs authentication within the last 5 minutes;
  - changes are serialized, and the acting administrator's standing is
    rechecked under the same lock.
- **Request bodies** on these routes are limited to 16 KiB.
- **Responses** carry `Cache-Control: no-store`.

## Abuse controls

| Control | Limit | Response |
| --- | --- | --- |
| Refused logins for one username | 5 in 15 minutes | `429 rate_limited` with `Retry-After` |
| Refused logins from one client address | 20 in 15 minutes | `429 rate_limited` with `Retry-After` |
| Refused reauthentications and password changes for one operator | 5 in 15 minutes | `429 rate_limited` with `Retry-After` |
| Concurrent password hashing per backend process | `OPENASSETWATCH_PASSWORD_HASH_CONCURRENCY`, default 2, at most 16 | `429 authentication_busy` with `Retry-After: 1` |

- **How failures are counted:**
  - The counts come from the audit table, so they hold across processes and
    restarts.
  - A refused login records the SHA-256 of the username tried, never the text.
- **Identical refusals:** unknown usernames, wrong passwords and disabled
  accounts all get the same `401 invalid_credentials`. An unknown username
  still costs one full password hash.
- **Password hashing:**
  - scrypt with N=2^15, r=8 and p=1 (32 MiB, about 0.1 second per hash), with
    a 16-byte random salt.
  - Verification computes only that exact cost, so a damaged stored hash
    cannot demand more memory.

## Limitations

- **Client address:** the address is the one the ASGI server reports. With
  uvicorn's defaults, as the backend image runs it, that is the direct peer,
  replaced by `X-Forwarded-For` only when the peer is `127.0.0.1`.
  - If the frontend server does not send that header, every browser behind it
    shares one address, so the per-address limit counts them together.
  - Per-username limits are unaffected.
- **Concurrent attempts:** rate-limit counts are read before a password is
  verified, so a few concurrent attempts can pass the limit together. The
  hashing gate bounds how many.
- **Rate-limited attempts** are refused but not recorded, so a flood of them
  adds no rows.

## Data

Migration `0011_operator_access` adds four tables:

| Table | Contents |
| --- | --- |
| `operator_accounts` | Accounts, scrypt password hashes, status, administrator flag, revision |
| `operator_site_grants` | One role per operator per site |
| `operator_sessions` | Sessions by cookie digest, expiries, revocation reason |
| `operator_auth_events` | Append-only audit; updates, deletes and truncation are rejected by trigger |

## Validation

- **Unit tests:** `backend/tests/test_operator_access.py` covers password
  policy and hashing, tokens, the login challenge, trusted origins,
  permissions and the hashing gate.
- **PostgreSQL tests:** `backend/tests/test_operator_access_postgres.py` covers
  every route over real HTTP, with cookie attributes checked on the wire.
  - It runs with `OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1`.
  - See [development validation](DEVELOPMENT_VALIDATION.md).
