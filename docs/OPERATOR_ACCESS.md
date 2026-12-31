# Operator Access

Named operator accounts, server-side sessions, per-site roles and an audit of
every authentication and access-administration event.

## Status

- **Checkpoint 1 is implemented:** every route in the accepted Operator Access
  Contracts exists and is tested against PostgreSQL.
- **Checkpoint 2 binds existing reads to the session.** See
  [Protected reads](#protected-reads).
- **Existing writes are not protected by sessions yet.**
  - Checkpoint 3 will bind existing writes to the session, CSRF and
    permissions.
  - Until then, existing writes keep their current administrative-token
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

## Protected reads

Every versioned `GET` route is one of these kinds. `test_protected_reads`
pins the list, so a new or moved read fails until it is reviewed.

- **Site-scoped reads:** inventory, findings, risk, vulnerabilities,
  decisions, work tracking, asset importance, external scope, service
  exposure, verification and metrics.
  - Need an operator session with the route's read permission.
  - An administrator sees every site. Anyone else sees only the sites
    granted to them with that permission; lists, counts and totals are
    filtered in the database before paging.
  - An object or site outside the grants gets the same `404` as one that
    does not exist.
  - Legacy collector reads: a legacy collector names its own site, and no
    credential binds it to one, so its site is not proven. A site reader
    gets an empty collector list, and the latest submission read counts
    only submissions sent with a credential bound to the same site; legacy
    submissions never qualify, so a site reader gets the published `404`.
    Legacy asset rows are merged across sites. An administrator reads all
    of them.
  - Agents, check-ins, Control Tower assets and the Control Tower summary use
    one rule for a site reader: a row counts only where the server proved its
    site, and the summary counts exactly what the lists show.
    - Agents: bound identities, active or since revoked, that completed
      enrollment in that site. Stored agent fields are not shown to a site
      reader, because a shared development sensor check-in can rewrite them.
      Name, host name, platform, architecture and version come from the
      agent's latest proven check-in; the name falls back to the agent
      identifier. Mode follows the agent type. Last seen is the latest proven
      check-in or bound sensor credential use. Updated is the latest of
      enrollment, last seen and credential issue, rotation or revocation.
      Values with no proven source
      are empty, so a sensor shows no host name or version. The list is
      ordered by these values. Administrators see the stored fields.
    - Check-ins: those the server accepted with a bound endpoint credential,
      proven by the audit record written at that moment. They stay visible
      after the credential is rotated or the agent revoked.
    - Assets: those whose current authority came from a credential bound to
      the asset's site.
    - Withheld: legacy and unauthenticated observations, and sensor
      check-ins, which the shared development token can also write for any
      site. Administrators see every row.
  - Vulnerability reads return only the published match fields; internal
    enrichment is not sent.
- **Entity-scoped read (EXPERIMENTAL):** `GET /api/v1/scoped-query-values`
  suggests values, with counts, for a typed list filter. Its permission
  depends on the entity the request names: `findings` needs `findings.read`
  and `inventory` needs `inventory.read`. `test_protected_reads` pins this
  mapping.
  - The request is checked against fixed lists of entities, fields and
    filters before the gate. A request outside them gets `400` with a refusal
    code, even without a session. An allowed request without a session gets
    `401`.
  - Values are counted only in the sites the gate yields for that
    permission, by the same rules as the matching list. Findings are counted
    as `GET /api/v1/findings` lists them, admission rule included. Inventory
    is counted as `GET /api/v1/control-tower/assets` lists it, so a site
    reader counts only assets whose site the server proved. The operator's
    grants are read again in the same database snapshot as the counts.
  - A site outside the grants, or one that does not exist, is not a `404`
    here. It answers like a site with no rows: `200`, no values and a
    `matched_total` of `0`.
  - Too many concurrent requests for one session or one server get
    `429 query_values_busy` with `Retry-After`. A database failure gets `500`
    with a fixed message and no internal detail.
  - Every answer from this route carries `Cache-Control: no-store`, including
    the `400` and `429` refusals and the database-failure `500`.
  - In the workbench, the findings list offers these values for its severity
    and status filters. Inventory > Assets offers them for platform,
    operating system, observation source and delivery state.
- **Inventory list filters (EXPERIMENTAL):** `GET /api/v1/control-tower/assets`
  accepts optional `site_id`, `platform`, `os`, `observation_source` and
  `delivery_state` filters. Each one must match a stored value exactly: case
  matters and no pattern matching is done. A request without filters still
  returns the whole authorized list.
  - The route checks the session before it reads any filter, so a caller
    without a session gets `401`. With a session, a parameter outside these
    five, a repeated parameter, or a value that is empty, longer than 160
    characters or contains control characters gets `400`, with
    `unsupported_parameter` or `invalid_filter`. Those are the bounds the
    value read applies to its filters. Every answer carries
    `Cache-Control: no-store`.
  - Each filter narrows the list further and never widens it. A site reader
    still sees only granted sites and only assets whose site the server
    proved. A `site_id` outside the grants returns an empty list.
  - A count from the value read equals the length of this list with the same
    filters. Values that are not set are never offered, but they stay in
    `matched_total`, just as unfiltered assets stay in the list.
  - Delivery state is chosen from `live` and `cached-retry`, the only values
    inventory ingestion stores. Platform, operating system and observation
    source are text from collectors, so the workbench sets them only to a
    stored value the value read offered; typed text is never applied as a
    filter by the workbench. A hand-edited or shared URL may still carry any
    bounded printable value, which is bound as a parameter and matched exactly.
    The value read can offer a stored value of up to 256 characters, but a
    value longer than 160 characters cannot be chosen as a filter.
- **Administrator reads:** endpoint-agent and sensor identity reads need
  `identity.manage`; policy reads need `policies.manage`.
- **Held reads:** classifications, KEV, temporal signals, advisory feeds
  and catalogs, rule registries, hub summaries, ingestion compatibility
  status and AI provider status. They have no accepted permission mapping
  yet, so every session, administrators included, gets
  `403 permission_denied`.
- **Unchanged:** public routes, the operator routes above and the collector
  policy read (collector credential).
- **Public legacy metadata:** `GET /api/v1/releases/agent` stays public for
  the legacy dashboard. It returns the same six fields to every caller, and
  neither the administrative token nor a session changes the response.

On every protected read:

- **No session:** `401 authentication_required`.
- **Administrative token:** not accepted. The token alone is treated as no
  session; with a session cookie it is `400 ambiguous_principal`.
- **Activity:** only a read that succeeds extends the idle expiry.
- **Caching:** once a request reaches a protected read's gate, its response
  carries `Cache-Control: no-store`: data, `404`, refusals (`400`, `401`,
  `403`) and validation errors raised inside the handler. Responses produced
  before the gate do not carry it: `405` for an undeclared method and the
  `307` trailing-slash redirect, neither of which carries data. Neither does
  an unhandled `500`, which the server returns without a body of data. Public
  and machine-credential routes keep their existing headers.
- **Methods:** only `GET` is declared. Other methods get `405`, including
  `HEAD`; a trailing slash only redirects to the declared, protected path.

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
  - Only a request that succeeds is activity. It extends the idle expiry once
    the route has done its work, never past the absolute expiry.
  - A refused request never extends it, whatever the reason:
    - an untrusted origin, or a missing or stale CSRF token;
    - a missing permission or stale authentication;
    - an unknown object or a malformed body;
    - a wrong password;
    - a rate limit.
  - Reading `GET /auth/session` is not activity either, so a page that polls
    its timer does not keep an idle session alive.
  - The extension locks the session row first and then reads the database
    clock. A session that reached either expiry while the request waited is
    not extended.
- **Validity:** a session is valid only while it is unrevoked, inside both
  expiries and its account is active. A revocation, a disabled account or a
  lost administrator flag takes effect on the next request.
- **Rotation:**
  - Reauthentication and a password change issue a new cookie and CSRF token.
  - Each runs in one transaction:
    - The account and the session rows are locked.
    - The password is verified against the locked account.
    - The rotation applies only if the session still has the cookie the
      request presented.
    - The session must be inside both expiries at the database time read
      after the rows are locked, and again after the passwords are verified
      and hashed. That later time is the one recorded.
  - A session that reached either expiry by then is refused with
    `401 session_expired`. The account, the session and the audit are left
    unchanged.
  - A request that read the session before another request rotated it is
    refused with `401 session_expired`. It never replaces the newer cookie.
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
  - Each attempt runs in one transaction that does all of this:
    - takes transaction-scoped PostgreSQL advisory locks, for the username and
      the client address (login) or for the operator (reauthentication and
      password change);
    - counts earlier failures;
    - verifies the password;
    - records the outcome.

    Concurrent attempts, in any number of backend processes, wait for each
    other and see each other's failures. They cannot pass a limit together.
  - Attempts that share a count are therefore handled one at a time. Each
    takes about one password hash.
  - A refused login records the SHA-256 of the username tried, never the text.
- **Identical refusals:** unknown usernames, wrong passwords and disabled
  accounts all get the same `401 invalid_credentials`. An unknown username
  still costs one full password hash.
- **Password hashing:**
  - New hashes use scrypt with N=2^15, r=8 and p=3, and a 16-byte random salt.
    Each hash needs 32 MiB of memory.
  - **Earlier hashes:** hashes stored at checkpoint 1's first cost (N=2^15,
    r=8, p=1) still verify. They are rehashed at the current cost on the next
    successful login. That is not a password change, so it leaves the
    revision and `password_changed_at` alone.
  - **Fixed costs:** verification computes only these two costs, so a damaged
    stored hash cannot demand more memory or time.
  - **Measured cost** in the backend image (Python 3.12, OpenSSL 3.5, 32-CPU
    development host):

    | Concurrent hashes | Median time per hash | Hashes per second | Peak process memory |
    | --- | --- | --- | --- |
    | 1 | 0.19 s | 5.4 | 52 MiB |
    | 2 (the default gate) | 0.19 s | 10.4 | 85 MiB |
    | 4 | 0.20 s | 19.2 | 149 MiB |

  - **Memory budget:** each concurrent hash adds 32 MiB.
    - One backend process with the default gate of 2 needs up to 64 MiB for
      hashing.
    - W processes need up to W × gate × 32 MiB; the largest gate, 16, needs
      512 MiB per process.
    - Size `OPENASSETWATCH_PASSWORD_HASH_CONCURRENCY` and the worker count to
      the host.
  - **Requests that hash more than once:**
    - A login that rehashes an earlier hash costs two hashes.
    - A password change costs up to three: the current password, the reuse
      check and the new hash.

## Limitations

- **Client address:** the address is the one the ASGI server reports. With
  uvicorn's defaults, as the backend image runs it, that is the direct peer,
  replaced by `X-Forwarded-For` only when the peer is `127.0.0.1`.
  - If the frontend server does not send that header, every browser behind it
    shares one address, so the per-address limit counts them together.
  - Per-username limits are unaffected.
- **Serialized attempts:** attempts that share a username, a client address
  or an operator wait for each other, and each holds a database connection and
  a hashing slot while it waits.
  - A flood against one username or one address therefore slows other
    attempts that share its count.
  - It also fills the hashing gate sooner, which answers
    `429 authentication_busy`.
  - Behind a frontend server that sends no `X-Forwarded-For`, all logins share
    one address and are handled one at a time: about 5 per second at the
    measured hash cost.
- **Transaction isolation:** every operator access transaction explicitly runs
  at `READ COMMITTED`, whatever the server's default. The advisory locks,
  row locks and conditional updates provide the guarantees above.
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
  policy and hashing, tokens, the session expiry boundary, the login
  challenge, trusted origins, permissions and the hashing gate.
- **PostgreSQL tests:** `backend/tests/test_operator_access_postgres.py` covers
  every route over real HTTP, with cookie attributes checked on the wire.
  - Concurrency tests release many requests at once with the per-process
    hashing gate widened, so only the database locks can hold the limits. Each
    request uses its own database connection, as separate backend processes
    would. Other tests hold one request after it has read its session and
    rotate the session meanwhile.
  - Expiry tests advance the test clock past a session's idle or absolute
    expiry while a credential change or an activity extension waits for the
    locked session row, or while the password is verified. They check that
    the request is refused, or not extended, and that nothing changed.
  - It runs with `OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1`.
  - See [development validation](DEVELOPMENT_VALIDATION.md).
