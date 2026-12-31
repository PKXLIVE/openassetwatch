# Control Tower Deployment

OpenAssetWatch Control Tower is the self-hosted API, database, and web UI
foundation that endpoint agents and future passive network sensors report into.
This first foundation is designed for local development, demos, and early
self-hosted validation.

It does not add hosted service behavior, public repository governance changes,
licensing enforcement, active scanning, credential collection, remote command
execution, or self-update.

## Local Architecture

The local Docker Compose stack (`docker-compose.yml`, for development) runs:

- `backend`: FastAPI Control Tower API on `http://localhost:8000`
- `web`: static Control Tower dashboard on `http://localhost:8080`
- `postgres`: PostgreSQL persistence, bound to `127.0.0.1:5432`

For an authenticated, production-style local installation, use
[Production-Style Local Operator Deployment](#production-style-local-operator-deployment).

The hub-and-spoke AI showcase and future sensor contract are described in
`docs/architecture/hub-spoke-ai-showcase.md`.

PostgreSQL is the default persistence layer for this foundation. It is
production-friendly, works with the existing backend code, and keeps the local
demo close to the future self-hosted deployment model.

Redis is not part of the current Control Tower MVP stack because the backend,
web UI, tests, and documented runtime behavior do not use it yet. It should be
added back only with a concrete queue/cache feature and matching healthcheck.

## Safe Defaults

- database, API, and web ports bind to localhost by default
- `.env.example` contains placeholders only
- collector token auth is optional for local development and empty by default
- admin token auth is optional for local development and protects the new hub
  and AI endpoints when configured
- deterministic AI demo mode is local and makes no provider request
- external AI data sharing is disabled unless explicitly enabled and fully configured
- no production secrets are committed
- the release endpoint is metadata-only and never downloads or executes updates
- ingestion endpoints reject unsafe top-level command and credential fields

## Startup Readiness

Docker Compose includes healthchecks for:

- `postgres`: `pg_isready`
- `backend`: HTTP GET `/health`
- `web`: HTTP GET `/`

Where supported by Docker Compose, dependency ordering waits for:

- backend after Postgres is healthy
- web after backend is healthy

The backend image installs Python dependencies at build time through
`backend/Dockerfile`. The `./backend` source directory remains bind-mounted for
local development reloads, so code changes still apply without rebuilding the
image unless dependencies change.

## Local Startup

Copy the example environment file if you want to customize local values:

```powershell
Copy-Item .env.example .env
```

Start the stack:

```powershell
docker compose up -d --build --remove-orphans
```

Wait for healthy services:

```powershell
docker compose ps
```

Open the UI:

```text
http://localhost:8080
```

The dashboard is a static Control Tower MVP UI with a left navigation shell, a
compact top search/scope strip, and client-side views for Dashboard, Assets,
Collectors, Sites, Evidence, Findings, Policies, Reports, and Settings. The
Dashboard view is a full-canvas overview command center: it uses the available
width after the sidebar, summarizes the environment in one sentence, shows eight
KPI cards, uses larger local SVG charts for asset category and
operating-system/platform coverage, and groups collector health, site health,
findings, review queues, recent activity, and site cards into fewer clearer
panels. Setup guidance, demo seed copy, and release metadata live under
Settings so the Dashboard stays focused on visibility, asset mix, health,
findings, and recent activity.

Empty states explain what will appear as agents enroll and inventory evidence
arrives. A local create-site form uses `POST /api/v1/sites` to add site metadata
only. The Assets view defaults to a Catalog mode grouped by device type/category,
site, platform/OS, evidence source/data source, and attention state. Catalog
cards show counts, descriptions, and client-side drilldowns into Detailed
Inventory with a breadcrumb and Back to Catalog action. Detailed Inventory
preserves the searchable table and read-only detail panel. Top search, asset
search, quick filters, chart drilldowns, catalog cards, row details, hash routes,
and Settings actions run in the browser against already-loaded local API data.
The browser can copy local demo commands, but it does not execute them.

The AI Advisor view adds a focused read-only showcase without changing the
dashboard layout. It shows provider and data state, example questions, optional
site scope, evidence, affected records, recommendations, confidence, freshness,
and limitations. The optional admin-token field remains only in the page and
is not stored by browser APIs.

Check API health:

```powershell
curl.exe http://localhost:8000/health
```

Expected shape:

```json
{
  "status": "healthy",
  "service": "openassetwatch-control-tower",
  "version": "0.1.0"
}
```

Stop the stack:

```powershell
docker compose down
```

View logs:

```powershell
docker compose logs -f backend
```

Validate the static dashboard wiring without starting Compose:

```powershell
python scripts/test_control_tower_dashboard.py
```

The dashboard test checks the expected local endpoints, navigation sections,
full-canvas Dashboard and Assets views, overview chart helpers, top search
controls, grouped asset Catalog/Inventory modes, empty/error states, safe policy
copy, asset filters, and create-site form. It also verifies the static page does
not load external assets.

Validate the running dashboard and backing API:

```powershell
curl.exe http://127.0.0.1:8000/health
curl.exe http://127.0.0.1:8000/api/v1/control-tower/summary
curl.exe http://127.0.0.1:8000/api/v1/sites
curl.exe http://127.0.0.1:8000/api/v1/agents
curl.exe http://127.0.0.1:8080
```

## Production-Style Local Operator Deployment

**Status: implemented for one host with loopback-only access.** Shared,
multi-host and internet-facing deployments are not validated.
`docker-compose.control-tower.yml` is the single entry point. It runs the
complete production pair as the dedicated Compose project
`oaw-local-operator`:

| Service | Role | Reachable from |
| --- | --- | --- |
| `postgres` | PostgreSQL 16 with the named volume `postgres_data` | the internal `data` network only |
| `backend-migrate` | One-shot reviewed schema migration (`app.schema_migrations migrate`) | runs, then exits |
| `backend` | FastAPI without reload, on a single HTTPS listener (`8443`). It has no plaintext listener and is never published to the host. | private `app` network only |
| `frontend` | Next.js production server (`next start`) on `3000` | private `app` network |
| `edge` | Browser entry point: TLS, forwards everything to `frontend:3000` | `https://localhost:${OAW_EDGE_PORT:-8443}` |
| `edge` | Machine ingress: TLS, forwards only the endpoint-agent routes and the passive-sensor routes (`POST /api/v1/sensors/enroll`, `/api/v1/sensors/check-in`, `/api/v1/observations/batches`) to the backend. Sensor check-in and batches need an enrolled sensor credential; the shared development collector token is refused with `401`. | `https://localhost:${OAW_AGENT_PORT:-18443}` |

Startup order uses the existing readiness paths:
1. PostgreSQL passes `pg_isready`.
2. Migrations complete.
3. The backend's `/ready` returns `200`.
4. The frontend's `/api/ready` returns `200`.
5. The entry point starts.

Nothing is bind-mounted from the source tree except the read-only proxy
configuration. The images carry the application and its migration SQL. The
backend image also carries `database/schema.sql`, the non-executable
reference manifest. The development stack in `docker-compose.yml`, including
its static `web` service, is unchanged. The entry point routes only to the
Next.js application.

### Security model

- **Secrets:**
  - Secrets live in files in a private directory outside the clone, mounted
    as Compose secrets.
  - Required: `postgres_password`, `backend_database_password`,
    `admin_token`, `collector_token`, `backend_tls_key` and `edge_tls_key`.
  - Compose mounts each file with its host owner and mode, so every file
    belongs to the one identity that reads it, mode `0400` (see step 1).
  - The backend launcher (`docker/control-tower/backend_serve.py`) builds
    `DATABASE_URL` and the service tokens in-process. No secret is in the
    Compose file, an image layer, a command line or the container
    configuration.
  - The launcher refuses to start if a secret is missing, shorter than 24
    characters or reused, or if `DATABASE_URL` is supplied directly.
- **Browser origin:**
  - `https://localhost:${OAW_EDGE_PORT}`, the exact value of
    `OPENASSETWATCH_TRUSTED_ORIGINS`.
  - The session and login cookies keep their `__Host-` prefix, `Secure`,
    `HttpOnly` and `SameSite=Strict` attributes.
- **Backend origin:**
  - `OAW_API_ORIGIN=https://backend:8443` is fixed.
  - The frontend trusts the lab certificate authority through
    `NODE_EXTRA_CA_CERTS`, in its own process only.
  - Certificate validation is never disabled.
  - The frontend's operator and dashboard bridges are used unchanged.
- **Lab certificate authority:**
  - Its name constraints permit only `localhost`, `127.0.0.1` and `backend`.
  - Its private key is deleted after the two server certificates are issued.
  - It is never added to an operating-system trust store.
- **Backend API:** private. Its one listener is HTTPS. Operator,
  administrator and site routes are reachable only through the frontend
  bridges or from inside the private network.
- **Machine ingress:**
  - The edge's second TLS listener forwards these seven routes:
    - `POST /api/v1/agents/enroll`;
    - `POST /api/v1/agents/check-in`;
    - `POST /api/v1/agents/inventory`;
    - `POST /api/v1/sensors/enroll`;
    - `POST /api/v1/sensors/check-in`;
    - `POST /api/v1/observations/batches`;
    - `GET /health`.
  - Other paths return `404`, including operator, administrator and site
    routes. Method restrictions and credential checks reject other requests.
  - Sensor check-in and observation batches require an enrolled sensor
    credential in `X-OpenAssetWatch-Collector-Token`. The edge rejects
    values without the sensor credential prefix; the backend validates the
    credential and its site binding. The shared development token is refused.
  - Agent check-in and inventory must present an endpoint-agent credential in
    `X-OpenAssetWatch-Agent-Credential`; without one the edge answers `401`.
    Credential-less legacy check-in is therefore not accepted at this entry
    point, although the backend still supports it on the private network.
  - The backend validates every presented credential and enforces each
    route's own authentication. Enrollment presents its one-time token and
    is unchanged.
  - The edge strips cookies, `Authorization`, `Origin`, the administrator
    token and CSRF headers before forwarding.
  - It verifies the backend certificate against the lab authority for the
    name `backend`.
  - Agents verify the ingress certificate, which is valid for `localhost`
    and `127.0.0.1`.

### Prerequisites

- Docker Engine with Compose v2.24 or later (repeated `--env-file`).
- A clone that contains the accepted backend and frontend commits. In a
  clean clone, fetch the branches that contain them; `git cat-file -t <id>`
  must print `commit` for both.
- OpenSSL 3. Alternatively, use the pinned PostgreSQL image below, which
  includes it, with networking disabled.
- Go, for the endpoint-agent steps.

### 1. Private directories, secrets and certificates

Create the private directories outside the clone and restrict them to the
operator account. Examples use `$OAW_PRIVATE`.

```bash
umask 077
mkdir -p "$OAW_PRIVATE/secrets" "$OAW_PRIVATE/tls"
docker run --rm --network none \
  -v "$OAW_PRIVATE/secrets:/out" -v "$PWD/docker/control-tower/lab_secrets.sh:/lab_secrets.sh:ro" \
  postgres:16@sha256:4b7183ac05f8ef417db21fd72d71047a4238340c261d3cc3ddb6d579ab5071ae sh /lab_secrets.sh /out
docker run --rm --network none \
  -v "$OAW_PRIVATE/tls:/out" -v "$PWD/docker/control-tower/lab_tls.sh:/lab_tls.sh:ro" \
  postgres:16@sha256:4b7183ac05f8ef417db21fd72d71047a4238340c261d3cc3ddb6d579ab5071ae sh /lab_tls.sh /out
mv "$OAW_PRIVATE/tls/edge_tls_key" "$OAW_PRIVATE/tls/backend_tls_key" "$OAW_PRIVATE/secrets/"
```

Docker bind-mounts secret files with their host owner and mode; Compose
ignores `uid`, `gid` and `mode` for file secrets. Each file therefore belongs
to the one identity that reads it, and no file is group- or world-readable:

| File | Owner | Mode | Read by |
| --- | --- | --- | --- |
| `postgres_password` | `postgres` (UID 999 in the pinned image) | `0400` | `postgres` |
| `backend_database_password` (same value; mounted as `postgres_password`) | UID `10001` | `0400` | `backend`, `backend-migrate` |
| `admin_token`, `collector_token` | UID `10001` | `0400` | `backend`, `backend-migrate` |
| `backend_tls_key` | UID `10001` | `0600` | `backend` |
| `edge_tls_key` | `root` | `0600` | `edge` (the nginx master process reads it as root) |

`lab_secrets.sh` generates the values inside the container and sets this
ownership. It never prints a value and refuses to replace existing files.
`lab_tls.sh` prints the lab authority's SHA-256 fingerprint; record it. It
gives `backend_tls_key` to UID `10001`. Both scripts need root in the
container only, not on the host.

After provisioning, the installer account cannot read the secret values. That
is intended: the administrator token is used from inside the backend
container (step 5). The directory itself stays `0700` and owned by the
installer, because Docker mounts the individual files. Under rootless Docker,
container UIDs map to the installer's subordinate IDs, and the same steps
apply. Docker Desktop's file sharing on Windows and macOS does not apply Linux
ownership, so validate ownership on a Linux host or a Linux volume.

**Browser trust.** Import `lab-ca.crt` only into the browser profile used for
this lab. Use the browser's own certificate manager, as a trusted authority
for websites. Compare the fingerprint before you import it. Never add it to
the operating-system store, and never bypass a certificate warning. The
browser can also reach the frontend without this step, but only by accepting
an untrusted certificate. That path is not supported.

Write a private, non-secret deployment file, `$OAW_PRIVATE/deploy.env`:

```text
OAW_SECRETS_DIR=<absolute path>/secrets
OAW_TLS_DIR=<absolute path>/tls
OAW_EDGE_PORT=8443
OAW_AGENT_PORT=18443
```

### 2. Stage the exact sources

Stage the contexts from the clone. This reads Git objects only.

```bash
python3 -I -B scripts/control_tower_stage.py \
  --backend-commit <backend commit> --frontend-commit <frontend commit> \
  --expected-frontend-tree <frontend subtree> --packaging-commit "$(git rev-parse HEAD)" \
  --output "$OAW_PRIVATE/stage/<name>"
```

The script refuses:
- abbreviated or unknown revisions;
- a frontend whose `frontend/` tree differs from the expected one;
- a context that is not the Next.js application;
- an output directory inside the clone, or one that is not empty.

It archives the trees without line-ending conversion. It then adds the
reviewed packaging files from the packaging commit and writes `build.env`
and `provenance.json`. Keep `provenance.json` with the deployment record.

### 3. Build, start and check status

```bash
COMPOSE="docker compose -f docker-compose.control-tower.yml --env-file $OAW_PRIVATE/stage/<name>/build.env --env-file $OAW_PRIVATE/deploy.env"
$COMPOSE config --quiet
$COMPOSE build
$COMPOSE up -d --wait
$COMPOSE ps
curl --cacert "$OAW_PRIVATE/tls/lab-ca.crt" https://localhost:8443/api/ready
curl --cacert "$OAW_PRIVATE/tls/lab-ca.crt" https://localhost:18443/health
```

- `/api/ready` returns `{"status":"ready"}` through the trusted entry point.
- `/health` answers through the agent ingress. Other backend paths there
  return `404`.
- The backend's own `/ready` is checked by its health check, which verifies
  the backend certificate. `$COMPOSE ps` shows it as `healthy`.
- Image labels record the source revision and tree:
  `org.opencontainers.image.revision` and `org.openassetwatch.source.tree`.

### 4. First administrator and operators

Create the first administrator once, using the existing bootstrap. The
password is read without echo, or from piped standard input. It is never an
argument or a variable.

```bash
$COMPOSE run --rm --no-deps backend bootstrap-admin --username <name> --display-name "<display name>"
```

A repeated bootstrap refuses while an administrator exists. Sign in at
`https://localhost:8443`. Create further operators and site grants through
the administrator access routes in [Operator Access](OPERATOR_ACCESS.md). New
operators must replace their temporary password at first sign-in.

### 5. Endpoint agent

1. Create the site.
2. Create a bound enrollment as the administrator. Administrator routes
   are not published. Call them from inside the private network:
   - target `POST https://backend:8443/api/v1/admin/agent-enrollments`;
   - verify the certificate with `lab-ca.crt`;
   - send the admin token as the `X-OpenAssetWatch-Admin-Token` header, read
     from the secret file without echoing it.

   `$COMPOSE exec backend` gives a suitable shell, with the token at
   `/run/secrets/admin_token`. Store the returned one-time token in a
   protected file.
3. Enroll the consented lab machine through the agent ingress. The agent
   verifies the ingress certificate, so it must trust `lab-ca.crt`:
   - On any platform, pass `--ca-file "$OAW_PRIVATE/tls/lab-ca.crt"` to
     `enroll`, `check-in` and `submit`. The agent then trusts that CA for its
     own hub connection only. Chain, validity and hostname are still
     verified: use `https://localhost:18443`, the name on the edge
     certificate. The file must hold only CA certificates. `--ca-file`
     needs an enrolled credential and HTTPS; it is never used for legacy
     unauthenticated routes.
   - Go on Windows and macOS ignores `SSL_CERT_FILE`, so use `--ca-file`
     there. On Linux, `SSL_CERT_FILE` for the agent process also works.
   - Never add the lab authority to the system store.

   ```bash
   go run ./cmd/oaw-agent enroll --server-url https://localhost:18443 --ca-file "$OAW_PRIVATE/tls/lab-ca.crt" \
     --enrollment-token-file <token file> --identity-file <state>/identity.json --credential-file <state>/credential.json
   ```

4. Check in, collect once and submit with the same trust. Collection needs no
   network access:

   ```bash
   go run ./cmd/oaw-agent check-in --server-url https://localhost:18443 --ca-file "$OAW_PRIVATE/tls/lab-ca.crt" \
     --identity-file <state>/identity.json --credential-file <state>/credential.json
   go run ./cmd/oaw-agent collect --once --identity-file <state>/identity.json --output <state>/inventory.json
   go run ./cmd/oaw-agent submit --file <state>/inventory.json --server-url https://localhost:18443 \
     --ca-file "$OAW_PRIVATE/tls/lab-ca.crt" --credential-file <state>/credential.json
   ```

   On Windows, `scripts/e2e/local_collect_submit.ps1 -ServerUrl https://localhost:18443
   -IncludeCheckIn -IdentityFile <state>\identity.json -CredentialFile <state>\credential.json
   -CaFile <private>\tls\lab-ca.crt` runs one on-demand check-in, collection
   and submission with the same process-scoped trust. It installs nothing
   and changes no Windows trust or proxy setting.

### 6. Stop and restart

```bash
$COMPOSE stop            # or: $COMPOSE down   (keeps the named volume)
$COMPOSE up -d --wait
```

- Restart keeps the migration ledger, operators, grants, agent identity and
  inventory in the `oaw-local-operator_postgres_data` volume.
- `backend-migrate` re-verifies the ledger and applies nothing new.
- The edge reads `docker/control-tower/edge.conf` only when it starts, and
  `up` does not recreate it when only that file changes. After updating to a
  packaging commit that changes `edge.conf`, run
  `$COMPOSE up -d --wait --force-recreate edge`. Then confirm that the
  running configuration includes the change, for example that check-in
  without a credential returns `401` at the agent ingress.
- Never use `down -v`, `down --volumes` or `volume rm` on this project
  unless you intend to delete the database.

## Optional Local Demo Seed Data

A fresh local stack starts empty. To populate the dashboard with deterministic
synthetic sample data for visual testing, run the local-only demo seed after
Compose is healthy. The recommended path uses the backend Compose image so the
required Python dependencies are already available:

```powershell
docker compose --profile demo run --rm demo-seed
```

If you already have the backend Python dependencies installed locally, the host
Python path remains available:

```powershell
python scripts/seed_control_tower_demo.py
```

The script defaults to the local Compose PostgreSQL endpoint at
`127.0.0.1:5432` and refuses non-local database hosts. Inside Docker Compose,
the service host `postgres` is allowed only by the explicit demo profile command
or by setting `OPENASSETWATCH_DEMO_SEED_ALLOW_COMPOSE_HOST=1` with the seed
script. Arbitrary external database hosts remain refused. The seed is
idempotent for the known demo records: running it again refreshes the same demo
sites, agents, check-ins, inventory collections, and assets without duplicating
site or agent records. Destination-changing PostgreSQL query parameters such
as `hostaddr`, `host`, `port`, or `service` are rejected, and authority or
query-string credentials are redacted from diagnostic output.

If local Python reports missing modules such as `sqlalchemy` or `psycopg2`, use
the Compose seed command above or install `backend/requirements.txt` into your
local virtual environment.

Seeded records are clearly marked as demo/sample data and use documentation IP
ranges plus locally administered synthetic MAC addresses. The seed includes:

- Home, Office, and Lab demo sites with namespaced IDs (`demo-home`,
  `demo-office`, and `demo-lab`) so local reset operations cannot match ordinary
  site identifiers accidentally
- one endpoint collector and one passive network sensor per site
- recent synthetic check-ins
- twelve Windows, macOS, Linux, infrastructure, IoT, mobile, and unknown-device assets
- safe attention themes such as stale collector, missing security tooling,
  unmanaged IoT device, and unknown device samples
- cached-retry evidence at Office plus healthy, delayed, and stale sensor examples

The seed does not run automatically, does not add active scanning, does not
create credentials, and does not execute remote commands or update behavior.

Reset local development data:

```powershell
docker compose down -v --remove-orphans
```

## Environment Variables

| Variable | Purpose |
| --- | --- |
| `OAW_POSTGRES_PASSWORD` | Local PostgreSQL password placeholder for Compose. |
| `OPENASSETWATCH_COLLECTOR_TOKEN` | Optional local collector token. Empty disables token enforcement. |
| `OPENASSETWATCH_ADMIN_TOKEN` | Optional local admin token for hub/AI read endpoints. Empty disables token enforcement. |
| `OPENASSETWATCH_TRUSTED_ORIGINS` | Comma-separated exact origins (`scheme://host[:port]`) allowed to send operator access POSTs. Unset refuses every such POST. See [Operator Access](OPERATOR_ACCESS.md). |
| `OPENASSETWATCH_PASSWORD_HASH_CONCURRENCY` | Concurrent password hashes per backend process, 1 to 16; default 2. Beyond it, logins get `429 authentication_busy`. Each concurrent hash needs 32 MiB, so budget up to workers × this value × 32 MiB ([Operator Access](OPERATOR_ACCESS.md#abuse-controls)). |
| `OPENASSETWATCH_AI_PROVIDER` | `demo` by default; `openai-compatible` selects the generic compatible interface. |
| `OPENASSETWATCH_AI_EXTERNAL_ENABLED` | Keep `false` for an approved local model; hosted providers require `true`. |
| `OPENASSETWATCH_AI_BASE_URL` | Local or hosted API base. Local HTTP is allowlisted; hosted providers require HTTPS. |
| `OPENASSETWATCH_AI_MODEL` | Local or hosted model identifier. |
| `OPENASSETWATCH_AI_API_KEY` | Optional and omitted from requests for approved local endpoints; required for hosted providers. |
| `OPENASSETWATCH_AI_TIMEOUT_SECONDS` | Provider timeout clamped to 2-90 seconds locally and 2-30 seconds when hosted. |
| `OPENASSETWATCH_AI_LOCAL_PROVIDER_HOSTS` | Optional comma-separated exact local service hostnames. Wildcards, CIDRs, IP addresses, metadata hosts, and malformed entries are rejected. |
| `OPENASSETWATCH_AI_QUALIFICATION_RESULT` | Optional operator-owned `oaw.local-ai.v1` JSON result. When configured, an invalid, mismatched, or unapproved result disables local Advisor use. |
| `OPENASSETWATCH_AI_MODEL_MANIFEST` | Optional operator-owned `oaw.model-artifact-manifest.v1` JSON file. When configured, complete exact qualification binding is required. |
| `OPENASSETWATCH_AI_REQUIRE_MODEL_MANIFEST` | `false` by default. When `true`, absence of a valid complete manifest disables local Advisor use. |
| `OPENASSETWATCH_AI_ARTIFACT_ADVISORIES` | Optional operator-owned reviewed artifact advisory registry. Invalid or blocking configured advisories fail closed. |
| `OPENASSETWATCH_CONTROL_TOWER_VERSION` | API/server version reported by `/health`. |
| `OPENASSETWATCH_EXPECTED_AGENT_VERSION` | Placeholder expected agent version in release metadata. |
| `OPENASSETWATCH_AGENT_RELEASE_CHANNEL` | Placeholder release channel such as `local`. |
| `OPENASSETWATCH_CORS_ORIGINS` | Local UI origins allowed to call the API. |

Do not put production secrets in `.env.example` or in committed Compose files.
The exact ignored `.env` configuration for local Ollama and deterministic-mode
restoration commands are in `docs/architecture/hub-spoke-ai-showcase.md`.

## Database Model

The Control Tower schema adds these first durable records:

- `sites`: site/project records with `site_id`, name, description, and
  timestamps
- `agent_enrollments`: endpoint-agent and network-sensor enrollment records
- `sensor_enrollments`: short-lived one-time enrollment state and token digests
- `sensor_credentials`: site/sensor-bound credential digests and lifecycle state
- `sensor_identity_audit_events`: bounded, secret-free identity audit events
- `agent_checkins`: received agent health and identity metadata
- `local_inventory_collections`: raw local inventory evidence submissions
- `control_tower_assets`: normalized MVP asset records with evidence counts
- `ai_advisor_runs`: question hashes and bounded provider/tool/evidence audit metadata

The existing collector tables remain in place for the earlier Python collector
and policy work.

## API Endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /health` | API health and version. |
| `GET /api/v1/sites` | List site/project records. |
| `POST /api/v1/sites` | Create or update a site/project record. |
| `GET /api/v1/agents` | List enrolled endpoint agents and future sensors. |
| `POST /api/v1/agents/enrollments` | Create or update an agent/sensor enrollment record. |
| `POST /api/v1/agents/check-in` | Accept agent check-in metadata and update last seen state. |
| `POST /api/v1/collections/local-inventory` | Accept Go agent local inventory JSON and normalize basic assets. |
| `POST /api/v1/observations/batches` | Accept strict, authenticated, idempotent normalized spoke batches. |
| `POST /api/v1/sensors/enroll` | Exchange a short-lived one-time passive-sensor enrollment. |
| `POST /api/v1/sensors/check-in` | Accept a site/sensor-bound passive-sensor health check-in. |
| `POST /api/v1/admin/sensor-enrollments` | Create an enrollment with configured admin authorization. |
| `GET /api/v1/admin/sensor-enrollments` | List secret-free enrollment state. |
| `GET /api/v1/admin/sensors` | List sensor identity and credential lifecycle state. |
| `GET /api/v1/control-tower/summary` | Dashboard counts for sites, agents, check-ins, assets, and evidence. |
| `GET /api/v1/control-tower/check-ins` | Recent agent check-ins. |
| `GET /api/v1/control-tower/assets` | Normalized Control Tower asset records. |
| `GET /api/v1/components` | Bounded normalized software, package, and reviewed firmware inventory. |
| `GET /api/v1/vulnerabilities` | Bounded deterministic component-to-advisory results. |
| `GET /api/v1/vulnerabilities/catalog/status` | Local advisory catalog provenance and counts; no runtime feed lookup. |
| `POST /api/v1/admin/vulnerabilities/evaluate` | Authenticated targeted or rate-limited full deterministic evaluation. |
| `POST /api/v1/admin/vulnerabilities/import` | Authenticated bounded offline catalog import. |
| `GET /api/v1/releases/agent` | Agent release metadata placeholder. |
| `GET /api/v1/hub/sites/summary` | Read-only site risk, finding, sensor, asset, and freshness summary. |
| `GET /api/v1/hub/sensors` | Read-only enrolled spoke identity and health summary. |
| `GET /api/v1/ai/status` | AI provider/mode status without secrets or configured URL. |
| `POST /api/v1/ai/advisor/query` | Read-only bounded AI Advisor query with typed evidence. |
| `POST /api/v1/ai/masking/preview` | EXPERIMENTAL. Operator session, trusted origin and CSRF, `advisor.query` on exactly one site. Returns the masked question and Advisor context with placeholder counts; nothing is sent to a model, masking is not yet applied to Advisor runs, and responses are `no-store`. |

## Agent Configuration Direction

Agents will point at the Control Tower with a local config containing the
self-hosted server URL and site ID:

```json
{
  "server_url": "http://localhost:8000",
  "site_id": "site-local"
}
```

The agent identity file provides the non-secret `site_id` and `agent_id`.
Enrollment tokens are future work and must be treated as secrets when added.

## Limitations

- optional shared-token authentication only; no users, RBAC, or production authorization yet
- no tenant isolation enforcement yet
- no enrollment-token issuance yet
- no real release download or update execution
- no active scanning, remote commands, or credential collection
- web UI is a functional foundation, not a finished product interface
- asset normalization and deterministic findings are intentionally minimal
- no passive packet sensor, spoke queue, or retry runtime yet; only the hub contract exists
- no autonomous AI actions, vector database, or unrestricted model tools

## Network Sensor Next Step

The next sensor integration step is to implement stable local sensor identity,
outbound TLS authentication, a bounded encrypted offline queue, and idempotent
retry against `POST /api/v1/observations/batches`. Sensor collection should
remain passive-first, avoid active scans and packet upload, expose no inbound
management port by default, and preserve the hub's site, identity, evidence,
freshness, confidence, and audit boundaries.
