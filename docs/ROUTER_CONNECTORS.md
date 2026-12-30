# Router connectors

Status: **EXPERIMENTAL.** Implemented and tested against PostgreSQL with an
offline synthetic provider. Not operationally validated as a product
capability. Individual provider modules carry their own status.

A router connector signs in to a router or mesh-network provider account,
lets an operator choose one network, and then collects that network's
inventory on a schedule, read-only. It adds router-reported evidence to the
asset inventory; it never replaces passive sensors or endpoint agents.

## What an operator does

1. Open **Inventory → Router connectors** in the Control Tower and choose the
   site.
2. Select **Connect router**, choose a provider and enter the account's email
   address or mobile number. The provider sends a verification code.
3. Enter the code. The Control Tower lists the account's networks.
4. Choose a network. The first collection runs immediately; later ones run on
   the connector's interval (15 minutes by default).
5. Use **Synchronize now**, **Reconnect** or **Disconnect** at any time.

Only administrators manage connectors: the actions need `ingestion.manage` on
the site. Operators with `inventory.read` on the site can view connector
status and the latest collection.

## Architecture

| Part | Module | Role |
| --- | --- | --- |
| Framework | `backend/app/router_connectors.py` | Provider contract, snapshot vocabulary and validation, provider registry |
| Sealing | `backend/app/router_connectors_secrets.py` | AES-256-GCM sealing of provider session material |
| Store | `backend/app/router_connectors_store.py` | Lifecycle, collection, canonical mapping, scheduler pass |
| API | `backend/app/router_connectors_api.py` | Site-scoped operator routes and the scheduler thread |
| Schema | `backend/app/migration_sql/0030_router_connectors.sql` | Connector, event and snapshot tables; canonical vocabulary widening |
| UI | `frontend/app/router-connectors/` | Workspace page and same-origin bridge |

### Provider contract

A provider implements six operations and nothing else:

- `descriptor()`
- `start_sign_in(login)`
- `complete_sign_in(session, code)`
- `list_networks(session)`
- `collect(session, network_ref)`
- `sign_out(session)`

The contract has no operation that writes to a router, so no configuration
change, reboot or network-setting change can be expressed. Providers report
failures only with fixed codes; provider response text never reaches
operators, logs or storage.

Session material is opaque to the framework. Provider output is reduced by
`validate_snapshot` to the fixed `oaw.router-snapshot.v1` vocabulary:

- network facts, mesh nodes, devices, port forwards and DHCP reservations;
- a list of capabilities the provider does not report.

Unknown fields are dropped. A value of the wrong type becomes unknown (null);
nothing is inferred or fabricated. UPnP port mappings stay unknown until a
provider reports them.

### Provider modules

No provider is enabled by default.

- `OPENASSETWATCH_ROUTER_CONNECTOR_SYNTHETIC=1` enables the offline test
  provider.
- `OPENASSETWATCH_ROUTER_CONNECTOR_PROVIDERS` names deployment provider modules
  (comma-separated module names). They load only from the read-only directory
  `OPENASSETWATCH_ROUTER_CONNECTOR_PROVIDER_DIR` (default
  `/opt/openassetwatch/router-providers`). Each module exposes `PROVIDER`.
- Nothing is discovered or loaded from any other path.
- A provider that declares an unknown capability or another sign-in method is
  refused.

### Lifecycle

```text
verification_pending --verify--> network_selection --select network--> active
active --provider ends session--> reauthorization_required --reconnect--> verification_pending
any --disconnect--> disconnected (session material erased)
```

- A verification request expires after 10 minutes and allows 5 attempts. An
  expired request is erased the next time a connector is created in that site:
  a lapsed first sign-in becomes `disconnected` (and stops counting toward the
  limit of 4 connectors per site); a lapsed reconnect becomes
  `reauthorization_required` and keeps its network.
- A disconnected connector cannot be reconnected; connect the router again.
- Reconnecting keeps the selected network, and collection resumes after
  verification.
- A provider call never runs inside a database transaction. Every state change
  re-reads the connector `FOR UPDATE` and applies only if the connector is
  still in the state and session generation the call started from. A
  concurrent disconnect or reconnect therefore always wins over a late
  provider answer.

### Collection and evidence

A collection is admitted through canonical ingestion under the source
authority `authenticated-router-connector`:

| Property | Value |
| --- | --- |
| Adapter | `router-connector` |
| Trust rank | 70 |
| Confidence | 0.6 |
| Inventory mode | `partial` |

- **Credential binding.** The connector is the bound identity, and its current
  session generation is the credential. Canonical ingestion re-verifies both,
  and the selected network, inside its own transaction, so a disconnected,
  re-sessioned, reauthorization-pending or re-pointed connector cannot admit a
  collection.
- **Correlation.** Devices and mesh nodes with a unicast MAC address become
  assets with the identifier `mac-<12 hex>`. That is the identifier the passive
  sensor uses for an untagged interface, so router and sensor evidence for one
  interface converge on one asset instead of creating a duplicate. Records
  without a unicast MAC stay in the connector snapshot only.
- **Precedence.** Router evidence ranks below passive sensors (75), so a
  sensor-observed field is never replaced by a router claim. The router
  collection and its provenance are still retained, so conflicting evidence is
  preserved, not merged away.
- **Provenance.** Each asset's evidence uses protocol `router-connector` and
  carries the provider, connector, network and snapshot identifiers.
- **Retention.** The latest 48 snapshots per connector are retained.

### Scheduling, rate limits and backoff

The scheduler runs only when a provider is enabled. Disable it with
`OPENASSETWATCH_ROUTER_CONNECTOR_SCHEDULER=0`. It wakes every 30 seconds.

- **Interval.** Each connector has its own interval: 15 minutes by default,
  at least 5 minutes.
- **Claim.** **Synchronize now** and the scheduler share one claim, so at most
  one collection per connector runs at a time and never more often than once a
  minute. A claim left by a stopped process expires after 10 minutes.
- **Missing key.** Without the sealing key the scheduler claims nothing and no
  session is erased; collection resumes when the key is back.
- **Backoff.** Failures back off exponentially from the interval, capped at 6
  hours.
- **Session end.** If the provider ends the session, the connector moves to
  `reauthorization_required` and its session material is erased.
- **Admission.** Canonical ingestion also bounds router admission to 4
  collections per source per minute.

## Security

- **Secrets at rest.** Session material is sealed with AES-256-GCM under a
  deployment key. The key is read from
  `OPENASSETWATCH_ROUTER_CONNECTOR_KEY_FILE` (default
  `/run/secrets/router_connector_key`; 64 hexadecimal characters) and is never
  stored in the database. The associated data binds each sealed value to its
  connector, site, provider and session generation. Without a key, every
  connector change answers `503 connector_key_unavailable`; nothing falls back
  to plaintext.
- **What is never stored.** Account identifiers and verification codes are
  passed to the provider and discarded. They are never stored, logged, echoed
  in responses or included in validation errors. Only a masked hint of the
  identifier (for example `p***@example.com`) is kept for display.
- **Authorization.**
  - Every route requires an operator session; the administrative token is
    never a credential here.
  - Reads need `inventory.read` on the site and are checked again before the
    answer is disclosed.
  - Changes need `ingestion.manage` on exactly one site through the site POST
    gate: trusted origin, the session's CSRF token, actor taken from the
    session.
  - A connector can be addressed only under its own site; any other site
    answers 404.
  - Every answer is `no-store`.
- **Audit.** Each change is recorded in the operator audit log
  (`router-connector-*`). The connector's own event history records lifecycle
  events with fixed codes.
- **Isolation.** Connector credentials exist only in the Control Tower database
  (sealed) and backend memory. Nothing is shared with other workloads.

## Limitations

- Provider interfaces may be unofficial; a provider module states its support
  status and limitations, and the UI shows them.
- Router-reported facts are provider claims, not observations, and are labelled
  as such.
- Correlation with passive-sensor assets works for untagged interfaces only.
  The sensor names a VLAN-tagged interface `mac-<hex>-vlan-<id>`; the router
  reports no VLAN, so router evidence for that device forms a separate asset.
- A collection admits at most 1000 assets to canonical ingestion; records
  beyond that remain in the connector snapshot and the collection says so.
- Migration 0030 validates the widened canonical constraints while holding
  their tables' locks; on a large deployment, apply it in a maintenance window.
- Topology (which node a client attaches to) is reported only as a location
  label when the provider gives one.
- The migration number `0030` is provisional; serial integration may renumber
  it.

## Validation

Run these as [development validation](DEVELOPMENT_VALIDATION.md) describes:

- **Unit tests:** `tests.test_router_connectors`
- **PostgreSQL suite:** `tests.test_router_connectors_postgres`, gated by
  `OPENASSETWATCH_ROUTER_CONNECTOR_POSTGRES_TEST=1`. It drives the mounted
  routes over HTTP with real sessions and covers:
  - the full lifecycle and site isolation;
  - CSRF and origin refusal;
  - that no secret is persisted;
  - reauthorization;
  - stale-generation refusal in canonical ingestion;
  - scheduler spacing and backoff;
  - fail-closed sealing.
- **Frontend:** `frontend/tests/router-connectors.test.mjs`, covering parsers,
  the write allowlist and the bridge.
