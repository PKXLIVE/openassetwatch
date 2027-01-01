# Sensor Communication Planes

**Status:** Accepted architecture requirement (ADR-0009). This document is
foundational: it constrains every sensor, sensor-host adapter, and Control
Plane service that exchanges data or authority with a sensor. Section 9 records
what already exists; everything else is required future work, gated by section
10.

## 1. Purpose and gap

A passive sensor has two different relationships with the OpenAssetWatch
Control Plane:

- it **produces evidence**: observations, protocol metadata, telemetry, and
  its own health; and
- it **is administered**: configuration, collection policy, connector
  assignments, credentials, software versions, and controlled operations.

Today only the first relationship has a product contract (enrollment, check-in,
and observation batches). The second is performed out of band by an operator
with host access. In the reference lab, evidence delivery also depends on a
persistent reverse SSH tunnel, because the sensor's hub address is a loopback
name. Neither arrangement scales, isolates authority, or leaves a reviewable
record.

This design separates the two relationships into two **communication planes**
with independent authority:

| Plane | Direction of content | Carries | Authority question it answers |
| --- | --- | --- | --- |
| **Upstream Data Plane** | sensor → Control Plane | observation batches, protocol-metadata batches, telemetry, health/check-in | "Is this evidence authentic, complete, and attributable?" |
| **Downstream Management Plane** | Control Plane → sensor | signed configuration and collection policy, connector assignments, credential rotation, software releases, typed operations | "Is this change authorized, intended for this sensor and site, and safely reversible?" |

## 2. Invariants (non-negotiable)

1. **Sensor-initiated connectivity by default.** By default, sensors
   initiate every connection on both planes over HTTPS, so no inbound path to
   a sensor is required. "Downstream" describes the direction of authority,
   not of TCP connections: the Control Tower directs configuration and
   operations, and the sensor retrieves them. This is a default, not an
   absolute restriction on downstream administration. An authorized
   Control Tower-initiated management channel is permitted under section 5.7.
   The evidence plane is always sensor-initiated.
2. **No standing tunnels.** Production delivery must not depend on SSH
   tunnels, port forwards, or loopback aliases for either plane. Tunnels are
   permitted only as a time-boxed transition aid, with an exit gate (section
   10).
3. **Separate endpoints from operator surfaces.** Each plane has its own
   dedicated TLS listener, separate from the Control Tower operator and
   administrative interface. A plane listener exposes only its own route
   allowlist. Operator, admin-token, browser-session, and other-plane routes
   are unreachable on it, even when they are authenticated.
4. **Hostname-verified TLS.** Each plane listener presents a certificate for
   its own DNS name, issued by a publicly trusted CA or by the organisation's
   declared private PKI. Sensors verify the hostname. Loopback-name
   certificates and verification bypasses are not production configurations.
5. **Independent authorization.** Each plane has its own sensor credential,
   scope, rotation, and revocation. A data-plane credential cannot read
   configuration or acknowledge commands. A management-plane credential cannot
   submit evidence. Compromise of one plane's credential does not grant the
   other plane's authority.
6. **Site isolation.** Every sensor, credential, configuration version,
   command, acknowledgement, and audit record is bound to exactly one site.
   The binding comes from the authenticated credential, never from request
   content (the existing data-plane rule). Operators can view or act only
   within sites they are granted. A command or configuration can never target
   another site.
7. **Signed management content.** Configuration bundles, commands, and
   software releases are signed by a Control Plane management signing key.
   Sensors verify each signature against a pinned management trust anchor
   (provisioning and rotation in 5.8). This check is independent of TLS: a valid TLS session alone
   never authorizes a change.
8. **Local safety envelope.** Each sensor enforces invariants that no remote
   content can override:
   - passive-only capture;
   - no payload or file extraction beyond the reviewed metadata boundary;
   - capture only on the locally declared interface;
   - no arbitrary command execution;
   - no remote shell.

   Management content that would breach the envelope is rejected, and the
   rejection is acknowledged and audited.
9. **Evidence is never lost to a management action.** Configuration changes,
   credential rotation, and software updates preserve the local spool. A
   management action that would interrupt capture declares that interruption
   in advance and needs operator approval (section 6.5).
10. **Everything is auditable.** Every management decision and outcome has an
    append-only, tamper-evident audit record. Every evidence batch has a
    delivery record that can be reconciled against the sensor's own ledger.

## 3. Endpoints and trust

| Listener | Example DNS name | Exposed routes | Client authentication |
| --- | --- | --- | --- |
| Evidence ingestion | `ingest.<site-domain>` | data-plane allowlist only (section 4.1) | data-plane sensor credential |
| Sensor management | `sensor-mgmt.<site-domain>` | management allowlist only (section 5.1) | management-plane sensor credential |
| Control Tower | `<control-tower-domain>` | operator UI and operator/admin APIs | operator session, admin token |

- The ingestion and management listeners are reverse proxies with fixed route
  allowlists, body limits, and per-credential rate limits, in front of the
  same Control Plane backend. Splitting the listeners lets each plane be
  exposed, firewalled, rate-limited, monitored, and taken down independently.
- Network policy admits each plane listener only from enrolled sensor
  networks. The Control Tower listener is admitted only from operator networks.
- A sensor's TLS trust is:
  - the platform trust store, when the listener uses a publicly trusted
    certificate; or
  - an explicitly configured private-PKI bundle.

  The management trust anchor (signature verification key) is stored
  separately from TLS trust.
- Certificate renewal of a plane listener must never require a sensor
  restart. Sensors trust a CA or root, never a pinned leaf.

## 4. Upstream Data Plane

### 4.1 Routes (reuse existing contracts)

| Route | Contract | Status |
| --- | --- | --- |
| `POST /api/v1/sensors/enroll` | one-time enrollment token → site-bound sensor credential | exists (`SENSOR_ENROLLMENT.md`) |
| `POST /api/v1/sensors/check-in` | liveness on the bound credential | exists; to be extended with health telemetry (4.4) |
| `POST /api/v1/observations/batches` | passive observation batch → acknowledgement | exists (`INGESTION_API.md`) |
| `GET /health` | listener liveness, no data | exists on the current agent/sensor ingress |
| `GET /api/v1/observations/receipts` | read-only receipt count and range for the calling producer only, by interval | new (4.3) |

No competing ingestion system is introduced. New evidence producers on a sensor
host submit through these contracts (section 4.5).

### 4.2 Delivery semantics

- **Batch identity:** each batch carries a producer-generated
  `observation_batch_id`. (Exists.)
- **Idempotent replay:** the Control Plane stores each batch once per producer
  and batch ID.
  - An identical replay is acknowledged as `duplicate` and adds no evidence.
  - A replay with different content under the same ID is rejected as a
    content conflict.
  - (Exists: the canonical ingestion idempotency key and replay-conflict
    check.)
- **Payload digest:**
  - **Required:** the producer sends a SHA-256 digest of the exact request
    body. The listener or backend verifies it before admission, and the
    acknowledgement echoes it.
  - **Status:** partial. Today the server derives a content digest for replay
    detection, but the client does not send one.
- **Durable acknowledgement:**
  - The Control Plane acknowledges only after the batch is persisted. (Exists.)
  - The sensor removes a spooled batch only after it has validated the
    acknowledgement against the batch ID, site, and sensor. (Exists.)
  - **Required:** the acknowledgement carries the stored digest and a storage
    receipt identifier. The sensor records them in its delivery ledger (4.3).
- **Retry and backpressure:**
  - Network, timeout, and 5xx errors are retried with bounded exponential
    backoff.
  - 429 means admission backpressure and is retried.
  - 401, 403, and content conflicts are held, not retried blindly.
  - (Exists.)
- **Local spool:** a bounded, crash-safe queue (item and byte limits, atomic
  writes, corrupt-entry quarantine) holds batches until they are acknowledged.
  (Exists.) Spool exhaustion is a health signal, not silent loss.

### 4.3 Delivery ledger and reconciliation (required)

Each producer keeps a metadata-only delivery ledger: batch ID, digest, enqueue
time, attempts, and the acknowledgement status and receipt. The ledger stays
outside the spool directory and stores no payload. The Control Plane exposes a
read-only receipt query on the data plane (4.1), scoped by the authenticated
credential to the calling producer only. It exposes the same view to
operators on the Control Tower listener, under site-scoped permissions.
Neither depends on the management plane, so reconciliation can precede it. An
operator, or an automated gate, can then reconcile

```text
enqueued = acknowledged(accepted + duplicate) + pending + held
```

for any interval, without counter resets on process restart. The sensor's
current in-memory counters reset on restart and are not reconciliation
evidence.

### 4.4 Telemetry and health (required extension)

Check-in carries bounded health telemetry:
- capture counters and loss;
- spool depth, bytes, and oldest-entry age;
- delivery error classes;
- applied configuration version and software version;
- management-plane last-contact time.

Telemetry is operational data. It is stored separately from asset evidence and
never changes an asset's evidentiary record.

### 4.5 Additional evidence producers on a sensor host

A protocol-metadata engine that runs beside the sensor, such as a passive
network metadata analyser producing connection, DHCP, and discovery-protocol
logs, joins the same pipeline as a **distinct producer**:

- **Identity:**
  - It has its own enrolled producer identity bound to the same site, so its
    provenance is distinct from the packet sensor's.
  - It submits through the same observation-batch contract.
  - The batch's `observation_source` names the producer class.
  - Evidence entries carry the protocol and evidence kind they were derived
    from.
- **Deterministic batch IDs:**
  - Batch IDs are derived from the producer identity, the source log segment,
    and the record range.
  - Re-reading the same segment after a restart reproduces the same IDs, so
    replay deduplicates instead of duplicating evidence.
  - A segment that changed after delivery produces a content conflict and is
    held for review.
- **Metadata boundary:** only fields inside the reviewed metadata boundary are
  mapped. Payloads, URIs, user agents, file content, and query names that the
  boundary excludes are never submitted.
- **Retention:** the producer has its own bounded spool and delivery ledger.
  Source-log retention on the host is bounded (time and bytes) and independent
  of delivery.
- **Canonical fusion:** the canonical store fuses evidence about the same asset
  from both producers under the existing evidence-fusion rules. Provenance
  stays per producer.

## 5. Downstream Management Plane

### 5.1 Routes (new; reuse noted)

| Route | Purpose | Reuse |
| --- | --- | --- |
| `POST /api/v1/sensors/management/poll` | Sensor reports applied versions and health digest; receives pending configuration version and command envelopes for itself only | extends the check-in identity binding |
| `GET /api/v1/sensors/management/config/{version}` | Fetch a signed configuration bundle | signed-bundle verification used by advisory feeds |
| `POST /api/v1/sensors/management/commands/{command_id}/ack` | Acknowledge receipt, validation result, execution outcome | new |
| `GET /api/v1/sensors/management/releases/{release_id}` | Fetch signed software release metadata and artifact | new; only an agent release-metadata placeholder exists today |
| `POST /api/v1/sensors/management/credential` | Complete a management-initiated credential rotation | existing admin rotation endpoint, made overlap-safe |

Operator-facing management APIs live on the Control Tower listener only. They
require site-scoped management permissions that are distinct from viewing
permissions.

Configuration and operations are **Control Tower-directed**:
- operators author, approve, and target them in the Control Tower;
- the Control Plane signs, versions, and queues them;
- the sensor receives them over the default sensor-initiated channel, or over
  the authorized direct channel in 5.7.

Either delivery path uses the same signed content, acknowledgement, audit, and
rollback semantics.

### 5.2 Signed, versioned configuration

A **Sensor Configuration Bundle** contains:
- site ID, sensor ID, monotonically increasing version, and parent-version
  digest;
- collection policy and assigned capabilities, interpreted under the
  supported, enabled, and assigned capability rules of
  `collector-policy-and-bundles.md`;
- connector assignments;
- delivery settings;
- validity window, signing key ID, and signature.

Rules:
- The sensor rejects an unsigned bundle, a wrong-site or wrong-sensor bundle,
  an expired bundle, a bundle outside the safety envelope, and any version not
  greater than the applied version.
- The one exception to the version rule is a signed rollback directive. It
  is a command (5.3) with its own sequence number, validity window, and fresh
  signature. It may target only the retained last-known-good version or a
  version the sensor reports as retained. A previously signed bundle can
  therefore never be replayed as a downgrade.
- Apply is **stage → validate → activate → health probe → commit**. If the
  health probe fails, the sensor reverts to its retained last-known-good
  bundle without operator action and reports the reversion.
- Secrets (connector credentials) are never in plaintext. They are sealed to
  a sensor-held key pair generated at enrollment and are readable only by the
  target sensor.

### 5.3 Commands and acknowledgement

**Allowlisted operations only:**
- apply configuration version;
- rotate credential (per plane);
- stage, activate, or roll back a software release;
- run a bounded capture check;
- collect bounded diagnostics (metadata only);
- pause or resume a non-capture component;
- retire the sensor.

There is no generic execute, shell, or file-write command.

**Envelope:** command ID, site, sensor, operation, typed parameters, issued-at,
not-before, expires-at, per-sensor sequence, approval record (when required:
approver identity, approved content digest, and approval expiry), declared
capture-interruption budget, and signature.

**Cross-plane credentials:** rotating the data-plane credential through the
management plane must not let a management-credential holder obtain evidence
authority. The new data-plane credential:
- is sealed to the sensor's enrollment key pair (5.2);
- requires a bound approval (5.5);
- is proven on the data plane itself before the old credential is retired
  (5.6).

The same rules apply in reverse for the management credential.

**Lifecycle:** `issued → delivered → acknowledged(accepted|rejected:reason) →
executing → succeeded | failed | rolled_back`, or `expired`.

- Acknowledgements are idempotent by command ID.
- Execution is at most once per command ID, enforced by a durable local
  command journal that survives restarts.
- A sensor that missed a command past its expiry reports it as `expired` and
  does not execute it.

### 5.4 Audit trail

- Every management event is recorded in an append-only, hash-chained audit
  log:
  - operator request and approval;
  - bundle or command signing;
  - delivery, acknowledgement and outcome;
  - automatic rollback;
  - credential issue, use, rotation and revocation;
  - release staging and activation.
- Each record carries the site and the actor (operator, Control Plane service,
  or sensor).
- Existing sensor identity audit events remain the authority for credential
  events and are referenced, not duplicated.
- Operational activity records stay separate from evidentiary lineage, under
  the separation rule in `decision-integrity-and-evidence-snapshot-gaps.md`.

### 5.5 Approval and capture-interruption control

**High-impact operations** need an approval that is bound to the exact
bundle, release, or command digest:
- software activation;
- credential rotation;
- capture-scope change;
- sensor retirement;
- any operation whose declared capture-interruption budget is non-zero.

Approvals are site-scoped, expire, and are invalidated by any change to the
approved content. Approval is enforced at three points:
- **Signer:** the signing service refuses high-impact content without a valid
  approval.
- **Signed content:** the approval record is inside the signed envelope.
- **Sensor:** the sensor rejects high-impact content whose approval record is
  missing or expired, or whose approved digest does not match.

The approver must be a different operator from the requester.

### 5.6 Rollback

| Change | Rollback |
| --- | --- |
| Configuration | Automatic last-known-good on failed health probe; operator-issued signed rollback directive otherwise |
| Software | Previous release retained (A/B). Activation is health-gated with automatic revert; delivery resumes from the preserved spool |
| Credential rotation | Overlap window: new credential issued → sensor proves use on the plane → old credential retired. A failed proof leaves the old credential active and the rotation `failed` |
| Commands | Each operation declares its compensating action or is declared non-reversible (for example, retirement), which requires approval |

### 5.7 Authorized Control Tower-initiated management channel (optional)

Some deployments need administration that does not wait for the next
sensor-initiated poll. Examples are an immediate configuration apply and
stopping a misbehaving non-capture component. (Credential revocation needs no
sensor channel; it takes effect at the Control Plane.) Such deployments may enable a Control Tower-initiated management
channel. It is permitted only when every condition below holds:

- **Explicit enablement:** the channel is enabled per site and per sensor by
  a signed configuration bundle, and is disabled by default.
- **Listener placement:** the sensor-side management channel listener binds
  only to its
  management interface, never to the capture interface. Network policy
  admits only the Control Plane's management address.
- **Mutual TLS:** the sensor verifies a Control Plane management client
  certificate. The Control Plane verifies the sensor's management identity.
- **Same content rules:** the channel carries the same signed, site-bound
  command envelopes and configuration bundles as the default path. It accepts
  nothing that the default path would reject. It provides no shell, no file
  transfer outside signed releases, and no unsigned operation.
- **Same controls:** approval binding, at-most-once execution, acknowledgement,
  hash-chained audit, and rollback apply unchanged.
- **Fallback:** when the channel is unavailable, management degrades to the
  default sensor-initiated path.

Authorized operators can also administer a sensor directly on its host, using
the documented local commands. That remains supported as a break-glass path.
Its actions are reported on the next check-in and recorded in the management
audit as out-of-band changes.

### 5.8 Management trust anchor provisioning and rotation

Sensors that were enrolled before the management plane existed have no
management trust anchor. Provisioning works like this:

- **Bootstrap:** the anchor is delivered over the authenticated data-plane
  session as a sealed, site-bound record.
- **Activation:** the anchor is activated only after an operator confirms its
  fingerprint on the sensor host, or through a signed enrollment-time record
  for new sensors.
- **Until activation:** the sensor accepts no management content.

Rotation and compromise:

- **Routine rotation:** a new anchor is signed by the current anchor and
  overlaps with it for a bounded window.
- **Compromise:** recovery requires re-provisioning through the operator
  fingerprint-confirmation path. The old anchor's signatures are refused from
  the moment it is revoked.

## 6. Operational requirements

1. **Restart budget.** Changes to a sensor's delivery endpoint, trust, or
   software that restart the capture process are scheduled, approved, and
   counted. The design goal is that certificate renewal and configuration
   changes do not restart capture. A software activation is the only routine
   restart.
2. **Independent verification before switching.** A new plane endpoint is
   proven before production delivery moves to it, using a canary producer
   identity that cannot affect production evidence. The proof covers TLS
   hostname verification, authentication, acknowledgement, duplicate replay,
   content conflict, rate limiting, and site isolation.
3. **Reconciliation on every delivery-path change.** The sensor's delivery
   ledger is reconciled against Control Plane receipts across the change
   window. The spool must drain to zero with no content conflicts before the
   old path is retired.
4. **Plane separation is testable.** Automated tests assert that:
   - the data-plane credential is rejected on management routes;
   - the management credential is rejected on data routes;
   - operator routes are unreachable on plane listeners;
   - cross-site configuration, commands and acknowledgements are rejected.

## 7. Non-goals

- Remote shells or arbitrary command execution on a sensor, by any path.
- Unauthenticated, unsigned, or default-enabled inbound management
  connections to sensors.
- Enabling payload capture, file extraction, or active scanning through
  management content.
- A second evidence ingestion pipeline parallel to the canonical one.
- Cross-site sensor management from a single unscoped role.
- Treating TLS client identity alone as management authorization.

## 8. Release blockers

**Data-plane production cut-over** is blocked until all of these hold:
- dedicated ingestion listener with a hostname certificate;
- canary verification (6.2);
- durable delivery reconciliation (4.3) implemented, released, and proven on
  the canary producer;
- transition runbook with rollback.

**Management-plane enablement** is blocked until all of these hold:
- separate management credential and scope;
- pinned management trust anchor;
- signature verification and anti-rollback;
- local safety envelope tests;
- at-most-once command journal;
- hash-chained audit;
- approval binding;
- automatic configuration rollback;
- plane-separation tests (6.4);
- if the 5.7 channel is enabled: mutual-TLS, network-policy, and
  default-disabled tests.

**Retiring any transition tunnel** is blocked until both planes are verified
in the target deployment and the backlog has been reconciled.

## 9. Current state and reuse map

| Capability | Today | Gap |
| --- | --- | --- |
| Enrollment, site-bound sensor credential, check-in | Implemented | Management-plane credential and scope |
| Observation batch contract, batch IDs, idempotent `duplicate`, content conflict, 429 admission, retired-source refusal | Implemented | Client-sent payload digest; receipt in acknowledgement |
| Validated acknowledgements, bounded crash-safe spool, retry classes | Implemented | Persistent delivery ledger (spool lifecycle journal work in progress) |
| HTTPS to any non-link-local hub address | Implemented in the sensor client | Lab still points at a loopback name through a tunnel |
| Dedicated sensor ingress allowlist | Implemented as the agent/sensor ingress listener (loopback lab certificate) | Hostname certificate, own listener and network policy |
| Credential rotation and revocation (admin) | Implemented (rotation replaces in one step) | Overlap-safe remote rotation |
| Signed bundles (Ed25519) and verification | Implemented for advisory feeds | Reuse for configuration bundles, commands, releases |
| Management trust anchor on sensors | Not present | Provisioning, activation and rotation (5.8) |
| Delivery receipt query | Not present | Data-plane receipt route and operator view (4.3) |
| Collector policy retrieval (MVP) and assignment model | MVP endpoint and design | Signed versioned bundles, apply and rollback |
| Sensor identity audit events | Implemented | Hash-chained management audit |
| Protocol-metadata producer beside the sensor | Runs locally with bounded retention; not ingested | Producer identity, deterministic batches, mapping |

## 10. Transition gates for a deployment that uses a tunnel today

| Gate | What must be true |
| --- | --- |
| T0 | The current tunnel stays in service; delivery is observed healthy (spool draining, no held or conflict batches) |
| T1 | The ingestion listener is deployed with a hostname certificate and network policy; the Control Tower is not interrupted |
| T2a | Canary producer verification (6.2) passes against T1, using an isolated test identity and non-production evidence |
| T2b | Durable delivery reconciliation (4.3) is implemented and released: payload digest, acknowledgement receipt, persistent producer ledger, and Control Plane receipt query. It is proven on the canary producer, including across a canary restart |
| T3 | Requires T2b. Approved, scheduled switch of the production sensor's delivery endpoint and trust (one counted restart, with software that carries the T2b ledger). The spool drains, and the ledger reconciles against Control Plane receipts across the switch |
| T4 | The management plane is implemented and verified to its release blockers in the same deployment, in observe-only mode first: poll and acknowledgement with no changes applied |
| T5 | Controlled tunnel retirement: disable the tunnel, remove its restricted account and firewall allowances, and record it in the audit log. Reversible until the evidence of T3 and T4 is accepted |

T3 is the only gate that restarts the production sensor. It is never activated
without the owner's approval.

## 11. Implementation roadmap

Work is ordered by these dependencies:

1. **Data-plane endpoint (T1, T2a).** Dedicated ingestion listener and canary
   verification. Deployment work only; no product release.
2. **Durable delivery reconciliation (T2b).**
   - Client-sent payload digest.
   - Receipt in the acknowledgement.
   - Persistent producer delivery ledger, built on the sensor spool lifecycle
     journal.
   - Control Plane receipt query.
   - The spool lifecycle journal is owned by the existing sensor batch-manifest
     assignment. The ledger extends that work and does not re-implement it.
3. **Zeek as the first additional metadata producer (4.5).**
   - Zeek is the first protocol-metadata producer to join the data plane. A
     separate shipper process reads Zeek's rotated logs on the sensor host.
   - The shipper maps only fields inside the reviewed metadata boundary into
     observation batches.
   - It submits those batches under its own enrolled producer identity, with
     deterministic segment-derived batch IDs and its own spool and ledger.
   - The production packet sensor is not restarted for this.
   - Zeek runs locally as operator-installed software. Bundling or
     redistributing it with OpenAssetWatch requires a Source Licensing
     Registry review first.
4. **Production switch (T3).** Owner-approved single restart.
5. **Health telemetry on check-in (4.4).**
6. **Management plane (5.1–5.6), observe-only first (T4).** Optional 5.7
   channel afterwards.
7. **Tunnel retirement (T5).**
