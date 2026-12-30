# ADR-0009: Separate Sensor Data and Management Planes

- **Status:** Accepted
- **Date:** 2026-12-29
- **Decision owner:** Project owner and OpenAssetWatch maintainers

## Context

Sensors deliver evidence through the enrollment, check-in, and
observation-batch contracts. They are administered out of band, by operators
with host access. In the reference lab, evidence delivery depends on a
persistent reverse SSH tunnel, because the sensor's hub address is a loopback
name. There is no product contract for configuration, credential rotation,
software updates, or controlled operations. Nothing isolates the authority to
submit evidence from the authority to change a sensor.

## Decision

OpenAssetWatch adopts two sensor communication planes as a foundational
architecture requirement, specified in `../sensor-communication-planes.md`.

1. **Upstream Data Plane:** authenticated, outbound HTTPS delivery of
   observations, protocol metadata, telemetry, and health. It reuses the
   existing enrollment, check-in, and observation-batch contracts, with batch
   identity, payload digests, durable acknowledgements, idempotent replay,
   retry, local spooling, and ledger reconciliation.
2. **Downstream Management Plane:** sensor-pulled, signed, versioned
   configuration and collection policy, connector assignments, credential
   rotation, software releases, and typed allowlisted operations. It includes
   command acknowledgement, approval binding, a hash-chained audit trail, and
   automatic or directed rollback.

The two planes have independent credentials and scopes, separate dedicated TLS
listeners with hostname certificates (both separate from the Control Tower
operator interface), and strict site binding.

Sensor-initiated connectivity is the default for both planes, and the evidence
plane is always sensor-initiated. Downstream administration remains
Control Tower-directed. Where a deployment needs it, an explicitly enabled,
mutually authenticated, Control Tower-initiated management channel may carry
the same signed, allowlisted management content under the same controls.
Standing tunnels are not a production delivery mechanism.

## Consequences

- Existing data-plane contracts remain authoritative and are extended, not
  replaced.
- New management capabilities ship behind the release blockers in section 8
  of the design.
- Deployments that use a tunnel today keep it until transition gates T0–T5
  pass. Durable delivery reconciliation (gate T2b) is implemented before any
  production sensor switches delivery path (T3). Registering this decision
  changes no running deployment.
- Zeek is the first additional protocol-metadata producer in the
  implementation roadmap.
- Additional evidence producers on a sensor host join the canonical pipeline
  under their own identities, with provenance and deterministic,
  replay-safe batch IDs.

## Non-goals

Out of scope:
- remote shells and arbitrary execution;
- unauthenticated, unsigned, or default-enabled inbound management;
- enabling payload capture or active scanning through management content;
- a parallel ingestion pipeline;
- unscoped cross-site sensor administration.
