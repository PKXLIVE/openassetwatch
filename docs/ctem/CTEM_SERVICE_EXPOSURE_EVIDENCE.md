# CTEM Service Exposure Evidence

**Status:** IMPLEMENTED (second `CTEM-GAP-03` slice: operator-reviewed
configuration evidence and a read-only, explainable exposure state for one
service). Decisions do not read the result yet, no external source or adapter
exists, and the segmentation policy decision is still open.

An operator records what a configuration review showed about one service on
one asset: whether it is reachable from a stated network boundary, when the
configuration was observed, and until when the conclusion holds.
OpenAssetWatch derives the service's exposure state from those records using the
vocabulary in the [decision model](../EXPLAINABLE_RISK_DECISION_MODEL.md#exposure-state),
and explains which records support it.

## What an evidence record is

One record is one immutable, dated conclusion:

| Field | Meaning |
| --- | --- |
| `site_id`, `asset_id` | The asset, which must belong to the site in the request path |
| `service_key` | `tcp/<port>`, `udp/<port>`, or `sctp/<port>`, port 1 to 65535. The same key at another site, or on another asset, is a different service |
| `boundary` | The evaluated network boundary: `internet`; `external` (an untrusted or partner boundary that is not the public Internet); or `internal` |
| `assertion` | `reachable`, `segmented` (a reviewed control limits reachability), or `not-reachable` |
| `evidence_kind` | `configuration-review`, the only accepted kind |
| `evidence_reference` | Opaque reference to the reviewed configuration, such as a change or review number. It is never fetched |
| `reviewer_label` | Who reviewed it, as an unverified label under the shared administrative token |
| `observed_at` | When the reviewed configuration was observed. It cannot be later than recording |
| `valid_until` | The record is expired at and after this time. It must be after recording and at most 180 days (4,320 hours of elapsed time) after `observed_at` |
| `recorded_at` | Database server time, read once the service's change lock is held (see [History and reproducibility](#history-and-reproducibility)). Clients cannot set it |
| `supersedes_evidence_id` | Optional earlier record of the same service and boundary that this review replaces |

**A public listener, hostname, address, or verified ownership record is not
exposure evidence.** The derivation reads only these records. It never reads
listener observations, asset hostnames or addresses, or the
[external scope registry](CTEM_EXTERNAL_SCOPE_REGISTRY.md), so none of them can
establish reachability.

## Deriving the exposure state

The result is computed for a cutoff `as_of` (default: the database clock; never later than it).
A record counts at the cutoff only when:

- it was recorded before the cutoff (records recorded at or after it are not
  known to the result at all);
- it has not expired (`as_of < valid_until`);
- no record recorded before the cutoff supersedes it; and
- it was not withdrawn before the cutoff.

Each boundary then has one status: the single assertion of its current
records; `conflicting` when they disagree; `expired` when its only records
expired; `no-evidence`; or `unknown` when the service's history fails its
integrity check (below).

Boundaries are read from the most exposed (`internet`, then `external`, then
`internal`):

| First match | `exposure_state` | Reason code |
| --- | --- | --- |
| Any record is inconsistent with its audit history | `unknown` | `EXPOSURE_EVIDENCE_INCONSISTENT`, with every boundary `unknown` (see [Fail closed](#fail-closed-when-history-integrity-fails)) |
| A boundary is `conflicting` | `unknown` | `EXPOSURE_EVIDENCE_CONFLICT`, plus `EXPOSURE_EVIDENCE_EXPIRED` or `EXPOSURE_EVIDENCE_MISSING` for any more exposed boundary without current evidence |
| A boundary is `reachable` | `internet-reachable`, `externally-reachable`, or `internally-reachable` | `EXPOSURE_INTERNET_REACHABLE`, `EXPOSURE_EXTERNALLY_REACHABLE`, or `EXPOSURE_INTERNALLY_REACHABLE` |
| Any boundary is `expired` or `no-evidence` | `unknown` | `EXPOSURE_EVIDENCE_EXPIRED` and/or `EXPOSURE_EVIDENCE_MISSING` |
| Any boundary is `segmented` | `segmented` | `EXPOSURE_SEGMENTED` |
| Every boundary is `not-reachable` | `not-reachable` | `EXPOSURE_NOT_REACHABLE` |

Consequences:

- `not-reachable` needs fresh `not-reachable` evidence for the specific service
  at **every** boundary. Evidence for the Internet alone does not rule
  internal reachability out, and expired `not-reachable` evidence becomes
  `unknown`, never `not-reachable`.
- Contradiction at a boundary is `unknown` unless a more exposed boundary is
  already `reachable` (a disagreement about internal reachability does not
  hide current evidence that the service is reachable from the Internet).
- A reachable state at a less exposed boundary is returned with a limitation,
  for example `INTERNET_BOUNDARY_NOT_ESTABLISHED`, when a more exposed boundary
  has no current evidence. `internally-reachable` therefore never means
  "not reachable from the Internet".
- The derivation never returns `not-applicable`. That state stays with findings
  whose applicability does not depend on network reachability, as the
  [decision layer](CTEM_DECISION_LAYER.md) sets it today.

The response lists every record known at the cutoff with its
`state_at_cutoff` (`active`, `expired`, `superseded`, `withdrawn`), who
superseded or withdrew it and when, its `integrity_state`, and, per boundary,
the IDs of the records that determined the status. `explanation` is fixed text
chosen from the reason codes; reviewer-entered text never becomes a reason
code or explanation.

## History and reproducibility

Records are never changed or deleted. A later review supersedes an earlier
record explicitly, and a mistaken record is withdrawn; both take effect only
from their own recording time. A result for an earlier cutoff is therefore the
same before and after any later review, supersession, or withdrawal; only
`current_revision`, which describes the store now, differs.

Each service has a revision that increases with every recording and
withdrawal. Every change after the first record of a service must state
`expected_revision`; a stale revision returns `409`. A record is retired at
most once: a superseded record cannot be withdrawn or superseded again, and a
withdrawn record cannot be superseded. A review supersedes only a record of the
same site, asset, service, and boundary. Each service holds at most 500
records.

The append-only audit history records each recording and withdrawal with its
actor, reason, time, and `record_digest`: the SHA-256 of every field of the
record it refers to (times as UTC instants). A record counts as consistent only
when exactly one recording event wrote it, by its reviewer, at its recording
time, with its reason, and the service's history is one the store could have
written:

- the service's stored revision is at least 1 and equals the number of its
  events, and the events are numbered 1 to that revision without gaps or
  repeats. A stored service with a revision of zero or below is inconsistent
  even with no records or events; a service with no stored history at all is
  missing evidence (`EXPOSURE_EVIDENCE_MISSING`), not inconsistent. The revision
  is compared with the events present before it is used, so a corrupt revision
  fails the check without memory proportional to its value;
- every event names the service's site, asset, and service and a known event
  type;
- every event's digest matches the record as stored now;
- event times never go backwards as the numbering advances;
- each record has one recording event and at most one withdrawal, which
  follows that recording in number and time (it may carry the same time);
- each supersession names an earlier record of the same boundary that no other
  record supersedes and that was not withdrawn.

Otherwise every record of
the service is reported `inconsistent`, the result is `unknown`, and changes to
that service are refused. The check is made against the store as it is now, so
a damaged record makes the result `unknown` for every cutoff, including one
earlier than the damaged record itself. Such a result still lists only the
records known at its cutoff. The digest detects a record that disagrees with its history; it is not a
signature, and does not protect against someone who can rewrite both.

### Fail closed when history integrity fails

When the integrity check fails, nothing is concluded from the service's
evidence, at any cutoff:

- `exposure_state` is `unknown` with the reason code
  `EXPOSURE_EVIDENCE_INCONSISTENT`;
- every boundary has the status `unknown` and an empty `evidence_ids`: no
  record supports any boundary, so no result implies reachability,
  segmentation, or protection;
- `limitations` names every boundary as not established
  (`INTERNET_BOUNDARY_NOT_ESTABLISHED`, `EXTERNAL_BOUNDARY_NOT_ESTABLISHED`,
  `INTERNAL_BOUNDARY_NOT_ESTABLISHED`);
- the records known at the cutoff are still listed in `evidence` for audit,
  each with `integrity_state: inconsistent`. Their `state_at_cutoff`,
  supersession, and withdrawal fields are computed from the rejected history,
  so they record what that history claims and are not a conclusion;
- recording and withdrawal for the service are refused with `409`.

Restoring a usable service needs an operator to investigate and repair the
stored history; no API path does this.

Each service has a database lock that every change holds exclusively and every
read holds shared, until its transaction ends:

- a change reads its recording or withdrawal time from the database clock only
  once it holds the lock;
- a read refuses a cutoff later than the database clock read under the lock,
  and an omitted cutoff is that clock reading;
- a read also holds the asset row, so the asset and its evidence cannot be
  deleted while it runs.

So a change in flight when a read runs either commits before the read looks at
the service (the read waits for it) or is recorded after the read's cutoff.
Either way the same cutoff gives the same answer before and after the change
commits, and no change can commit between the queries of one read. Reads and
changes run at `READ COMMITTED`, which the store requests for each transaction
whatever the server's default isolation level: each query then sees every
change that held the lock before it. Under a transaction-wide snapshot the
query that waits for the lock could fix the snapshot before an earlier change
commits. A change that waited for another change sees it, and is refused with
`409` if its `expected_revision` is now stale. Reads and
changes of the same service briefly wait for each other; other services are
not affected. The guarantee assumes the database server's clock does not move
backwards. If it does step back behind a service's latest change (for example
after a clock correction), a change to that service is refused with a
retryable `409` until the clock has caught up, so the store never writes a
history its own integrity check would reject.

## API

Every route requires the configured administrative token. Without one, reads
and writes return `503`; a wrong token returns `401`. Unknown request fields
are rejected.

| Method and path | Purpose |
| --- | --- |
| `GET /api/v1/admin/sites/{site_id}/service-exposure?asset_id=&protocol=&port=&as_of=` | Read-only exposure state, reasons, limitations, boundaries, and the records known at the cutoff |
| `POST /api/v1/admin/sites/{site_id}/exposure-evidence` | Record reviewed configuration evidence, optionally superseding an earlier record |
| `POST /api/v1/admin/sites/{site_id}/exposure-evidence/{evidence_id}/withdraw` | Withdraw a mistaken record from now on |

The read accepts only `asset_id`, `protocol`, `port`, and `as_of`, each at
most once. Any other query parameter, including a misspelling such as `asof`,
is refused with `400 unsupported query parameter: <name>`, and a repeated one
with `400 repeated query parameter: <name>`, so a mistyped or duplicated cutoff
never silently selects another one. `as_of` needs a timezone; in a query string the `+` of
an offset such as `+00:00` must be percent-encoded (`%2B`), or the cutoff can be
given in UTC with `Z`.

Request bodies are strict. Unknown fields are refused, and `port` and
`expected_revision` must be JSON integers: a boolean (`true`), a string
(`"443"`), or a fractional number is refused with `422`, never coerced.

Mutations return the record and the audit event they appended. Errors: `400`
invalid value, window, or cutoff (including a cutoff later than the database
clock, a cutoff without a timezone, or an unsupported or repeated query
parameter); `422` a request that does not match the strict contract; `404`
unknown site, an asset not in the site, or a record not at that site and
service; `409` revision, retirement, or integrity conflict, a database clock
behind the service's latest change, and a concurrent first record of the same
service (a duplicate key); `500` any other database failure, with a fixed
message.

Every result carries `decision_input: not-used` and
`derivation_version: oaw.exposure.derivation.v1`.

## Storage

Migration `0010_exposure_evidence` adds `exposure_evidence_subjects` (one row
per service, holding its revision), the immutable `exposure_evidence`, and the
append-only `exposure_evidence_events`. They are bound to
`control_tower_assets` by site and asset, and removed only when the asset is.
Database constraints repeat the rules above: canonical service keys, bounded
boundaries, assertions and evidence kind, the observation and validity window,
same-boundary supersession, at most one supersession per record, and a
digest on every event. Triggers
reject `UPDATE`, `DELETE`, and `TRUNCATE` on records and events and a direct
`DELETE` of a service row.

## Validation

- unit and API tests: `test_exposure_evidence` and `test_exposure_evidence_api`.
  The API tests include real HTTP requests to the application served on a
  loopback port;
- gated database tests through the production write and read paths:
  `test_exposure_evidence_postgres`, enabled by
  `OPENASSETWATCH_EXPOSURE_POSTGRES_TEST=1` (see
  [DEVELOPMENT_VALIDATION.md](../DEVELOPMENT_VALIDATION.md)).

The tests cover two sites with the same service identifier, two services on
one asset, internal versus Internet reachability, the exact expiry boundary,
contradiction, a later review that leaves an earlier cutoff reproducible, a
later record without its audit event, histories the store could not have
written (such as a withdrawal dated before its record), a stored revision that
disagrees with the events present (up to the largest the column holds, read
and refused with bounded memory) or that is zero or below with no history,
fail-closed results through HTTP, site isolation, strict request validation,
and, on two database connections, a recording or withdrawal in flight at a
cutoff that commits after a read of it, and two changes with the same expected
revision. The concurrency
tests run with the database's default isolation level set to each of
`READ COMMITTED`, `REPEATABLE READ`, and `SERIALIZABLE`.

## Not in this slice

- decision input: `oaw.decision.rules.v1` does not read this result, and the
  golden digest is unchanged. Using it requires a new, approved ruleset
  version;
- the segmentation policy decision (whether a reviewed segmentation control
  lowers a critical-asset Act Now);
- per-finding exposure: mapping findings to the affected service;
- other evidence kinds, such as reviewed external observations, and any
  external source, provider adapter, Certificate Transparency collection, or
  active scanning;
- user interface.
