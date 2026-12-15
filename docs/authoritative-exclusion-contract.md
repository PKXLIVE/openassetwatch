# Authoritative exclusion contract

**EXPERIMENTAL** The protected backend integrates the exclusion evaluator
with the event journal, critical exposure details and Advisor. Operational
acceptance remains pending. See [CTEM status](ctem/README.md).

## Purpose

People need to record why an open finding should not count against a site:
the installation is outside the assessment scope, the risk is accepted for a
bounded time, or a tested control mitigates it. Each of these decisions must
be authorized, exact, time-bounded, revocable and audited. None of them may
hide the exposure or pretend it was fixed.

This contract defines when such a decision applies and how totals report it.
It keeps the existing deterministic authority model: authenticated evidence,
deterministic evaluation, then human review. The AI Advisor may explain an
exclusion but never creates, approves or evaluates one.

## Non-goals

- No suppression, closure, resolution or status change of any finding. The
  existing finding suppression lifecycle is unchanged and separate.
- No exclusion counts as remediation or as verified remediation.
- No product-wide, site-wide or pattern exclusions. Every exclusion names one
  exact subject.
- No new permission, automatic action or change to gross priority.

## Kinds: scope versus exception

| Kind | Meaning | Subject | Required authority | Control test |
|---|---|---|---|---|
| `out-of-scope` | The exact installation is outside the assessment scope. | Installation only | `scope.manage` | Must not reference one |
| `risk-acceptance` | Exception inside scope. The exposure stays and is accepted for a bounded time. No mitigation is claimed. | Installation and one advisory revision | `findings.suppress` | Must not reference one |
| `tested-control` | Exception inside scope. A reviewed control test shows the control is effective for this exact subject. | Installation and one advisory revision | `exposure.manage` | Required |

The three permissions already exist on the reviewer site role and on the
administrator role. Viewers and responders hold none of them. No permission
is added.

Scope and exception stay distinct in the totals:

```text
gross     = out_of_scope + in_scope
in_scope  = risk_accepted + control_mitigated + adjusted
```

`adjusted` is the in-scope count that still needs action. It includes every
target whose exclusions were rejected or conflicted. `conflicted` is reported
separately as a subset of `adjusted`. The result also states `reconciled`,
which is true when both equations hold.

## Exact subject

- **Installation:** component identifier and an installation fingerprint
  (`sha256:` digest of the exact installed identity).
- **Advisory revision:** source identifier, advisory identifier and the
  `sha256:` checksum of the advisory revision that was reviewed.

The advisory fields are given all together or not at all. An exclusion is
considered for a target when any of its revisions names the target's
component (and, for an advisory subject, the same source and advisory). If the
installation fingerprint or advisory revision has since changed, the exclusion
is `stale-installation` or `stale-advisory-revision` and does not apply. A new
review is required.

## Record and history

Each exclusion is an append-only history. Every event carries the full record
snapshot after it, and the current record must equal the latest snapshot.

| Event | Allowed after | May change | Actor rule |
|---|---|---|---|
| `requested` | First event only | Everything (creates the record) | The requester, holding `findings.read` on the site |
| `approved` | `requested` | Only approver and approval time | Holds the kind's permission; not the requester |
| `renewed` | `approved` or `renewed` | Expiry, evidence references, control test, approver and approval time | Holds the kind's permission; not the requester |
| `revoked` | Any non-revoked event | Nothing else | The write API requires the kind's management permission, including for the requester |

The evaluator can recognize historical requester revocations made with
request permission. This compatibility rule grants no authority to write
a new event. A concurrent serialization conflict returns HTTP 409. Refresh
the history before making a new decision. The server never retries a write.

Rules checked on every visible history prefix:

- Revisions are contiguous from 1, and event times never go backwards.
- The approver and approval time equal the actor and time of an approval or
  renewal event.
- Site, kind, subject, requester, justification and start never change.
  A different decision is a new exclusion.
- Nothing follows a revocation.

Authority is checked against site role grants and the administrator role over
half-open intervals at each event's time. A role removed after a valid
approval does not void that approval. A role removed before it means the
approval was never authorized.

## Effective interval

- **Window:** `[start, expires_at)`, where start is the later of
  `effective_from` and the first approval. A backdated start never applies
  before approval. Expiry is the first instant the exclusion no longer
  applies.
- **Validity:** `expires_at` must be after `effective_from`. On each approval
  or renewal, the remaining duration may not exceed 366 days for
  `out-of-scope`, 180 days for `risk-acceptance` or 90 days for
  `tested-control`.
- **Historical views:** evaluation at `as_of` uses only the history prefix
  visible at `as_of` (events at or before it) and the snapshot of its latest
  event. Every rule below is checked against that prefix and snapshot, never
  against later events. A later approval, renewal or revocation, and a later
  renewal that adds, removes or corrupts evidence, interval, subject or
  control reference, never changes an earlier view. The stored current record
  is compared with the latest event only once that event is visible. An event
  is visible from its own instant. Simultaneous events take effect in
  revision order. A backdated event behind a later one leaves a revision gap
  and fails as `invalid-history` rather than being hidden. A record with no
  event yet at `as_of` is absent.

## Tested-control evidence

Each control test carries the time it was performed (`tested_at`) and the
time it was put on record (`recorded_at`, never before `tested_at`). Only a
recorded test exists for a view. The referenced control test must:

1. exist and be recorded at or before `as_of`;
2. test the identical subject (another site's tests count as missing);
3. be performed by someone holding `exposure.manage` at test time;
4. have the outcome `effective` (`ineffective` and `inconclusive` never apply);
5. have been recorded strictly before the latest approval or renewal, which
   proves a reviewer could see it. A claimed `tested_at` is not proof, and a
   test recorded at the approval instant does not qualify;
6. not be contradicted. Any `ineffective` or `inconclusive` test of the same
   control and subject, performed at the same time or later and recorded at
   or before `as_of`, leaves the result unresolved. It never counts as
   mitigation, whatever the input order;
7. be younger than 90 days at `as_of`.

## Decision table

Checks run in this order for each candidate record and target. The first that
matches gives the status. Every status except `effective` leaves the target
counted.

| Order | Condition | Status |
|---|---|---|
| 1 | No event at or before `as_of` | absent (not reported) |
| 2 | A visible revision, or the current record once its latest event is visible, belongs to another site | `wrong-site` |
| 3 | Latest event visible and the current record differs from it | `integrity-mismatch` |
| 4 | Visible history breaks a rule above | `invalid-history` |
| 5 | Subject granularity of the visible snapshot does not fit the kind | `invalid-subject` |
| 6 | A visible revision's interval is inverted or too long | `invalid-interval` |
| 7 | A visible revision has no evidence reference, or a control test on a non-control kind; a later renewal does not cure it | `invalid-evidence` |
| 8 | Any visible event's actor lacked authority, or approved their own request | `unauthorized` |
| 9 | Latest visible event is `requested` | `pending-approval` |
| 10 | Latest visible event is `revoked` | `revoked` |
| 11 | `as_of` is before `effective_from` | `not-yet-effective` |
| 12 | `as_of` is at or after `expires_at` | `expired` |
| 13 | Installation fingerprint changed | `stale-installation` |
| 14 | Advisory revision changed | `stale-advisory-revision` |
| 15 | Control test checks 1 to 7 fail | `control-test-missing`, `control-test-mismatch`, `control-test-unauthorized`, `control-test-not-effective`, `control-test-not-reviewed`, `control-contradicted`, `control-test-stale` |
| 16 | Otherwise | `effective` |

## Resolution per target

| Effective kinds on the target | Outcome | Primary |
|---|---|---|
| None | `counted` | none |
| `out-of-scope` only | `out-of-scope` | earliest start, then identifier |
| `out-of-scope` and any exception | `conflict` (fails closed, counted) | none |
| `tested-control`, with or without `risk-acceptance` | `control-mitigated` | earliest tested control |
| `risk-acceptance` only | `risk-accepted` | earliest risk acceptance |

Conflict codes are reported per target:

- `scope-and-exception`: a scope decision and an exception disagree about
  whether the target is in scope at all. A person must resolve it.
- `overlapping-authority`: more than one effective record of the chosen kind.
  The target is counted once. All records are listed.
- `control-contradicted`: a test performed at the same time or later did not
  find the control effective. The record does not apply.

Every target lists its applied records (revision, requester, approver, start,
expiry, justification and evidence) and its rejected records with their
status. `counts_as_remediated` is always false, and `lifecycle_effect` is
always `none`. The result is the same for any input order.

## Inputs refused as malformed

The evaluator refuses, rather than reports:

- naive datetimes;
- partial advisory subjects or non-digest fingerprints;
- unknown kinds, events, roles or outcomes;
- a site role without a site, or an administrator role with one;
- a control test recorded before it was performed;
- duplicate target, exclusion or control test identifiers;
- targets from another site;
- a history mixing exclusions;
- unbounded or control-character text;
- input over the size bounds.

## Site privacy

A record whose first event belongs to another site belongs to that site. Its
identifier, kind and status never appear in this site's `rejected` or
`unmatched_exclusions` results. It cannot cause an overlap or a conflict.
The result reports only `foreign_site_records_withheld`, the number of such
records with an event visible at `as_of`. A record that began at this site
and later names another site stays auditable here as `wrong-site`, without
naming the other site. Gross and adjusted totals are unaffected by withheld
records. Another site's control tests do not exist for this site: citing one
reads as `control-test-missing`, and they never contradict this site's tests.

## Durable application and limits

Migration 0020 adds the site-scoped exclusion_events journal. Each new
revision records its subject, evidence, timestamp and acting role. This is
an application append-only convention. The journal attests authority at
the action instant and cannot reconstruct arbitrary historical grants.

POST /api/v1/sites/{site_id}/exclusions requires a session, trusted origin,
CSRF and decisions.read, inventory.read and findings.read for the site.
The action selects evaluation, history, requested, approved, renewed,
revoked or tested. Use expected_revision zero for new records and reads.
Updates check the current revision while holding the site lock. Approvals
and renewals require recent authentication by someone other than the
requester. The existing permissions above apply. History may include
operator identities and justifications. Keep those within the protected
history and evaluation responses.

The server binds an affected match to its site, asset, component, source
snapshot, normalized version and component identity. Advisory-specific
actions include the source, advisory and checksum. Changed installation
evidence invalidates the previous review. Insufficient evidence remains
in the gross count.

Current critical exposure reads recheck the selected matches against the
journal in one repeatable read transaction. The Advisor can cite an
adjustment by record and revision with evaluation and expiry times.
Historical exposure requests omit this projection. Gross priority and
finding status remain unchanged.

Site evaluation is bounded to 10,000 journal events and 100,000 targets.
Individual histories reserve revision 500 for revocation. Over capacity,
site projection is unavailable. Targeted revocation and negative or
inconclusive retest recording can still report recorded-projection-unavailable.
Read individual record history for audit. Never infer mitigation from
unavailable results.

## Outstanding acceptance

The standalone coverage report and operator authoring UI still need
integration. Validate migration, recovery, role boundaries and lifecycle
against the exact release before deployment. The duration limits and
control-test age above remain proposed policy defaults.
