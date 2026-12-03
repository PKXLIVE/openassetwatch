# CTEM Verified External Scope Registry

**Status:** IMPLEMENTED (first `CTEM-GAP-03` slice: registry, audit history,
and guard). No external source, provider adapter, or decision change exists
yet. Exposure is derived separately, from reviewed configuration evidence, and
never from scope records; see
[CTEM_SERVICE_EXPOSURE_EVIDENCE.md](CTEM_SERVICE_EXPOSURE_EVIDENCE.md).

The registry records which external scope an operator has verified for a site,
so that future read-only external enrichment can be limited to scope the
operator owns or is authorized to assess. It implements ADR-0002 AD-02 (see
[ADR-0002](../architecture/decisions/0002-additive-external-intelligence-enrichment.md)
and the [enrichment roadmap](../architecture/external-intelligence-enrichment-roadmap.md)).

## What a scope record is

One record is one canonical, typed value at one site:

| `scope_type` | Canonical value | Refused |
| --- | --- | --- |
| `root-domain`, `fqdn` | Lowercase ASCII; internationalized labels in their IDNA2008 A-label (`xn--`) form; no trailing dot | Wildcards, schemes, ports, single labels, numeric top-level labels, invalid or non-canonical A-labels, characters IDNA2008 disallows (for example full-width forms and non-ASCII capitals), and joiners outside their permitted context |
| `public-ip` | Compressed address | Private, loopback, link-local, shared, documentation, multicast, other special-purpose, and IPv4-mapped IPv6 addresses |
| `cidr` | Network with host bits zero | Host bits set, IPv4 broader than `/8`, IPv6 broader than `/16`, and any network that **contains** non-public space |
| `asn` | `AS<number>` | Reserved, private-use, documentation, and `AS_TRANS` numbers |

**Distinct names stay distinct.** Only ASCII letters are case-folded. No
compatibility mapping is applied, so names such as `faß.example` and
`fass.example`, or `ς.example` and `σ.example`, are different records.

**Joiners follow IDNA2008 contextual rules.** The zero width joiner
(U+200D) and zero width non-joiner (U+200C) are CONTEXTJ code points
(RFC 5892, Appendix A.1 and A.2). They are accepted only where that context is
met, for example directly after a virama in an Indic script, where they
change how a name is written and read. There they are kept in the A-label, so
a name with a joiner, the same name with a non-joiner, and the name without
either are three different records. Anywhere else, for example between Latin
letters, the label is refused; a joiner is never silently removed to make a
name match another.

**Networks must be wholly public.** A network is refused if it overlaps any
special-purpose block that is not globally reachable (IANA IPv4 and IPv6
special-purpose registries), multicast, or reserved space, even when the
network as a whole would be classified as global. For example `192.0.0.0/8`
contains `192.168.0.0/16` and is refused; `172.32.0.0/11` is accepted. IPv6
scope must lie inside `2000::/3`. Blocks with only a few globally reachable
exceptions (`192.0.0.0/24`, `2001::/23`) are excluded whole, conservatively.

The same value at two sites is two independent records. A record at one site
never authorizes use at another.

**Matching is exact.** Approving a root domain does not authorize its
hostnames, approving an ASN does not authorize its addresses or networks, and
approving a network does not authorize a narrower or wider network. Each must
be registered and verified itself.

Each record also holds:

- **allowed capabilities**, from the read-only lookups in ADR-0002 AD-04:
  `certificate-transparency-lookup`, `passive-dns-lookup`,
  `provider-observation-lookup`, `certificate-lookup`, `registration-lookup`,
  `relationship-lookup`. There is no active scanning, credential checking, or
  arbitrary request capability;
- **blocked providers**, as lowercase provider identifiers;
- **retention policy**: `retention_days` (1 to 3650) for normalized
  observations and `raw_payload_retention` (`discard` by default, or
  `retain`). These are recorded for future adapters; nothing is collected yet.

## Lifecycle

| Event | From | To | Requires |
| --- | --- | --- | --- |
| `proposed` | none, or `rejected` | `proposed` | Requester label and reason. Re-proposal needs `expected_revision`. |
| `verified` | `proposed` | `verified` | Approver label, a verification method, an evidence reference, evidence coverage including the exact value, and an expiry |
| `renewed` | `verified` (including expired) | `verified` | The same as `verified` |
| `rejected` | `proposed` or `verified` | `rejected` | Reason. Revokes a verified record. |

A verified record is reported as `expired` at and after `expires_at`. Expiry
must be after approval and at most 366 days later, so every approval is
renewed at least yearly. Records are never deleted except by the cascade that
removes their site.

### Verification

Accepted methods:

- `owner-attestation`: a documented attestation by the owner;
- `customer-attestation`: a documented attestation by the customer the scope
  is assessed for;
- `administrator-ownership-record-review`: an authorized administrator
  reviewed an ownership record;
- `administrator-authorization-record-review`: an authorized administrator
  reviewed a contractual authorization record.

A certificate, DNS, registration, or routing association is not a method:
public association alone does not prove ownership.

`evidence_reference` is an opaque reference to the attestation or record (for
example a document number); it is never fetched. `evidence_covers` lists the
scope values that evidence states it covers. It must include the record's
exact canonical value; evidence for `example.com` does not cover
`portal.example.com`.

### Who acted

Every history event records the requester, the approver (once there is one),
and the event's own actor separately: the requester for a proposal, the
approver for a verification or renewal, and whoever rejected for a rejection.
The current record's requester and approver must equal those of its latest
event; a record whose requester or approver changed after approval is
`inconsistent`, and the guard denies it.

Requester and approver are **unverified labels** under the shared
administrative token, like every other operator action today. Independent
approval is reported as `recommended-not-enforced`: a second person is
recommended, but the platform cannot enforce one until per-user identity
exists.

## Guard

`SqlExternalScopeStore.authorize(site_id, scope_type=, scope_value=,
capability=, provider=, at=)` is the one check a future provider operation must
pass. It checks the site, canonical value, capability, provider, and
evaluation time together against the one record for that exact site and value,
and denies unless every check passes:

| `reason_code` | Allowed | Meaning |
| --- | --- | --- |
| `SCOPE_AUTHORIZED` | yes | Verified, in force, capability allowed, provider not blocked |
| `SCOPE_INVALID` | no | The value is not a valid canonical scope of that type |
| `CAPABILITY_UNKNOWN` | no | Not a registry capability |
| `PROVIDER_INVALID` | no | Not a valid provider identifier |
| `SCOPE_NOT_REGISTERED` | no | No record for this exact value at this site |
| `SCOPE_RECORD_INCONSISTENT` | no | The record disagrees with its latest history event |
| `SCOPE_REJECTED` | no | Rejected or revoked |
| `SCOPE_NOT_VERIFIED` | no | Proposed only |
| `SCOPE_NOT_YET_APPROVED` | no | The evaluation time is before approval |
| `SCOPE_EXPIRED` | no | The evaluation time is at or after `expires_at` |
| `CAPABILITY_NOT_ALLOWED` | no | The capability is not on the record |
| `PROVIDER_BLOCKED` | no | The provider is blocked on the record |

Nothing calls the guard yet; no provider adapter exists.

## API

Every route requires the configured administrative token. Without one, reads
and writes return `503`; a wrong token returns `401`. Unknown request fields
are rejected.

| Method and path | Purpose |
| --- | --- |
| `GET /api/v1/admin/external-scopes?site_id=&status=&limit=&offset=` | List one site's records. `site_id` is required. `status` is the effective status (`proposed`, `verified`, `expired`, `rejected`) |
| `POST /api/v1/admin/sites/{site_id}/external-scopes` | Propose, or re-propose a rejected value |
| `POST /api/v1/admin/sites/{site_id}/external-scopes/{scope_id}/verify` | Verify or renew |
| `POST /api/v1/admin/sites/{site_id}/external-scopes/{scope_id}/reject` | Reject or revoke |
| `GET /api/v1/admin/sites/{site_id}/external-scopes/{scope_id}/history` | Append-only history |

Mutations return the record and the event they appended. Every change except a
first proposal needs `expected_revision`; a stale revision returns `409`, as
does a concurrent first proposal of the same value. A record that disagrees
with its history is reported with `integrity_state: inconsistent`, and changes
to it are refused. Errors: `400` invalid value, method, coverage, or expiry;
`404` unknown site, or a record not at that site; `409` revision or state
conflict.

## Storage

Migration `0009_external_scope_registry` adds `external_scopes` and the
append-only `external_scope_events`. Database constraints repeat the rules
above: typed values, one record per site and value, a verified record must
carry an approver, method, evidence covering its value, and an expiry after
approval, and event transitions must be valid. Triggers reject `UPDATE`,
`DELETE`, and `TRUNCATE` on events and a direct `DELETE` of a record.

## Validation

- unit and API tests: `test_external_scope` and `test_external_scope_api`;
- gated database tests: `test_external_scope_postgres`, enabled by
  `OPENASSETWATCH_SCOPE_POSTGRES_TEST=1` (see
  [DEVELOPMENT_VALIDATION.md](../DEVELOPMENT_VALIDATION.md)).

## Not in this slice

- external calls, provider adapters, and Certificate Transparency collection;
- external observation records and relationship projection;
- exposure-state derivation and any decision-rule change;
- tenant modeling (scope is per site);
- related-scope matching (subdomains, addresses within a network or ASN).
