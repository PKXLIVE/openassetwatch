# Application workspace coverage

The desktop sidebar exposes expandable workspace sections directly. Existing
dashboard links sit alongside the matching workspace views. The
compact rail and mobile bar open the same sections in a left-side navigation
drawer. Section links retain the selected site, date range and cutoff.

| Workspace | Connected behavior | Read API | Remaining integration | Validation |
| --- | --- | --- | --- | --- |
| Inventory | Asset, software, collector and sensor tables with search, sort, pagination, row details and CSV export. Asset details have shareable site-scoped links. | Control Tower assets, components, agents, hub sensors | Scoped service inventory and detail | Live collector scope and details, route and projection tests. OAW-FE-CLOCK-001 covers after-snapshot check-ins in the Overview metric and collector drilldown. |
| Findings | Findings and vulnerability matches with details, quick views and shareable filters | Findings, vulnerability matches | Protected mutations, approval queue and decisions | Authorization denial, browser fixtures for filters, paging and shareable views |
| Scoping and prioritization | Site selection, scope expiry and evidence reference, deterministic decision reasons | External scope, finding decisions | Authorized scope changes, approval and service exposure reads | Route and local draft tests, live scoped results pending |
| Remediation and validation | Work-item list, verification quick views, before/after and resolution evidence, source finding links | Finding work items, unverified work | Protected owner/status changes, evidence submission and actor-scoped queues | Adapter and fixture-backed evidence tests, live authorized results pending |
| Insights | Metric catalog and result drawer, including window or site scope and measurement state | Outcome metric catalog and results | Scoped report generation and report history | Browser fixtures for UTC windows and measured zero, local report draft checks |
| Operations and settings | Endpoint identities, appearance, operator sign-in, sign-out, password change, session deadlines, site grant display and site-scoped deterministic Advisor questions | Agent registry, accepted authentication routes and the operator Advisor query | Operator backend validation, access administration, hosted Advisor providers, tool and knowledge catalogs | Fixture-backed operator lifecycle and denial checks; live Advisor sign-in, citation, refusal, stale-reply, offline, account-switch, demotion and overlapping-refresh checks against an isolated backend |
| Deployment | Existing production build, read-only adapter and frontend readiness probe | Backend `/ready` | Delegated authentication and server-enforced site scope before shared use | Production build and fixture-backed readiness, protected lab refresh validation pending |

Backend-paged lists search and sort the retrieved page. Next and Previous
fetch authoritative pages. Type, severity, status, known exploitation and
action-band filters apply before pagination where the source supports them.
Quick views and copied links retain the selected server filters and site.
Shared links omit the page number, local search, sorting and row selection.
CSV export is limited to shown or selected
records. Unauthorized responses, empty collections and unavailable
capabilities appear as distinct states.

Current records keep the selected site when opened from a historical dashboard
link. The table identifies its current time scope. Metric drawers display the
backend's measurement window and computation time in UTC and check that the
response matches the requested site and time scope.

The read adapter projects public inventory and collector fields and filters
the selected site before returning workspace rows. Shared deployments still
need server-enforced operator access. Draft forms for scope, service exposure,
finding review, work status, verification and reports validate locally.
Their submit actions stay disabled until the required backend contract or
operator session is available.

## Backend integration backlog

- **Operator session and capabilities.** A server-verifiable session must carry
  a stable actor ID, authorized site IDs and action permissions. Protected
  APIs need site and object checks, CSRF protection for browser writes, and
  distinct `401`, `403` and revision-conflict responses. Keep shared
  administrative credentials server-side.
  Use the [accepted contract implementation guide](OPERATOR_INTEGRATION.md) for
  session, permission, access administration, reauthentication, and CSRF.
  Enable protected workspace routes only after their backend checkpoints are
  implemented and validated.
- **Service inventory and exposure.** The scoped list needs
  `{site_id, asset_id?, protocol?, limit, offset}` and returns
  `{items: ServiceObservation[], total, offset, limit}`. Each observation
  needs a stable ID, site and asset, transport, port, timestamp and provenance.
  Return reachability separately with an as-of cutoff, reason codes and
  evidence IDs.
- **Scope, findings and work.** Connect the existing write contracts after
  session authorization. Scope each command to its record and site, preserve
  expected revisions, and attribute the actor in server-side audit history.
  An approval queue needs `{site_id, state, assignee?, limit, offset}` and
  returns items the actor can decide. Decisions need a reason, expected
  revision and applicable expiry. Verification links baseline and follow-up
  evidence. Work completion and finding resolution remain separate.
- **Reports, Advisor and administration.** A report request needs a site,
  date window and format. Return a scoped job ID and status before offering
  any download. The Advisor
  accepts one operator question for one authorized site through the fixed
  operator Advisor operation, and the answer view renders only a reading that
  `readAdvisorResponse` bound to that site. Evidence without a recorded site is
  rejected until evidence carries explicit provenance. Hosted providers stay
  disabled until a separate owner approval.
  Tool and knowledge catalogs need stable
  IDs, capability metadata and scope. Access settings need a verified account
  and its effective permissions.

## Validation and deployment

Run the frontend tests, typecheck, build, and desktop and narrow browser
checks. Exercise workspace navigation, filtering, selection, details and
keyboard dismissal against the production frontend and validation API.
Check that the deployed API includes the external-scope list, verification
queue and outcome metrics routes available in the repository. Older validation
source mounts can return `404` for these routes even when the image is reused.
All three API and PostgreSQL suites passed against the worktree source. The
browser fixture suite exercises the UI independently of that deployment. Use
an authenticated deployment of those contracts to verify live results.
Before enabling shared deployment, verify authorized and denied sessions,
server-enforced site isolation, and protected write and rollback paths.
Use the [deployment readiness guide](DEPLOYMENT_READINESS.md) for the existing
lab refresh and the production frontend probe.
