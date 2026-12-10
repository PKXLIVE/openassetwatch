# OpenAssetWatch Overview

The Next.js Overview reads site, asset, collector, and finding data from the
existing Control Tower API. Run it alongside the standard local stack.

## Run locally

Start the backend from the repository root according to the
[Control Tower deployment guide](../docs/CONTROL_TOWER_DEPLOYMENT.md#local-startup).
Run the frontend with Node.js 24 or later and Corepack. The package manifest
pins pnpm and its integrity hash.

```powershell
cd frontend
corepack pnpm install --frozen-lockfile --ignore-scripts
corepack pnpm dev
```

Open `http://127.0.0.1:3000`. The Next.js server defaults to the local API at
`http://127.0.0.1:8000`. To use a different API origin, set `OAW_API_ORIGIN`
in the server environment before starting Next.js. The origin accepts HTTP on
loopback and HTTPS for other hosts. Next.js listens on loopback in the supplied
scripts and forwards a fixed set of read-only GET requests. Findings that
require an authorized session appear as unavailable. Run this build as an
opt-in local workspace alongside the standard static Control Tower.

The shared header remains available across the dashboard views. Use Ctrl + K
or the search launcher to find loaded inventory and open findings in the
selected scope. The header includes a labeled demonstration inbox and a local
Account menu. The site selector provides display context for the full inventory
response. Server-side tenant and site authorization is required before a shared
deployment. Dashboard data reads forward only the operator session cookie to
the fixed backend origin; no other cookie, token or header is forwarded.
Protected reads link to Account when sign-in is required and to Access when
permission is denied. The [operator integration guide](OPERATOR_INTEGRATION.md)
summarizes the accepted contracts and checkpoint boundaries. The [deployment readiness guide](DEPLOYMENT_READINESS.md)
describes the frontend readiness probe and the protected lab refresh sequence.

The header theme selector offers Light, Dark and System, and Settings >
Preferences offers the same choice. The choice is saved in this browser. System
is the default and follows the device color scheme as it changes. If browser
storage is unavailable, the choice applies to the open page only. Elevated
surfaces use a translucent treatment and fall back to opaque surfaces where blur
or transparency is unavailable or reduced. The sidebar, the Account sign-in
screen and the favicon share the official PNG in `public/brand/`. Until an
operator session is active, Settings > Account shows the existing sign-in form
beside a brand panel; the two stack on narrow screens.

Expand a section in the desktop sidebar to reach its operational workspaces.
Use **Sections** in the compact rail or on a phone. The
[workspace coverage matrix](WORKSPACE_COVERAGE.md) records connected reads,
table interactions and the remaining backend contracts.

Operations > Advisor asks the deterministic local Advisor about one selected
site (implemented; validated locally against an isolated backend, not yet in a
shared deployment). An operator with `advisor.query` on that site, or an
administrator, can select a recorded finding and ask a question of 3 to 500
characters. The browser posts only to the fixed same-origin operation
`/api/operator/advisor-query`, with the session CSRF token, the question, the
selected site and an optional explicit `finding_id`. The server operation
rebuilds that body from an allowlist, forwards only the operator session
cookie, origin and CSRF token to the backend Advisor query, refuses redirects
and caches nothing. It relays a refusal only as a generic message and code.
Anonymous, denied, password-change and no-site states are explained without
sending a question. The view re-reads the session before each question and
when it regains focus; only the latest of overlapping reads applies. A change
of operator, sign-in, administrator flag, global permissions or site grants
resets the question, finding selection and finding options, discards any reply
still in flight and reloads the findings that session may read. A site switch
or new question also discards a reply in flight and clears the previous answer. Offline or
unavailable service shows a fallback message and no answer. Only the
deterministic local provider can be chosen; hosted providers stay disabled
until a separate owner approval.

`app/advisor-answer.tsx` shows recorded evidence as deterministic facts, the
generated text as advisory interpretation, and recommendations for human
review, with the requested and effective provider, fallback and data state.
`lib/advisor.ts` mirrors the backend Advisor contracts. A reading needs exactly
one selected site, including for administrators. A response is accepted only
when it matches the contract and every evidence item and affected entity is
recorded for that site. Evidence without a recorded site is rejected until
evidence carries explicit provenance. An accepted reading, including an empty
one, is bound to the site it was requested for. The view and evidence links
check that binding again against the current selection, so nothing is shown or
linked after the site changes. A finding citation opens the existing Findings
view for that site; an asset citation opens Inventory > Assets. Synthetic test data lives
under `tests/` only.

## Reusable panel families

`app/panel-families.tsx` contains the first six reusable, read-only panel
families from the accepted dashboard design: metric summary, time series,
ranked bar, composition, table, and status matrix. Their typed helpers in
`lib/panel-families.ts` preserve measured zero versus missing data, retain gaps
in time series, cap ranked and matrix output, group omitted composition values
as `Other`, and disclose truncated tables. Composition retains raw counts and
shows “Share unavailable” when the denominator is zero or the counts exceed it.
Panels show measurement time alongside quality notes when both are supplied.
The time-series data view includes late, backfilled, incomplete, and missing
buckets. Status cells include text labels such as “Unknown” for missing checks.

Provide the resolved dashboard `Scope` and typed drilldown targets to enable
links. Entity and category links use stable IDs. Table rows have explicit IDs
and can carry row and cell actions. Actionable time buckets use the same link
on the chart mark and in **View data**. Links retain the source site, range,
as-of time, and active filters, and can add compatible filters or narrow an
all-sites view to one site. The findings destination applies the same selected
scope to the results list and detail view.

These components are a rendering library for the Overview application; they do
not activate the draft Skill Pack or create a dashboard planner, catalog
approval, query engine, or authorization boundary. The existing Overview keeps
its current API data sources and behavior. Timeline/event rail,
relationship view, and evidence/provenance panel remain outside this milestone.

## Integration decision

This application continues the existing Next.js work because its typed API
adapter, scoped links, chart components, and tests provide a basis for the
shared shell. The standard Compose and FastAPI entry points remain available.
[PR #187](https://github.com/PKXLIVE/openassetwatch/pull/187) provides a useful
reference for evaluating the Jinja2 shell and login flow. Shared deployments
need a server-side session and scoped read APIs before the shell can serve
protected data or display a verified profile.

## Read the charts

- Exposure trend counts currently active and acknowledged findings by first-seen
  interval. The page indicates partial data when a status is capped at 200 rows.
- Discovered assets groups the current inventory by the API device classification.
  The donut segments, legend, and bars all open the same filtered inventory.
- Reporting collectors have a check-in within the previous 15 minutes. The
  collector detail view distinguishes stale and missing check-ins.
  Panel-originated collector destinations use the selected as-of cutoff for
  both filtering and status labels, including the 15-minute reporting boundary.
  A latest check-in after that cutoff is **Unknown at cutoff**, distinct from
  **No check-in**. Both appear in the unknown filter; neither appears in the
  historical Reporting or Stale filters. The API supplies only the latest
  check-in, so earlier status cannot be reconstructed from a later observation.
  The live Overview and non-panel collector destinations keep their live clock.
  An empty site reports no enrolled collectors. If enrolled collectors exist
  but a status filter matches none, the message describes no matching status;
  panel destinations also identify the selected cutoff.
- Recent activity shows the latest inventory observation per asset. This view
  and the newly observed KPI share the selected date range with the trend.

Drilldown URLs retain site, date range, and the exact end time used to calculate
the selected interval. The underlying records reflect the API's current state.

## Validate

```powershell
corepack pnpm test
corepack pnpm build
corepack pnpm typecheck
```

Run the synthetic panel browser check with `node tests/panel-families.browser.mjs`.
Set `CHROME_PATH` if Chrome is installed outside its standard location. The
check runs at 1280px and 390px and exercises keyboard-only activation, focus
restoration on Back, and scope at each step.

After building, run `node tests/collector-drawer.browser.mjs` for the production
collector drawer at the same widths. It uses isolated, read-only synthetic API
responses and a fixed clock to check cutoff boundaries, empty enrollment versus
no matching status, keyboard activation, modal focus and Back restoration.
It captures console errors, browser log errors and uncaught page exceptions.
This does not validate a real backend or authorized session.

`tests/advisor.browser.mjs` validates the Advisor against a real backend and an
isolated, disposable database. It is skipped unless `OAW_ADVISOR_LIVE_API`,
`OAW_ADVISOR_CREDENTIALS` and `OAW_ADVISOR_FINDING` name that backend, generated
test credentials and a seeded sensor finding. It serves the production build on
port 3311, whose origin the backend must trust. It signs in, asks with the
keyboard about a selected sensor finding while naming another asset of the same
site, and checks that the first visible citation is that finding. It also covers
anonymous, invalid-CSRF and unauthorized-site refusals, a discarded late reply
after a site switch, the offline fallback, clearing on grant change and
sign-out, a reset after an account switch in another tab and after an
administrator is demoted with unchanged site grants, ignoring a stale
overlapping session read, narrow and desktop light and dark layouts, and no secrets in the page.

With the validation API running, use `node tests/workspaces.browser.mjs` to
check nested navigation, live site-scoped collector records, search, selection
and drawer focus at both widths. The test defaults to `demo-lab`. Set
`OAW_TEST_SITE` to select another lab site with collector records.

For manual review, run `node tests/panel-fixture.mjs` from `frontend` and open
`http://127.0.0.1:3410`. Press Tab and Enter to open the **Open findings**
count for site A. Tab to the results region, then to **Open Fixture finding
Alpha** and press Enter. Go Back twice and check that focus returns to the
selected row link and then to the count. Confirm the site, 7-day range,
timestamp, and high-severity filter in the URL. Tab to the first time-series
mark and compare its destination with **First interval** under **View data**.

Use `corepack pnpm start` to serve the build. For populated charts, the deployment guide
documents the optional synthetic seed for the local Compose database. Use
`python scripts/test_control_tower_dashboard.py` from the repository root to
check the existing static dashboard.

The single-document pnpm lockfile records the resolved packages and integrity
hashes for Dependency Review. A version-scoped override removes Next.js
16.4.6's unused optional Sharp dependency and its libvips packages from the
resolved graph. The logo uses the unoptimized image path. Other optional
packages, including platform-specific Next.js SWC binaries, remain resolved.
Apply the [third-party software policy](../docs/THIRD_PARTY_SOFTWARE_POLICY.md)
to the exact artifacts before distribution or hosted deployment.
