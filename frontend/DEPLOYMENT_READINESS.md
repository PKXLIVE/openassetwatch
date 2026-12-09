# Frontend deployment readiness

Build and start the existing frontend with the lockfile-pinned package
manager. Keep the supplied loopback listener private during validation. Use
the existing backend and PostgreSQL deployment entry points and verify the
backend's `/ready` before starting end-to-end smoke checks.

The Next.js endpoint `GET /api/ready` checks the backend's declared schema
readiness. It returns `200` with `{"status":"ready"}` or `503` with
`{"status":"unready"}`. It sends no operator credentials and exposes no
database diagnostics. Monitor PostgreSQL independently for live connectivity.

For split-host deployment, set server-side `OAW_API_ORIGIN` to an HTTPS origin
with a trusted certificate. Plain HTTP is accepted on loopback only. Route
the browser through the frontend origin and keep the backend and database
private. Shared operator use requires the server-side session, site scoping
and mutation checks in the [operator integration handoff](OPERATOR_INTEGRATION.md).

## Existing validation lab refresh

1. Record the existing backend's image ID, `/app` mount, Compose project,
   database connection, ports and database volume. Pin the candidate backend
   tree to the reviewed commit. Reuse the dependency image when its lockfile
   and runtime satisfy the candidate source.
2. Reuse the original protected credential source and Compose files.
   Dry-render a backend-only override that changes the read-only source mount.
   Compare the resolved admin and database configuration to the existing
   container in memory. Output only equality and readiness checks. Stop before
   recreation if credentials differ or if the network or volume would change.
3. During an authorized maintenance window, keep endpoint enrollment and
   credential records in place and pause check-ins as needed. Use the existing
   PostgreSQL container and volume. Take and verify a protected database backup
   before starting newer source, since backend startup can migrate the schema.
   Record endpoint, site, deployment and credential binding identifiers through
   the approved read path.
4. Apply the confirmed backend service change using the original Compose
   options and the verified override with `up -d --no-deps --no-build --pull
   never backend`. Leave the PostgreSQL and
   endpoint containers, their credentials and the named volume intact. Check
   backend readiness and the source identity actually mounted. Verify the
   external-scope, verification and outcome-metrics routes from an authorized
   server-side test, including rejection of anonymous calls.
5. Verify the legacy endpoint identities and the authenticated endpoint retain
   their site and credential bindings. Reuse the enrolled endpoint for a fresh
   check-in where authorized. Check frontend readiness and repeat desktop and
   mobile scoped workflow checks.

If validation fails, stop the candidate backend and retain the backup and
database. Check schema compatibility before restarting the older source.
Validate any restore in an isolated database before an authorized live rollback.
