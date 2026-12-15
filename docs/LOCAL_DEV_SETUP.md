# Local Development Setup

This guide describes the current local validation setup for OpenAssetWatch on
Windows. It keeps generated dependencies out of Git and avoids adding product
features.

## Go Setup

Install Go for Windows, then verify it:

```powershell
go version
where.exe go
```

If the current shell does not resolve `go` through PATH, use the installed
binary directly:

```powershell
& 'C:\Program Files\Go\bin\go.exe' version
```

Format and test the Go foundation:

```powershell
gofmt -w cmd internal pkg
go test ./...
```

Equivalent absolute-path commands:

```powershell
& 'C:\Program Files\Go\bin\gofmt.exe' -w cmd internal pkg
& 'C:\Program Files\Go\bin\go.exe' test ./...
```

## Windows Go Cache Workaround

In the Codex Windows environment, `go test ./...` hit an access denied error
creating the default cache under:

```text
%LOCALAPPDATA%\go-build
```

Use writable temp cache directories when needed:

```powershell
$env:GOCACHE = Join-Path $env:TEMP 'oaw-system-go-cache'
$env:GOMODCACHE = Join-Path $env:TEMP 'oaw-system-go-modcache'
& 'C:\Program Files\Go\bin\go.exe' test ./...
```

For CI or Codex automation, set `GOCACHE` and `GOMODCACHE` to a writable
workspace, runner, or temp path before running Go tests.

## Python Setup

System `python` and `pip` may not be available on PATH in the Codex Windows
environment. Use a normal Python 3.10+ install when available. In this
workspace, validation used the bundled Codex Python runtime to create a
project-local `.venv/`.

Create the venv:

```powershell
%USERPROFILE%\.cache\codex-runtimes\<runtime>\dependencies\python\python.exe -m venv <project-root>\.venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

The backend lock is generated for Python 3.12 on Linux and includes
Linux-specific packages. Do not install it into the Windows virtual
environment. Build and validate the locked backend image with Docker:

```powershell
docker build --tag openassetwatch-backend-dev backend
docker run --rm openassetwatch-backend-dev python -m pip check
```

Edit direct backend constraints in `backend/requirements.in`, not the generated
lock. The regeneration command and pinned `pip-tools` version are documented in
`backend/README.md`.

The Windows virtual environment is sufficient for collector validation. The
collector currently has `collector/pyproject.toml` and no additional runtime
dependency file.

## Python Validation

Run collector tests:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s collector\tests -t collector
```

Run backend tests in the Linux image with the repository mounted so tests can
access repository-root fixtures:

```powershell
docker run --rm --volume "${PWD}:/workspace" --workdir /workspace `
  openassetwatch-backend-dev `
  python -m unittest discover -s backend/tests -t backend
```

Run the backend startup import check:

```powershell
docker run --rm --volume "${PWD}:/workspace" --workdir /workspace `
  --env PYTHONPATH=/workspace/backend openassetwatch-backend-dev `
  python -c "from app.main import app; print(app.title); print(app.version)"
```

## Next.js Overview Validation

Start the API using the [Control Tower deployment guide](CONTROL_TOWER_DEPLOYMENT.md).
See the [frontend README](../frontend/README.md) for setup, drilldown behavior,
and the frontend tests, TypeScript check, and production build commands.

## Database Migration Validation

Backend startup now applies the reviewed schema migration baseline before
serving requests. Compose reports the backend healthy only when `/ready`
confirms that the applied schema is current and checksum-valid:

```powershell
docker compose up -d --build postgres backend
docker compose ps
curl.exe --fail http://127.0.0.1:8000/health
curl.exe --fail http://127.0.0.1:8000/ready
docker compose exec backend python -m app.schema_migrations status
docker compose exec backend python -m app.schema_migrations verify
```

Run the destructive migration lifecycle only against the Compose PostgreSQL
service. The test harness creates random databases under its guarded
`openassetwatch_schema_test_` prefix and refuses to drop any other database:

```powershell
docker compose run --rm --volume "${PWD}:/workspace" `
  --workdir /workspace/backend `
  --env OPENASSETWATCH_SCHEMA_POSTGRES_TEST=1 backend `
  python -m unittest -v tests.test_schema_migrations_postgres
```

Do not point this gated suite at production or a shared database. Migration
file format, recovery, backup, downgrade, and future-change instructions are
in `docs/DATABASE_MIGRATIONS.md`.

## Git Hygiene

Do not commit generated environments or caches. `.gitignore` excludes `.venv/`,
Python cache directories, pytest cache, build/dist output, and local Go cache
directories.

## Synthetic data requires a dedicated database

The seed script and Compose demo-seed service must refuse undeclared databases.
Neither grants itself isolation. Native software demos, their benchmark and the
endpoint identity demo declare only their own newly created random databases.
Use a disposable server. Never use Alpha, a recovery volume or a shared project.

For manual seeding use an isolated disposable development stack with its
approved account. Generate a fresh database name such as oaw_demo_ followed
by a UUID in hexadecimal. Run CREATE DATABASE for that name and stop on
failure. Only after successful creation, on the same server, issue this
declaration with the exact generated name substituted for DEMO_NAME.

    ALTER DATABASE DEMO_NAME SET openassetwatch.isolation = 'isolated-laboratory';

Pass the dedicated URL through the private DATABASE_URL environment of
the demo process. With the development Compose stack, supply the override
from a dedicated shell using the following command.

    docker compose run --rm --no-deps -e DATABASE_URL demo-seed

Run the isolated backend with the same dedicated database to view the demo.
Leave shared service configuration and volumes unchanged. Retire the disposable
database after the demonstration.
