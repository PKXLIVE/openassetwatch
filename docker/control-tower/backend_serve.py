"""Production launcher for the packaged OpenAssetWatch Control Tower backend.

This file is packaging, not application code. ``scripts/control_tower_stage.py``
copies it into the backend image built by ``docker-compose.control-tower.yml``.

It reads the deployment secrets from Docker secret files and builds the
process environment from them, so no secret appears in the Compose file, the
image, a command line or the container configuration. It then runs one of:

``serve``
    The application without reload. The HTTPS listener on port 8443 serves
    service-name routing from the frontend (certificate for ``backend``). The
    HTTP listener on port 8000 is published on host loopback only, for
    endpoint-agent ingestion, which accepts plain HTTP on loopback alone. It
    also answers the container health check on ``/ready``.
``migrate``
    The reviewed schema migration runner (``app.schema_migrations migrate``).
``bootstrap-admin``
    The first-administrator bootstrap (``app.operator_bootstrap``). The
    password is read from standard input only.
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
from collections.abc import MutableMapping
from pathlib import Path
from urllib.parse import quote

SECRETS_DIR = Path("/run/secrets")
TLS_CERTIFICATE = Path("/etc/openassetwatch/tls/backend.crt")
TLS_KEY = SECRETS_DIR / "backend_tls_key"
MINIMUM_SECRET_CHARACTERS = 24
MAXIMUM_SECRET_CHARACTERS = 512
REQUIRED_SECRETS = ("postgres_password", "admin_token", "collector_token")
_SECRET = re.compile(r"^[\x21-\x7e]+$")
_HTTPS_ORIGIN = re.compile(r"^https://[a-z0-9.-]+(?::[0-9]{1,5})?$")


def _fail(message: str) -> None:
    raise SystemExit(f"backend_serve: {message}")


def _read_secret(directory: Path, name: str) -> str:
    try:
        value = (directory / name).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        _fail(f"secret {name} is missing or unreadable")
    if not (MINIMUM_SECRET_CHARACTERS <= len(value) <= MAXIMUM_SECRET_CHARACTERS) or not _SECRET.fullmatch(value):
        _fail(f"secret {name} must be {MINIMUM_SECRET_CHARACTERS} to {MAXIMUM_SECRET_CHARACTERS} "
              "printable characters without spaces")
    return value


def _check_trusted_origins(value: str) -> None:
    origins = [item.strip() for item in value.split(",")]
    if not value.strip() or any(not _HTTPS_ORIGIN.fullmatch(item) for item in origins):
        _fail("OPENASSETWATCH_TRUSTED_ORIGINS must list exact https origins")


def configure_environment(environment: MutableMapping[str, str], *, secrets_dir: Path = SECRETS_DIR) -> None:
    """Fill the database URL and service tokens from secret files, failing closed."""

    if "DATABASE_URL" in environment:
        _fail("DATABASE_URL must not be supplied; it is built from the postgres_password secret")
    _check_trusted_origins(environment.get("OPENASSETWATCH_TRUSTED_ORIGINS", ""))
    values = {name: _read_secret(secrets_dir, name) for name in REQUIRED_SECRETS}
    if len(set(values.values())) != len(values):
        _fail("secrets postgres_password, admin_token and collector_token must all be different")
    environment["DATABASE_URL"] = (
        "postgresql+psycopg2://openassetwatch:"
        f"{quote(values['postgres_password'], safe='')}@postgres:5432/openassetwatch"
    )
    environment["OPENASSETWATCH_ADMIN_TOKEN"] = values["admin_token"]
    environment["OPENASSETWATCH_COLLECTOR_TOKEN"] = values["collector_token"]


async def _serve() -> None:
    import uvicorn

    from app.main import app

    common = {"proxy_headers": False, "server_header": False, "date_header": True, "access_log": True}
    service = uvicorn.Server(uvicorn.Config(
        app, host="0.0.0.0", port=8443, ssl_certfile=str(TLS_CERTIFICATE), ssl_keyfile=str(TLS_KEY),
        lifespan="on", **common))
    # The application lifespan (schema readiness) runs once, on the HTTPS server.
    agent = uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=8000, lifespan="off", **common))
    await asyncio.gather(service.serve(), agent.serve())


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in {"serve", "migrate", "bootstrap-admin"}:
        _fail("choose serve, migrate or bootstrap-admin")
    configure_environment(os.environ)
    sys.path.insert(0, "/app")
    if argv[0] == "migrate":
        from app.schema_migrations import operator_main

        return operator_main(["migrate", *argv[1:]])
    if argv[0] == "bootstrap-admin":
        from app.operator_bootstrap import main as bootstrap_main

        return bootstrap_main(argv[1:])
    asyncio.run(_serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
