"""Gated PostgreSQL tests for site-bound license policy findings over the real HTTP session path.

Reuses the operator-access fixture: a disposable, randomly named database with the
packaged migrations (provisional local 0029 included) and the production application, with its mounted
license policy routes, on loopback. Nothing is applied or mounted by this module.

``p_browser_standalone_seed`` seeds a disposable, laboratory-declared database for the opt-in real-API license
policy browser check in ``frontend/tests/workspaces.browser.mjs`` (``OAW_P_REAL_API=1``; EXPERIMENTAL). Run it from
``backend`` as ``python -c "import sys; from tests.test_license_policy_postgres import p_browser_standalone_seed as
seed; sys.exit(seed())"``. ``test_p_browser_seed_contract`` pins what it seeds and the server answers that check
relies on, end to end against the mounted production routes.
"""

import hashlib
import json
import os
import secrets
import sys
import threading
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping
from urllib.parse import urlsplit

# ----- synthetic seed for the real-API license policy browser check (EXPERIMENTAL) ------------------------------

P_BROWSER_SEED_CONTRACT = "oaw.p-browser-seed.v1"
P_BROWSER_SITE = "p-browser-a"
P_BROWSER_FOREIGN_SITE = "p-browser-b"
P_BROWSER_SITE_NAMES = {P_BROWSER_SITE: "P browser site A", P_BROWSER_FOREIGN_SITE: "P browser site B"}
# Site roles on site A only. Both read findings; only the reviewer may close one; neither manages policy.
P_BROWSER_ROLES = {"reviewer": "p-browser-reviewer", "viewer": "p-browser-viewer"}
# (asset_key, asset_id) per site; the asset rows are synthetic data written directly, as the PostgreSQL fixtures do.
P_BROWSER_ASSETS = {P_BROWSER_SITE: ("p-browser-key-a", "p-browser-asset-a"),
                    P_BROWSER_FOREIGN_SITE: ("p-browser-key-b", "p-browser-asset-b")}
_P_GPL, _P_MIT, _P_AGPL = ("GPL-3.0-only", "declared"), ("MIT", "declared"), ("AGPL-3.0-only", "declared")
# Site A: generation 1 holds a denied component; generation 2 drops it and adds one the seeded policy does not cover.
# Site B: one declaration of the same denied component and no policy at all.
P_BROWSER_DECLARATIONS = {
    "primary": ([("p-browser-retired", "1.0.0", [_P_GPL]), ("p-browser-permissive", "1.0.0", [_P_MIT])],
                [("p-browser-permissive", "1.0.0", [_P_MIT]), ("p-browser-network", "2.0.0", [_P_AGPL])]),
    "foreign": ([("p-browser-retired", "1.0.0", [_P_GPL])],),
}
P_BROWSER_SEED_RULES = {"deny": ["GPL-3.0-only"], "allow": ["MIT"]}
# Recorded by the backend on the approved revision; the browser bridge must never forward it.
P_BROWSER_SEED_APPROVAL = "Synthetic seed approval kept for browser wire-shape checks"
# The one scoped session-age fixture: a separate administrator session signed in through the mounted route and then
# made older than recent authentication allows, so the browser meets a real step-up refusal without a controlled clock.
P_BROWSER_STEP_UP_AGE = timedelta(minutes=10)
P_BROWSER_STANDALONE_FLAG = "OAW_P_SYNTHETIC_VALIDATION"
P_BROWSER_FILES = ("manifest.json", "credentials.json")
_P_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


class PBrowserSeedError(RuntimeError):
    """A refused or failed seed step; the message names the step and status only, never a body or secret."""


def _p_loopback_origin(value: str | None) -> str:
    parts = urlsplit(value or "")
    try:
        port = parts.port
    except ValueError:
        port = None
    if parts.scheme != "http" or parts.hostname not in _P_LOOPBACK_HOSTS or port is None or parts.username \
            or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise PBrowserSeedError("only a loopback http origin with an explicit port is accepted")
    return f"http://{parts.hostname}:{port}"


def _p_unsafe_contents(connection: Any, administrator: str) -> str | None:
    """Why the database may not be seeded, or None. Reads only."""
    from sqlalchemy import text

    from app.operator_access import normalize_username

    sites = tuple(P_BROWSER_ASSETS)
    keys = tuple(key for key, _ in P_BROWSER_ASSETS.values())
    assets = tuple(asset for _, asset in P_BROWSER_ASSETS.values())
    if connection.execute(text("SELECT count(*) FROM sites WHERE site_id IN (:a, :b)"),
                          {"a": sites[0], "b": sites[1]}).scalar_one() \
            or connection.execute(text("SELECT count(*) FROM control_tower_assets WHERE site_id IN (:a, :b) "
                                       "OR asset_key IN (:ka, :kb) OR asset_id IN (:ia, :ib)"),
                                  {"a": sites[0], "b": sites[1], "ka": keys[0], "kb": keys[1], "ia": assets[0],
                                   "ib": assets[1]}).scalar_one() \
            or connection.execute(text("SELECT count(*) FROM operator_accounts WHERE username IN (:r, :v)"),
                                  {"r": P_BROWSER_ROLES["reviewer"], "v": P_BROWSER_ROLES["viewer"]}).scalar_one():
        return "the database already holds synthetic seed records"
    accounts = connection.execute(text("SELECT username, administrator, status FROM operator_accounts")).all()
    if [tuple(row) for row in accounts] != [(normalize_username(administrator), True, "active")]:
        return "the database must hold exactly one account, the active administrator"
    return None


def seed_p_browser_dataset(engine: Any, api: Any, *, administrator: str, administrator_password: str,
                           passwords: Mapping[str, str], origin: str) -> tuple[dict[str, Any], str]:
    """Seed the license policy records into a laboratory-declared database served by ``api``.

    Sites and their asset rows are synthetic data written directly, as the PostgreSQL fixtures do. Every operator,
    grant and password change, every declaration import, the seeded policy proposal and approval, and both
    evaluations go through the real mounted routes with real sessions, CSRF and ``origin``. The only other direct
    write is the scoped session-age fixture on one dedicated administrator session. Returns a manifest of
    server-generated identifiers, never a password or session token, and that session's token.
    """
    from sqlalchemy import text

    from app.advisory_store import laboratory_declared
    from app.operator_access import token_digest
    from tests import test_operator_access_postgres as access
    from tests.test_license_policy import cyclonedx

    if set(passwords) != set(P_BROWSER_ROLES):
        raise PBrowserSeedError("a password is needed for exactly each seeded role")
    with engine.connect() as connection:
        if not laboratory_declared(connection):
            raise PBrowserSeedError("the database is not declared an isolated laboratory; nothing was seeded")

    def expect(reply: Any, status: int, step: str) -> Any:
        if reply.status != status:
            raise PBrowserSeedError(f"{step} answered {reply.status}, expected {status}")
        return reply.body

    # The administrator signs in through the trusted origin before anything is written.
    admin = access.Browser(api, origin=origin)
    session = expect(admin.login(administrator, administrator_password), 200, "administrator sign-in")
    if not session["account"].get("operator_id") or session.get("administrator") is not True:
        raise PBrowserSeedError("the seeding account is not an active administrator")
    with engine.begin() as connection:
        if not laboratory_declared(connection):
            raise PBrowserSeedError("the database is not declared an isolated laboratory")
        for site_id, name in P_BROWSER_SITE_NAMES.items():
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES (:site, :name)"),
                               {"site": site_id, "name": name})
        for site_id, (key, asset) in P_BROWSER_ASSETS.items():
            connection.execute(text("INSERT INTO control_tower_assets(asset_key, asset_id, site_id, first_seen_at, "
                                    "last_seen_at) VALUES (:key, :asset, :site, now(), now())"),
                               {"key": key, "asset": asset, "site": site_id})

    operators_manifest: dict[str, Any] = {"administrator": {"username": administrator,
                                                            "operator_id": session["account"]["operator_id"],
                                                            "administrator": True}}
    for role, username in P_BROWSER_ROLES.items():
        temporary = secrets.token_urlsafe(24)
        summary = expect(admin.call("POST", "/admin/operators", {
            "username": username, "display_name": f"P browser {role}", "temporary_password": temporary,
            "administrator": False}), 201, f"create {role}")
        expect(admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants", {
            "expected_revision": summary["revision"], "site_id": P_BROWSER_SITE, "role": role}), 200, f"grant {role}")
        browser = access.Browser(api, origin=origin)
        expect(browser.login(username, temporary), 200, f"{role} first sign-in")
        expect(browser.call("POST", "/auth/password", {"current_password": temporary,
                                                       "new_password": passwords[role]}), 200, f"{role} password")
        operators_manifest[role] = {"username": username, "operator_id": summary["operator_id"], "role": role,
                                    "site_id": P_BROWSER_SITE}

    artifact = json.loads(cyclonedx([]))["metadata"]["component"]["hashes"][0]["content"]

    def declare(site_id: str, components: list, version: int, step: str) -> int:
        asset = P_BROWSER_ASSETS[site_id][1]
        reply = expect(admin.call("POST", f"/sites/{site_id}/sbom/{asset}/{artifact}/import",
                                  json.loads(cyclonedx(components, version=version))), 200, step)
        return reply["generation"]

    primary = f"/sites/{P_BROWSER_SITE}/license-policy"
    declare(P_BROWSER_SITE, P_BROWSER_DECLARATIONS["primary"][0], 1, "site A declaration 1")
    foreign_generation = declare(P_BROWSER_FOREIGN_SITE, P_BROWSER_DECLARATIONS["foreign"][0], 1, "site B declaration")
    proposed = expect(admin.call("POST", primary + "/proposals", {"expected_revision": 0,
                                                                  "rules": P_BROWSER_SEED_RULES}), 200, "seed proposal")
    approved = expect(admin.call("POST", primary + f"/revisions/{proposed['revision']}/approve",
                                 {"digest": proposed["digest"], "reason": P_BROWSER_SEED_APPROVAL}), 200,
                      "seed approval")
    if (proposed["revision"], approved["state"], approved["digest"]) != (1, "approved", proposed["digest"]):
        raise PBrowserSeedError("the seed policy was not recorded as approved revision 1")
    first = expect(admin.call("POST", primary + "/evaluate"), 200, "first evaluation")
    primary_generation = declare(P_BROWSER_SITE, P_BROWSER_DECLARATIONS["primary"][1], 2, "site A declaration 2")
    second = expect(admin.call("POST", primary + "/evaluate"), 200, "second evaluation")
    if (first["opened"], second["not_current"], second["opened"]) != (1, 1, 0):
        raise PBrowserSeedError("the seed evaluations did not open and then retire exactly one finding")
    listed = expect(admin.call("POST", primary + "/findings"), 200, "seed findings")["findings"]
    if [(f["component"], f["status"], f["evidence_state"]) for f in listed] \
            != [("pkg:generic/p-browser-retired", "open", "not_current")]:
        raise PBrowserSeedError("the seeded site does not hold exactly the one expected finding")

    # The scoped session-age fixture, on a dedicated administrator session only.
    step_up = access.Browser(api, origin=origin)
    expect(step_up.login(administrator, administrator_password), 200, "step-up sign-in")
    token = step_up.session_cookie
    if not token:
        raise PBrowserSeedError("the step-up sign-in set no session")
    with engine.begin() as connection:
        if not laboratory_declared(connection):
            raise PBrowserSeedError("the database is not declared an isolated laboratory")
        aged = connection.execute(text(
            "UPDATE operator_sessions SET created_at = created_at - :age, authenticated_at = authenticated_at - :age "
            "WHERE operator_id = :operator AND token_digest = :digest AND revoked_at IS NULL RETURNING session_id"),
            {"age": P_BROWSER_STEP_UP_AGE, "operator": session["account"]["operator_id"],
             "digest": token_digest(token)}).scalars().all()
        if len(aged) != 1:
            raise PBrowserSeedError("the step-up session could not be aged")
    del step_up
    # The seeding session ends; nothing it held is handed on.
    expect(admin.call("POST", "/auth/logout"), 204, "end the seeding session")

    finding = listed[0]
    manifest = {
        "contract": P_BROWSER_SEED_CONTRACT,
        "synthetic": True,
        "frontend_origin": origin,
        "api_base": api.base,
        "sites": {"primary": P_BROWSER_SITE, "foreign": P_BROWSER_FOREIGN_SITE},
        "site_names": dict(P_BROWSER_SITE_NAMES),
        "operators": operators_manifest,
        "assets": {"primary": {"site_id": P_BROWSER_SITE, "asset_id": P_BROWSER_ASSETS[P_BROWSER_SITE][1]},
                   "foreign": {"site_id": P_BROWSER_FOREIGN_SITE,
                               "asset_id": P_BROWSER_ASSETS[P_BROWSER_FOREIGN_SITE][1]}},
        "artifact": artifact,
        "declarations": {
            "primary": {"generation": primary_generation, "components": sorted(
                f"pkg:generic/{name}" for name, _, _ in P_BROWSER_DECLARATIONS["primary"][1])},
            "foreign": {"generation": foreign_generation, "components": sorted(
                f"pkg:generic/{name}" for name, _, _ in P_BROWSER_DECLARATIONS["foreign"][0])},
        },
        "policy": {"primary": {"latest_revision": 1, "approved": {"revision": 1, "digest": approved["digest"],
                                                                  "rules": approved["rules"]}},
                   "foreign": {"latest_revision": 0, "approved": None}},
        "evaluations": {"primary": 2, "foreign": 0},
        "findings": {"primary": [{key: finding[key] for key in ("finding_key", "asset_id", "component",
                                                                 "denied_licenses", "status", "evidence_state",
                                                                 "revision", "versions")}],
                     "foreign": []},
        "step_up": {"role": "administrator", "session_id": aged[0],
                    "aged_seconds": int(P_BROWSER_STEP_UP_AGE.total_seconds())},
    }
    return manifest, token


def _p_write_private(path: Path, value: Any) -> str:
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def p_browser_standalone_seed(environ: Mapping[str, str] | None = None) -> int:
    """Seed a standalone validation backend for the real-API license policy browser check (EXPERIMENTAL).

    Needs ``OAW_P_SYNTHETIC_VALIDATION=1``; a loopback ``DATABASE_URL`` naming the database the running backend
    serves, already migrated, laboratory-declared, holding no seeded records and only the administrator created by
    ``python -m app.operator_bootstrap``; ``OAW_P_API_BASE`` (that backend, loopback http); ``OAW_P_FRONTEND_ORIGIN``
    (loopback http, trusted by that backend); ``OAW_P_ADMINISTRATOR``; and ``OAW_P_SEED_DIR``, an existing absolute
    directory holding the administrator password in ``administrator-password``. Writes ``manifest.json`` and private
    ``credentials.json`` there (mode 0600 where the platform supports it), never replacing a file, and prints only
    their paths and the manifest digest. Returns 0; 2 when refused before any change; 1 when seeding failed part-way
    (discard that disposable database).
    """
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import ArgumentError, DBAPIError
    from sqlalchemy.pool import NullPool

    from app.advisory_store import laboratory_declared

    env = os.environ if environ is None else environ
    engine = None
    try:
        if env.get(P_BROWSER_STANDALONE_FLAG) != "1":
            raise PBrowserSeedError(f"set {P_BROWSER_STANDALONE_FLAG}=1 to seed a synthetic validation database")
        database = make_url(env.get("DATABASE_URL", ""))
        if database.host not in _P_LOOPBACK_HOSTS or not database.database:
            raise PBrowserSeedError("DATABASE_URL must name a database on a loopback host")
        api = _p_loopback_origin(env.get("OAW_P_API_BASE"))
        origin = _p_loopback_origin(env.get("OAW_P_FRONTEND_ORIGIN"))
        if api == origin:
            raise PBrowserSeedError("the frontend and the backend need distinct origins")
        administrator = env.get("OAW_P_ADMINISTRATOR", "")
        directory = Path(env.get("OAW_P_SEED_DIR", ""))
        if not administrator or not directory.is_absolute() or not directory.is_dir():
            raise PBrowserSeedError("OAW_P_ADMINISTRATOR and an existing absolute OAW_P_SEED_DIR are required")
        if any((directory / name).exists() for name in P_BROWSER_FILES):
            raise PBrowserSeedError("seed output already exists; use a new seed directory")
        administrator_password = (directory / "administrator-password").read_text("utf-8").rstrip("\r\n")
        if not administrator_password:
            raise PBrowserSeedError("the administrator password file is empty")
        engine = create_engine(database, poolclass=NullPool)
        with engine.connect() as connection:
            if not laboratory_declared(connection):
                raise PBrowserSeedError("the database is not declared an isolated laboratory")
            unsafe = _p_unsafe_contents(connection, administrator)
            if unsafe:
                raise PBrowserSeedError(unsafe)
    except (PBrowserSeedError, OSError, ValueError, ArgumentError, DBAPIError) as exc:
        if engine is not None:
            engine.dispose()
        message = str(exc) if isinstance(exc, PBrowserSeedError) else "the seed configuration is unusable"
        print(f"P browser seed refused: {message}; nothing was changed", file=sys.stderr)
        return 2
    passwords = {role: secrets.token_urlsafe(24) for role in P_BROWSER_ROLES}
    try:
        manifest, token = seed_p_browser_dataset(engine, SimpleNamespace(base=api), administrator=administrator,
                                                 administrator_password=administrator_password,
                                                 passwords=passwords, origin=origin)
    except (PBrowserSeedError, DBAPIError, OSError, KeyError, TypeError, ValueError) as exc:
        message = str(exc) if isinstance(exc, PBrowserSeedError) else type(exc).__name__
        print(f"P browser seed failed part-way: {message}; discard this disposable database", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    credentials = {"administrator": {"username": administrator, "password": administrator_password},
                   "step_up": {"role": "administrator", "session_token": token}}
    credentials.update({role: {"username": P_BROWSER_ROLES[role], "password": passwords[role]}
                        for role in P_BROWSER_ROLES})
    manifest_digest = _p_write_private(directory / "manifest.json", manifest)
    _p_write_private(directory / "credentials.json", credentials)
    print(json.dumps({"result": "seeded", "contract": P_BROWSER_SEED_CONTRACT,
                      "manifest": str(directory / "manifest.json"), "manifest_sha256": manifest_digest,
                      "credentials": str(directory / "credentials.json")}))
    return 0


if os.getenv("OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST") == "1":
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    from tests import test_operator_access_postgres as access
    from tests.test_license_policy import cyclonedx

    BASE = "/sites/{site}/license-policy"
    GPL = ("GPL-3.0-only", "declared")
    MIT = ("MIT", "declared")

    class LicensePolicyPostgres(unittest.TestCase):
        _clock = access.OperatorAccessPostgresTests._clock
        browser = access.OperatorAccessPostgresTests.browser
        admin = access.OperatorAccessPostgresTests.admin
        create = access.OperatorAccessPostgresTests.create
        ready_operator = access.OperatorAccessPostgresTests.ready_operator
        tearDown = access.OperatorAccessPostgresTests.tearDown

        def setUp(self):
            access.OperatorAccessPostgresTests.setUp(self)
            with self.database_engine.begin() as c:
                c.execute(text("""INSERT INTO control_tower_assets(asset_key,asset_id,site_id,first_seen_at,last_seen_at)
                    VALUES ('key-a','asset-a','site-a',now(),now()), ('key-b','asset-b','site-b',now(),now())"""))
            self.administrator = self.admin()
            self.artifact = json.loads(cyclonedx([]))["metadata"]["component"]["hashes"][0]["content"]
            self.revision = 0

        def test_unhandled_protected_fault_is_constant_no_store(self):
            from unittest.mock import patch

            with patch("app.license_policy_api.read_policy",
                       side_effect=RuntimeError("synthetic protected fault marker")):
                reply = self.administrator.call("POST", self.url())
            self.assertEqual(reply.status, 500)
            self.assertEqual(reply.header("Cache-Control"), "no-store")
            self.assertEqual(reply.body, {"detail": "internal server error"})
            reply = self.administrator.call("POST", self.url())
            self.assertEqual(reply.status, 200)
            self.assertEqual(reply.header("Cache-Control"), "no-store")

        # ----- helpers -----------------------------------------------------

        def url(self, site="site-a", suffix=""):
            return BASE.format(site=site) + suffix

        def declare(self, site, asset, components, version):
            body = json.loads(cyclonedx(components, version=version))
            reply = self.administrator.call("POST", f"/sites/{site}/sbom/{asset}/{self.artifact}/import", body)
            self.assertEqual(reply.status, 200, reply.body)

        def approve(self, rules, site="site-a"):
            proposed = self.administrator.call("POST", self.url(site, "/proposals"),
                                               {"expected_revision": self.revision, "rules": rules})
            self.assertEqual(proposed.status, 200, proposed.body)
            self.revision = proposed.body["revision"]
            approved = self.administrator.call("POST", self.url(site, f"/revisions/{self.revision}/approve"),
                                               {"digest": proposed.body["digest"]})
            self.assertEqual(approved.status, 200, approved.body)
            return approved.body

        def evaluate(self, site="site-a", who=None):
            reply = (who or self.administrator).call("POST", self.url(site, "/evaluate"))
            self.assertEqual(reply.status, 200, reply.body)
            return reply.body

        def findings(self, who=None, site="site-a"):
            reply = (who or self.administrator).call("POST", self.url(site, "/findings"))
            self.assertEqual(reply.status, 200, reply.body)
            return {f["component"]: f for f in reply.body["findings"]}

        def count(self, sql, **params):
            with self.database_engine.connect() as c:
                return c.execute(text(sql), params).scalar()

        # ----- tests -------------------------------------------------------

        def test_packaged_migration_matches_the_reviewed_contract(self):
            from app.schema_migrations import database_schema_status, discover_migrations

            status = database_schema_status(self.database_engine)
            migrations = discover_migrations()
            # The license policy migration keeps its identity; the asset GUID migration 0031 is the current head.
            self.assertEqual((migrations[28].version, migrations[28].identifier), (29, "0029_license_policy"))
            latest = migrations[-1]
            self.assertEqual(latest.identifier, "0031_asset_guid")
            self.assertEqual((status.state, status.current_version, status.checksum_integrity, status.failure_code),
                             ("ready", latest.version, "verified", None))

        def test_policy_requires_explicit_review_before_it_applies(self):
            _, viewer = self.ready_operator(self.administrator, "lpviewer", site="site-a")
            rules = {"deny": ["GPL-3.0-only"], "allow": ["MIT"]}
            body = {"expected_revision": 0, "rules": rules}
            self.assertEqual(viewer.call("POST", self.url(suffix="/proposals"), body).status, 403)
            self.assertEqual(self.administrator.call("POST", self.url(suffix="/proposals"), body, csrf=False).status, 403)
            self.assertEqual(self.administrator.call("POST", self.url("site-z", "/proposals"), body).status, 404)
            for bad in ({"expected_revision": 0, "rules": {"deny": ["MIT OR GPL-3.0-only"]}},
                        {"expected_revision": 0, "rules": rules, "actor": "someone"},
                        {"expected_revision": -1, "rules": rules}):
                self.assertEqual(self.administrator.call("POST", self.url(suffix="/proposals"), bad).status, 422)
            proposed = self.administrator.call("POST", self.url(suffix="/proposals"), body).body
            self.assertEqual((proposed["revision"], proposed["state"]), (1, "proposed"))
            # Replaying the same expected revision is a conflict, not a second proposal.
            self.assertEqual(self.administrator.call("POST", self.url(suffix="/proposals"), body).status, 409)
            # Proposed rules do nothing until approved.
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)
            refused = self.administrator.call("POST", self.url(suffix="/evaluate"))
            self.assertEqual((refused.status, refused.body["code"]), (409, "no_approved_policy"))
            self.assertEqual(viewer.call("POST", self.url(suffix="/revisions/1/approve"),
                                         {"digest": proposed["digest"]}).status, 403)
            self.assertEqual(self.administrator.call("POST", self.url(suffix="/revisions/1/approve"),
                                                     {"digest": "0" * 64}).status, 409)
            approved = self.administrator.call("POST", self.url(suffix="/revisions/1/approve"),
                                               {"digest": proposed["digest"]})
            self.assertEqual(approved.body["state"], "approved")
            self.assertEqual(self.administrator.call("POST", self.url(suffix="/revisions/1/approve"),
                                                     {"digest": proposed["digest"]}).status, 409)
            view = viewer.call("POST", self.url())
            self.assertEqual(view.status, 200)
            self.assertEqual(view.header("Cache-Control"), "no-store")
            self.assertEqual((view.body["approved"]["revision"], view.body["approved"]["rules"]),
                             (1, {"deny": ["gpl-3.0-only"], "allow": ["mit"]}))
            self.assertNotIn("proposed_by", json.dumps(view.body))
            # A rejected proposal never replaces the approved policy.
            second = self.administrator.call("POST", self.url(suffix="/proposals"),
                                             {"expected_revision": 1, "rules": {"deny": ["MIT"]}}).body
            self.assertEqual(self.administrator.call("POST", self.url(suffix="/revisions/2/reject"),
                                                     {"digest": second["digest"], "reason": "too broad"}).status, 200)
            after = viewer.call("POST", self.url()).body
            self.assertEqual((after["approved"]["revision"], after["proposed"], after["latest_revision"]), (1, None, 2))
            # The next proposal names the latest revision of any state, rejected included.
            third = self.administrator.call("POST", self.url(suffix="/proposals"),
                                            {"expected_revision": after["latest_revision"], "rules": rules})
            self.assertEqual((third.status, third.body["revision"]), (200, 3))

        def test_idempotent_site_bound_findings_with_stable_provenance(self):
            self.approve({"deny": ["GPL-3.0-only", "AGPL-3.0-only"], "allow": ["MIT"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL]), ("lib-mit", "1.0.0", [MIT]),
                                               ("lib-pair", "1.0.0", [GPL, ("AGPL-3.0-only", "declared")])], 1)
            self.declare("site-b", "asset-b", [("lib-gpl", "1.0.0", [GPL])], 1)
            first = self.evaluate()
            self.assertEqual((first["opened"], first["policy_revision"], first["declarations"]), (2, 1, 1))
            self.assertEqual(first["verdicts"], {"denied": 2, "review": 0, "allowed": 1, "not-covered": 0,
                                                 "unresolved": 1})
            found = self.findings()
            self.assertEqual(set(found), {"pkg:generic/lib-gpl", "pkg:generic/lib-pair"})
            gpl = found["pkg:generic/lib-gpl"]
            self.assertEqual((gpl["status"], gpl["evidence_state"], gpl["denied_licenses"], gpl["asset_id"]),
                             ("open", "current", ["gpl-3.0-only"], "asset-a"))
            self.assertEqual(found["pkg:generic/lib-pair"]["denied_licenses"], ["agpl-3.0-only", "gpl-3.0-only"])
            self.assertEqual(gpl["evidence"][0]["artifact"], self.artifact)
            # Another site's identical component and policy-less site produce nothing.
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_findings WHERE site_id='site-b'"), 0)
            nothing = self.administrator.call("POST", self.url("site-b", "/evaluate"))
            self.assertEqual((nothing.status, nothing.body["code"]), (409, "no_approved_policy"))
            events = self.count("SELECT count(*) FROM license_policy_finding_events")
            again = self.evaluate()
            self.assertEqual((again["opened"], again["updated"], again["unchanged"]), (0, 0, 2))
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_finding_events"), events)
            self.assertEqual(self.findings()["pkg:generic/lib-gpl"]["finding_key"], gpl["finding_key"])
            self.assertEqual(self.findings()["pkg:generic/lib-gpl"]["revision"], gpl["revision"])
            # A new version of the same component keeps the same finding and records the new evidence.
            self.declare("site-a", "asset-a", [("lib-gpl", "1.1.0", [GPL]), ("lib-mit", "1.0.0", [MIT]),
                                               ("lib-pair", "1.0.0", [GPL, ("AGPL-3.0-only", "declared")])], 2)
            changed = self.evaluate()
            self.assertEqual((changed["opened"], changed["updated"]), (0, 2))
            upgraded = self.findings()["pkg:generic/lib-gpl"]
            self.assertEqual((upgraded["finding_key"], upgraded["versions"]), (gpl["finding_key"], ["1.1.0"]))
            self.assertEqual(upgraded["first_seen_at"], gpl["first_seen_at"])
            self.assertEqual(upgraded["first_policy_revision"], 1)

        def test_absence_never_closes_and_closure_is_explicit_reviewed_and_current(self):
            _, viewer = self.ready_operator(self.administrator, "lpviewer2", site="site-a")
            _, reviewer = self.ready_operator(self.administrator, "lpreviewer", site="site-a", role="reviewer")
            self.approve({"deny": ["GPL-3.0-only"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)
            self.evaluate()
            finding = self.findings(viewer)["pkg:generic/lib-gpl"]
            close = self.url(suffix=f"/findings/{finding['finding_key']}/close")
            body = {"expected_revision": finding["revision"], "reason": "package removed"}
            self.assertEqual(viewer.call("POST", close, body).status, 403)
            still = reviewer.call("POST", close, body)
            self.assertEqual((still.status, still.body["code"]), (409, "denied_in_current_evidence"))
            # The package disappears from the declaration: the finding stays open.
            self.declare("site-a", "asset-a", [("lib-mit", "1.0.0", [MIT])], 2)
            absent = self.evaluate()
            self.assertEqual(absent["not_current"], 1)
            gone = self.findings(viewer)["pkg:generic/lib-gpl"]
            self.assertEqual((gone["status"], gone["evidence_state"]), ("open", "not_current"))
            # Evidence that changed after the evaluation cannot support closure.
            self.declare("site-a", "asset-a", [("lib-mit", "1.0.1", [MIT])], 3)
            stale = reviewer.call("POST", close, dict(body, expected_revision=gone["revision"]))
            self.assertEqual((stale.status, stale.body["code"]), (409, "evaluation_stale"))
            self.evaluate()
            gone = self.findings(viewer)["pkg:generic/lib-gpl"]
            self.assertEqual(reviewer.call("POST", close, dict(body, expected_revision=gone["revision"] + 1)).status, 409)
            self.assertEqual(reviewer.call("POST", close, {"expected_revision": gone["revision"]}).status, 422)
            closed = reviewer.call("POST", close, dict(body, expected_revision=gone["revision"]))
            self.assertEqual(closed.status, 200, closed.body)
            self.assertEqual((closed.body["status"], closed.body["close_reason"]), ("closed", "package removed"))
            self.assertEqual(reviewer.call("POST", close, dict(body, expected_revision=closed.body["revision"])).status,
                             409)
            # Reintroduced: the same finding reopens.
            self.declare("site-a", "asset-a", [("lib-gpl", "2.0.0", [GPL])], 4)
            self.assertEqual(self.evaluate()["reopened"], 1)
            back = self.findings(viewer)["pkg:generic/lib-gpl"]
            self.assertEqual((back["finding_key"], back["status"], back["evidence_state"]),
                             (finding["finding_key"], "open", "current"))
            actions = [r[0] for r in self.rows_of("SELECT action FROM license_policy_finding_events "
                                                  "WHERE finding_key=:k ORDER BY event_id", k=finding["finding_key"])]
            self.assertEqual(actions, ["opened", "not_current", "closed", "reopened"])

        def test_revoked_grant_and_foreign_site_are_denied(self):
            summary, viewer = self.ready_operator(self.administrator, "lpviewer3", site="site-a")
            self.approve({"deny": ["GPL-3.0-only"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)
            self.evaluate()
            self.assertEqual(len(self.findings(viewer)), 1)
            for path in ("", "/findings"):
                self.assertEqual(viewer.call("POST", self.url("site-b", path)).status, 404)
            self.assertEqual(viewer.call("POST", self.url(suffix="/findings"), csrf=False).status, 403)
            key = next(iter(self.findings(viewer).values()))["finding_key"]
            foreign = self.administrator.call("POST", self.url("site-b", f"/findings/{key}/close"),
                                              {"expected_revision": 1, "reason": "x"})
            self.assertEqual(foreign.status, 404)
            revoked = self.administrator.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants/site-a/revoke",
                                              {"expected_revision": summary["revision"]})
            self.assertEqual(revoked.status, 200, revoked.body)
            self.assertEqual(viewer.call("POST", self.url(suffix="/findings")).status, 404)
            self.assertEqual(viewer.call("POST", self.url()).status, 404)

        def test_untrusted_input_cannot_drive_evaluation_or_closure(self):
            self.approve({"deny": ["GPL-3.0-only"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)
            # Evaluation takes no client evidence at all.
            supplied = self.administrator.call("POST", self.url(suffix="/evaluate"), {"declarations": []})
            self.assertEqual(supplied.status, 400)
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_findings"), 0)
            self.evaluate()
            key = next(iter(self.findings().values()))["finding_key"]
            for bad in ({"expected_revision": 1, "reason": "x", "status": "closed"},
                        {"expected_revision": 1, "reason": "x" * 501},
                        {"expected_revision": 1, "reason": "line\u0000break"}):
                reply = self.administrator.call("POST", self.url(suffix=f"/findings/{key}/close"), bad)
                self.assertEqual(reply.status, 422, bad)
            self.assertEqual(self.administrator.call("POST", self.url(suffix="/findings/not-a-key/close"),
                                                     {"expected_revision": 1, "reason": "x"}).status, 400)
            # Tampered stored rules are refused rather than evaluated.
            with self.database_engine.begin() as c:
                c.execute(text("ALTER TABLE license_policy_revisions DISABLE TRIGGER USER"))
                c.execute(text("UPDATE license_policy_revisions SET rules='{\"allow\":[],\"deny\":[\"mit\"]}'"))
                c.execute(text("ALTER TABLE license_policy_revisions ENABLE TRIGGER USER"))
            tampered = self.administrator.call("POST", self.url(suffix="/evaluate"))
            self.assertEqual((tampered.status, tampered.body["code"]), (409, "policy_integrity"))

        # ----- revocation versus mutation ordering --------------------------

        def closable_finding(self):
            """An open finding whose denied license left the current declarations: closable by a reviewer."""
            self.approve({"deny": ["GPL-3.0-only"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)
            self.evaluate()
            self.declare("site-a", "asset-a", [("lib-mit", "1.0.0", [MIT])], 2)
            self.evaluate()
            return next(iter(self.findings().values()))

        def persisted(self):
            """Everything a license policy mutation can write."""
            return (self.rows_of("SELECT finding_key, status, revision FROM license_policy_findings ORDER BY 1"),
                    self.count("SELECT count(*) FROM license_policy_finding_events"),
                    self.count("SELECT count(*) FROM license_policy_evaluations"),
                    self.count("SELECT count(*) FROM license_policy_revisions"))

        def mark_license_transactions(self):
            """Tag the connection of each license policy transaction once it holds the site lock."""
            from unittest.mock import patch

            from app import license_policy_store

            real = license_policy_store._lock

            def marked(conn, site_id):
                real(conn, site_id)
                conn.info["oaw_test_license_policy"] = True

            return patch("app.license_policy_store._lock", side_effect=marked)

        def lock_waiters(self):
            with self.database_engine.connect() as c:
                return c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() "
                                      "AND wait_event_type='Lock' AND pid<>pg_backend_pid()")).scalar_one()

        def race_revocation_against_commit(self, mutate, revoke):
            """Start ``revoke`` once the mutation has finished every statement, its authorization included, and
            is about to COMMIT. Report whether the revocation could commit before the mutation did."""
            import time

            from sqlalchemy import event

            state, replies = {}, {}

            def run_revoke():
                replies["revoke"] = revoke()

            revoker = threading.Thread(target=run_revoke)

            def before_commit(conn):
                if state or not conn.info.pop("oaw_test_license_policy", False):
                    return
                revoker.start()
                deadline = time.monotonic() + 15
                while revoker.is_alive() and not self.lock_waiters() and time.monotonic() < deadline:
                    time.sleep(0.02)
                state["revocation_committed_first"] = not revoker.is_alive()
                state["revocation_waiting"] = revoker.is_alive() and self.lock_waiters() > 0

            event.listen(self.database_engine, "commit", before_commit)
            try:
                with self.mark_license_transactions():
                    replies["mutate"] = mutate()
            finally:
                event.remove(self.database_engine, "commit", before_commit)
                if revoker.is_alive() or revoker.ident is not None:
                    revoker.join(30)
            self.assertTrue(state, "the mutation never reached commit")
            self.assertFalse(revoker.is_alive(), "the revocation never completed")
            return state, replies

        def test_grant_revocation_waits_for_a_closure_that_holds_its_authority(self):
            summary, reviewer = self.ready_operator(self.administrator, "lprace1", site="site-a", role="reviewer")
            gone = self.closable_finding()
            close = self.url(suffix=f"/findings/{gone['finding_key']}/close")
            body = {"expected_revision": gone["revision"], "reason": "package removed"}
            state, replies = self.race_revocation_against_commit(
                lambda: reviewer.call("POST", close, body),
                lambda: self.administrator.call(
                    "POST", f"/admin/operators/{summary['operator_id']}/site-grants/site-a/revoke",
                    {"expected_revision": summary["revision"]}))
            # The closure was authorized under row locks the revocation needs, so the revocation cannot
            # commit between that authorization and the closure's commit: it waits, then succeeds.
            self.assertEqual(state, {"revocation_committed_first": False, "revocation_waiting": True})
            self.assertEqual(replies["mutate"].status, 200, replies["mutate"].body)
            self.assertEqual(replies["revoke"].status, 200, replies["revoke"].body)
            self.assertEqual(self.count("SELECT count(*) FROM operator_site_grants WHERE operator_id=:o",
                                        o=summary["operator_id"]), 0)
            # From then on the operator is refused and nothing more is written.
            before = self.persisted()
            again = reviewer.call("POST", close, dict(body, expected_revision=gone["revision"] + 1))
            self.assertEqual(again.status, 404, again.body)
            self.assertEqual(self.persisted(), before)

        def test_administrator_demotion_waits_for_an_evaluation_that_holds_its_authority(self):
            summary, second = self.ready_operator(self.administrator, "lprace2", administrator=True)
            self.approve({"deny": ["GPL-3.0-only"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)
            state, replies = self.race_revocation_against_commit(
                lambda: second.call("POST", self.url(suffix="/evaluate")),
                lambda: self.administrator.call("POST", f"/admin/operators/{summary['operator_id']}/administrator",
                                                {"expected_revision": summary["revision"], "administrator": False}))
            self.assertEqual(state, {"revocation_committed_first": False, "revocation_waiting": True})
            self.assertEqual(replies["mutate"].status, 200, replies["mutate"].body)
            self.assertEqual(replies["revoke"].status, 200, replies["revoke"].body)
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_evaluations"), 1)
            before = self.persisted()
            # No longer an administrator and holding no grant: the site is invisible to them.
            refused = second.call("POST", self.url(suffix="/evaluate"))
            self.assertEqual(refused.status, 404, refused.body)
            self.assertEqual(self.persisted(), before)

        def revoke_inside_transaction(self, revoke):
            """Run ``revoke`` to completion after the mutation passed its entry checks and took the site lock,
            before its in-transaction authorization: the revocation commits first."""
            from unittest.mock import patch

            from app import license_policy_store

            real, done = license_policy_store._lock, []

            def lock_then_revoke(conn, site_id):
                real(conn, site_id)
                if not done:
                    done.append(revoke())

            return patch("app.license_policy_store._lock", side_effect=lock_then_revoke), done

        def test_revocation_committed_inside_a_closure_denies_it_and_persists_nothing(self):
            summary, reviewer = self.ready_operator(self.administrator, "lprace3", site="site-a", role="reviewer")
            gone = self.closable_finding()
            before = self.persisted()
            patcher, done = self.revoke_inside_transaction(lambda: self.administrator.call(
                "POST", f"/admin/operators/{summary['operator_id']}/site-grants/site-a/revoke",
                {"expected_revision": summary["revision"]}))
            with patcher:
                reply = reviewer.call("POST", self.url(suffix=f"/findings/{gone['finding_key']}/close"),
                                      {"expected_revision": gone["revision"], "reason": "removed"})
            self.assertEqual(done[0].status, 200, done[0].body)
            self.assertEqual((reply.status, reply.body.get("detail")), (404, "site not found"), reply.body)
            self.assertEqual(self.persisted(), before)
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_finding_events WHERE action='closed'"), 0)

        def test_session_revoked_inside_a_proposal_denies_it_and_persists_nothing(self):
            summary, second = self.ready_operator(self.administrator, "lprace4", administrator=True)
            before = self.persisted()
            patcher, done = self.revoke_inside_transaction(lambda: self.administrator.call(
                "POST", f"/admin/operators/{summary['operator_id']}/sessions/revoke", {"reason": "lost device"}))
            with patcher:
                reply = second.call("POST", self.url(suffix="/proposals"),
                                    {"expected_revision": 0, "rules": {"deny": ["GPL-3.0-only"]}})
            self.assertIn(done[0].status, (200, 204), done[0].body)
            self.assertEqual((reply.status, reply.code), (401, "session_expired"), reply.body)
            self.assertEqual(self.persisted(), before)

        def test_demotion_inside_an_evaluation_denies_it_and_persists_nothing(self):
            summary, second = self.ready_operator(self.administrator, "lprace5", administrator=True)
            self.approve({"deny": ["GPL-3.0-only"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)
            before = self.persisted()
            patcher, done = self.revoke_inside_transaction(lambda: self.administrator.call(
                "POST", f"/admin/operators/{summary['operator_id']}/administrator",
                {"expected_revision": summary["revision"], "administrator": False}))
            with patcher:
                reply = second.call("POST", self.url(suffix="/evaluate"))
            self.assertEqual(done[0].status, 200, done[0].body)
            self.assertEqual((reply.status, reply.code), (401, "session_expired"), reply.body)
            self.assertEqual(self.persisted(), before)

        def test_a_stored_declaration_the_parser_refuses_is_a_conflict(self):
            from unittest.mock import patch

            self.approve({"deny": ["GPL-3.0-only"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)
            with patch("app.license_policy_store.normalize_sbom", side_effect=ValueError("refused")):
                reply = self.administrator.call("POST", self.url(suffix="/evaluate"))
            self.assertEqual((reply.status, reply.body["code"]), (409, "evidence_integrity"))

        def test_rows_cannot_be_inserted_or_rewritten_around_review(self):
            self.approve({"deny": ["GPL-3.0-only"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)
            self.evaluate()
            for statement, message in (
                ("INSERT INTO license_policy_revisions(site_id,revision,state,rules,digest,proposed_by,decided_at) "
                 "VALUES ('site-a',9,'approved','{}','" + "0" * 64 + "','x',now())", "must be proposed"),
                ("INSERT INTO license_policy_findings(site_id,finding_key,asset_key,asset_id,component,denied_licenses,"
                 "status,evidence_state,evidence,first_policy_revision,last_policy_revision,closed_at,close_reason,"
                 "closed_by) VALUES ('site-a','" + "1" * 64 + "','k','a','c','[]','closed','not_current','{}',1,1,"
                 "now(),'r','x')", "must open"),
                ("UPDATE license_policy_findings SET component='pkg:generic/other'", "identity is immutable"),
                ("UPDATE license_policy_findings SET denied_licenses='[]'", "identity is immutable"),
                ("UPDATE license_policy_findings SET first_seen_at=now() - interval '1 day'", "identity is immutable"),
                ("UPDATE license_policy_findings SET status='closed', evidence_state='not_current', closed_at=now(), "
                 "close_reason='r'", "closure requires"),
            ):
                with self.subTest(statement=statement), self.assertRaises(DBAPIError) as error:
                    with self.database_engine.begin() as c:
                        c.execute(text(statement))
                self.assertIn(message, str(error.exception))

        def test_history_is_append_only_and_authorization_failure_rolls_back(self):
            from app.license_policy_store import evaluate_site

            self.approve({"deny": ["GPL-3.0-only"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)

            def refuse(conn):
                # Authorization runs on the mutation's own open transaction, never a separate one.
                self.assertTrue(conn.in_transaction())
                raise PermissionError("grant revoked")

            with self.assertRaises(PermissionError):
                evaluate_site("site-a", actor=self.admin_id, authorize=refuse)
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_findings"), 0)
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_evaluations"), 0)
            self.evaluate()
            for statement, message in (("UPDATE license_policy_finding_events SET action='closed'", "append-only"),
                                       ("DELETE FROM license_policy_finding_events", "append-only"),
                                       ("DELETE FROM license_policy_evaluations", "append-only"),
                                       ("UPDATE license_policy_revisions SET rules='{}'", "immutable"),
                                       ("DELETE FROM license_policy_revisions", "retained"),
                                       ("DELETE FROM license_policy_findings", "retained")):
                with self.subTest(statement=statement), self.assertRaises(DBAPIError) as error:
                    with self.database_engine.begin() as c:
                        c.execute(text(statement))
                self.assertIn(message, str(error.exception))

        def test_concurrent_evaluations_open_exactly_one_finding(self):
            from app.license_policy_store import evaluate_site

            self.approve({"deny": ["GPL-3.0-only"]})
            self.declare("site-a", "asset-a", [("lib-gpl", "1.0.0", [GPL])], 1)
            results, errors = [], []

            def run():
                try:
                    results.append(evaluate_site("site-a", actor=self.admin_id, authorize=lambda conn: None))
                except Exception as exc:  # noqa: BLE001 - surfaced by the assertion below
                    errors.append(exc)

            threads = [threading.Thread(target=run) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(30)
            self.assertEqual(errors, [])
            self.assertEqual(sum(r["opened"] for r in results), 1)
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_findings"), 1)
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_finding_events WHERE action='opened'"), 1)

        def rows_of(self, sql, **params):
            with self.database_engine.connect() as c:
                return c.execute(text(sql), params).all()

        def test_p_browser_seed_contract(self):
            """The standalone real-API browser seed, run end to end against this fixture's mounted application.

            Pins the records, roles and server answers ``workspaces.browser.mjs`` relies on with ``OAW_P_REAL_API=1``,
            then walks the browser check's own sequence through the mounted routes and pins its final durable state.
            """
            import io
            import stat
            import tempfile
            from contextlib import redirect_stderr, redirect_stdout
            from unittest.mock import patch

            from sqlalchemy.engine import make_url

            oa = access.oa
            frontend = "http://127.0.0.1:3314"
            trusted = {oa.TRUSTED_ORIGINS_ENV: f"{access.ORIGIN},{frontend}"}
            site_a, site_b = P_BROWSER_SITE, P_BROWSER_FOREIGN_SITE
            primary, foreign = BASE.format(site=site_a), BASE.format(site=site_b)

            def rows(sql, **params):
                with self.database_engine.connect() as c:
                    return [dict(row) for row in c.execute(text(sql), params).mappings().all()]

            tables = ("sites", "control_tower_assets", "operator_accounts", "operator_site_grants", "operator_sessions",
                      "sbom_events", "license_policy_revisions", "license_policy_findings",
                      "license_policy_evaluations", "license_policy_finding_events")

            def snapshot():
                return {table: self.count(f"SELECT count(*) FROM {table}") for table in tables}

            def license_state():
                return (rows("SELECT site_id, revision, state, digest FROM license_policy_revisions ORDER BY 1, 2"),
                        rows("SELECT site_id, finding_key, status, evidence_state, revision FROM license_policy_findings "
                             "ORDER BY 1, 2"),
                        self.count("SELECT count(*) FROM license_policy_evaluations"),
                        self.count("SELECT count(*) FROM license_policy_finding_events"))

            # This suite's fixture leaves its newly created database undeclared; this test alone declares it, the
            # same fixture-owned database the seed requires.
            with self.admin_engine.connect() as connection:
                connection.exec_driver_sql(f"ALTER DATABASE \"{self.database_name}\" "
                                           "SET openassetwatch.isolation = 'isolated-laboratory'")
            database_url = self.database_engine.url.render_as_string(hide_password=False)
            before = snapshot()
            scratch = tempfile.TemporaryDirectory()
            self.addCleanup(scratch.cleanup)

            def seed_dir(name):
                directory = Path(scratch.name) / name
                directory.mkdir(mode=0o700)
                password_path = directory / "administrator-password"
                descriptor = os.open(password_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(access.ADMIN_PASSWORD + "\n")
                self.assertEqual(stat.S_IMODE(password_path.stat().st_mode), 0o600)
                return directory

            first = seed_dir("first")
            env = {P_BROWSER_STANDALONE_FLAG: "1", "DATABASE_URL": database_url, "OAW_P_API_BASE": self.server.base,
                   "OAW_P_FRONTEND_ORIGIN": frontend, "OAW_P_ADMINISTRATOR": "admin", "OAW_P_SEED_DIR": str(first)}

            def standalone(**overrides):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err), patch.dict(os.environ, trusted):
                    code = p_browser_standalone_seed({**env, **overrides})
                return code, out.getvalue(), err.getvalue()

            def unchanged():
                self.assertEqual(snapshot(), before)
                self.assertEqual(sorted(path.name for path in first.iterdir()), ["administrator-password"])

            # Refused before any change: no opt-in, a non-loopback or non-http API, frontend or database, missing inputs.
            foreign_database = make_url(database_url).set(host="db.invalid").render_as_string(hide_password=False)
            for overrides in ({P_BROWSER_STANDALONE_FLAG: "0"}, {P_BROWSER_STANDALONE_FLAG: ""},
                              {"OAW_P_API_BASE": "http://192.0.2.1:8000"}, {"OAW_P_API_BASE": "https://127.0.0.1:8000"},
                              {"OAW_P_API_BASE": "http://127.0.0.1"}, {"OAW_P_FRONTEND_ORIGIN": access.ORIGIN},
                              {"OAW_P_FRONTEND_ORIGIN": frontend + "/path"},
                              {"OAW_P_FRONTEND_ORIGIN": "http://user@127.0.0.1:3314"},
                              {"OAW_P_FRONTEND_ORIGIN": self.server.base}, {"DATABASE_URL": foreign_database},
                              {"OAW_P_SEED_DIR": str(first / "missing")}, {"OAW_P_SEED_DIR": "relative-seed"},
                              {"OAW_P_ADMINISTRATOR": ""}, {"OAW_P_ADMINISTRATOR": "someone-else"}):
                with self.subTest(refused=overrides):
                    code, out, err = standalone(**overrides)
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("nothing was changed", err)
            unchanged()
            # A database that is not declared an isolated laboratory is refused before any change.
            with self.admin_engine.connect() as connection:
                connection.exec_driver_sql(f'ALTER DATABASE "{self.database_name}" RESET openassetwatch.isolation')
            try:
                code, out, err = standalone()
                self.assertEqual((code, out), (2, ""))
                self.assertIn("not declared an isolated laboratory", err)
            finally:
                with self.admin_engine.connect() as connection:
                    connection.exec_driver_sql(f"ALTER DATABASE \"{self.database_name}\" "
                                               "SET openassetwatch.isolation = 'isolated-laboratory'")
            unchanged()

            code, out, err = standalone()
            self.assertEqual((code, err), (0, ""), err)
            manifest_path, credentials_path = first / "manifest.json", first / "credentials.json"
            manifest_bytes = manifest_path.read_bytes()
            self.assertEqual(json.loads(out), {"result": "seeded", "contract": P_BROWSER_SEED_CONTRACT,
                                               "manifest": str(manifest_path),
                                               "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                                               "credentials": str(credentials_path)})
            if os.name == "posix":
                for path in (manifest_path, credentials_path):
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path.name)
            credentials = json.loads(credentials_path.read_text("utf-8"))
            self.assertEqual(sorted(credentials), ["administrator", "reviewer", "step_up", "viewer"])
            self.assertEqual({role: credentials[role]["username"] for role in ("administrator", *P_BROWSER_ROLES)},
                             {"administrator": "admin", **P_BROWSER_ROLES})
            token = credentials["step_up"]["session_token"]
            self.assertEqual(sorted(credentials["step_up"]), ["role", "session_token"])
            self.assertEqual(credentials["step_up"]["role"], "administrator")
            generated = [credentials[role]["password"] for role in P_BROWSER_ROLES]
            self.assertEqual(len(set(generated)), len(generated))
            for secret in (*generated, access.ADMIN_PASSWORD, token):
                self.assertNotIn(secret, out)
                self.assertNotIn(secret, manifest_bytes.decode())

            # Seeding twice is refused before any change: the same output files, or the seeded records, already exist.
            seeded = snapshot()
            code, out, err = standalone()
            self.assertEqual((code, out), (2, ""))
            self.assertIn("seed output already exists", err)
            code, out, err = standalone(OAW_P_SEED_DIR=str(seed_dir("second")))
            self.assertEqual((code, out), (2, ""))
            self.assertIn("already holds synthetic seed records", err)
            self.assertEqual(snapshot(), seeded)

            # The manifest names exactly the server-generated records; the database holds exactly those.
            accounts = {row["username"]: row for row in rows(
                "SELECT operator_id, username, status, administrator, must_change_password FROM operator_accounts")}
            self.assertEqual(sorted(accounts), sorted(["admin", *P_BROWSER_ROLES.values()]))
            for username in P_BROWSER_ROLES.values():
                self.assertEqual((accounts[username]["status"], accounts[username]["administrator"],
                                  accounts[username]["must_change_password"]), ("active", False, False), username)
            operator_id = {role: accounts[username]["operator_id"] for role, username in P_BROWSER_ROLES.items()}
            self.assertEqual(rows("SELECT operator_id, site_id, role FROM operator_site_grants ORDER BY role"),
                             [{"operator_id": operator_id[role], "site_id": site_a, "role": role}
                              for role in ("reviewer", "viewer")])
            self.assertEqual(rows("SELECT site_id, name FROM sites WHERE site_id LIKE 'p-browser-%' ORDER BY 1"),
                             [{"site_id": s, "name": n} for s, n in P_BROWSER_SITE_NAMES.items()])
            self.assertEqual(rows("SELECT site_id, asset_key, asset_id FROM control_tower_assets "
                                  "WHERE site_id LIKE 'p-browser-%' ORDER BY 1"),
                             [{"site_id": s, "asset_key": k, "asset_id": a} for s, (k, a) in P_BROWSER_ASSETS.items()])
            self.assertEqual(rows("SELECT site_id, generation FROM sbom_events WHERE site_id LIKE 'p-browser-%' "
                                  "ORDER BY 1, 2"),
                             [{"site_id": site_a, "generation": 1}, {"site_id": site_a, "generation": 2},
                              {"site_id": site_b, "generation": 1}])
            revisions = rows("SELECT site_id, revision, state, digest, decision_reason, proposed_by, decided_by "
                             "FROM license_policy_revisions WHERE site_id LIKE 'p-browser-%'")
            self.assertEqual(len(revisions), 1)
            seed_revision = revisions[0]
            self.assertEqual({k: seed_revision[k] for k in ("site_id", "revision", "state", "decision_reason",
                                                            "proposed_by", "decided_by")},
                             {"site_id": site_a, "revision": 1, "state": "approved",
                              "decision_reason": P_BROWSER_SEED_APPROVAL, "proposed_by": self.admin_id,
                              "decided_by": self.admin_id})
            self.assertEqual(rows("SELECT site_id, policy_revision, declarations, operator_id FROM "
                                  "license_policy_evaluations WHERE site_id LIKE 'p-browser-%' ORDER BY evaluation_id"),
                             [{"site_id": site_a, "policy_revision": 1, "declarations": 1,
                               "operator_id": self.admin_id}] * 2)
            findings = rows("SELECT site_id, finding_key, asset_id, component, denied_licenses, status, evidence_state, "
                            "revision FROM license_policy_findings WHERE site_id LIKE 'p-browser-%'")
            self.assertEqual(len(findings), 1)
            retired = findings[0]
            self.assertEqual({k: v for k, v in retired.items() if k != "finding_key"},
                             {"site_id": site_a, "asset_id": "p-browser-asset-a",
                              "component": "pkg:generic/p-browser-retired", "denied_licenses": '["gpl-3.0-only"]',
                              "status": "open", "evidence_state": "not_current", "revision": 2})
            self.assertEqual([r["action"] for r in rows(
                "SELECT action FROM license_policy_finding_events WHERE finding_key=:k ORDER BY event_id",
                k=retired["finding_key"])], ["opened", "not_current"])
            # Sessions: the seeding session ended; exactly one administrator session, the step-up one, was aged.
            sessions = rows("SELECT session_id, token_digest, revoked_at, revocation_reason, "
                            "now() - authenticated_at AS age FROM operator_sessions WHERE operator_id=:o",
                            o=self.admin_id)
            step_up = [s for s in sessions if s["token_digest"] == oa.token_digest(token)]
            self.assertEqual(len(step_up), 1)
            self.assertIsNone(step_up[0]["revoked_at"])
            self.assertGreater(step_up[0]["age"], oa.RECENT_AUTHENTICATION)
            self.assertLess(step_up[0]["age"], oa.IDLE_TIMEOUT)
            self.assertEqual([s["session_id"] for s in sessions if s["age"] > oa.RECENT_AUTHENTICATION],
                             [step_up[0]["session_id"]], "Only the step-up session is older than recent authentication.")
            self.assertEqual([s["revocation_reason"] for s in sessions if s["revoked_at"] is not None], ["logout"],
                             "The seeding session was ended.")
            self.assertEqual(len(sessions), 3, "The fixture's own session, the seeding session and the step-up session.")

            manifest = json.loads(manifest_bytes)
            self.assertEqual(manifest, {
                "contract": P_BROWSER_SEED_CONTRACT, "synthetic": True, "frontend_origin": frontend,
                "api_base": self.server.base, "sites": {"primary": site_a, "foreign": site_b},
                "site_names": P_BROWSER_SITE_NAMES,
                "operators": {"administrator": {"username": "admin", "operator_id": self.admin_id, "administrator": True},
                              **{role: {"username": username, "operator_id": operator_id[role], "role": role,
                                        "site_id": site_a} for role, username in P_BROWSER_ROLES.items()}},
                "assets": {"primary": {"site_id": site_a, "asset_id": "p-browser-asset-a"},
                           "foreign": {"site_id": site_b, "asset_id": "p-browser-asset-b"}},
                "artifact": self.artifact,
                "declarations": {"primary": {"generation": 2, "components": ["pkg:generic/p-browser-network",
                                                                             "pkg:generic/p-browser-permissive"]},
                                 "foreign": {"generation": 1, "components": ["pkg:generic/p-browser-retired"]}},
                "policy": {"primary": {"latest_revision": 1, "approved": {
                    "revision": 1, "digest": seed_revision["digest"], "rules": {"deny": ["gpl-3.0-only"], "allow": ["mit"]}}},
                    "foreign": {"latest_revision": 0, "approved": None}},
                "evaluations": {"primary": 2, "foreign": 0},
                "findings": {"primary": [{"finding_key": retired["finding_key"], "asset_id": "p-browser-asset-a",
                                          "component": "pkg:generic/p-browser-retired",
                                          "denied_licenses": ["gpl-3.0-only"], "status": "open",
                                          "evidence_state": "not_current", "revision": 2, "versions": ["1.0.0"]}],
                             "foreign": []},
                "step_up": {"role": "administrator", "session_id": step_up[0]["session_id"],
                            "aged_seconds": int(P_BROWSER_STEP_UP_AGE.total_seconds())},
            })
            seeded_state = license_state()

            with patch.dict(os.environ, trusted):
                # Each role signs in through the trusted frontend origin with its generated password only.
                clients = {}
                for role in ("administrator", *P_BROWSER_ROLES):
                    entry = credentials[role]
                    with self.subTest(role=role):
                        refused = self.browser(origin=frontend).login(entry["username"], "not the seeded password")
                        self.assertEqual(refused.status, 401, refused.body)
                        client = self.browser(origin=frontend)
                        session = client.login(entry["username"], entry["password"])
                        self.assertEqual(session.status, 200, session.body)
                        self.assertFalse(session.body["account"]["must_change_password"])
                        grants = {(s["site_id"], s["role"]) for s in session.body["sites"]}
                        if role == "administrator":
                            self.assertIs(session.body["administrator"], True)
                            self.assertTrue({site_a, site_b} <= {s for s, _ in grants})
                        else:
                            self.assertIs(session.body["administrator"], False)
                            self.assertEqual(grants, {(site_a, role)})
                        clients[role] = client
                # The site chooser's source: each session lists only the sites it may read, with the seeded names.
                listed = {role: {s["site_id"]: s["name"] for s in clients[role].call("GET", "/sites").body["sites"]}
                          for role in clients}
                self.assertEqual({s: n for s, n in listed["administrator"].items() if s.startswith("p-browser-")},
                                 P_BROWSER_SITE_NAMES)
                for role in P_BROWSER_ROLES:
                    self.assertEqual(listed[role], {site_a: P_BROWSER_SITE_NAMES[site_a]}, role)

                # Reads for every role: private, no-store, the seeded policy and the one retired finding.
                for role, client in clients.items():
                    with self.subTest(read=role):
                        view = client.call("POST", primary)
                        self.assertEqual((view.status, view.header("Cache-Control")), (200, "no-store"))
                        self.assertEqual((view.body["latest_revision"], view.body["approved"]["revision"],
                                          view.body["approved"]["rules"], view.body["proposed"]),
                                         (1, 1, {"deny": ["gpl-3.0-only"], "allow": ["mit"]}, None))
                        # The backend answer carries the decision reason; the browser bridge must strip it.
                        self.assertEqual(view.body["approved"]["decision_reason"], P_BROWSER_SEED_APPROVAL)
                        listed_findings = client.call("POST", primary + "/findings")
                        self.assertEqual(listed_findings.header("Cache-Control"), "no-store")
                        self.assertEqual([{k: f[k] for k in manifest["findings"]["primary"][0]}
                                          for f in listed_findings.body["findings"]], manifest["findings"]["primary"])
                admin_view = clients["administrator"].call("POST", foreign).body
                self.assertEqual((admin_view["latest_revision"], admin_view["approved"], admin_view["proposed"]),
                                 (0, None, None))
                self.assertEqual(clients["administrator"].call("POST", foreign + "/findings").body["findings"], [])

                # Neither site role manages policy; the viewer cannot close; site B is invisible to both.
                digest = seed_revision["digest"]
                management = [("/proposals", {"expected_revision": 1, "rules": {"deny": ["MPL-2.0"], "allow": []}}),
                              ("/revisions/1/approve", {"digest": digest}),
                              ("/revisions/1/reject", {"digest": digest, "reason": "Refused probe"}),
                              ("/evaluate", None)]
                close_retired = f"/findings/{retired['finding_key']}/close"
                for role in P_BROWSER_ROLES:
                    client = clients[role]
                    for suffix, body in management:
                        with self.subTest(role=role, refused=suffix):
                            denied = client.call("POST", primary + suffix, body)
                            self.assertEqual((denied.status, denied.code, denied.header("Cache-Control")),
                                             (403, "permission_denied", "no-store"))
                    for path in (foreign, foreign + "/findings", foreign + close_retired):
                        with self.subTest(role=role, foreign=path):
                            hidden = client.call("POST", path, {"expected_revision": 2, "reason": "Probe"}
                                                 if path.endswith("/close") else None)
                            self.assertEqual((hidden.status, hidden.header("Cache-Control")), (404, "no-store"))
                viewer_close = clients["viewer"].call("POST", primary + close_retired,
                                                      {"expected_revision": 2, "reason": "Viewer probe"})
                self.assertEqual((viewer_close.status, viewer_close.code), (403, "permission_denied"))
                self.assertEqual(license_state(), seeded_state, "Reads and refusals changed nothing.")

                # The reviewer closes the retired finding: an explicit, reviewed closure of evidence no longer current.
                reviewer_reason = "Retired component removed from current declarations"
                closed = clients["reviewer"].call("POST", primary + close_retired,
                                                  {"expected_revision": 2, "reason": reviewer_reason})
                self.assertEqual((closed.status, closed.header("Cache-Control")), (200, "no-store"), closed.body)
                self.assertEqual((closed.body["status"], closed.body["close_reason"], closed.body["revision"]),
                                 ("closed", reviewer_reason, 3))
                self.assertNotIn("closed_by", closed.body)

                # The seeded step-up session: a real session, refused for management until the password is confirmed.
                step = self.browser(origin=frontend)
                step.cookies[oa.SESSION_COOKIE] = token
                current = step.call("GET", "/auth/session")
                self.assertEqual((current.status, current.body["account"]["operator_id"], current.body["administrator"]),
                                 (200, self.admin_id, True))
                stale_csrf = step.csrf
                proposal = {"expected_revision": 1, "rules": {"deny": ["GPL-3.0-only", "AGPL-3.0-only"],
                                                              "allow": ["MIT"]}}
                before_step_up = license_state()
                for suffix, body in (("/proposals", proposal), ("/evaluate", None)):
                    refused = step.call("POST", primary + suffix, body)
                    self.assertEqual((refused.status, refused.code, refused.header("Cache-Control")),
                                     (403, "recent_authentication_required", "no-store"), suffix)
                self.assertEqual(step.call("POST", primary).status, 200, "Reads need no recent sign-in.")
                wrong = "not the administrator passphrase"
                mistaken = step.call("POST", "/auth/reauthenticate", {"password": wrong})
                self.assertEqual((mistaken.status, mistaken.code), (401, "invalid_credentials"))
                self.assertNotIn(wrong.encode(), mistaken.raw)
                self.assertEqual((step.session_cookie, step.csrf), (token, stale_csrf), "A wrong password rotates nothing.")
                confirmed = step.call("POST", "/auth/reauthenticate", {"password": access.ADMIN_PASSWORD})
                self.assertEqual((confirmed.status, confirmed.header("Cache-Control")), (200, "no-store"), confirmed.body)
                self.assertNotIn(access.ADMIN_PASSWORD.encode(), confirmed.raw)
                self.assertNotEqual(step.session_cookie, token, "The session cookie rotated.")
                self.assertNotEqual(step.csrf, stale_csrf, "The CSRF token rotated.")
                self.assertEqual(license_state(), before_step_up, "Confirming the password submitted nothing.")
                abandoned = self.browser(origin=frontend)
                abandoned.cookies[oa.SESSION_COOKIE] = token
                self.assertEqual(abandoned.call("GET", "/auth/session").status, 401, "The aged token no longer works.")
                self.assertEqual(step.call("POST", primary + "/proposals", proposal, csrf=stale_csrf).code, "csrf_failed")

                # The explicit retry, then review of exactly the proposed digest, then evaluation.
                proposed = step.call("POST", primary + "/proposals", proposal)
                self.assertEqual(proposed.status, 200, proposed.body)
                self.assertEqual((proposed.body["revision"], proposed.body["state"], proposed.body["rules"]),
                                 (2, "proposed", {"deny": ["agpl-3.0-only", "gpl-3.0-only"], "allow": ["mit"]}))
                approved = step.call("POST", primary + "/revisions/2/approve", {"digest": proposed.body["digest"]})
                self.assertEqual((approved.status, approved.body["state"], approved.body["decision_reason"]),
                                 (200, "approved", None))
                evaluated = step.call("POST", primary + "/evaluate")
                self.assertEqual(evaluated.status, 200, evaluated.body)
                self.assertEqual({k: evaluated.body[k] for k in ("opened", "reopened", "updated", "not_current",
                                                                  "unchanged", "policy_revision", "declarations",
                                                                  "verdicts")},
                                 # The declaration's own unlicensed application component stays unresolved.
                                 {"opened": 1, "reopened": 0, "updated": 0, "not_current": 0, "unchanged": 0,
                                  "policy_revision": 2, "declarations": 1,
                                  "verdicts": {"denied": 1, "review": 0, "allowed": 1, "not-covered": 0,
                                               "unresolved": 1}})
                after = {f["component"]: f for f in step.call("POST", primary + "/findings").body["findings"]}
                network = after["pkg:generic/p-browser-network"]
                self.assertEqual((network["status"], network["evidence_state"], network["denied_licenses"],
                                  network["versions"], network["revision"]),
                                 ("open", "current", ["agpl-3.0-only"], ["2.0.0"], 1))
                kept = after["pkg:generic/p-browser-retired"]
                self.assertEqual((kept["status"], kept["close_reason"], kept["revision"]), ("closed", reviewer_reason, 3))
                # Current evidence cannot be closed; a finding of site A is unknown from site B.
                current_close = step.call("POST", primary + f"/findings/{network['finding_key']}/close",
                                          {"expected_revision": 1, "reason": "Probe"})
                self.assertEqual((current_close.status, current_close.code), (409, "denied_in_current_evidence"))
                cross = step.call("POST", foreign + f"/findings/{network['finding_key']}/close",
                                  {"expected_revision": 1, "reason": "Probe"})
                self.assertEqual((cross.status, cross.header("Cache-Control")), (404, "no-store"))

            # The final durable state the browser check reports.
            self.assertEqual(rows("SELECT site_id, revision, state FROM license_policy_revisions "
                                  "WHERE site_id LIKE 'p-browser-%' ORDER BY 1, 2"),
                             [{"site_id": site_a, "revision": 1, "state": "superseded"},
                              {"site_id": site_a, "revision": 2, "state": "approved"}])
            self.assertEqual(rows("SELECT component, status, evidence_state, revision, close_reason, closed_by "
                                  "FROM license_policy_findings WHERE site_id LIKE 'p-browser-%' ORDER BY component"),
                             [{"component": "pkg:generic/p-browser-network", "status": "open", "evidence_state": "current",
                               "revision": 1, "close_reason": None, "closed_by": None},
                              {"component": "pkg:generic/p-browser-retired", "status": "closed",
                               "evidence_state": "not_current", "revision": 3, "close_reason": reviewer_reason,
                               "closed_by": operator_id["reviewer"]}])
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_evaluations WHERE site_id=:s", s=site_a), 3)
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_revisions WHERE site_id=:s", s=site_b), 0)
            self.assertEqual(self.count("SELECT count(*) FROM license_policy_findings WHERE site_id=:s", s=site_b), 0)
            self.assertEqual([r["action"] for r in rows(
                "SELECT action FROM license_policy_finding_events WHERE finding_key=:k ORDER BY event_id",
                k=retired["finding_key"])], ["opened", "not_current", "closed"])


if __name__ == "__main__":
    unittest.main()
