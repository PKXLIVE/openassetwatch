"""Gated PostgreSQL tests for the AI data masking preview (EXPERIMENTAL).

They run with ``OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1`` against an
explicitly isolated, disposable PostgreSQL server, reusing the operator access
fixture: each test creates and drops its own database, seeds two sites
through the production write path, signs real operators in and calls the
real application over HTTP, where ``app.main`` registers the preview route.

``w_browser_standalone_seed`` seeds a disposable, laboratory-declared database for the opt-in real-API masking
preview browser check in ``frontend/tests/workspaces.browser.mjs`` (``OAW_W_REAL_API=1``; EXPERIMENTAL). Run it from
``backend`` as ``python -c "import sys; from tests.test_ai_masking_postgres import w_browser_standalone_seed as
seed; sys.exit(seed())"``. ``test_w_browser_seed_contract`` pins what it seeds and the server answers that check
relies on, end to end against the mounted production routes.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping
from unittest.mock import patch
from urllib.parse import urlsplit

from sqlalchemy import text

from tests import test_operator_access_postgres as operators

PATH = "/ai/masking/preview"
QUESTION = "Which vulnerable components and findings need attention on host-a?"

# ----- synthetic seed for the real-API masking preview browser check (EXPERIMENTAL) ------------------------------

W_BROWSER_SEED_CONTRACT = "oaw.w-ai-masking-browser-seed.v1"
W_BROWSER_SITE = "w-browser-a"
W_BROWSER_FOREIGN_SITE = "w-browser-b"
W_BROWSER_SITE_NAMES = {W_BROWSER_SITE: "W browser site A", W_BROWSER_FOREIGN_SITE: "W browser site B"}
# Site roles on site A only. The responder may ask the Advisor (advisor.query); the viewer may not.
W_BROWSER_ROLES = {"responder": "w-browser-responder", "viewer": "w-browser-viewer"}
# Synthetic evidence per site, written directly as the PostgreSQL fixtures do. No value is a substring of another,
# so the browser check can find each one alone in a page or a reply.
W_BROWSER_ASSETS = {
    "primary": {"site_id": W_BROWSER_SITE, "asset_key": "wa-key-01", "asset_id": "wa-asset-01",
                "hostname": "wa-host-01.example.test", "primary_ip": "10.88.0.21", "mac": "02:00:5e:88:00:21"},
    "foreign": {"site_id": W_BROWSER_FOREIGN_SITE, "asset_key": "wb-key-02", "asset_id": "wb-asset-02",
                "hostname": "wb-host-02.example.test", "primary_ip": "10.88.1.22", "mac": "02:00:5e:88:01:22"},
}
# The one scoped session-age fixture: a separate responder session signed in through the mounted route and then moved
# past the absolute session lifetime, so the browser meets a real expired session without a controlled clock.
W_BROWSER_EXPIRED_AGE = timedelta(hours=9)
W_BROWSER_STANDALONE_FLAG = "OAW_W_SYNTHETIC_VALIDATION"
W_BROWSER_FILES = ("manifest.json", "credentials.json")
_W_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


class WBrowserSeedError(RuntimeError):
    """A refused or failed seed step; the message names the step and status only, never a body or secret."""


def _w_loopback_origin(value: str | None) -> str:
    parts = urlsplit(value or "")
    try:
        port = parts.port
    except ValueError:
        port = None
    if parts.scheme != "http" or parts.hostname not in _W_LOOPBACK_HOSTS or port is None or parts.username \
            or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise WBrowserSeedError("only a loopback http origin with an explicit port is accepted")
    return f"http://{parts.hostname}:{port}"


def _w_unsafe_contents(connection: Any, administrator: str) -> str | None:
    """Why the database may not be seeded, or None. Reads only."""
    from app.operator_access import normalize_username

    keys = [asset["asset_key"] for asset in W_BROWSER_ASSETS.values()]
    assets = [asset["asset_id"] for asset in W_BROWSER_ASSETS.values()]
    if connection.execute(text("SELECT count(*) FROM sites WHERE site_id IN (:a, :b)"),
                          {"a": W_BROWSER_SITE, "b": W_BROWSER_FOREIGN_SITE}).scalar_one() \
            or connection.execute(text("SELECT count(*) FROM control_tower_assets WHERE site_id IN (:a, :b) "
                                       "OR asset_key IN (:ka, :kb) OR asset_id IN (:ia, :ib)"),
                                  {"a": W_BROWSER_SITE, "b": W_BROWSER_FOREIGN_SITE, "ka": keys[0], "kb": keys[1],
                                   "ia": assets[0], "ib": assets[1]}).scalar_one() \
            or connection.execute(text("SELECT count(*) FROM operator_accounts WHERE username IN (:r, :v)"),
                                  {"r": W_BROWSER_ROLES["responder"], "v": W_BROWSER_ROLES["viewer"]}).scalar_one():
        return "the database already holds synthetic seed records"
    accounts = connection.execute(text("SELECT username, administrator, status FROM operator_accounts")).all()
    if [tuple(row) for row in accounts] != [(normalize_username(administrator), True, "active")]:
        return "the database must hold exactly one account, the active administrator"
    return None


def seed_w_browser_dataset(engine: Any, api: Any, *, administrator: str, administrator_password: str,
                           passwords: Mapping[str, str], origin: str) -> tuple[dict[str, Any], str]:
    """Seed the masking preview records into a laboratory-declared database served by ``api``.

    Sites and their asset rows are synthetic data written directly, as the PostgreSQL fixtures do. Every operator,
    grant, sign-in, password change and sign-out goes through the real mounted routes with real sessions, CSRF and
    ``origin``. The only other direct write is the scoped session-age fixture on one dedicated responder session.
    Returns a manifest of server-generated identifiers, never a password or session token, and that session's token.
    """
    from app.advisory_store import laboratory_declared
    from app.operator_access import token_digest

    if set(passwords) != set(W_BROWSER_ROLES):
        raise WBrowserSeedError("a password is needed for exactly each seeded role")
    with engine.connect() as connection:
        if not laboratory_declared(connection):
            raise WBrowserSeedError("the database is not declared an isolated laboratory; nothing was seeded")

    def expect(reply: Any, status: int, step: str) -> Any:
        if reply.status != status:
            raise WBrowserSeedError(f"{step} answered {reply.status}, expected {status}")
        return reply.body

    # The administrator signs in through the trusted origin before anything is written.
    admin = operators.Browser(api, origin=origin)
    session = expect(admin.login(administrator, administrator_password), 200, "administrator sign-in")
    if not session["account"].get("operator_id") or session.get("administrator") is not True:
        raise WBrowserSeedError("the seeding account is not an active administrator")
    with engine.begin() as connection:
        if not laboratory_declared(connection):
            raise WBrowserSeedError("the database is not declared an isolated laboratory")
        for site_id, name in W_BROWSER_SITE_NAMES.items():
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES (:site, :name)"),
                               {"site": site_id, "name": name})
        for asset in W_BROWSER_ASSETS.values():
            connection.execute(text("INSERT INTO control_tower_assets(asset_key, asset_id, site_id, hostname, primary_ip, "
                                    "mac, first_seen_at, last_seen_at) VALUES (:asset_key, :asset_id, :site_id, "
                                    ":hostname, :primary_ip, :mac, now(), now())"), asset)

    operators_manifest: dict[str, Any] = {"administrator": {"username": administrator,
                                                            "operator_id": session["account"]["operator_id"],
                                                            "administrator": True}}
    for role, username in W_BROWSER_ROLES.items():
        temporary = secrets.token_urlsafe(24)
        summary = expect(admin.call("POST", "/admin/operators", {
            "username": username, "display_name": f"W browser {role}", "temporary_password": temporary,
            "administrator": False}), 201, f"create {role}")
        expect(admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants", {
            "expected_revision": summary["revision"], "site_id": W_BROWSER_SITE, "role": role}), 200, f"grant {role}")
        browser = operators.Browser(api, origin=origin)
        expect(browser.login(username, temporary), 200, f"{role} first sign-in")
        expect(browser.call("POST", "/auth/password", {"current_password": temporary,
                                                       "new_password": passwords[role]}), 200, f"{role} password")
        # The set-up session ends; the browser check signs in on its own.
        expect(browser.call("POST", "/auth/logout"), 204, f"{role} set-up sign-out")
        operators_manifest[role] = {"username": username, "operator_id": summary["operator_id"], "role": role,
                                    "site_id": W_BROWSER_SITE}

    # The scoped session-age fixture, on a dedicated responder session only. Every instant moves back together, so
    # the row keeps its own invariants and only its lifetime has passed.
    expired = operators.Browser(api, origin=origin)
    expect(expired.login(W_BROWSER_ROLES["responder"], passwords["responder"]), 200, "expired-session sign-in")
    token = expired.session_cookie
    if not token:
        raise WBrowserSeedError("the expired-session sign-in set no session")
    with engine.begin() as connection:
        if not laboratory_declared(connection):
            raise WBrowserSeedError("the database is not declared an isolated laboratory")
        aged = connection.execute(text(
            "UPDATE operator_sessions SET created_at = created_at - :age, authenticated_at = authenticated_at - :age, "
            "last_seen_at = last_seen_at - :age, idle_expires_at = idle_expires_at - :age, "
            "expires_at = expires_at - :age WHERE operator_id = :operator AND token_digest = :digest "
            "AND revoked_at IS NULL AND expires_at - :age < now() RETURNING session_id"),
            {"age": W_BROWSER_EXPIRED_AGE, "operator": operators_manifest["responder"]["operator_id"],
             "digest": token_digest(token)}).scalars().all()
        if len(aged) != 1:
            raise WBrowserSeedError("the expired session could not be aged")
    del expired
    # The seeding session ends; nothing it held is handed on.
    expect(admin.call("POST", "/auth/logout"), 204, "end the seeding session")

    manifest = {
        "contract": W_BROWSER_SEED_CONTRACT,
        "synthetic": True,
        "frontend_origin": origin,
        "api_base": api.base,
        "sites": {"primary": W_BROWSER_SITE, "foreign": W_BROWSER_FOREIGN_SITE},
        "site_names": dict(W_BROWSER_SITE_NAMES),
        "operators": operators_manifest,
        "assets": {key: dict(value) for key, value in W_BROWSER_ASSETS.items()},
        "expired": {"role": "responder", "session_id": aged[0],
                    "aged_seconds": int(W_BROWSER_EXPIRED_AGE.total_seconds())},
    }
    return manifest, token


def _w_write_private(path: Path, value: Any) -> str:
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def w_browser_standalone_seed(environ: Mapping[str, str] | None = None) -> int:
    """Seed a standalone validation backend for the real-API masking preview browser check (EXPERIMENTAL).

    Needs ``OAW_W_SYNTHETIC_VALIDATION=1``; a loopback ``DATABASE_URL`` naming the database the running backend
    serves, already migrated, laboratory-declared, holding no seeded records and only the administrator created by
    ``python -m app.operator_bootstrap``; ``OAW_W_API_BASE`` (that backend, loopback http); ``OAW_W_FRONTEND_ORIGIN``
    (loopback http, trusted by that backend); ``OAW_W_ADMINISTRATOR``; and ``OAW_W_SEED_DIR``, an existing absolute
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
        if env.get(W_BROWSER_STANDALONE_FLAG) != "1":
            raise WBrowserSeedError(f"set {W_BROWSER_STANDALONE_FLAG}=1 to seed a synthetic validation database")
        database = make_url(env.get("DATABASE_URL", ""))
        if database.host not in _W_LOOPBACK_HOSTS or not database.database:
            raise WBrowserSeedError("DATABASE_URL must name a database on a loopback host")
        api = _w_loopback_origin(env.get("OAW_W_API_BASE"))
        origin = _w_loopback_origin(env.get("OAW_W_FRONTEND_ORIGIN"))
        if api == origin:
            raise WBrowserSeedError("the frontend and the backend need distinct origins")
        administrator = env.get("OAW_W_ADMINISTRATOR", "")
        directory = Path(env.get("OAW_W_SEED_DIR", ""))
        if not administrator or not directory.is_absolute() or not directory.is_dir():
            raise WBrowserSeedError("OAW_W_ADMINISTRATOR and an existing absolute OAW_W_SEED_DIR are required")
        if any((directory / name).exists() for name in W_BROWSER_FILES):
            raise WBrowserSeedError("seed output already exists; use a new seed directory")
        administrator_password = (directory / "administrator-password").read_text("utf-8").rstrip("\r\n")
        if not administrator_password:
            raise WBrowserSeedError("the administrator password file is empty")
        engine = create_engine(database, poolclass=NullPool)
        with engine.connect() as connection:
            if not laboratory_declared(connection):
                raise WBrowserSeedError("the database is not declared an isolated laboratory")
            unsafe = _w_unsafe_contents(connection, administrator)
            if unsafe:
                raise WBrowserSeedError(unsafe)
    except (WBrowserSeedError, OSError, ValueError, ArgumentError, DBAPIError) as exc:
        if engine is not None:
            engine.dispose()
        message = str(exc) if isinstance(exc, WBrowserSeedError) else "the seed configuration is unusable"
        print(f"W browser seed refused: {message}; nothing was changed", file=sys.stderr)
        return 2
    passwords = {role: secrets.token_urlsafe(24) for role in W_BROWSER_ROLES}
    try:
        manifest, token = seed_w_browser_dataset(engine, SimpleNamespace(base=api), administrator=administrator,
                                                 administrator_password=administrator_password,
                                                 passwords=passwords, origin=origin)
    except (WBrowserSeedError, DBAPIError, OSError, KeyError, TypeError, ValueError) as exc:
        message = str(exc) if isinstance(exc, WBrowserSeedError) else type(exc).__name__
        print(f"W browser seed failed part-way: {message}; discard this disposable database", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    credentials = {"administrator": {"username": administrator, "password": administrator_password},
                   "expired": {"role": "responder", "session_token": token}}
    credentials.update({role: {"username": W_BROWSER_ROLES[role], "password": passwords[role]}
                        for role in W_BROWSER_ROLES})
    manifest_digest = _w_write_private(directory / "manifest.json", manifest)
    _w_write_private(directory / "credentials.json", credentials)
    print(json.dumps({"result": "seeded", "contract": W_BROWSER_SEED_CONTRACT,
                      "manifest": str(directory / "manifest.json"), "manifest_sha256": manifest_digest,
                      "credentials": str(directory / "credentials.json")}))
    return 0


@unittest.skipUnless(operators.ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class MaskingPreviewPostgresTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(self.pg.doCleanups)
        self.pg.setUp()
        self.addCleanup(self.pg.tearDown)

    def preview(self, principal: operators.Browser, body: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        sent = {"question": QUESTION, "site_id": "site-a"} if body is None else body
        return principal.call("POST", PATH, sent, **kwargs)

    def events(self) -> list[dict[str, Any]]:
        return self.pg.events("advisor-masking-preview")

    def test_refusals_read_nothing_and_only_gated_refusals_are_audited(self) -> None:
        self.pg.seed_pipeline()
        admin = self.pg.admin()
        _, alice = self.pg.ready_operator(admin, "alice", site="site-a")
        rita_summary, rita = self.pg.ready_operator(admin, "rita", site="site-a", role="responder")
        _, carol = self.pg.ready_operator(admin, "carol")
        before = self.pg.deterministic_state()
        with self.pg.no_provider_transport() as calls:
            self.pg.assertRefused(self.preview(self.pg.browser()), 401, "authentication_required")
            self.pg.assertRefused(self.preview(alice), 403, "permission_denied")
            self.pg.assertRefused(self.preview(rita, origin=False), 403, "csrf_failed")
            self.pg.assertRefused(self.preview(rita, csrf=False), 403, "csrf_failed")
            foreign = self.preview(rita, {"question": QUESTION, "site_id": "site-b"})
            ungranted = self.preview(carol)
            self.pg.assertRefused(foreign, 404, None)
            self.assertEqual((ungranted.status, ungranted.body), (foreign.status, foreign.body))
            unknown = self.preview(rita, {"question": QUESTION, "site_id": "site-a",
                                          "policy": {"version": "oaw.ai-masking.policy.v9"}})
            locked = self.preview(rita, {"question": QUESTION, "site_id": "site-a",
                                         "policy": {"version": "oaw.ai-masking.policy.v1",
                                                    "classes": {"secrets": False}}})
        self.pg.assertRefused(unknown, 400, "masking_policy_unknown")
        self.pg.assertRefused(locked, 400, "masking_policy_locked")
        self.assertEqual(calls, [])
        self.assertEqual(self.pg.advisor_runs(), [])
        self.assertEqual(self.pg.deterministic_state(), before)
        events = self.events()
        self.assertEqual([(event["operator_id"], event["site_id"], event["outcome"], event["reason"])
                          for event in events],
                         [(rita_summary["operator_id"], "site-a", "refused",
                           "masking preview refused: masking_policy_unknown"),
                          (rita_summary["operator_id"], "site-a", "refused",
                           "masking preview refused: masking_policy_locked")])

    def test_an_entitled_responder_and_an_administrator_see_masked_input_of_their_site_only(self) -> None:
        self.pg.seed_pipeline()
        admin = self.pg.admin()
        rita_summary, rita = self.pg.ready_operator(admin, "rita", site="site-a", role="responder")
        before = self.pg.deterministic_state()
        with self.pg.no_provider_transport() as calls:
            responder = self.preview(rita)
            again = self.preview(rita)
            administrator = self.preview(admin, {"question": QUESTION.replace("host-a", "host-b"),
                                                 "site_id": "site-b"})
        self.assertEqual(calls, [])
        for reply, site, own, other in ((responder, "site-a", "host-a", "host-b"),
                                        (administrator, "site-b", "host-b", "host-a")):
            with self.subTest(site=site):
                self.assertEqual(reply.status, 200, reply.body)
                self.assertEqual(reply.header("Cache-Control"), "no-store")
                body = reply.body
                self.assertEqual(body["site_id"], site)
                self.assertEqual((body["sent_to_model"], body["mapping_retained"], body["applied_to_advisor_runs"]),
                                 (False, False, False))
                model_input = body["question"] + body["context"]
                for value in (own, site, "Site A", "Site B"):
                    self.assertNotIn(value, model_input)
                self.assertNotIn(other, json.dumps(body))
                # The pipeline's asset carries its name as the asset identifier.
                self.assertRegex(body["question"], r"on (?:HOST|ASSET)_1\?$")
                context = json.loads(body["context"])
                self.assertTrue(context["evidence"])
                self.assertEqual({item["site_id"] for item in context["evidence"]}, {"SITE_1"})
                # Deterministic facts the Advisor explains stay readable.
                self.assertIn("fictional-native-library", body["context"])
                self.assertIn("1.5.0", body["context"])
        self.assertEqual(responder.body, again.body)
        self.assertEqual(self.pg.advisor_runs(), [])
        self.assertEqual(self.pg.deterministic_state(), before)
        events = self.events()
        self.assertEqual([(event["operator_id"], event["site_id"], event["outcome"]) for event in events],
                         [(rita_summary["operator_id"], "site-a", "succeeded"),
                          (rita_summary["operator_id"], "site-a", "succeeded"),
                          (self.pg.admin_id, "site-b", "succeeded")])
        for event in events:
            self.assertRegex(event["reason"], r"^masking preview: [0-9]+ placeholders under oaw\.ai-masking\.policy\.v1$")
        self.assertNotIn("host-", json.dumps(events, default=str))

    def test_a_revoked_grant_is_refused_and_access_lost_before_disclosure_withholds_the_preview(self) -> None:
        from app import ai_masking_api

        self.pg.seed_pipeline()
        admin = self.pg.admin()
        rita_summary, rita = self.pg.ready_operator(admin, "rita", site="site-a", role="responder")
        original = ai_masking_api.run_advisor

        def revoke_then_prepare(**kwargs: Any) -> Any:
            with self.pg.database_engine.begin() as connection:
                connection.execute(text("DELETE FROM operator_site_grants WHERE operator_id = :id"),
                                   {"id": rita_summary["operator_id"]})
            return original(**kwargs)

        with self.pg.no_provider_transport() as calls, \
                patch("app.ai_masking_api.run_advisor", side_effect=revoke_then_prepare):
            withheld = self.preview(rita)
        self.assertEqual(calls, [])
        self.pg.assertRefused(withheld, 404, None)
        self.assertEqual(withheld.body, {"detail": "site not found"})
        self.pg.assertRefused(self.preview(rita), 404, None)
        events = self.events()
        self.assertEqual([(event["operator_id"], event["outcome"], event["reason"]) for event in events],
                         [(rita_summary["operator_id"], "refused",
                           "masking preview refused: access_ended_before_disclosure")])

    def test_w_browser_seed_contract(self) -> None:
        """The standalone real-API browser seed, run end to end against this fixture's mounted application.

        Pins the records, roles and session state ``workspaces.browser.mjs`` relies on with ``OAW_W_REAL_API=1``, then
        walks that check's own sequence through the mounted routes: a masked preview, a readable class, a foreign
        site, a viewer, a withdrawn and restored grant, an ended session and the seeded expired session.
        """
        import io
        import stat
        import tempfile
        from contextlib import redirect_stderr, redirect_stdout

        from sqlalchemy.engine import make_url

        from app import operator_access as oa
        from app.ai_masking import MASKING_CLASSES

        pg = self.pg
        frontend = "http://127.0.0.1:3315"
        trusted = {oa.TRUSTED_ORIGINS_ENV: f"{operators.ORIGIN},{frontend}"}
        site_a, site_b = W_BROWSER_SITE, W_BROWSER_FOREIGN_SITE
        own, other = W_BROWSER_ASSETS["primary"], W_BROWSER_ASSETS["foreign"]
        tables = ("sites", "control_tower_assets", "operator_accounts", "operator_site_grants", "operator_sessions",
                  "operator_auth_events")

        def snapshot() -> dict[str, int]:
            with pg.database_engine.connect() as connection:
                return {table: connection.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()
                        for table in tables}

        database_url = pg.database_engine.url.render_as_string(hide_password=False)
        before = snapshot()
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)

        def seed_dir(name: str) -> Path:
            directory = Path(scratch.name) / name
            directory.mkdir(mode=0o700)
            password_path = directory / "administrator-password"
            descriptor = os.open(password_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(operators.ADMIN_PASSWORD + "\n")
            return directory

        first = seed_dir("first")
        env = {W_BROWSER_STANDALONE_FLAG: "1", "DATABASE_URL": database_url, "OAW_W_API_BASE": pg.server.base,
               "OAW_W_FRONTEND_ORIGIN": frontend, "OAW_W_ADMINISTRATOR": "admin", "OAW_W_SEED_DIR": str(first)}

        def standalone(**overrides: str) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err), patch.dict(os.environ, trusted):
                code = w_browser_standalone_seed({**env, **overrides})
            return code, out.getvalue(), err.getvalue()

        def unchanged() -> None:
            self.assertEqual(snapshot(), before)
            self.assertEqual(sorted(path.name for path in first.iterdir()), ["administrator-password"])

        # Refused before any change: no opt-in, a non-loopback or non-http API, frontend or database, missing inputs.
        foreign_database = make_url(database_url).set(host="db.invalid").render_as_string(hide_password=False)
        for overrides in ({W_BROWSER_STANDALONE_FLAG: "0"}, {W_BROWSER_STANDALONE_FLAG: ""},
                          {"OAW_W_API_BASE": "http://192.0.2.1:8000"}, {"OAW_W_API_BASE": "https://127.0.0.1:8000"},
                          {"OAW_W_API_BASE": "http://127.0.0.1"}, {"OAW_W_FRONTEND_ORIGIN": operators.ORIGIN},
                          {"OAW_W_FRONTEND_ORIGIN": frontend + "/path"},
                          {"OAW_W_FRONTEND_ORIGIN": "http://user@127.0.0.1:3315"},
                          {"OAW_W_FRONTEND_ORIGIN": pg.server.base}, {"DATABASE_URL": foreign_database},
                          {"OAW_W_SEED_DIR": str(first / "missing")}, {"OAW_W_SEED_DIR": "relative-seed"},
                          {"OAW_W_ADMINISTRATOR": ""}, {"OAW_W_ADMINISTRATOR": "someone-else"}):
            with self.subTest(refused=overrides):
                code, out, err = standalone(**overrides)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("nothing was changed", err)
        unchanged()
        # A database that is not declared an isolated laboratory is refused before any change.
        with pg.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'ALTER DATABASE "{pg.database_name}" RESET openassetwatch.isolation')
        try:
            code, out, err = standalone()
            self.assertEqual((code, out), (2, ""))
            self.assertIn("not declared an isolated laboratory", err)
        finally:
            with pg.admin_engine.connect() as connection:
                connection.exec_driver_sql(f"ALTER DATABASE \"{pg.database_name}\" "
                                           "SET openassetwatch.isolation = 'isolated-laboratory'")
        unchanged()

        code, out, err = standalone()
        self.assertEqual((code, err), (0, ""), err)
        manifest_path, credentials_path = first / "manifest.json", first / "credentials.json"
        manifest_bytes = manifest_path.read_bytes()
        self.assertEqual(json.loads(out), {"result": "seeded", "contract": W_BROWSER_SEED_CONTRACT,
                                           "manifest": str(manifest_path),
                                           "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                                           "credentials": str(credentials_path)})
        if os.name == "posix":
            for path in (manifest_path, credentials_path):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path.name)
        credentials = json.loads(credentials_path.read_text("utf-8"))
        self.assertEqual(sorted(credentials), ["administrator", "expired", "responder", "viewer"])
        self.assertEqual({role: credentials[role]["username"] for role in ("administrator", *W_BROWSER_ROLES)},
                         {"administrator": "admin", **W_BROWSER_ROLES})
        token = credentials["expired"]["session_token"]
        self.assertEqual(sorted(credentials["expired"]), ["role", "session_token"])
        self.assertEqual(credentials["expired"]["role"], "responder")
        generated = [credentials[role]["password"] for role in W_BROWSER_ROLES]
        self.assertEqual(len(set(generated)), len(generated))
        for secret in (*generated, operators.ADMIN_PASSWORD, token):
            self.assertNotIn(secret, out)
            self.assertNotIn(secret, manifest_bytes.decode())

        # Seeding twice is refused before any change: the same output files, or the seeded records, already exist.
        seeded = snapshot()
        code, out, err = standalone()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("seed output already exists", err)
        code, out, err = standalone(OAW_W_SEED_DIR=str(seed_dir("second")))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("already holds synthetic seed records", err)
        self.assertEqual(snapshot(), seeded)

        # The manifest names exactly the server-generated records; the database holds exactly those.
        accounts = {row["username"]: row for row in pg.rows(
            "SELECT operator_id, username, status, administrator, must_change_password FROM operator_accounts")}
        self.assertEqual(sorted(accounts), sorted(["admin", *W_BROWSER_ROLES.values()]))
        for username in W_BROWSER_ROLES.values():
            self.assertEqual((accounts[username]["status"], accounts[username]["administrator"],
                              accounts[username]["must_change_password"]), ("active", False, False), username)
        operator_id = {role: accounts[username]["operator_id"] for role, username in W_BROWSER_ROLES.items()}
        self.assertEqual(pg.rows("SELECT operator_id, site_id, role FROM operator_site_grants ORDER BY role"),
                         [{"operator_id": operator_id[role], "site_id": site_a, "role": role}
                          for role in ("responder", "viewer")])
        self.assertEqual(pg.rows("SELECT site_id, name FROM sites WHERE site_id LIKE 'w-browser-%' ORDER BY 1"),
                         [{"site_id": s, "name": n} for s, n in W_BROWSER_SITE_NAMES.items()])
        self.assertEqual(pg.rows("SELECT site_id, asset_key, asset_id, hostname, primary_ip, mac FROM control_tower_assets "
                                 "WHERE site_id LIKE 'w-browser-%' ORDER BY 1"), [own, other])
        # Only the aged responder session remains unrevoked, and its lifetime has passed.
        live = pg.rows("SELECT session_id, operator_id, token_digest, expires_at < now() AS expired, "
                       "idle_expires_at <= expires_at AS ordered FROM operator_sessions WHERE revoked_at IS NULL")
        self.assertEqual(live, [{"session_id": live[0]["session_id"], "operator_id": operator_id["responder"],
                                 "token_digest": oa.token_digest(token), "expired": True, "ordered": True}])
        manifest = json.loads(manifest_bytes)
        self.assertEqual(manifest, {
            "contract": W_BROWSER_SEED_CONTRACT, "synthetic": True, "frontend_origin": frontend,
            "api_base": pg.server.base, "sites": {"primary": site_a, "foreign": site_b},
            "site_names": W_BROWSER_SITE_NAMES,
            "operators": {"administrator": {"username": "admin", "operator_id": pg.admin_id, "administrator": True},
                          **{role: {"username": W_BROWSER_ROLES[role], "operator_id": operator_id[role], "role": role,
                                    "site_id": site_a} for role in W_BROWSER_ROLES}},
            "assets": W_BROWSER_ASSETS,
            "expired": {"role": "responder", "session_id": live[0]["session_id"],
                        "aged_seconds": int(W_BROWSER_EXPIRED_AGE.total_seconds())}})

        # The browser check's own sequence, through the mounted routes from the trusted frontend origin.
        secret = "w-synthetic-bearer-0000000000000000"
        term = "Project Kestrel"
        asked = f"Which assets talk to {own['primary_ip']} from {own['hostname']} for {term}? authorization: Bearer {secret}"
        raw = [secret, term, own["hostname"], own["primary_ip"], own["mac"], own["asset_id"], W_BROWSER_SITE_NAMES[site_a],
               site_a, other["hostname"], other["primary_ip"], other["mac"], other["asset_id"],
               W_BROWSER_SITE_NAMES[site_b], site_b]

        def policy(**classes: bool) -> dict[str, Any]:
            return {"version": "oaw.ai-masking.policy.v1",
                    "classes": {name: classes.get(name, True) for name in MASKING_CLASSES}, "operator_terms": [term]}

        def preview(principal: operators.Browser, site: str = site_a, **classes: bool) -> Any:
            return principal.call("POST", PATH, {"question": asked, "site_id": site, "policy": policy(**classes)})

        state = pg.deterministic_state()
        with patch.dict(os.environ, trusted), pg.no_provider_transport() as calls:
            responder = operators.Browser(pg.server, origin=frontend)
            self.assertEqual(responder.login(W_BROWSER_ROLES["responder"], credentials["responder"]["password"]).status, 200)
            masked = preview(responder)
            self.assertEqual(masked.status, 200, masked.body)
            self.assertEqual(masked.header("Cache-Control"), "no-store")
            body = masked.body
            self.assertEqual((body["site_id"], body["sent_to_model"], body["mapping_retained"],
                              body["applied_to_advisor_runs"], "mapping" in body), (site_a, False, False, False, False))
            model_input = body["question"] + body["context"]
            self.assertEqual([value for value in raw if value in model_input], [])
            self.assertEqual([value for value in raw[8:] if value in masked.raw.decode()], [])
            for token_pattern in (r"SECRET_[0-9]+", r"HOST_[0-9]+", r"IP_PRIV_[0-9]+", r"TERM_[0-9]+"):
                self.assertRegex(body["question"], token_pattern)
            self.assertLessEqual({"secrets", "hostnames", "ip_addresses", "operator_terms"},
                                 {item["masking_class"] for item in body["placeholders"]})
            readable = preview(responder, hostnames=False)
            self.assertEqual(readable.status, 200, readable.body)
            readable_input = readable.body["question"] + readable.body["context"]
            self.assertEqual([value for value in raw if value in readable_input], [own["hostname"]])
            pg.assertRefused(preview(responder, site_b), 404, None)

            viewer = operators.Browser(pg.server, origin=frontend)
            self.assertEqual(viewer.login(W_BROWSER_ROLES["viewer"], credentials["viewer"]["password"]).status, 200)
            pg.assertRefused(preview(viewer), 403, "permission_denied")

            expired = operators.Browser(pg.server, origin=frontend)
            expired.cookies[oa.SESSION_COOKIE] = token
            expired.csrf = "expired-session"
            pg.assertRefused(expired.call("GET", "/auth/session"), 401, "session_expired")
            pg.assertRefused(preview(expired), 401, "session_expired")

            admin = operators.Browser(pg.server, origin=frontend)
            self.assertEqual(admin.login("admin", operators.ADMIN_PASSWORD).status, 200)
            pg.revoke(admin, operator_id["responder"], site_a)
            pg.assertRefused(preview(responder), 404, None)
            pg.grant(admin, operator_id["responder"], site_a, "responder")
            self.assertEqual(preview(responder).status, 200)

            # An ended session: its cookie and CSRF token, replayed after sign-out, are refused before any read.
            ended = operators.Browser(pg.server, origin=frontend)
            ended.cookies[oa.SESSION_COOKIE], ended.csrf = responder.session_cookie, responder.csrf
            self.assertEqual(responder.call("POST", "/auth/logout").status, 204)
            pg.assertRefused(preview(ended), 401, "session_expired")
            self.assertEqual(admin.call("POST", "/auth/logout").status, 204)
        self.assertEqual(calls, [])
        self.assertEqual(pg.advisor_runs(), [])
        self.assertEqual(pg.deterministic_state(), state)
        # Every preview and refusal after the gate is audited with counts and codes only, never a value.
        events = pg.events("advisor-masking-preview")
        self.assertEqual([(event["operator_id"], event["site_id"], event["outcome"]) for event in events],
                         [(operator_id["responder"], site_a, "succeeded")] * 3)
        self.assertEqual([value for value in raw if value in json.dumps(events, default=str)], [site_a])
        for event in events:
            self.assertRegex(event["reason"], r"^masking preview: [0-9]+ placeholders under oaw\.ai-masking\.policy\.v1$")


if __name__ == "__main__":
    unittest.main()
