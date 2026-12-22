"""Source retirement against real PostgreSQL through the production HTTP surface.

The application's own routes, the migrated schema (provisional migration 0028) and the production admission seams
are exercised: connector evidence over HTTP and authenticated endpoint inventory over HTTP.

Gated by OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1 and OPENASSETWATCH_SOURCE_RETIREMENT_POSTGRES_TEST=1.
Every input is synthetic; each test creates and drops its own database.

``r_browser_standalone_seed`` seeds a disposable, laboratory-declared database for the opt-in real-API source
retirement browser check in ``frontend/tests/workspaces.browser.mjs`` (``OAW_R_REAL_API=1``; EXPERIMENTAL).
``test_r_browser_seed_contract`` pins what it seeds and the server answers that check relies on.
"""
import hashlib
import io
import json
import os
import secrets
import stat
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping
from unittest.mock import patch
from urllib.parse import urlsplit

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import ArgumentError, DBAPIError
from sqlalchemy.pool import NullPool

from tests import test_operator_access_postgres as operators

ENABLED = operators.ENABLED and os.getenv("OPENASSETWATCH_SOURCE_RETIREMENT_POSTGRES_TEST") == "1"
BASE = "/sites/site-a/source-retirements"
CONNECTOR = {"kind": "connector", "connector_id": "alpha", "tool": "zap"}
RETIRED = {"detail": "source retired"}


class SourceRetiredReply(Exception):
    """The production route refused a submission from a retired source."""

    def __init__(self, reply):
        super().__init__(reply.status)
        self.reply = reply


# ----- synthetic seed for the real-API source retirement browser check (EXPERIMENTAL) -------------

R_BROWSER_SEED_CONTRACT = "oaw.r-browser-seed.v1"
R_BROWSER_SITE = "r-browser-a"
R_BROWSER_FOREIGN_SITE = "r-browser-b"
# Non-administrator site roles; both hold inventory.read but never ingestion.manage, so both are refused.
R_BROWSER_ROLES = {"reviewer": "r-browser-reviewer", "viewer": "r-browser-viewer"}
# active: retired, replayed and re-enabled by the browser. retired: retired once by the seed through the mounted route,
# never changed by the browser (its history must be kept exactly). foreign: site B only. unknown: recorded nowhere.
R_BROWSER_SOURCES = {
    "active": (R_BROWSER_SITE, "r-browser-scanner", "zap"),
    "retired": (R_BROWSER_SITE, "r-browser-retired", "nuclei"),
    "foreign": (R_BROWSER_FOREIGN_SITE, "r-browser-foreign", "zap"),
    "unknown": (None, "r-browser-unknown", "zap"),
}
R_BROWSER_SEED_REASON = "Synthetic seed retirement kept for browser history checks"
R_BROWSER_SEED_REQUEST = "seed-r-browser-retired-0001"
R_BROWSER_RECEIPT = hashlib.sha256(b"oaw.r-browser-seed.v1 synthetic receipt").hexdigest()
R_BROWSER_STANDALONE_FLAG = "OAW_R_SYNTHETIC_VALIDATION"
R_BROWSER_FILES = ("manifest.json", "credentials.json")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


class RBrowserSeedError(RuntimeError):
    """A refused or failed seed step; the message names the step and status only, never a body or secret."""


def _r_loopback_origin(value: str | None) -> str:
    parts = urlsplit(value or "")
    try:
        port = parts.port
    except ValueError:
        port = None
    if parts.scheme != "http" or parts.hostname not in _LOOPBACK_HOSTS or port is None or parts.username \
            or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise RBrowserSeedError("only a loopback http origin with an explicit port is accepted")
    return f"http://{parts.hostname}:{port}"


def _r_source(name: str) -> dict[str, Any]:
    site, connector, tool = R_BROWSER_SOURCES[name]
    entry = {"kind": "connector", "connector_id": connector, "tool": tool, "source_key": f"connector:{connector}:{tool}"}
    return entry if site is None else {**entry, "site_id": site}


def seed_r_browser_dataset(engine: Engine, api: Any, *, administrator: str, administrator_password: str,
                           passwords: Mapping[str, str], origin: str) -> dict[str, Any]:
    """Seed the source retirement records into a laboratory-declared database served by ``api``.

    Sites and the synthetic connector credentials and one evidence record are written directly, as the PostgreSQL
    fixtures do; no collector or connector connects. Every operator, grant and password change, and the one seeded
    retirement, go through the real mounted routes with real sessions, CSRF and ``origin``. Returns a manifest of
    server-generated identifiers, never a password or credential. Credential material is discarded unused.
    """
    from app.advisory_store import laboratory_declared
    from app.connector_contracts import ConnectorReceipt, ConnectorScope
    from app.connector_store import admit, issue

    if set(passwords) != set(R_BROWSER_ROLES):
        raise RBrowserSeedError("a password is needed for exactly each seeded role")
    with engine.connect() as connection:
        if not laboratory_declared(connection):
            raise RBrowserSeedError("the database is not declared an isolated laboratory; nothing was seeded")

    def expect(reply: Any, status: int, step: str) -> Any:
        if reply.status != status:
            raise RBrowserSeedError(f"{step} answered {reply.status}, expected {status}")
        return reply.body

    # The administrator signs in through the trusted origin before anything is written.
    admin = operators.Browser(api, origin=origin)
    session = expect(admin.login(administrator, administrator_password), 200, "administrator sign-in")
    if not session["account"].get("operator_id") or session.get("administrator") is not True:
        raise RBrowserSeedError("the seeding account is not an active administrator")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO sites (site_id, name) VALUES (:a, 'R browser site A'), "
                                "(:b, 'R browser site B')"), {"a": R_BROWSER_SITE, "b": R_BROWSER_FOREIGN_SITE})
        for name in ("active", "retired", "foreign"):
            site, connector, tool = R_BROWSER_SOURCES[name]
            material = issue(connection, ConnectorScope(site_id=site, connector_id=connector, tool=tool),
                             lifetime=timedelta(days=1))
            if name == "active":
                receipt = ConnectorReceipt(site_id=site, connector_id=connector, tool=tool, receipt_id=R_BROWSER_RECEIPT,
                                           subject_sha256="b" * 64, artifact_sha256="c" * 64, rule="10038",
                                           observed_at=datetime.now(timezone.utc) - timedelta(minutes=1))
                if not admit(connection, material.raw, receipt):
                    raise RBrowserSeedError("the synthetic evidence record was not stored")
            del material

    operators_manifest: dict[str, Any] = {"administrator": {"username": administrator,
                                                            "operator_id": session["account"]["operator_id"],
                                                            "administrator": True}}
    for role, username in R_BROWSER_ROLES.items():
        temporary = secrets.token_urlsafe(24)
        summary = expect(admin.call("POST", "/admin/operators", {
            "username": username, "display_name": f"R browser {role}", "temporary_password": temporary,
            "administrator": False}), 201, f"create {role}")
        expect(admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants", {
            "expected_revision": summary["revision"], "site_id": R_BROWSER_SITE, "role": role}), 200, f"grant {role}")
        browser = operators.Browser(api, origin=origin)
        expect(browser.login(username, temporary), 200, f"{role} first sign-in")
        expect(browser.call("POST", "/auth/password", {"current_password": temporary,
                                                       "new_password": passwords[role]}), 200, f"{role} password")
        operators_manifest[role] = {"username": username, "operator_id": summary["operator_id"], "role": role,
                                    "site_id": R_BROWSER_SITE}

    retired = _r_source("retired")
    change = expect(admin.call("POST", f"/sites/{R_BROWSER_SITE}/source-retirements", {
        "action": "retire", "source": {key: retired[key] for key in ("kind", "connector_id", "tool")},
        "expected_revision": 0, "reason": R_BROWSER_SEED_REASON, "request_id": R_BROWSER_SEED_REQUEST}), 200,
        "seed retirement")
    if (change["state"], change["revision"], change["replayed"]) != ("retired", 1, False):
        raise RBrowserSeedError("the seed retirement was not recorded as a new revision 1")
    return {
        "contract": R_BROWSER_SEED_CONTRACT,
        "synthetic": True,
        "frontend_origin": origin,
        "sites": {"primary": R_BROWSER_SITE, "foreign": R_BROWSER_FOREIGN_SITE},
        "operators": operators_manifest,
        "admission_enforcement": "enforced",
        "sources": {
            "active": {**_r_source("active"), "state": "active", "revision": 0, "evidence_records": 1},
            "retired": {**retired, "state": "retired", "revision": 1, "evidence_records": 0, "event": change["event"]},
            "foreign": {**_r_source("foreign"), "state": "active", "revision": 0, "evidence_records": 0},
            "unknown": _r_source("unknown"),
        },
    }


def _r_write_private(path: Path, value: Any) -> str:
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def r_browser_standalone_seed(environ: Mapping[str, str] | None = None) -> int:
    """Seed a standalone validation backend for the real-API source retirement browser check (EXPERIMENTAL).

    Needs ``OAW_R_SYNTHETIC_VALIDATION=1``; a loopback ``DATABASE_URL`` naming the database the running backend
    serves, already migrated, laboratory-declared and holding only the administrator created by
    ``python -m app.operator_bootstrap``; ``OAW_R_API_BASE`` (that backend, loopback http); ``OAW_R_FRONTEND_ORIGIN``
    (loopback http, trusted by that backend); ``OAW_R_ADMINISTRATOR``; and ``OAW_R_SEED_DIR`` holding the
    administrator password in ``administrator-password``. Writes ``manifest.json`` and private ``credentials.json``
    there (mode 0600 where the platform supports it), never replacing a file, and prints only their paths and the
    manifest digest. Returns 0; 2 when refused before any change; 1 when seeding failed part-way (discard that
    disposable database).
    """
    from app.advisory_store import laboratory_declared

    env = os.environ if environ is None else environ
    engine: Engine | None = None
    try:
        if env.get(R_BROWSER_STANDALONE_FLAG) != "1":
            raise RBrowserSeedError(f"set {R_BROWSER_STANDALONE_FLAG}=1 to seed a synthetic validation database")
        database = make_url(env.get("DATABASE_URL", ""))
        if database.host not in _LOOPBACK_HOSTS or not database.database:
            raise RBrowserSeedError("DATABASE_URL must name a database on a loopback host")
        api = _r_loopback_origin(env.get("OAW_R_API_BASE"))
        origin = _r_loopback_origin(env.get("OAW_R_FRONTEND_ORIGIN"))
        administrator = env.get("OAW_R_ADMINISTRATOR", "")
        directory = Path(env.get("OAW_R_SEED_DIR", ""))
        if not administrator or not directory.is_absolute() or not directory.is_dir():
            raise RBrowserSeedError("OAW_R_ADMINISTRATOR and an existing absolute OAW_R_SEED_DIR are required")
        if any((directory / name).exists() for name in R_BROWSER_FILES):
            raise RBrowserSeedError("seed output already exists; use a new seed directory")
        administrator_password = (directory / "administrator-password").read_text("utf-8").rstrip("\r\n")
        engine = create_engine(database, poolclass=NullPool)
        with engine.connect() as connection:
            if not laboratory_declared(connection):
                raise RBrowserSeedError("the database is not declared an isolated laboratory")
            if connection.execute(text("SELECT count(*) FROM sites WHERE site_id IN (:a, :b)"),
                                  {"a": R_BROWSER_SITE, "b": R_BROWSER_FOREIGN_SITE}).scalar_one():
                raise RBrowserSeedError("the database already holds the seeded sites")
    except (RBrowserSeedError, OSError, ValueError, ArgumentError, DBAPIError) as exc:
        if engine is not None:
            engine.dispose()
        message = str(exc) if isinstance(exc, RBrowserSeedError) else "the seed configuration is unusable"
        print(f"R browser seed refused: {message}; nothing was changed", file=sys.stderr)
        return 2
    passwords = {role: secrets.token_urlsafe(24) for role in R_BROWSER_ROLES}
    try:
        manifest = seed_r_browser_dataset(engine, SimpleNamespace(base=api), administrator=administrator,
                                          administrator_password=administrator_password, passwords=passwords,
                                          origin=origin)
    except (RBrowserSeedError, DBAPIError, OSError) as exc:
        message = str(exc) if isinstance(exc, RBrowserSeedError) else type(exc).__name__
        print(f"R browser seed failed part-way: {message}; discard this disposable database", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    credentials = {"administrator": {"username": administrator, "password": administrator_password}}
    credentials.update({role: {"username": R_BROWSER_ROLES[role], "password": passwords[role]}
                        for role in R_BROWSER_ROLES})
    manifest_digest = _r_write_private(directory / "manifest.json", manifest)
    _r_write_private(directory / "credentials.json", credentials)
    print(json.dumps({"result": "seeded", "contract": R_BROWSER_SEED_CONTRACT,
                      "manifest": str(directory / "manifest.json"), "manifest_sha256": manifest_digest,
                      "credentials": str(directory / "credentials.json")}))
    return 0


@unittest.skipUnless(ENABLED, "requires isolated disposable PostgreSQL and the source retirement gate")
class SourceRetirementPostgres(unittest.TestCase):
    def setUp(self):
        self.pg = operators.OperatorAccessPostgresTests()
        from app import schema_migrations as migrations

        verify = migrations.verify_schema_compatibility

        def observed_verify(connection, contract, *, allow_missing_objects):
            try:
                return verify(connection, contract, allow_missing_objects=allow_missing_objects)
            except migrations.SchemaMigrationError:
                # Fixture databases are synthetic. Report the exact failing contract; never suppress refusal.
                actual = migrations._actual_check_constraints(connection)
                for table, required in contract.check_constraints.items():
                    missing = required - actual.get(table, set())
                    if missing:
                        print(f"schema check mismatch: {table}: missing={sorted(missing)!r}; "
                              f"actual={sorted(actual.get(table, set()))!r}", flush=True)
                raise

        with patch.object(migrations, "verify_schema_compatibility", side_effect=observed_verify):
            self.pg.setUp()
        self.addCleanup(self.pg.tearDown)
        # Accepted inventory would queue background evaluation; keep findings untouched by anything but the test.
        queue = patch("app.main._queue_canonical_evaluation", return_value="queued")
        self.queued = queue.start()
        self.addCleanup(queue.stop)
        self.admin = self.pg.admin()
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    # ----- synthetic sources -------------------------------------------------

    def ingestion_source(self, site="site-a", batch="retire-batch-0001"):
        from app.canonical_ingestion import ingest, transitional_envelope

        envelope = transitional_envelope(payload={"site_id": site, "observation_batch_id": batch,
                                                  "assets": [{"asset_id": f"asset-{batch}"}]}, received_at=self.now)
        ingest(envelope)
        return {"kind": "ingestion", "source_id": envelope.source_id}, envelope

    def connector(self, site="site-a"):
        from app.connector_contracts import ConnectorScope
        from app.connector_store import issue

        scope = ConnectorScope(site_id=site, connector_id="alpha", tool="zap")
        with self.pg.database_engine.begin() as conn:
            return issue(conn, scope, lifetime=timedelta(minutes=30))

    def receipt(self, n, site="site-a"):
        from app.connector_contracts import ConnectorReceipt

        return ConnectorReceipt(site_id=site, connector_id="alpha", tool="zap", receipt_id=f"{n:x}" * 64 if n < 16
                                else "e" * 64, subject_sha256="b" * 64, artifact_sha256="c" * 64,
                                observed_at=self.now - timedelta(minutes=1), rule="10038")

    def digest(self, n):
        from app.source_retirement_store import connector_submission_digest

        return connector_submission_digest(self.receipt(n))

    def admit_connector(self, material, receipt, token=None):
        """POST the receipt to the production connector route. Returns ``stored`` or raises the refusal."""
        from app.connector_store import CredentialRejected

        reply = self.pg.browser(origin=None).call(
            "POST", "/connectors/evidence", receipt.model_dump(mode="json", exclude_none=True), csrf=False,
            headers={"X-OpenAssetWatch-Connector-Token": token or material.raw})
        self.assertEqual(reply.header("Cache-Control"), "no-store")
        if reply.status == 401:
            self.assertEqual(reply.body, {"detail": "connector credential required"})
            raise CredentialRejected()
        if reply.status == 403:
            self.assertEqual(reply.body, RETIRED)
            raise SourceRetiredReply(reply)
        self.assertEqual(reply.status, 200, reply.body)
        return reply.body["stored"]

    # ----- authenticated endpoint inventory through the production route --------------------------------------

    def agent(self, site="site-a"):
        return self.pg.issue_agent_credential(site)

    def inventory(self, credential, batch, *, site=None):
        body = {"schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": batch,
                "observed_at": datetime.now(timezone.utc).isoformat(), "inventory_mode": "partial",
                "assets": [{"asset_id": f"asset-{batch}", "hostname": f"{batch}.example.test"}]}
        if site is not None:
            body["site_id"] = site
        return self.pg.browser(origin=None).call("POST", "/agents/inventory", body, csrf=False,
                                                 headers={"X-OpenAssetWatch-Agent-Credential": credential})

    def agent_source(self, credential, batch="agent-batch-0001"):
        reply = self.inventory(credential, batch)
        self.assertEqual(reply.status, 200, reply.body)
        row = self.pg.rows("SELECT source_id FROM canonical_inventory_collections WHERE canonical_collection_id=:c",
                           c=reply.body["canonical_collection_id"])
        return {"kind": "ingestion", "source_id": row[0]["source_id"]}

    def audit(self):
        return self.pg.rows("SELECT outcome, site_id, operator_id, attempt_key, reason FROM operator_auth_events "
                            "WHERE event_type='source-retirement' ORDER BY event_id")

    # ----- helpers -----------------------------------------------------------

    def change(self, client, action, source, revision, reason="Reports from this source are wrong",
               request_id="req-" + "a" * 20, site_path=BASE):
        return client.call("POST", site_path, dict(action=action, source=source, expected_revision=revision,
                                                   reason=reason, request_id=request_id))

    def preview(self, client, source, path=BASE + "/preview"):
        return client.call("POST", path, {"source": source})

    def snapshot(self, *tables):
        return {t: self.pg.rows(f"SELECT * FROM {t} ORDER BY 1") for t in tables}

    # ----- tests -------------------------------------------------------------

    def test_routes_refuse_until_schema_exists(self):
        with self.pg.database_engine.begin() as conn:
            conn.exec_driver_sql("DROP TABLE source_retirement_refusals; DROP TABLE source_retirement_events")
        self.connector()
        for reply in (self.preview(self.admin, CONNECTOR), self.admin.call("GET", BASE),
                      self.change(self.admin, "retire", CONNECTOR, 0)):
            self.assertEqual((reply.status, reply.code), (503, "source_retirement_unavailable"))

    def test_authorization_site_scope_and_step_up(self):
        self.connector()
        source, _ = self.ingestion_source()
        foreign_source, _ = self.ingestion_source(site="site-b", batch="foreign-batch-0001")
        _, reviewer = self.pg.ready_operator(self.admin, "ritareview", site="site-a", role="reviewer")
        self.assertEqual(self.preview(self.pg.browser(), CONNECTOR).status, 401)
        self.assertEqual(self.pg.browser().call("GET", BASE).status, 401)
        for reply in (self.preview(reviewer, CONNECTOR), self.change(reviewer, "retire", CONNECTOR, 0)):
            self.assertEqual(reply.status, 403)
        self.assertIn(reviewer.call("GET", BASE).status, (403, 404))
        _, outsider = self.pg.ready_operator(self.admin, "otherreview", site="site-b", role="reviewer")
        for reply in (outsider.call("GET", BASE), self.preview(outsider, CONNECTOR)):
            self.assertIn(reply.status, (403, 404))
        self.assertEqual(outsider.call("GET", BASE).status, 404)
        # A missing CSRF token or a foreign origin is refused before anything is read.
        self.assertEqual(self.admin.call("POST", BASE + "/preview", {"source": CONNECTOR}, csrf=False).status, 403)
        self.assertEqual(self.admin.call("POST", BASE + "/preview", {"source": CONNECTOR},
                                         origin="https://evil.test").status, 403)
        # Another site's source is indistinguishable from an unknown one.
        unknown = {"kind": "ingestion", "source_id": "src_" + "f" * 32}
        for body in (foreign_source, unknown, dict(CONNECTOR, connector_id="beta")):
            self.assertEqual((self.preview(self.admin, body).status, self.preview(self.admin, body).code),
                             (404, "source_not_found"))
            self.assertEqual(self.change(self.admin, "retire", body, 0).status, 404)
        self.assertEqual(self.preview(self.admin, source, "/sites/site-x/source-retirements/preview").status, 404)
        self.assertEqual(self.pg.rows("SELECT * FROM source_retirement_events"), [])
        # Retiring needs a recent sign-in (step-up); previewing does not.
        self.pg.offset = timedelta(minutes=6)
        self.assertEqual(self.preview(self.admin, source).status, 200)
        stale = self.change(self.admin, "retire", source, 0)
        self.assertEqual((stale.status, stale.code), (403, "recent_authentication_required"))
        self.assertEqual(self.pg.rows("SELECT * FROM source_retirement_events"), [])
        # Identified refusals are audited: probes for other sites' sources, non-administrators and stale sign-ins.
        audit = [(a["outcome"], a["operator_id"], a["reason"].split()[0]) for a in self.audit()]
        self.assertIn(("refused", self.pg.admin_id, "source_not_found"), audit)
        self.assertIn(("refused", self.pg.admin_id, "recent_authentication_required"), audit)
        self.assertIn("permission_denied", [reason for outcome, _, reason in audit if outcome == "refused"])
        self.assertNotIn("succeeded", [outcome for outcome, _, _ in audit])

    def test_admission_refuses_snapshot_isolation(self):
        from app.source_retirement_store import IngestionSource, check_admission

        with self.pg.database_engine.execution_options(isolation_level="REPEATABLE READ").begin() as conn:
            with self.assertRaisesRegex(RuntimeError, "READ COMMITTED"):
                check_admission(conn, "site-a", IngestionSource(kind="ingestion", source_id="src_" + "a" * 32))

    def test_preview_retire_replay_conflicts_and_reenable(self):
        material = self.connector()
        self.assertTrue(self.admit_connector(material, self.receipt(1)))
        preview = self.preview(self.admin, CONNECTOR)
        self.assertEqual(preview.status, 200, preview.body)
        self.assertEqual(preview.header("Cache-Control"), "no-store")
        body = preview.body
        self.assertEqual((body["site_id"], body["state"], body["revision"]), ("site-a", "active", 0))
        self.assertEqual(body["source"], {"kind": "connector", "connector_id": "alpha", "tool": "zap",
                                          "source_key": "connector:alpha:zap",
                                          "credentials": {"active": 1, "total": 1}})
        self.assertEqual(body["evidence"]["records"], 1)
        self.assertEqual(body["effect"], {"new_data": "refused-and-journaled-where-guarded",
                                          "admission_enforcement": "enforced", "historical_evidence": "preserved",
                                          "findings": "unchanged", "finding_attribution": "not-established",
                                          "credentials": "unchanged", "dispatch": "not-enforced"})
        self.assertEqual((body["history"], body["refusals"]), ([], []))

        first = self.change(self.admin, "retire", CONNECTOR, 0)
        self.assertEqual(first.status, 200, first.body)
        self.assertEqual(first.header("Cache-Control"), "no-store")
        self.assertEqual((first.body["state"], first.body["revision"], first.body["replayed"]), ("retired", 1, False))
        event = first.body["event"]
        self.assertEqual((event["action"], event["revision"], event["reason"]),
                         ("retired", 1, "Reports from this source are wrong"))
        # Identical replay returns the recorded outcome without a second event.
        again = self.change(self.admin, "retire", CONNECTOR, 0)
        self.assertEqual((again.status, again.body["replayed"], again.body["event"]), (200, True, event))
        reused = self.change(self.admin, "retire", CONNECTOR, 0, reason="A different explanation here")
        self.assertEqual((reused.status, reused.code), (409, "request_conflict"))
        stale = self.change(self.admin, "reenable", CONNECTOR, 0, request_id="req-" + "b" * 20)
        self.assertEqual((stale.status, stale.code), (409, "revision_conflict"))
        twice = self.change(self.admin, "retire", CONNECTOR, 1, request_id="req-" + "c" * 20)
        self.assertEqual((twice.status, twice.code), (409, "state_conflict"))
        self.assertEqual(len(self.pg.rows("SELECT * FROM source_retirement_events")), 1)

        back = self.change(self.admin, "reenable", CONNECTOR, 1, request_id="req-" + "d" * 20,
                           reason="Vendor fixed the scanner configuration")
        self.assertEqual((back.status, back.body["state"], back.body["revision"]), (200, "active", 2))
        replay = self.change(self.admin, "reenable", CONNECTOR, 1, request_id="req-" + "d" * 20,
                             reason="Vendor fixed the scanner configuration")
        self.assertEqual((replay.status, replay.body["replayed"], replay.body["revision"]), (200, True, 2))
        # A replay of an older request still answers with what that request recorded.
        old = self.change(self.admin, "retire", CONNECTOR, 0)
        self.assertEqual((old.status, old.body["replayed"], old.body["event"]["revision"]), (200, True, 1))
        history = self.preview(self.admin, CONNECTOR).body
        self.assertEqual([e["action"] for e in history["history"]], ["retired", "reenabled"])
        self.assertEqual((history["state"], history["revision"]), ("active", 2))
        events = self.pg.rows("SELECT actor_id, actor_role FROM source_retirement_events ORDER BY revision")
        self.assertEqual({(e["actor_id"], e["actor_role"]) for e in events}, {(self.pg.admin_id, "administrator")})
        # Every accepted, replayed and refused change is in the operator audit trail with its site and actor.
        audit = self.audit()
        self.assertEqual([(a["outcome"], a["site_id"], a["operator_id"]) for a in audit],
                         [(o, "site-a", self.pg.admin_id) for o in
                          ("succeeded", "succeeded", "refused", "refused", "refused", "succeeded", "succeeded",
                           "succeeded")])
        self.assertTrue(audit[0]["reason"].startswith("connector:alpha:zap retire r1: Reports from this source"))
        self.assertIn("replayed", audit[1]["reason"])
        self.assertEqual([a["reason"].split()[0] for a in audit[2:5]],
                         ["request_conflict", "revision_conflict", "state_conflict"])
        self.assertRegex(audit[0]["attempt_key"], r"^[0-9a-f]{64}$")
        self.assertEqual(audit[0]["attempt_key"], audit[1]["attempt_key"])

    def test_production_router_and_migration_are_in_place(self):
        from app.main import app
        from app.schema_migrations import database_schema_status

        # Inspect the supported API schema rather than assuming include_router
        # flattens every included route into the application's route list.
        mounted = sorted((method.upper(), path) for path, operations in app.openapi()["paths"].items()
                         if "source-retirements" in path for method in operations
                         if method in {"get", "post", "put", "patch", "delete", "head", "options", "trace"})
        self.assertEqual(mounted, [("GET", "/api/v1/sites/{site_id}/source-retirements"),
                                   ("POST", "/api/v1/sites/{site_id}/source-retirements"),
                                   ("POST", "/api/v1/sites/{site_id}/source-retirements/preview")])
        status = database_schema_status(self.pg.database_engine)
        self.assertEqual(status.current_version, 28)
        self.assertEqual(self.pg.rows("SELECT to_regclass('source_retirement_events') IS NOT NULL AS events, "
                                      "to_regclass('source_retirement_refusals') IS NOT NULL AS refusals"),
                         [{"events": True, "refusals": True}])

    def test_new_data_is_refused_and_journaled_while_history_and_findings_are_kept(self):
        found = self.pg.seed_findings()
        material = self.connector()
        credential = self.agent()
        source = self.agent_source(credential)
        self.assertTrue(self.admit_connector(material, self.receipt(1)))
        self.assertEqual(self.preview(self.admin, source).body["effect"]["admission_enforcement"], "enforced")
        tables = ("findings", "connector_evidence", "connector_credentials", "canonical_ingestion_sources",
                  "canonical_inventory_collections", "assets")
        before = self.snapshot(*tables)
        self.assertEqual(self.change(self.admin, "retire", CONNECTOR, 0).status, 200)
        self.assertEqual(self.change(self.admin, "retire", source, 0, request_id="req-" + "e" * 20).status, 200)
        self.assertEqual(self.snapshot(*tables), before)

        for attempt in range(2):
            with self.assertRaises(SourceRetiredReply):
                self.admit_connector(material, self.receipt(2))
        with self.assertRaises(SourceRetiredReply):
            self.admit_connector(material, self.receipt(3))
        refused = self.inventory(credential, "agent-batch-0002")
        self.assertEqual((refused.status, refused.body), (403, RETIRED))
        # Nothing from a refused submission is written, not even the source's last-seen time.
        self.assertEqual(self.snapshot(*tables), before)
        refusals = self.pg.rows("SELECT source_key, retirement_revision, route_name, item_count "
                                "FROM source_retirement_refusals ORDER BY refusal_id")
        # An identical refused submission is journaled once; a different one is journaled separately.
        self.assertEqual([(r["source_key"], r["retirement_revision"], r["route_name"], r["item_count"]) for r in refusals],
                         [("connector:alpha:zap", 1, "connectors.evidence", 1),
                          ("connector:alpha:zap", 1, "connectors.evidence", 1),
                          ("ingestion:" + source["source_id"], 1, "agents.inventory", 1)])
        self.assertEqual([r["submission_sha256"] for r in self.pg.rows(
            "SELECT submission_sha256 FROM source_retirement_refusals WHERE source_key='connector:alpha:zap' "
            "ORDER BY refusal_id")], [self.digest(2), self.digest(3)])
        listing = self.admin.call("GET", BASE)
        self.assertEqual(listing.status, 200)
        self.assertEqual(listing.header("Cache-Control"), "no-store")
        current = {i["source_key"]: i for i in listing.body["items"]}
        self.assertEqual(current["connector:alpha:zap"]["refused_submissions"], 2)
        self.assertEqual(current["ingestion:" + source["source_id"]]["state"], "retired")
        self.assertEqual(self.preview(self.admin, CONNECTOR).body["refusals"][0]["route_name"], "connectors.evidence")

        self.assertEqual(self.change(self.admin, "reenable", CONNECTOR, 1, request_id="req-" + "f" * 20).status, 200)
        self.assertTrue(self.admit_connector(material, self.receipt(2)))
        self.assertEqual(len(self.pg.rows("SELECT * FROM connector_evidence")), 2)
        # Re-enabling restores nothing it did not take: findings were never touched.
        self.assertEqual(self.snapshot("findings"), {"findings": before["findings"]})
        self.assertEqual({r["finding_id"] for r in before["findings"]}, set(found.values()))
        # The agent's source stays retired; site-b is never affected.
        self.assertEqual(self.inventory(credential, "agent-batch-0003").status, 403)
        self.assertEqual(self.inventory(self.agent("site-b"), "site-b-batch-0001").status, 200)
        self.assertEqual(self.change(self.admin, "reenable", source, 1, request_id="req-" + "g" * 20).status, 200)
        collections = len(self.pg.rows("SELECT 1 FROM canonical_inventory_collections WHERE source_id=:s",
                                       s=source["source_id"]))
        self.assertEqual(self.inventory(credential, "agent-batch-0004").status, 200)
        self.assertEqual(len(self.pg.rows("SELECT 1 FROM canonical_inventory_collections WHERE source_id=:s",
                                          s=source["source_id"])), collections + 1)

    def test_unauthenticated_and_mismatched_agents_learn_nothing_and_journal_nothing(self):
        credential = self.agent()
        source = self.agent_source(credential)
        self.assertEqual(self.change(self.admin, "retire", source, 0).status, 200)
        other = self.agent("site-b")
        for reply in (self.inventory("oaw_agent_v1.invalid.credential", "agent-batch-0101"),
                      self.inventory(credential, "agent-batch-0102", site="site-b"),
                      self.inventory(other, "agent-batch-0103", site="site-a")):
            with self.subTest(reply=reply.body):
                self.assertEqual(reply.status, 401)
                self.assertNotIn("retired", str(reply.body))
        self.assertEqual(self.pg.rows("SELECT * FROM source_retirement_refusals"), [])
        # A different authenticated source in another site is unaffected.
        self.assertEqual(self.inventory(other, "agent-batch-0104").status, 200)

    def test_claimed_identities_record_the_decision_only(self):
        """HOLD: transitional and legacy identities are claimed, so their retirement is not enforced at admission."""
        from app.canonical_ingestion import ingest, transitional_envelope

        source, _ = self.ingestion_source()
        preview = self.preview(self.admin, source)
        self.assertEqual(preview.body["effect"]["admission_enforcement"], "not-wired")
        self.assertEqual(self.change(self.admin, "retire", source, 0).status, 200)
        envelope = transitional_envelope(payload={"site_id": "site-a", "observation_batch_id": "retire-batch-0009",
                                                  "assets": [{"asset_id": "asset-retire-batch-0009"}]},
                                         received_at=self.now)
        self.assertEqual(envelope.source_id, source["source_id"])
        self.assertEqual(ingest(envelope).status, "accepted")
        self.assertEqual(self.pg.rows("SELECT * FROM source_retirement_refusals"), [])

    def test_retirement_and_canonical_ingestion_take_locks_in_one_order(self):
        """A retirement started while an authenticated ingestion holds the site row neither deadlocks nor overtakes."""
        from app import canonical_ingestion_store

        credential = self.agent()
        source = self.agent_source(credential)
        original = canonical_ingestion_store._verify_bound_credential
        entered, release, order = threading.Event(), threading.Event(), []

        def held(connection, *, envelope):
            # The site row is locked here; the retirement check comes next.
            entered.set()
            release.wait(20)
            return original(connection, envelope=envelope)

        with patch.object(canonical_ingestion_store, "_verify_bound_credential", side_effect=held):
            ingestion = threading.Thread(target=lambda: order.append(
                ("ingested", self.inventory(credential, "agent-batch-0201").status)))
            ingestion.start()
            self.assertTrue(entered.wait(20))
            retire = threading.Thread(target=lambda: order.append(
                ("retired", self.change(self.admin, "retire", source, 0).status)))
            retire.start()
            retire.join(1.5)
            self.assertTrue(retire.is_alive(), "retirement must wait for the ingestion holding the site row")
            release.set()
            ingestion.join(20)
            retire.join(20)
        self.assertFalse(ingestion.is_alive() or retire.is_alive())
        self.assertEqual(sorted(order), [("ingested", 200), ("retired", 200)])
        self.assertEqual(self.inventory(credential, "agent-batch-0202").status, 403)

    def test_unauthenticated_submissions_for_a_retired_source_are_not_journaled(self):
        from app.connector_store import CredentialRejected

        material = self.connector()
        self.assertEqual(self.change(self.admin, "retire", CONNECTOR, 0).status, 200)
        forged = "oaw_evidence_v1." + material.lookup_id + "." + "A" * 43
        for token in ("garbage", forged):
            with self.assertRaises(CredentialRejected):
                self.admit_connector(material, self.receipt(7), token=token)
        self.assertEqual(self.pg.rows("SELECT * FROM source_retirement_refusals"), [])

    def test_refusal_journal_is_bounded_per_retirement(self):
        from app import source_retirement_store

        material = self.connector()
        self.assertEqual(self.change(self.admin, "retire", CONNECTOR, 0).status, 200)
        with patch.object(source_retirement_store, "MAX_REFUSALS_PER_RETIREMENT", 2):
            for n in (1, 2, 3, 4):
                with self.assertRaises(SourceRetiredReply):
                    self.admit_connector(material, self.receipt(n))
            self.assertTrue(self.preview(self.admin, CONNECTOR).body["refusals_capped"])
            self.assertTrue(self.admin.call("GET", BASE).body["items"][0]["refusals_capped"])
        self.assertEqual(len(self.pg.rows("SELECT * FROM source_retirement_refusals")), 2)

    def test_authority_lost_before_commit_records_nothing(self):
        from unittest.mock import patch
        from sqlalchemy import text
        from app import source_retirement_store

        self.connector()
        original = source_retirement_store.change

        def end_session(conn, *args, **kwargs):
            result = original(conn, *args, **kwargs)
            with self.pg.database_engine.begin() as other:
                other.execute(text("UPDATE operator_sessions SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL"))
            return result

        with patch.object(source_retirement_store, "change", side_effect=end_session):
            reply = self.change(self.admin, "retire", CONNECTOR, 0)
        self.assertEqual(reply.status, 401)
        self.assertEqual(self.pg.rows("SELECT * FROM source_retirement_events"), [])
        self.assertEqual([(a["outcome"], a["reason"].split()[0]) for a in self.audit()], [("refused", "session_expired")])

    def test_retirement_replay_needs_live_authority_after_session_revocation(self):
        from unittest.mock import patch
        from sqlalchemy import text
        from app import source_retirement_store
        from app.operator_access import SESSION_COOKIE

        self.connector()
        first = self.change(self.admin, "retire", CONNECTOR, 0)
        self.assertEqual(first.status, 200, first.body)
        recorded = first.body["event"]

        # The session that recorded the retirement ends; replaying with its cookie carries no authority.
        cookie = self.admin.session_cookie
        self.assertEqual(self.admin.call("POST", "/auth/logout").status, 204)
        self.admin.cookies[SESSION_COOKIE] = cookie
        dead = self.change(self.admin, "retire", CONNECTOR, 0)
        self.assertEqual((dead.status, dead.code), (401, "session_expired"))

        # A replay whose session is revoked before it commits discloses nothing and audits only the refusal.
        original, seen = source_retirement_store.change, []

        def end_session(conn, *args, **kwargs):
            result = original(conn, *args, **kwargs)
            seen.append(result["replayed"])
            with self.pg.database_engine.begin() as other:
                other.execute(text("UPDATE operator_sessions SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL"))
            return result

        with patch.object(source_retirement_store, "change", side_effect=end_session):
            lost = self.change(self.pg.admin(), "retire", CONNECTOR, 0)
        self.assertEqual(seen, [True])
        self.assertEqual((lost.status, lost.code), (401, "session_expired"))
        self.assertNotIn("event", lost.body or {})

        # A live administrator session replays the recorded outcome unchanged, without a second event.
        again = self.change(self.pg.admin(), "retire", CONNECTOR, 0)
        self.assertEqual((again.status, again.body["replayed"], again.body["event"]), (200, True, recorded))
        self.assertEqual((again.body["state"], again.body["revision"]), ("retired", 1))
        events = self.pg.rows("SELECT revision, actor_id FROM source_retirement_events")
        self.assertEqual(events, [{"revision": 1, "actor_id": self.pg.admin_id}])
        audit = self.audit()
        self.assertEqual([(a["outcome"], a["operator_id"]) for a in audit],
                         [("succeeded", self.pg.admin_id), ("refused", self.pg.admin_id),
                          ("succeeded", self.pg.admin_id)])
        self.assertEqual(audit[1]["reason"].split()[0], "session_expired")
        self.assertNotIn("replayed", audit[0]["reason"])
        self.assertIn("replayed", audit[2]["reason"])
        self.assertEqual(len({a["attempt_key"] for a in audit}), 1)

    def test_refusal_journaling_is_atomic_across_credential_revocation(self):
        from app import source_retirement_store
        from app.connector_contracts import ConnectorScope
        from app.connector_store import CredentialRejected, revoke

        scope = ConnectorScope(site_id="site-a", connector_id="alpha", tool="zap")
        material = self.connector()
        self.assertTrue(self.admit_connector(material, self.receipt(1)))
        self.assertEqual(self.change(self.admin, "retire", CONNECTOR, 0).status, 200)
        with self.assertRaises(SourceRetiredReply):
            self.admit_connector(material, self.receipt(2))

        def journal():
            return [(r["retirement_revision"], r["submission_sha256"]) for r in self.pg.rows(
                "SELECT retirement_revision, submission_sha256 FROM source_retirement_refusals ORDER BY refusal_id")]

        def evidence():
            return [r["receipt_id"] for r in self.pg.rows("SELECT receipt_id FROM connector_evidence ORDER BY 1")]

        self.assertEqual(journal(), [(1, self.digest(2))])
        self.assertEqual(evidence(), [self.receipt(1).receipt_id])

        # A revocation that starts while an authenticated submission is being refused waits for that submission.
        entered, release, outcome = threading.Event(), threading.Event(), []
        bound = source_retirement_store.connector_receipt_authenticator

        def holding(token, receipt):
            verify = bound(token, receipt)

            def held(conn):
                verified = verify(conn)
                entered.set()
                release.wait(20)
                return verified

            return held

        def submit():
            try:
                self.admit_connector(material, self.receipt(3))
                outcome.append(("admitted", None))
            except SourceRetiredReply as refused:
                outcome.append(("refused", refused.reply.status))
            except Exception as exc:  # reported through the assertion below, never swallowed silently
                outcome.append(("error", type(exc).__name__))

        def revoke_now():
            with self.pg.database_engine.begin() as conn:
                outcome.append(("revoked", revoke(conn, scope, material.lookup_id)))

        with patch.object(source_retirement_store, "connector_receipt_authenticator", side_effect=holding):
            admission = threading.Thread(target=submit)
            admission.start()
            self.assertTrue(entered.wait(20))
            revocation = threading.Thread(target=revoke_now)
            revocation.start()
            revocation.join(1.5)
            self.assertTrue(revocation.is_alive(), "revocation must wait for the submission holding the credential")
            release.set()
            admission.join(20)
            revocation.join(20)
        self.assertFalse(admission.is_alive() or revocation.is_alive())
        self.assertEqual(sorted(outcome), [("refused", 403), ("revoked", True)])
        # The refusal authenticated before the revocation is journaled once; nothing from it is stored.
        self.assertEqual(journal(), [(1, self.digest(2)), (1, self.digest(3))])
        self.assertEqual(evidence(), [self.receipt(1).receipt_id])

        # After revocation, new and repeated submissions are unauthenticated: refused without a journal entry.
        for n in (4, 2, 3):
            with self.subTest(receipt=n), self.assertRaises(CredentialRejected):
                self.admit_connector(material, self.receipt(n))
        self.assertEqual(len(journal()), 2)

        # Re-enabling the source does not restore the revoked credential's authority.
        self.assertEqual(self.change(self.admin, "reenable", CONNECTOR, 1, request_id="req-" + "r" * 20).status, 200)
        with self.assertRaises(CredentialRejected):
            self.admit_connector(material, self.receipt(5))
        self.assertEqual(len(journal()), 2)
        self.assertEqual(evidence(), [self.receipt(1).receipt_id])
        replacement = self.connector()
        self.assertTrue(self.admit_connector(replacement, self.receipt(5)))
        self.assertEqual(evidence(), sorted([self.receipt(1).receipt_id, self.receipt(5).receipt_id]))
        view = self.preview(self.admin, CONNECTOR).body
        self.assertEqual((view["state"], view["revision"], view["refusals_total"]), ("active", 2, 2))
        self.assertEqual(view["source"]["credentials"], {"active": 1, "total": 2})

    def test_journals_are_append_only(self):
        from sqlalchemy.exc import DBAPIError

        self.connector()
        self.assertEqual(self.change(self.admin, "retire", CONNECTOR, 0).status, 200)
        material = self.connector()
        with self.assertRaises(SourceRetiredReply):
            self.admit_connector(material, self.receipt(4))
        for statement in ("UPDATE source_retirement_events SET reason='rewritten history text'",
                          "DELETE FROM source_retirement_events",
                          "UPDATE source_retirement_refusals SET item_count=0",
                          "DELETE FROM source_retirement_refusals",
                          "TRUNCATE source_retirement_refusals",
                          "TRUNCATE source_retirement_events, source_retirement_refusals"):
            with self.subTest(statement=statement):
                with self.assertRaises(DBAPIError) as refused:
                    with self.pg.database_engine.begin() as conn:
                        conn.exec_driver_sql(statement)
                self.assertEqual(refused.exception.orig.pgcode, "55000")
                self.assertIn("append-only", str(refused.exception.orig))
        # Trigger depth by itself must never permit a deletion while the site still exists.
        for table in ("source_retirement_events", "source_retirement_refusals"):
            with self.subTest(nested=table):
                with self.assertRaises(DBAPIError) as refused:
                    with self.pg.database_engine.begin() as conn:
                        conn.exec_driver_sql("CREATE TEMP TABLE oaw_retirement_delete_probe (site_id TEXT)")
                        conn.exec_driver_sql("INSERT INTO oaw_retirement_delete_probe VALUES ('site-a')")
                        conn.exec_driver_sql("CREATE FUNCTION pg_temp.oaw_retirement_delete_probe() RETURNS trigger "
                                             "LANGUAGE plpgsql AS $$ BEGIN "
                                             f"DELETE FROM public.{table} WHERE site_id = NEW.site_id; "
                                             "RETURN NEW; END $$")
                        conn.exec_driver_sql("CREATE TRIGGER oaw_retirement_delete_probe AFTER UPDATE "
                                             "ON oaw_retirement_delete_probe FOR EACH ROW EXECUTE FUNCTION "
                                             "pg_temp.oaw_retirement_delete_probe()")
                        conn.exec_driver_sql("UPDATE oaw_retirement_delete_probe SET site_id = site_id")
                self.assertEqual(refused.exception.orig.pgcode, "55000")
                self.assertIn("append-only", str(refused.exception.orig))
        self.assertEqual(len(self.pg.rows("SELECT * FROM source_retirement_events")), 1)
        self.assertEqual(len(self.pg.rows("SELECT * FROM source_retirement_refusals")), 1)

    def test_whole_site_deletion_removes_only_that_sites_retirement_journals(self):
        tables = ("source_retirement_events", "source_retirement_refusals")
        for site in ("site-a", "site-b"):
            material = self.connector(site)
            self.assertEqual(self.change(self.admin, "retire", CONNECTOR, 0,
                                        site_path=f"/sites/{site}/source-retirements").status, 200)
            with self.assertRaises(SourceRetiredReply):
                self.admit_connector(material, self.receipt(4, site))
        before = {site: {table: self.pg.rows(f"SELECT * FROM {table} WHERE site_id = :site ORDER BY 1",
                                              site=site) for table in tables}
                  for site in ("site-a", "site-b")}
        for site in before:
            self.assertEqual([len(before[site][table]) for table in tables], [1, 1])

        # The baseline connector credential FK is NO ACTION; remove this synthetic site's unused
        # credential before exercising the existing whole-site deletion, not either journal.
        with self.pg.database_engine.execution_options(isolation_level="SERIALIZABLE").begin() as conn:
            conn.execute(text("DELETE FROM connector_credentials WHERE site_id = :site"), {"site": "site-a"})
            self.assertEqual(conn.execute(text("DELETE FROM sites WHERE site_id = :site"),
                                          {"site": "site-a"}).rowcount, 1)
        self.assertEqual(self.pg.rows("SELECT site_id FROM sites ORDER BY site_id"), [{"site_id": "site-b"}])
        for table in tables:
            self.assertEqual(self.pg.rows(f"SELECT * FROM {table} WHERE site_id = 'site-a'"), [])
            self.assertEqual(self.pg.rows(f"SELECT * FROM {table} WHERE site_id = 'site-b' ORDER BY 1"),
                             before["site-b"][table])

    def test_concurrent_retirements_record_one_revision(self):
        self.connector()
        results = []
        barrier = threading.Barrier(2)

        def attempt(n):
            barrier.wait()
            results.append(self.change(self.admin, "retire", CONNECTOR, 0, request_id=f"req-{n}" + "0" * 20))

        threads = [threading.Thread(target=attempt, args=(n,)) for n in (1, 2)]
        [t.start() for t in threads]
        [t.join(30) for t in threads]
        self.assertEqual(sorted(r.status for r in results), [200, 409])
        self.assertEqual(len(self.pg.rows("SELECT * FROM source_retirement_events")), 1)

    def test_retirement_waits_for_an_admission_in_progress(self):
        from app import main

        material = self.connector()
        entered, release, order = threading.Event(), threading.Event(), []
        original = main.admit

        def slow(conn, token, receipt):
            entered.set()
            release.wait(20)
            stored = original(conn, token, receipt)
            order.append("admitted")
            return stored

        with patch.object(main, "admit", side_effect=slow):
            admission = threading.Thread(target=lambda: self.admit_connector(material, self.receipt(5)))
            admission.start()
            self.assertTrue(entered.wait(20))
            retire = threading.Thread(target=lambda: order.append(self.change(self.admin, "retire", CONNECTOR, 0).status))
            retire.start()
            retire.join(1.5)
            self.assertTrue(retire.is_alive(), "retirement must wait for the admission holding the source")
            release.set()
            admission.join(20)
            retire.join(20)
        self.assertEqual(order, ["admitted", 200])
        with self.assertRaises(SourceRetiredReply):
            self.admit_connector(material, self.receipt(6))

    def test_r_browser_seed_contract(self):
        """The standalone real-API browser seed, run end to end against this fixture's mounted product application.

        Pins the records, roles and server answers ``workspaces.browser.mjs`` relies on with ``OAW_R_REAL_API=1``.
        """
        frontend = "http://127.0.0.1:3313"
        trusted = {operators.oa.TRUSTED_ORIGINS_ENV: f"{operators.ORIGIN},{frontend}"}
        database_url = self.pg.database_engine.url.render_as_string(hide_password=False)
        # Rotate the synthetic laboratory administrator using the mounted production API.
        administrator_password = secrets.token_urlsafe(32)
        rotated = self.admin.call("POST", "/auth/password", {
            "current_password": operators.ADMIN_PASSWORD, "new_password": administrator_password,
        })
        self.assertEqual(rotated.status, 200, "synthetic administrator password rotation failed")
        seeded_sites = "SELECT site_id FROM sites ORDER BY site_id"
        sites_before = self.pg.rows(seeded_sites)
        seeded_tables = ("connector_credentials", "connector_evidence", "source_retirement_events",
                         "source_retirement_refusals", "operator_site_grants")
        empty_before = {table: self.pg.rows(f"SELECT count(*) AS n FROM {table}") for table in seeded_tables}
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)

        def seed_dir(name):
            directory = Path(scratch.name) / name
            directory.mkdir(mode=0o700)
            password_path = directory / "administrator-password"
            descriptor = os.open(password_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(administrator_password + "\n")
            self.assertEqual(stat.S_IMODE(password_path.stat().st_mode), 0o600)
            return directory

        first = seed_dir("first")
        env = {R_BROWSER_STANDALONE_FLAG: "1", "DATABASE_URL": database_url, "OAW_R_API_BASE": self.pg.server.base,
               "OAW_R_FRONTEND_ORIGIN": frontend, "OAW_R_ADMINISTRATOR": "admin", "OAW_R_SEED_DIR": str(first)}

        def standalone(**overrides):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err), patch.dict(os.environ, trusted):
                code = r_browser_standalone_seed({**env, **overrides})
            stdout, stderr = out.getvalue(), err.getvalue()
            for password in (operators.ADMIN_PASSWORD, administrator_password):
                self.assertFalse(password in stdout or password in stderr, "a credential appeared in seed output")
            return code, stdout, stderr

        def unchanged():
            self.assertEqual(self.pg.rows(seeded_sites), sites_before)
            self.assertEqual({table: self.pg.rows(f"SELECT count(*) AS n FROM {table}") for table in seeded_tables},
                             empty_before)
            self.assertEqual(sorted(path.name for path in first.iterdir()), ["administrator-password"])

        # Refused before any change: no opt-in, a non-loopback or non-http API, frontend or database, missing inputs.
        foreign_database = make_url(database_url).set(host="db.invalid").render_as_string(hide_password=False)
        for overrides in ({R_BROWSER_STANDALONE_FLAG: "0"}, {R_BROWSER_STANDALONE_FLAG: ""},
                          {"OAW_R_API_BASE": "http://192.0.2.1:8000"}, {"OAW_R_API_BASE": "https://127.0.0.1:8000"},
                          {"OAW_R_API_BASE": "http://127.0.0.1"}, {"OAW_R_FRONTEND_ORIGIN": operators.ORIGIN},
                          {"OAW_R_FRONTEND_ORIGIN": frontend + "/path"},
                          {"OAW_R_FRONTEND_ORIGIN": "http://user@127.0.0.1:3313"}, {"DATABASE_URL": foreign_database},
                          {"OAW_R_SEED_DIR": str(first / "missing")}, {"OAW_R_SEED_DIR": "relative-seed"},
                          {"OAW_R_ADMINISTRATOR": ""}):
            with self.subTest(refused=overrides):
                code, out, err = standalone(**overrides)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("nothing was changed", err)
        unchanged()
        # A database that is not declared an isolated laboratory is refused before any change.
        with self.pg.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'ALTER DATABASE "{self.pg.database_name}" RESET openassetwatch.isolation')
        try:
            code, out, err = standalone()
            self.assertEqual((code, out), (2, ""))
            self.assertIn("not declared an isolated laboratory", err)
        finally:
            with self.pg.admin_engine.connect() as connection:
                connection.exec_driver_sql(f"ALTER DATABASE \"{self.pg.database_name}\" "
                                           "SET openassetwatch.isolation = 'isolated-laboratory'")
        unchanged()

        code, out, err = standalone()
        self.assertEqual((code, err), (0, ""), err)
        manifest_path, credentials_path = first / "manifest.json", first / "credentials.json"
        manifest_bytes = manifest_path.read_bytes()
        self.assertEqual(json.loads(out), {"result": "seeded", "contract": R_BROWSER_SEED_CONTRACT,
                                           "manifest": str(manifest_path),
                                           "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                                           "credentials": str(credentials_path)})
        for path in (manifest_path, credentials_path):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path.name)
        credentials = json.loads(credentials_path.read_text("utf-8"))
        self.assertEqual({role: entry["username"] for role, entry in credentials.items()},
                         {"administrator": "admin", **R_BROWSER_ROLES})
        self.assertTrue(credentials["administrator"]["password"] == administrator_password,
                        "administrator credential differs from rotated test value")
        generated = [credentials[role]["password"] for role in R_BROWSER_ROLES]
        self.assertEqual(len(set(generated)), len(generated))
        for password in (*generated, operators.ADMIN_PASSWORD, administrator_password):
            self.assertFalse(password in out or password in err, "a credential appeared in seed output")
            self.assertFalse(password in manifest_bytes.decode(), "a credential appeared in the manifest")

        # Seeding twice is refused before any change: the same output files, or the seeded sites, already exist.
        code, out, err = standalone()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("seed output already exists", err)
        code, out, err = standalone(OAW_R_SEED_DIR=str(seed_dir("second")))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("already holds the seeded sites", err)

        # The manifest names exactly the server-generated records; the database holds exactly those.
        accounts = {row["username"]: row for row in self.pg.rows(
            "SELECT operator_id, username, status, administrator, must_change_password FROM operator_accounts")}
        for username in R_BROWSER_ROLES.values():
            self.assertEqual((accounts[username]["status"], accounts[username]["administrator"],
                              accounts[username]["must_change_password"]), ("active", False, False), username)
        operator_id = {role: accounts[username]["operator_id"] for role, username in R_BROWSER_ROLES.items()}
        self.assertEqual(self.pg.rows("SELECT operator_id, site_id, role FROM operator_site_grants ORDER BY role"),
                         [{"operator_id": operator_id[role], "site_id": R_BROWSER_SITE, "role": role}
                          for role in ("reviewer", "viewer")])
        self.assertEqual(sorted((r["site_id"], r["connector_id"], r["tool"], r["revoked_at"]) for r in self.pg.rows(
            "SELECT site_id, connector_id, tool, revoked_at FROM connector_credentials")),
            sorted((site, connector, tool, None) for site, connector, tool in
                   (R_BROWSER_SOURCES[name] for name in ("active", "retired", "foreign"))))
        self.assertEqual([(r["site_id"], r["connector_id"], r["tool"], r["receipt_id"]) for r in self.pg.rows(
            "SELECT site_id, connector_id, tool, receipt_id FROM connector_evidence")],
            [(*R_BROWSER_SOURCES["active"], R_BROWSER_RECEIPT)])
        events = self.pg.rows("SELECT site_id, source_key, revision, action, reason, actor_id, actor_role, request_id, "
                              "recorded_at FROM source_retirement_events")
        self.assertEqual([{key: value for key, value in event.items() if key != "recorded_at"} for event in events],
                         [{"site_id": R_BROWSER_SITE, "source_key": "connector:r-browser-retired:nuclei", "revision": 1,
                           "action": "retired", "reason": R_BROWSER_SEED_REASON, "actor_id": self.pg.admin_id,
                           "actor_role": "administrator", "request_id": R_BROWSER_SEED_REQUEST}])
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM source_retirement_refusals"), [{"n": 0}])
        self.assertEqual([(a["outcome"], a["site_id"], a["operator_id"]) for a in self.audit()],
                         [("succeeded", R_BROWSER_SITE, self.pg.admin_id)])
        manifest = json.loads(manifest_bytes)
        recorded = dict(manifest["sources"]["retired"]["event"])
        self.assertEqual(datetime.fromisoformat(recorded.pop("recorded_at")), events[0]["recorded_at"])
        self.assertEqual(recorded, {"revision": 1, "action": "retired", "reason": R_BROWSER_SEED_REASON,
                                    "actor_id": self.pg.admin_id, "request_id": R_BROWSER_SEED_REQUEST})

        def source(name, **extra):
            site, connector, tool = R_BROWSER_SOURCES[name]
            entry = {"kind": "connector", "connector_id": connector, "tool": tool,
                     "source_key": f"connector:{connector}:{tool}"}
            return {**entry, **({"site_id": site} if site else {}), **extra}

        self.assertEqual(manifest, {
            "contract": R_BROWSER_SEED_CONTRACT, "synthetic": True, "frontend_origin": frontend,
            "sites": {"primary": R_BROWSER_SITE, "foreign": R_BROWSER_FOREIGN_SITE},
            "operators": {"administrator": {"username": "admin", "operator_id": self.pg.admin_id, "administrator": True},
                          **{role: {"username": username, "operator_id": operator_id[role], "role": role,
                                    "site_id": R_BROWSER_SITE} for role, username in R_BROWSER_ROLES.items()}},
            "admission_enforcement": "enforced",
            "sources": {"active": source("active", state="active", revision=0, evidence_records=1),
                        "retired": source("retired", state="retired", revision=1, evidence_records=0,
                                          event=manifest["sources"]["retired"]["event"]),
                        "foreign": source("foreign", state="active", revision=0, evidence_records=0),
                        "unknown": source("unknown")},
        })
        events_before_reads = self.pg.rows("SELECT * FROM source_retirement_events ORDER BY 1")

        # Each role signs in through the trusted frontend origin with its generated password only.
        with patch.dict(os.environ, trusted):
            clients = {}
            for role, entry in credentials.items():
                with self.subTest(role=role):
                    refused = self.pg.browser(origin=frontend).login(entry["username"], "not the seeded password")
                    self.assertEqual(refused.status, 401, refused.body)
                    client = self.pg.browser(origin=frontend)
                    session = client.login(entry["username"], entry["password"])
                    self.assertEqual(session.status, 200, session.body)
                    self.assertFalse(session.body["account"]["must_change_password"])
                    grants = {(site["site_id"], site["role"]) for site in session.body["sites"]}
                    if role == "administrator":
                        self.assertIs(session.body["administrator"], True)
                        self.assertTrue({R_BROWSER_SITE, R_BROWSER_FOREIGN_SITE} <= {site for site, _ in grants})
                    else:
                        self.assertIs(session.body["administrator"], False)
                        self.assertEqual(grants, {(R_BROWSER_SITE, role)})
                    clients[role] = client

            # The server answers the browser check relies on, through the mounted routes.
            admin = clients["administrator"]
            primary = f"/sites/{R_BROWSER_SITE}/source-retirements"
            foreign = f"/sites/{R_BROWSER_FOREIGN_SITE}/source-retirements"
            ref = {name: {key: source(name)[key] for key in ("kind", "connector_id", "tool")} for name in R_BROWSER_SOURCES}
            listing = admin.call("GET", primary)
            self.assertEqual((listing.status, listing.header("Cache-Control")), (200, "no-store"))
            self.assertEqual([(i["source_key"], i["state"], i["revision"], i["refused_submissions"])
                              for i in listing.body["items"]], [("connector:r-browser-retired:nuclei", "retired", 1, 0)])
            self.assertEqual(admin.call("GET", foreign).body["items"], [])
            active = self.preview(admin, ref["active"], primary + "/preview")
            self.assertEqual((active.status, active.body["state"], active.body["revision"],
                              active.body["evidence"]["records"], active.body["effect"]["admission_enforcement"],
                              active.body["history"]), (200, "active", 0, 1, "enforced", []))
            kept = self.preview(admin, ref["retired"], primary + "/preview")
            self.assertEqual((kept.status, kept.body["state"], kept.body["revision"], kept.body["history"]),
                             (200, "retired", 1, [manifest["sources"]["retired"]["event"]]))
            there = self.preview(admin, ref["foreign"], foreign + "/preview")
            self.assertEqual((there.status, there.body["state"], there.body["revision"]), (200, "active", 0))
            # From site A, site B's source answers exactly as a source recorded nowhere, for preview and change.
            answers = {}
            for name in ("foreign", "unknown"):
                previewed = self.preview(admin, ref[name], primary + "/preview")
                changed = self.change(admin, "retire", ref[name], 0, request_id=f"req-r-browser-{name}-0001",
                                      site_path=primary)
                answers[name] = [(reply.status, reply.body, reply.header("Cache-Control")) for reply in (previewed, changed)]
            self.assertEqual(answers["foreign"], answers["unknown"])
            self.assertEqual(answers["unknown"][0][:2], (404, {"detail": "source not found", "code": "source_not_found"}))
            # Neither non-administrator role can list, preview or change; site B is not even visible.
            for role in R_BROWSER_ROLES:
                with self.subTest(refused_role=role):
                    client = clients[role]
                    self.assertEqual(client.call("GET", primary).status, 404)
                    self.assertEqual(client.call("GET", foreign).status, 404)
                    self.assertEqual(self.preview(client, ref["active"], primary + "/preview").status, 403)
                    denied = self.change(client, "retire", ref["active"], 0, request_id=f"req-r-browser-{role}-0001",
                                         site_path=primary)
                    self.assertEqual((denied.status, denied.code, denied.header("Cache-Control")),
                                     (403, "permission_denied", "no-store"))
        # Reads and refusals changed nothing the browser check starts from.
        self.assertEqual(self.pg.rows("SELECT * FROM source_retirement_events ORDER BY 1"), events_before_reads)
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM source_retirement_refusals"), [{"n": 0}])
        self.assertEqual(len(self.pg.rows("SELECT 1 FROM connector_evidence")), 1)

    # ----- retained historical acknowledgement for retired bound sources ------------------------------------------

    def sensor(self, site, sensor_id):
        """A real bound passive-sensor credential for ``site``, through enrollment and exchange."""
        from app.sensor_identity import create_sensor_enrollment, exchange_sensor_enrollment

        for patcher in (patch("app.sensor_identity.get_engine", return_value=self.pg.database_engine),
                        patch("app.sensor_identity.ensure_database_schema")):
            patcher.start()
            self.addCleanup(patcher.stop)
        enrollment = create_sensor_enrollment(site_id=site, requested_sensor_id=None,
                                              requested_sensor_name="R sensor", sensor_type="passive-network-sensor")
        issued = exchange_sensor_enrollment(enrollment_token=enrollment["enrollment_token"], sensor_id=sensor_id,
                                            sensor_name="R sensor", sensor_type="passive-network-sensor",
                                            sensor_version="1.0.0", platform="linux")
        self.assertEqual((issued["site_id"], issued["sensor_id"]), (site, sensor_id))
        return issued

    def observe(self, token, batch, *, site, sensor_id, host="a"):
        """POST one fixed observation batch to the production sensor route; ``host`` varies its content only."""
        body = {"schema_version": "oaw.observation-batch.v1", "observation_batch_id": batch, "site_id": site,
                "sensor_id": sensor_id, "sensor_name": "R sensor", "sensor_type": "passive-network-sensor",
                "sensor_version": "1.0.0", "observed_at": (self.now - timedelta(minutes=1)).isoformat(),
                "observation_source": "passive-network",
                "assets": [{"asset_id": f"asset-{batch}", "hostname": f"{host}.{batch}.example.test",
                            "primary_ip": "192.0.2.10"}]}
        return self.pg.browser(origin=None).call("POST", "/observations/batches", body, csrf=False,
                                                 headers={"X-OpenAssetWatch-Collector-Token": token})

    def fixed_inventory(self, credential, batch, *, site=None, host="a"):
        """POST one fixed endpoint inventory batch (fixed observation time) to the production endpoint route."""
        body = {"schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": batch,
                "observed_at": (self.now - timedelta(minutes=1)).isoformat(), "inventory_mode": "partial",
                "assets": [{"asset_id": f"asset-{batch}", "hostname": f"{host}.{batch}.example.test"}]}
        if site is not None:
            body["site_id"] = site
        return self.pg.browser(origin=None).call("POST", "/agents/inventory", body, csrf=False,
                                                 headers={"X-OpenAssetWatch-Agent-Credential": credential})

    def collection(self, canonical_collection_id):
        return self.pg.rows("SELECT source_id, site_id, payload_sha256, replay_count, evaluation_state, "
                            "compatibility_collection_id, updated_at FROM canonical_inventory_collections "
                            "WHERE canonical_collection_id=:c", c=canonical_collection_id)[0]

    def database_state(self):
        """Every row of every application table, as canonical JSON text, per table."""
        tables = [r["tablename"] for r in self.pg.rows(
            "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename")]
        return {table: sorted(r["row"] for r in self.pg.rows(f'SELECT to_jsonb(x)::text AS row FROM public."{table}" x'))
                for table in tables}

    def assert_only(self, before, after, *, credentials, audit=None, used=0, journal=0):
        """Nothing changed but credential last use, ``used`` success-audit rows and ``journal`` refusal rows."""
        self.assertEqual(set(before), set(after))
        for table in before:
            with self.subTest(table=table):
                if table == credentials:
                    strip = [{k: v for k, v in json.loads(row).items() if k != "last_used_at"} for row in before[table]]
                    self.assertEqual(strip, [{k: v for k, v in json.loads(row).items() if k != "last_used_at"}
                                             for row in after[table]])
                elif table in (audit, "source_retirement_refusals"):
                    added = list(after[table])
                    for row in before[table]:
                        added.remove(row)
                    expected = used if table == audit else journal
                    self.assertEqual(len(added), expected, added)
                    if table == audit:
                        self.assertEqual({(json.loads(r)["event_type"], json.loads(r)["outcome"]) for r in added},
                                         {("credential_used", "success")} if used else set())
                else:
                    self.assertEqual(after[table], before[table])

    def journal(self):
        return [(r["source_key"], r["retirement_revision"], r["route_name"], r["submission_sha256"], r["item_count"])
                for r in self.pg.rows("SELECT * FROM source_retirement_refusals ORDER BY refusal_id")]

    def test_retired_bound_sensor_identical_accepted_replay_acknowledges_without_writes(self):
        from app.sensor_identity import revoke_sensor_credential

        a = self.sensor("site-a", "sensor-r-a1")
        b = self.sensor("site-b", "sensor-r-b1")
        token = a["sensor_credential"]
        send = lambda batch, **kw: self.observe(token, batch, site="site-a", sensor_id="sensor-r-a1", **kw)  # noqa: E731

        # Initial accept, then the ordinary active duplicate (bounded replay audit) and active changed-digest conflict.
        first = send("r-sensor-batch-0001")
        self.assertEqual((first.status, first.body["status"]), (200, "accepted"), first.body)
        canonical, storage = first.body["canonical_collection_id"], first.body["storage_id"]
        self.assertEqual(self.queued.call_count, 1)
        other = self.observe(b["sensor_credential"], "r-sensor-batch-b001", site="site-b", sensor_id="sensor-r-b1")
        self.assertEqual(other.status, 200, other.body)
        active = send("r-sensor-batch-0001")
        self.assertEqual((active.status, active.body["status"], active.body["canonical_collection_id"],
                          active.body["storage_id"]), (200, "duplicate", canonical, storage))
        stored = self.collection(canonical)
        self.assertEqual(stored["replay_count"], 1)
        self.assertEqual(len(self.pg.rows("SELECT 1 FROM ingestion_compatibility_events WHERE event_type='replay' "
                                          "AND canonical_collection_id=:c", c=canonical)), 1)
        conflict = send("r-sensor-batch-0001", host="changed")
        self.assertEqual((conflict.status, conflict.body), (409, {"detail": "observation batch content conflict"}))
        source = {"kind": "ingestion", "source_id": stored["source_id"]}
        self.assertEqual(self.preview(self.admin, source).body["effect"]["admission_enforcement"], "enforced")
        self.assertEqual(self.change(self.admin, "retire", source, 0).status, 200)
        site_b = self.pg.rows("SELECT * FROM canonical_inventory_collections WHERE site_id='site-b' ORDER BY 1")
        queued = self.queued.call_count

        # Retired: the exact historical delivery is acknowledged read-only with its original identifiers.
        before = self.database_state()
        for attempt in range(2):
            with self.subTest(identical_attempt=attempt):
                again = send("r-sensor-batch-0001")
                self.assertEqual(again.status, 200, again.body)
                self.assertEqual((again.body["status"], again.body["canonical_collection_id"], again.body["storage_id"],
                                  again.body["observation_batch_id"], again.body["site_id"], again.body["sensor_id"],
                                  again.body["evaluation_state"], again.body["normalized_asset_count"]),
                                 ("duplicate", canonical, storage, "r-sensor-batch-0001", "site-a", "sensor-r-a1",
                                  stored["evaluation_state"], 1))
        # Zero ingestion, projection, heartbeat, replay-audit, journal or evaluation writes: only the pre-existing
        # authentication layer records the credential's use, as it does for every authenticated request.
        self.assert_only(before, self.database_state(), credentials="sensor_credentials",
                         audit="sensor_identity_audit_events", used=2)
        self.assertEqual(self.collection(canonical), stored)
        self.assertEqual(self.queued.call_count, queued)
        self.assertEqual(self.journal(), [])

        # New content stays a fixed refusal, journaled once per distinct submission and never acknowledged.
        before = self.database_state()
        fresh = send("r-sensor-batch-0002")
        changed = send("r-sensor-batch-0001", host="changed")
        repeated = send("r-sensor-batch-0001", host="changed")
        for reply in (fresh, changed, repeated):
            self.assertEqual((reply.status, reply.body), (403, RETIRED))
        key = "ingestion:" + stored["source_id"]
        refused = self.journal()
        self.assertEqual([(k, rev, route, count) for k, rev, route, _, count in refused],
                         [(key, 1, "observations.batches", 1)] * 2)
        self.assertEqual(len({digest for _, _, _, digest, _ in refused}), 2)
        self.assertNotIn(stored["payload_sha256"], [digest for _, _, _, digest, _ in refused])
        self.assert_only(before, self.database_state(), credentials="sensor_credentials",
                         audit="sensor_identity_audit_events", used=3, journal=2)

        # Mismatched site or sensor and invalid credentials are 401 without learning retirement or journaling.
        attempts = (self.observe(token, "r-sensor-batch-0001", site="site-b", sensor_id="sensor-r-a1"),
                    self.observe(token, "r-sensor-batch-0001", site="site-a", sensor_id="sensor-r-b1"),
                    self.observe(b["sensor_credential"], "r-sensor-batch-0001", site="site-a", sensor_id="sensor-r-a1"),
                    self.observe("oaw_sensor_v1.invalid.credential", "r-sensor-batch-0001", site="site-a",
                                 sensor_id="sensor-r-a1"))
        for reply in attempts:
            with self.subTest(refused=reply.body):
                self.assertEqual((reply.status, reply.body), (401, {"detail": "valid sensor credential required"}))
        self.assertEqual(self.journal(), refused)
        self.assertEqual(self.pg.rows("SELECT * FROM canonical_inventory_collections WHERE site_id='site-b' "
                                      "ORDER BY 1"), site_b)
        self.assertEqual(self.observe(b["sensor_credential"], "r-sensor-batch-b002", site="site-b",
                                      sensor_id="sensor-r-b1").status, 200)

        # Re-enabled: genuinely new content is accepted again.
        self.assertEqual(self.change(self.admin, "reenable", source, 1, request_id="req-" + "h" * 20).status, 200)
        renewed = send("r-sensor-batch-0003")
        self.assertEqual((renewed.status, renewed.body["status"]), (200, "accepted"), renewed.body)
        self.assertEqual(len(self.pg.rows("SELECT 1 FROM canonical_inventory_collections WHERE source_id=:s",
                                          s=stored["source_id"])), 2)

        # Retired again with its credential revoked: even the historical delivery is 401, and nothing is journaled.
        self.assertEqual(self.change(self.admin, "retire", source, 2, request_id="req-" + "i" * 20).status, 200)
        revoke_sensor_credential("sensor-r-a1", a["credential_id"])
        for reply in (send("r-sensor-batch-0001"), send("r-sensor-batch-0004")):
            self.assertEqual((reply.status, reply.body), (401, {"detail": "valid sensor credential required"}))
        self.assertEqual(self.journal(), refused)

    # ----- reviewed passive-sensor fixture through the authenticated production route ----------------------------

    def fixture_observation(self, batch, *, site, sensor_id, hostname=None):
        """The reviewed passive-sensor fixture, rebound only to an enrolled synthetic sensor, batch and time.

        Assets and protocol evidence stay exactly as reviewed; ``hostname`` varies content for conflict checks.
        """
        fixture = Path(__file__).parent / "fixtures" / "passive_sensor_batch.json"
        body = json.loads(fixture.read_text(encoding="utf-8"))
        body.update(observation_batch_id=batch, site_id=site, sensor_id=sensor_id,
                    observed_at=(self.now - timedelta(minutes=1)).isoformat())
        if hostname is not None:
            body["assets"][0]["hostname"] = hostname
        return body

    def post_observation(self, token, body):
        return self.pg.browser(origin=None).call("POST", "/observations/batches", body, csrf=False,
                                                 headers={"X-OpenAssetWatch-Collector-Token": token})

    def stored_sensor_evidence(self, canonical_collection_id):
        """Protocol evidence retained for one accepted canonical collection, as (protocol, kind, value)."""
        rows = self.pg.rows("SELECT l.payload_json FROM canonical_inventory_collections c "
                            "JOIN local_inventory_collections l ON l.id = c.compatibility_collection_id "
                            "WHERE c.canonical_collection_id=:c", c=canonical_collection_id)
        self.assertEqual(len(rows), 1, rows)
        payload = rows[0]["payload_json"]
        payload = json.loads(payload) if isinstance(payload, str) else payload
        return sorted((e["protocol"], e["kind"], e["value"]) for asset in payload["assets"] for e in asset["evidence"])

    def test_retired_passive_sensor_fixture_keeps_evidence_and_refuses_only_new_batches(self):
        reviewed = self.fixture_observation("r-fixture-batch-0000", site="site-a", sensor_id="sensor-r-fx-a")
        expected_evidence = sorted((e["protocol"], e["kind"], e["value"])
                                   for asset in reviewed["assets"] for e in asset["evidence"])
        # The reviewed fixture carries real protocol evidence; an empty list would make the retention check vacuous.
        self.assertEqual({protocol for protocol, _, _ in expected_evidence}, {"dns", "vlan"})
        a = self.sensor("site-a", "sensor-r-fx-a")
        b = self.sensor("site-b", "sensor-r-fx-b")
        token, foreign_token = a["sensor_credential"], b["sensor_credential"]
        first_body = self.fixture_observation("r-fixture-batch-0001", site="site-a", sensor_id="sensor-r-fx-a")

        # Accepted through the authenticated sensor route; its protocol evidence is stored.
        first = self.post_observation(token, first_body)
        self.assertEqual((first.status, first.body["status"], first.body["normalized_asset_count"],
                          first.body["source_authority"]), (200, "accepted", 1, "authenticated-passive-sensor"),
                         first.body)
        canonical, storage = first.body["canonical_collection_id"], first.body["storage_id"]
        stored = self.collection(canonical)
        self.assertEqual(self.pg.rows("SELECT evidence_count FROM canonical_inventory_collections "
                                      "WHERE canonical_collection_id=:c", c=canonical),
                         [{"evidence_count": len(expected_evidence)}])
        self.assertEqual(self.stored_sensor_evidence(canonical), expected_evidence)
        foreign_first = self.post_observation(
            foreign_token, self.fixture_observation("r-fixture-batch-b001", site="site-b", sensor_id="sensor-r-fx-b"))
        self.assertEqual(foreign_first.status, 200, foreign_first.body)
        foreign_source = {"kind": "ingestion", "source_id": self.collection(
            foreign_first.body["canonical_collection_id"])["source_id"]}

        # Active duplicate acknowledgement keeps the original identifiers.
        active = self.post_observation(token, first_body)
        self.assertEqual((active.status, active.body["status"], active.body["canonical_collection_id"],
                          active.body["storage_id"]), (200, "duplicate", canonical, storage))
        stored = self.collection(canonical)

        # Another site's sensor source cannot be previewed or retired from this site.
        self.assertEqual((self.preview(self.admin, foreign_source).status,
                          self.preview(self.admin, foreign_source).code), (404, "source_not_found"))
        self.assertEqual(self.change(self.admin, "retire", foreign_source, 0).status, 404)
        source = {"kind": "ingestion", "source_id": stored["source_id"]}
        self.assertEqual(self.preview(self.admin, source).body["effect"]["admission_enforcement"], "enforced")
        self.assertEqual(self.change(self.admin, "retire", source, 0, request_id="req-" + "m" * 20).status, 200)
        # Retiring writes no ingestion data: the accepted evidence is still exactly as stored.
        self.assertEqual(self.stored_sensor_evidence(canonical), expected_evidence)
        self.assertEqual(self.collection(canonical), stored)
        queued = self.queued.call_count

        # Retired: the exact accepted redelivery keeps its original acknowledgement and writes nothing.
        before = self.database_state()
        again = self.post_observation(token, first_body)
        self.assertEqual(again.status, 200, again.body)
        self.assertEqual((again.body["status"], again.body["canonical_collection_id"], again.body["storage_id"],
                          again.body["site_id"], again.body["sensor_id"]),
                         ("duplicate", canonical, storage, "site-a", "sensor-r-fx-a"))
        self.assert_only(before, self.database_state(), credentials="sensor_credentials",
                         audit="sensor_identity_audit_events", used=1)

        # New or changed fixture batches are refused, journaled once per distinct submission, and write no evidence.
        before = self.database_state()
        fresh = self.post_observation(token, self.fixture_observation(
            "r-fixture-batch-0002", site="site-a", sensor_id="sensor-r-fx-a"))
        changed_body = self.fixture_observation("r-fixture-batch-0001", site="site-a", sensor_id="sensor-r-fx-a",
                                                hostname="router-changed")
        changed = self.post_observation(token, changed_body)
        repeated = self.post_observation(token, changed_body)
        for reply in (fresh, changed, repeated):
            self.assertEqual((reply.status, reply.body), (403, RETIRED))
        refused = self.journal()
        self.assertEqual([(k, rev, route, count) for k, rev, route, _, count in refused],
                         [("ingestion:" + stored["source_id"], 1, "observations.batches", 1)] * 2)
        self.assertNotIn(stored["payload_sha256"], [digest for _, _, _, digest, _ in refused])
        self.assert_only(before, self.database_state(), credentials="sensor_credentials",
                         audit="sensor_identity_audit_events", used=3, journal=2)
        self.assertEqual(len(self.pg.rows("SELECT 1 FROM canonical_inventory_collections WHERE source_id=:s",
                                          s=stored["source_id"])), 1)
        self.assertEqual(self.queued.call_count, queued)

        # Foreign site or foreign sensor identities are 401, learn nothing of the retirement and journal nothing.
        site_b = self.pg.rows("SELECT * FROM canonical_inventory_collections WHERE site_id='site-b' ORDER BY 1")
        for reply in (self.post_observation(token, self.fixture_observation(
                          "r-fixture-batch-0001", site="site-b", sensor_id="sensor-r-fx-a")),
                      self.post_observation(foreign_token, first_body),
                      self.post_observation(token, self.fixture_observation(
                          "r-fixture-batch-0001", site="site-a", sensor_id="sensor-r-fx-b"))):
            with self.subTest(refused=reply.body):
                self.assertEqual((reply.status, reply.body), (401, {"detail": "valid sensor credential required"}))
        self.assertEqual(self.journal(), refused)
        self.assertEqual(self.pg.rows("SELECT * FROM canonical_inventory_collections WHERE site_id='site-b' "
                                      "ORDER BY 1"), site_b)
        # The other site's sensor is unaffected by this retirement.
        foreign_next = self.post_observation(
            foreign_token, self.fixture_observation("r-fixture-batch-b002", site="site-b", sensor_id="sensor-r-fx-b"))
        self.assertEqual((foreign_next.status, foreign_next.body["status"]), (200, "accepted"), foreign_next.body)

        # Re-enabled: new fixture batches are accepted again and the historical evidence is still the original.
        self.assertEqual(self.change(self.admin, "reenable", source, 1, request_id="req-" + "n" * 20).status, 200)
        renewed = self.post_observation(token, self.fixture_observation(
            "r-fixture-batch-0003", site="site-a", sensor_id="sensor-r-fx-a"))
        self.assertEqual((renewed.status, renewed.body["status"]), (200, "accepted"), renewed.body)
        self.assertEqual(self.stored_sensor_evidence(canonical), expected_evidence)
        self.assertEqual(self.stored_sensor_evidence(renewed.body["canonical_collection_id"]), expected_evidence)
        self.assertEqual(self.journal(), refused)

    def test_retired_endpoint_identical_accepted_replay_acknowledges_without_writes(self):
        from app.endpoint_agent_identity import revoke_agent_credential

        credential = self.agent()
        other = self.agent("site-b")
        first = self.fixed_inventory(credential, "r-agent-batch-0001")
        self.assertEqual((first.status, first.body["status"]), (200, "accepted"), first.body)
        ids = {key: first.body[key] for key in ("canonical_collection_id", "storage_id", "collection_id")}
        active = self.fixed_inventory(credential, "r-agent-batch-0001")
        self.assertEqual((active.status, active.body["status"]), (200, "duplicate"))
        self.assertEqual({key: active.body[key] for key in ids}, ids)
        stored = self.collection(ids["canonical_collection_id"])
        self.assertEqual(stored["replay_count"], 1)
        conflict = self.fixed_inventory(credential, "r-agent-batch-0001", host="changed")
        self.assertEqual((conflict.status, conflict.body), (409, {"detail": "inventory batch content conflict"}))
        self.assertEqual(self.fixed_inventory(other, "r-agent-batch-b001").status, 200)
        source = {"kind": "ingestion", "source_id": stored["source_id"]}
        self.assertEqual(self.change(self.admin, "retire", source, 0).status, 200)
        queued = self.queued.call_count

        before = self.database_state()
        again = self.fixed_inventory(credential, "r-agent-batch-0001")
        self.assertEqual(again.status, 200, again.body)
        self.assertEqual((again.body["status"], again.body["inventory_batch_id"], again.body["reevaluation_state"]),
                         ("duplicate", "r-agent-batch-0001", stored["evaluation_state"]))
        self.assertEqual({key: again.body[key] for key in ids}, ids)
        self.assert_only(before, self.database_state(), credentials="endpoint_agent_credentials")
        self.assertEqual(self.collection(ids["canonical_collection_id"]), stored)
        self.assertEqual(self.queued.call_count, queued)

        before = self.database_state()
        for reply in (self.fixed_inventory(credential, "r-agent-batch-0002"),
                      self.fixed_inventory(credential, "r-agent-batch-0001", host="changed"),
                      self.fixed_inventory(credential, "r-agent-batch-0001", host="changed")):
            self.assertEqual((reply.status, reply.body), (403, RETIRED))
        refused = self.journal()
        self.assertEqual([(rev, route) for _, rev, route, _, _ in refused], [(1, "agents.inventory")] * 2)
        self.assertNotIn(stored["payload_sha256"], [digest for _, _, _, digest, _ in refused])
        self.assert_only(before, self.database_state(), credentials="endpoint_agent_credentials", journal=2)

        for reply in (self.fixed_inventory("oaw_agent_v1.invalid.credential", "r-agent-batch-0001"),
                      self.fixed_inventory(credential, "r-agent-batch-0001", site="site-b"),
                      self.fixed_inventory(other, "r-agent-batch-0001", site="site-a")):
            with self.subTest(refused=reply.body):
                self.assertEqual(reply.status, 401)
                self.assertNotIn("retired", str(reply.body))
        self.assertEqual(self.journal(), refused)

        self.assertEqual(self.change(self.admin, "reenable", source, 1, request_id="req-" + "j" * 20).status, 200)
        renewed = self.fixed_inventory(credential, "r-agent-batch-0003")
        self.assertEqual((renewed.status, renewed.body["status"]), (200, "accepted"), renewed.body)
        self.assertEqual(self.change(self.admin, "retire", source, 2, request_id="req-" + "k" * 20).status, 200)
        revoke_agent_credential(first.body["agent_id"], first.body["credential_id"], actor="fixture")
        replay = self.fixed_inventory(credential, "r-agent-batch-0001")
        self.assertEqual(replay.status, 401)
        self.assertNotIn("retired", str(replay.body))
        self.assertEqual(self.journal(), refused)


if __name__ == "__main__":
    unittest.main()
