"""Gated PostgreSQL tests for My Work: assigned workload and explicit (re)assignment of finding work.

Runs with the operator access gate (``OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1``) against a disposable
PostgreSQL server only. Each test creates and drops its own database through the operator fixture.

My Work is mounted in the product application and its schema is the canonical migration
``0024_my_work``. The operator fixture migrates each database through the canonical runner and serves the product
application, so these tests exercise the actual routes, middleware and migrated schema. Only the proposed
``work.assign`` grant (reviewer role and administrator) is test-local: it is copied into the role table for the
duration of a test, except in the suites that prove the product default, which denies it to everyone.

``n_browser_standalone_seed`` seeds a disposable, laboratory-declared database for the opt-in real-API My Work
browser check in ``frontend/tests/workspaces.browser.mjs`` (``OAW_N_REAL_API=1``; EXPERIMENTAL), under the product
role mapping, where nobody holds ``work.assign``. ``AssignmentTests.test_n_browser_seed_contract`` pins what it
seeds and the server answers the browser check relies on.
"""

from __future__ import annotations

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
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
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

FIXED_KEY = "fixed-replay-key-0001"  # Never produced by key(), which yields my-work-key-NNN.
UNKNOWN_WORK = "fwi_" + "0" * 32
UNKNOWN_OPERATOR = "opr_" + "0" * 32
AUDIT = "work-assignment-change"


def proposed_grant() -> ExitStack:
    """The proposed WORK integration, held only inside the test: reviewers and administrators assign work."""

    from app import operator_access as oa

    stack = ExitStack()
    stack.enter_context(patch.dict(oa._ROLE_PERMISSIONS, {"reviewer": oa._REVIEWER + ("work.assign",)}))
    stack.enter_context(patch.object(oa, "_ADMINISTRATOR", oa._ADMINISTRATOR + ("work.assign",)))
    return stack


# ----- synthetic seed for the real-API My Work browser check (EXPERIMENTAL) ------------------------------------------

N_BROWSER_SEED_CONTRACT = "oaw.n-my-work-browser-seed.v1"
N_BROWSER_SITE = "n-browser-a"
N_BROWSER_FOREIGN_SITE = "n-browser-b"
# take: unassigned, taken and released through the page; held: taken by the responder while seeding;
# foreign: unassigned work on the site no seeded non-administrator holds.
N_BROWSER_FINDINGS = {"take": ("fnd_" + "a" * 32, N_BROWSER_SITE, "high", "Synthetic N browser take"),
                      "held": ("fnd_" + "b" * 32, N_BROWSER_SITE, "critical", "Synthetic N browser held"),
                      "foreign": ("fnd_" + "f" * 32, N_BROWSER_FOREIGN_SITE, "medium", "Synthetic N browser foreign")}
N_BROWSER_ROLES = {"responder": "n-responder", "viewer": "n-viewer", "reviewer": "n-reviewer"}
N_BROWSER_HELD_KEY = "n-browser-seed-held-0001"
N_BROWSER_HELD_REASON = "Synthetic seed: held by the responder"
N_BROWSER_STANDALONE_FLAG = "OAW_N_SYNTHETIC_VALIDATION"
N_BROWSER_FILES = ("manifest.json", "credentials.json")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


class NBrowserSeedError(RuntimeError):
    """A refused or failed seed step; the message names the step and status only, never a body or secret."""


def _loopback_http_origin(value: str | None) -> str:
    parts = urlsplit(value or "")
    try:
        port = parts.port
    except ValueError:
        port = None
    if parts.scheme != "http" or parts.hostname not in _LOOPBACK_HOSTS or port is None or parts.username \
            or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise NBrowserSeedError("only a loopback http origin with an explicit port is accepted")
    return f"http://{parts.hostname}:{port}"


def seed_n_browser_dataset(engine: Engine, api: Any, *, administrator: str, administrator_password: str,
                           passwords: Mapping[str, str], origin: str) -> dict[str, Any]:
    """Seed the My Work browser records into a laboratory-declared database served by ``api``.

    Sites and findings are inserted directly; every operator, grant, password change, work item and the one
    assignment go through the real mounted routes with real sessions, CSRF and ``origin``. Returns a manifest of
    server-generated identifiers, never a password. No ``work.assign`` grant is assumed or added: the held work is
    the responder's own self-take.
    """
    from app.advisory_store import laboratory_declared

    if set(passwords) != set(N_BROWSER_ROLES):
        raise NBrowserSeedError("a password is needed for exactly each seeded role")
    with engine.connect() as connection:
        if not laboratory_declared(connection):
            raise NBrowserSeedError("the database is not declared an isolated laboratory; nothing was seeded")

    def expect(reply: Any, status: int, step: str) -> Any:
        if reply.status != status:
            raise NBrowserSeedError(f"{step} answered {reply.status}, expected {status}")
        return reply.body

    # The administrator signs in through the trusted origin before anything is written.
    admin = operators.Browser(api, origin=origin)
    session = expect(admin.login(administrator, administrator_password), 200, "administrator sign-in")
    if not session["account"].get("operator_id") or session.get("administrator") is not True:
        raise NBrowserSeedError("the seeding account is not an active administrator")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO sites (site_id, name) VALUES (:a, 'N browser site A'), "
                                "(:b, 'N browser site B')"), {"a": N_BROWSER_SITE, "b": N_BROWSER_FOREIGN_SITE})
        connection.execute(text("""
            INSERT INTO finding_evaluation_runs (run_id, trigger_type, ruleset_version, status, started_at)
            VALUES ('frun_n_browser', 'test', 'oaw.findings.v1', 'completed', NOW())
        """))
        for finding, site, severity, title in N_BROWSER_FINDINGS.values():
            connection.execute(text("""
                INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category,
                    subject_type, site_id, title, description, recommendation, severity, confidence, status,
                    evidence_freshness, first_seen_at, last_seen_at, evaluated_at, last_evaluation_run_id, updated_at)
                VALUES (:f, :k, 'unknown-asset', 1, 'oaw.findings.v1', 'inventory', 'site', :s, :t, 'd', 'r',
                    :sev, 0.5, 'active', 'fresh', NOW() - interval '2 days', NOW() - interval '1 day',
                    NOW() - interval '1 day', 'frun_n_browser', NOW() - interval '1 day')
            """), {"f": finding, "k": "fdk_" + finding[-1] * 64, "s": site, "t": title, "sev": severity})

    operators_seen: dict[str, Any] = {"administrator": {"username": administrator,
                                                        "operator_id": session["account"]["operator_id"],
                                                        "administrator": True}}
    browsers: dict[str, Any] = {}
    for role, username in N_BROWSER_ROLES.items():
        temporary = secrets.token_urlsafe(24)
        summary = expect(admin.call("POST", "/admin/operators", {
            "username": username, "display_name": f"N browser {role}", "temporary_password": temporary,
            "administrator": False}), 201, f"create {role}")
        expect(admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants", {
            "expected_revision": summary["revision"], "site_id": N_BROWSER_SITE, "role": role}), 200, f"grant {role}")
        browser = operators.Browser(api, origin=origin)
        expect(browser.login(username, temporary), 200, f"{role} first sign-in")
        expect(browser.call("POST", "/auth/password", {"current_password": temporary,
                                                       "new_password": passwords[role]}), 200, f"{role} password")
        operators_seen[role] = {"username": username, "operator_id": summary["operator_id"], "role": role,
                                "site_id": N_BROWSER_SITE, "display_name": f"N browser {role}"}
        browsers[role] = browser

    work: dict[str, Any] = {}
    for key, (finding, site, severity, title) in N_BROWSER_FINDINGS.items():
        # The responder opens site A work; only the administrator can open work on site B.
        creator = admin if site == N_BROWSER_FOREIGN_SITE else browsers["responder"]
        item = expect(creator.call("POST", f"/sites/{site}/findings/{finding}/work-item", {}), 201, f"{key} work item")
        work[key] = {"finding_id": finding, "site_id": site, "severity": severity, "title": title,
                     "work_item_id": item["work_item_id"]}
    responder = operators_seen["responder"]["operator_id"]
    taken = expect(browsers["responder"].call(
        "POST", f"/sites/{N_BROWSER_SITE}/work-assignments/{work['held']['work_item_id']}/assign",
        {"assignee_operator_id": responder, "expected_revision": 0, "reason": N_BROWSER_HELD_REASON},
        headers={"Idempotency-Key": N_BROWSER_HELD_KEY}), 200, "held self-take")
    if taken["replayed"] or taken["item"]["revision"] != 1 or taken["event"]["actor_authority"] != "self":
        raise NBrowserSeedError("the held self-take was not a first self assignment")
    return {
        "contract": N_BROWSER_SEED_CONTRACT,
        "synthetic": True,
        "sites": {"primary": N_BROWSER_SITE, "foreign": N_BROWSER_FOREIGN_SITE},
        "work": work,
        "operators": operators_seen,
        "held": {"work_item_id": work["held"]["work_item_id"], "assignee_operator_id": responder, "revision": 1,
                 "event_id": taken["event"]["event_id"], "actor_authority": "self"},
        "unassigned": {"work_item_id": work["take"]["work_item_id"], "revision": 0},
        "finding_status": "active",
        "work_status": "open",
    }


def _write_private(path: Path, value: Any) -> str:
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def n_browser_standalone_seed(environ: Mapping[str, str] | None = None) -> int:
    """Seed a standalone validation backend for the real-API My Work browser check (EXPERIMENTAL).

    Needs ``OAW_N_SYNTHETIC_VALIDATION=1``; a loopback ``DATABASE_URL`` naming the database the running backend
    serves, already migrated, laboratory-declared and holding only the administrator created by
    ``python -m app.operator_bootstrap``; ``OAW_N_API_BASE`` (that backend, loopback http); ``OAW_N_FRONTEND_ORIGIN``
    (loopback http, trusted by that backend); ``OAW_N_ADMINISTRATOR``; and ``OAW_N_SEED_DIR`` holding the
    administrator password in ``administrator-password``. Writes ``manifest.json`` and private ``credentials.json``
    there, never replacing a file, and prints only their paths and the manifest digest. Returns 0; 2 when refused
    before any change; 1 when seeding failed part-way (discard that disposable database). Run from ``backend``:
    ``python -c "import sys; from tests.test_my_work_postgres import n_browser_standalone_seed as s; sys.exit(s())"``.
    """
    from app.advisory_store import laboratory_declared

    env = os.environ if environ is None else environ
    engine: Engine | None = None
    try:
        if env.get(N_BROWSER_STANDALONE_FLAG) != "1":
            raise NBrowserSeedError(f"set {N_BROWSER_STANDALONE_FLAG}=1 to seed a synthetic validation database")
        database = make_url(env.get("DATABASE_URL", ""))
        if database.host not in _LOOPBACK_HOSTS or not database.database:
            raise NBrowserSeedError("DATABASE_URL must name a database on a loopback host")
        api = _loopback_http_origin(env.get("OAW_N_API_BASE"))
        origin = _loopback_http_origin(env.get("OAW_N_FRONTEND_ORIGIN"))
        if origin == api:
            raise NBrowserSeedError("the frontend origin must differ from the API origin")
        administrator = env.get("OAW_N_ADMINISTRATOR", "")
        directory = Path(env.get("OAW_N_SEED_DIR", ""))
        if not administrator or not directory.is_absolute() or not directory.is_dir():
            raise NBrowserSeedError("OAW_N_ADMINISTRATOR and an existing absolute OAW_N_SEED_DIR are required")
        if any((directory / name).exists() for name in N_BROWSER_FILES):
            raise NBrowserSeedError("seed output already exists; use a new seed directory")
        administrator_password = (directory / "administrator-password").read_text("utf-8").rstrip("\r\n")
        engine = create_engine(database, poolclass=NullPool)
        with engine.connect() as connection:
            if not laboratory_declared(connection):
                raise NBrowserSeedError("the database is not declared an isolated laboratory")
            if connection.execute(text("SELECT count(*) FROM sites WHERE site_id IN (:a, :b)"),
                                  {"a": N_BROWSER_SITE, "b": N_BROWSER_FOREIGN_SITE}).scalar_one():
                raise NBrowserSeedError("the database already holds the seeded sites")
    except (NBrowserSeedError, OSError, ValueError, ArgumentError, DBAPIError) as exc:
        if engine is not None:
            engine.dispose()
        message = str(exc) if isinstance(exc, NBrowserSeedError) else "the seed configuration is unusable"
        print(f"N browser seed refused: {message}; nothing was changed", file=sys.stderr)
        return 2
    passwords = {role: secrets.token_urlsafe(24) for role in N_BROWSER_ROLES}
    try:
        manifest = seed_n_browser_dataset(engine, SimpleNamespace(base=api), administrator=administrator,
                                          administrator_password=administrator_password, passwords=passwords,
                                          origin=origin)
    except (NBrowserSeedError, DBAPIError, OSError, KeyError, TypeError) as exc:
        message = str(exc) if isinstance(exc, NBrowserSeedError) else type(exc).__name__
        print(f"N browser seed failed part-way: {message}; discard this disposable database", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    credentials = {"administrator": {"username": administrator, "password": administrator_password}}
    credentials.update({role: {"username": N_BROWSER_ROLES[role], "password": passwords[role]}
                        for role in N_BROWSER_ROLES})
    manifest_digest = _write_private(directory / "manifest.json", manifest)
    _write_private(directory / "credentials.json", credentials)
    print(json.dumps({"result": "seeded", "contract": N_BROWSER_SEED_CONTRACT,
                      "manifest": str(directory / "manifest.json"), "manifest_sha256": manifest_digest,
                      "credentials": str(directory / "credentials.json")}))
    return 0


def production_grant() -> ExitStack:
    """The product role mapping inside an integrated test: ``work.assign`` removed from every role and the
    administrator, undoing ``proposed_grant`` for the duration of the stack."""

    from app import operator_access as oa

    stack = ExitStack()
    stack.enter_context(patch.dict(oa._ROLE_PERMISSIONS, {"reviewer": oa._REVIEWER}))
    stack.enter_context(patch.object(oa, "_ADMINISTRATOR",
                                     tuple(p for p in oa._ADMINISTRATOR if p != "work.assign")))
    return stack


class MyWorkPostgresTests(unittest.TestCase):
    """Composes the operator fixture (its own disposable database) without inheriting its tests."""

    integrated = True

    def __getattr__(self, name: str) -> Any:
        fixture = self.__dict__.get("pg")
        if fixture is None:
            raise AttributeError(name)
        return getattr(fixture, name)

    def setUp(self) -> None:
        if not operators.ENABLED:
            self.skipTest("requires isolated disposable operator PostgreSQL")
        self.pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(self.pg.doCleanups)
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
        self.work = self.seed_work()
        if self.integrated:
            grant = proposed_grant()
            grant.__enter__()
            self.addCleanup(grant.__exit__, None, None, None)
        self.root = self.admin()
        self.rita, self.rita_b = self.ready_operator(self.root, "rita", site="site-a", role="reviewer")
        self.ron, self.ron_b = self.ready_operator(self.root, "ron", site="site-a", role="responder")
        self.rosa, self.rosa_b = self.ready_operator(self.root, "rosa", site="site-a", role="responder")
        self.rosa = self.grant(self.rosa, "site-b", "responder")
        self.vera, self.vera_b = self.ready_operator(self.root, "vera", site="site-a")
        self.fred, self.fred_b = self.ready_operator(self.root, "fred", site="site-b", role="reviewer")
        self.keys = 0

    # ----- seed ----------------------------------------------------------------

    def seed_work(self) -> dict[str, str]:
        """Work items A1..A3 on site-a and B1, B2 on site-b, with distinct severities. Returns name -> work id."""

        from app.finding_work_store import SqlFindingWorkStore

        seeded = self.pg.seed_findings()
        names = {"A1": ("site-a", "critical"), "A2": ("site-a", "high"), "A3": ("site-a", "low"),
                 "B1": ("site-b", "critical"), "B2": ("site-b", "medium")}
        findings: dict[str, str] = {}
        with self.database_engine.begin() as connection:
            for name, (site, severity) in names.items():
                if name in ("A1", "B1"):
                    finding = seeded[site]
                    connection.execute(text("UPDATE findings SET severity = :s, title = :t WHERE finding_id = :f"),
                                       {"s": severity, "t": f"Finding {name}", "f": finding})
                else:
                    finding = "fnd_" + format(len(findings) + 1, "032x")
                    connection.execute(text("""
                        INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category,
                            subject_type, site_id, asset_id, title, description, recommendation, severity, confidence,
                            status, evidence_freshness, first_seen_at, last_seen_at, evaluated_at,
                            last_evaluation_run_id)
                        SELECT :f, :f, rule_id, rule_version, engine_version, category, subject_type, site_id, asset_id,
                            :t, description, recommendation, :s, confidence, status, evidence_freshness, first_seen_at,
                            last_seen_at, evaluated_at, last_evaluation_run_id
                        FROM findings WHERE finding_id = :source
                    """), {"f": finding, "t": f"Finding {name}", "s": severity, "source": seeded[site]})
                findings[name] = finding
        store = SqlFindingWorkStore()
        work = {}
        for name, finding in findings.items():
            item = store.create_work_item(finding, actor="seed", owner_kind=None, owner_label=None, note=None,
                                          at=datetime.now(timezone.utc))
            work[name] = item["work_item_id"]
        self.findings = findings
        return work

    # ----- helpers -------------------------------------------------------------

    def grant(self, operator: dict[str, Any], site: str, role: str) -> dict[str, Any]:
        reply = self.root.call("POST", f"/admin/operators/{operator['operator_id']}/site-grants",
                               {"expected_revision": operator["revision"], "site_id": site, "role": role})
        self.assertEqual(reply.status, 200, reply.body)
        return reply.body

    def revoke(self, operator: dict[str, Any], site: str) -> dict[str, Any]:
        current = self.root.call("GET", f"/admin/operators/{operator['operator_id']}").body
        reply = self.root.call("POST", f"/admin/operators/{operator['operator_id']}/site-grants/{site}/revoke",
                               {"expected_revision": current["revision"]})
        self.assertEqual(reply.status, 200, reply.body)
        return reply.body

    def key(self) -> str:
        self.keys += 1
        return f"my-work-key-{self.keys:012d}"

    def site_of(self, work: str) -> str:
        return "site-a" if work.startswith("A") else "site-b"

    def assign(self, browser: Any, work: str, assignee: str, revision: int = 0, *, site: str | None = None,
               key: str | None = None, reason: str = "Please take this", work_id: str | None = None) -> Any:
        site = site or self.site_of(work)
        return browser.call("POST", f"/sites/{site}/work-assignments/{work_id or self.work[work]}/assign",
                            {"assignee_operator_id": assignee, "expected_revision": revision, "reason": reason},
                            headers={"Idempotency-Key": key or self.key()})

    def release(self, browser: Any, work: str, revision: int, *, site: str | None = None,
                key: str | None = None, reason: str = "Handing back") -> Any:
        site = site or self.site_of(work)
        return browser.call("POST", f"/sites/{site}/work-assignments/{self.work[work]}/release",
                            {"expected_revision": revision, "reason": reason},
                            headers={"Idempotency-Key": key or self.key()})

    def ok(self, reply: Any, status: int = 200) -> Any:
        self.assertEqual(reply.status, status, reply.body)
        self.assertEqual(reply.header("Cache-Control"), "no-store")
        return reply.body

    def my(self, browser: Any, query: str = "") -> Any:
        return browser.call("GET", "/my-work" + (f"?{query}" if query else ""))

    def summary(self, browser: Any) -> Any:
        return self.ok(browser.call("GET", "/my-work/summary"))

    def queue(self, browser: Any, site: str = "site-a", query: str = "") -> Any:
        return browser.call("GET", f"/sites/{site}/work-assignments" + (f"?{query}" if query else ""))

    def ids(self, page: dict[str, Any]) -> list[str]:
        names = {value: name for name, value in self.work.items()}
        return [names[item["work_item_id"]] for item in page["items"]]

    def state(self) -> dict[str, Any]:
        """Everything My Work must never change: findings and the existing work store."""

        return {table: self.rows(f"SELECT * FROM {table} ORDER BY 1")
                for table in ("findings", "finding_work_items", "finding_work_events", "finding_work_references")}

    def events(self, work: str | None = None) -> list[dict[str, Any]]:
        if work is None:
            return self.rows("SELECT * FROM my_work_assignment_events ORDER BY event_id")
        return self.rows("SELECT * FROM my_work_assignment_events WHERE work_item_id = :w ORDER BY event_id",
                         w=self.work[work])

    def refusals(self) -> list[dict[str, Any]]:
        return self.pg.events(AUDIT)

    def session_context(self, operator: dict[str, Any], site: str) -> dict[str, Any]:
        session = self.rows("SELECT session_id FROM operator_sessions WHERE operator_id = :o AND revoked_at IS NULL "
                            "ORDER BY created_at DESC LIMIT 1", o=operator["operator_id"])[0]["session_id"]
        return {"operator_id": operator["operator_id"], "session_id": session, "administrator": False,
                "site_id": site}


class MigrationTests(MyWorkPostgresTests):
    """The canonical runner applied 0024 and its verifier accepts the real catalog, checks included."""

    def test_the_canonical_runner_applied_my_work_and_the_verifier_accepts_it(self) -> None:
        from app.schema_migrations import discover_migrations, verify_database_schema

        my_work = discover_migrations()[23]
        self.assertEqual(my_work.identifier, "0024_my_work")
        recorded = self.rows("SELECT version, name, checksum FROM oaw_schema_migrations WHERE version = 24")
        self.assertEqual([(r["version"], r["name"], r["checksum"]) for r in recorded],
                         [(24, "my_work", my_work.checksum)])
        status = verify_database_schema(self.database_engine)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (28, 0, "compatible"))

    def test_the_mounted_routes_are_served_by_the_product_application(self) -> None:
        from app.main import app

        self.assertIs(self.pg.server._server.config.app, app)
        reply = self.ron_b.call("GET", "/my-work")
        self.assertEqual(reply.status, 200, reply.body)


class AssignmentTests(MyWorkPostgresTests):
    def test_self_take_and_release_are_attributed_and_change_no_finding_state(self) -> None:
        before = self.state()
        taken = self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], reason=" On it "))
        self.assertFalse(taken["replayed"])
        item = taken["item"]
        self.assertEqual((item["work_item_id"], item["site_id"], item["revision"]), (self.work["A1"], "site-a", 1))
        self.assertEqual(item["assignee"], {"operator_id": self.ron["operator_id"], "display_name": "Ron"})
        self.assertEqual(item["assignee_state"], "eligible")
        self.assertEqual((item["work_status"], item["finding_status"]), ("open", "active"))
        event = taken["event"]
        self.assertEqual((event["action"], event["actor_authority"], event["reason"], event["revision"]),
                         ("assigned", "self", "On it", 1))
        self.assertIsNone(event["from"])
        self.assertEqual(event["to"]["operator_id"], self.ron["operator_id"])
        self.assertEqual(event["actor"]["operator_id"], self.ron["operator_id"])

        mine = self.ok(self.my(self.ron_b))
        self.assertEqual((self.ids(mine), mine["total"]), (["A1"], 1))

        released = self.ok(self.release(self.ron_b, "A1", 1))
        self.assertEqual((released["item"]["assignee"], released["item"]["assignee_state"],
                          released["item"]["revision"]), (None, "unassigned", 2))
        self.assertEqual(released["event"]["action"], "released")
        self.assertEqual(self.ok(self.my(self.ron_b))["total"], 0)

        rows = self.events("A1")
        self.assertEqual([(r["revision"], r["action"], r["actor_operator_id"], r["from_operator_id"],
                           r["to_operator_id"]) for r in rows],
                         [(1, "assigned", self.ron["operator_id"], None, self.ron["operator_id"]),
                          (2, "released", self.ron["operator_id"], self.ron["operator_id"], None)])
        self.assertEqual(self.state(), before, "assignment never changes findings or the existing work store")

        history = self.ok(self.rita_b.call("GET", f"/sites/site-a/work-assignments/{self.work['A1']}/history"))
        self.assertEqual([e["action"] for e in history["items"]], ["assigned", "released"])
        self.assertEqual(history["total"], 2)

    def test_the_history_is_append_only(self) -> None:
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        for statement in ("UPDATE my_work_assignment_events SET reason = 'x'", "DELETE FROM my_work_assignment_events",
                          "TRUNCATE my_work_assignment_events", "DELETE FROM my_work_assignments"):
            with self.subTest(statement=statement), self.assertRaises(Exception):
                with self.database_engine.begin() as connection:
                    connection.exec_driver_sql(statement)
        self.assertEqual(len(self.events()), 1)

    def test_a_manager_assigns_and_reassigns_and_each_assignee_sees_only_their_own(self) -> None:
        self.ok(self.assign(self.rita_b, "A1", self.ron["operator_id"]))
        moved = self.ok(self.assign(self.rita_b, "A1", self.rosa["operator_id"], 1))
        self.assertEqual((moved["event"]["action"], moved["event"]["actor_authority"]), ("reassigned", "manager"))
        self.assertEqual((moved["event"]["from"]["operator_id"], moved["event"]["to"]["operator_id"]),
                         (self.ron["operator_id"], self.rosa["operator_id"]))
        self.ok(self.assign(self.rita_b, "A2", self.ron["operator_id"]))
        self.assertEqual(self.ids(self.ok(self.my(self.ron_b))), ["A2"])
        self.assertEqual(self.ids(self.ok(self.my(self.rosa_b))), ["A1"])
        self.assertEqual(self.ok(self.my(self.rita_b))["total"], 0)

    def test_my_work_cannot_name_another_operator(self) -> None:
        self.ok(self.assign(self.rita_b, "A1", self.rosa["operator_id"]))
        for query in (f"operator_id={self.rosa['operator_id']}", f"assignee_id={self.rosa['operator_id']}",
                      "site_id=site-a&site_id=site-b"):
            with self.subTest(query=query):
                reply = self.my(self.ron_b, query)
                self.assertEqual((reply.status, reply.code), (400, "invalid_query"), reply.body)
        self.assertEqual(self.ron_b.call("GET", "/my-work/summary?operator_id=" + self.rosa["operator_id"]).status,
                         400)

    def test_responders_cannot_assign_others_or_take_or_release_held_work(self) -> None:
        refused = self.assign(self.ron_b, "A1", self.rosa["operator_id"])
        self.assertEqual((refused.status, refused.code), (403, "permission_denied"))
        self.ok(self.assign(self.rosa_b, "A1", self.rosa["operator_id"]))
        for reply in (self.assign(self.ron_b, "A1", self.ron["operator_id"], 1), self.release(self.ron_b, "A1", 1)):
            self.assertEqual((reply.status, reply.code), (403, "permission_denied"), reply.body)
            self.assertEqual(reply.header("Cache-Control"), "no-store")
        self.assertEqual(len(self.events("A1")), 1)
        self.assertEqual([r["reason"] for r in self.refusals()], ["permission_denied"] * 3)
        self.assertTrue(all(r["operator_id"] == self.ron["operator_id"] and r["site_id"] == "site-a"
                            for r in self.refusals()))

    def test_a_viewer_cannot_take_work(self) -> None:
        reply = self.assign(self.vera_b, "A1", self.vera["operator_id"])
        self.assertEqual((reply.status, reply.code), (403, "permission_denied"))
        self.assertEqual(self.events(), [])
        self.assertEqual([(r["operator_id"], r["site_id"], r["reason"], r["outcome"]) for r in self.refusals()],
                         [(self.vera["operator_id"], "site-a", "permission_denied", "refused")])

    def test_foreign_and_unknown_work_are_refused_alike(self) -> None:
        foreign_site = self.assign(self.fred_b, "A1", self.fred["operator_id"])
        self.assertEqual(foreign_site.status, 404)
        self.assertEqual([(r["operator_id"], r["site_id"], r["reason"]) for r in self.refusals()],
                         [(self.fred["operator_id"], "site-a", "not_found")])
        # Fred names his own site with a site-a work item: identical to an unknown work item.
        crossed = self.assign(self.fred_b, "A1", self.fred["operator_id"], site="site-b")
        unknown = self.assign(self.fred_b, "A1", self.fred["operator_id"], site="site-b", work_id=UNKNOWN_WORK)
        self.assertEqual((crossed.status, crossed.body), (404, unknown.body))
        history = self.fred_b.call("GET", f"/sites/site-b/work-assignments/{self.work['A1']}/history")
        missing = self.fred_b.call("GET", f"/sites/site-b/work-assignments/{UNKNOWN_WORK}/history")
        self.assertEqual((history.status, history.body), (404, missing.body))
        self.assertEqual(self.fred_b.call("GET", f"/sites/site-a/work-assignments/{self.work['A1']}/history").status,
                         404)
        self.assertEqual(self.events(), [])

    def test_the_assignee_must_be_active_and_able_to_work_on_the_site(self) -> None:
        disabled, _ = self.ready_operator(self.root, "dora", site="site-a", role="responder")
        self.assertEqual(self.root.call("POST", f"/admin/operators/{disabled['operator_id']}/disable",
                                        {"expected_revision": disabled["revision"], "reason": "left"}).status, 200)
        outcomes = []
        for operator in (self.fred["operator_id"], self.vera["operator_id"], self.pg.admin_id, UNKNOWN_OPERATOR,
                         disabled["operator_id"]):
            reply = self.assign(self.rita_b, "A1", operator)
            outcomes.append((reply.status, reply.code, reply.body["detail"]))
        self.assertEqual(set(outcomes), {(409, "assignee_ineligible", outcomes[0][2])})
        self.assertEqual(self.events(), [])

    def test_finished_work_cannot_be_assigned_but_can_still_be_released(self) -> None:
        from app.finding_work_store import SqlFindingWorkStore

        store = SqlFindingWorkStore()
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        store.change_status(self.findings["A1"], actor="seed", status="done", expected_revision=1, note=None,
                            at=datetime.now(timezone.utc))
        store.change_status(self.findings["A2"], actor="seed", status="cancelled", expected_revision=1, note=None,
                            at=datetime.now(timezone.utc))
        refused = self.assign(self.ron_b, "A2", self.ron["operator_id"])
        self.assertEqual((refused.status, refused.code), (409, "work_not_assignable"))
        moved = self.assign(self.rita_b, "A1", self.rosa["operator_id"], 1)
        self.assertEqual((moved.status, moved.code), (409, "work_not_assignable"))
        released = self.ok(self.release(self.ron_b, "A1", 1))
        self.assertEqual(released["item"]["work_status"], "done")

    def test_stale_unchanged_and_missing_assignments_are_conflicts(self) -> None:
        self.ok(self.assign(self.rita_b, "A1", self.ron["operator_id"]))
        stale = self.assign(self.rita_b, "A1", self.rosa["operator_id"], 0)
        self.assertEqual((stale.status, stale.code), (409, "revision_conflict"))
        ahead = self.assign(self.rita_b, "A1", self.rosa["operator_id"], 7)
        self.assertEqual((ahead.status, ahead.code), (409, "revision_conflict"))
        same = self.assign(self.rita_b, "A1", self.ron["operator_id"], 1)
        self.assertEqual((same.status, same.code), (409, "already_assigned"))
        never = self.release(self.rita_b, "A2", 1)
        self.assertEqual((never.status, never.code), (409, "not_assigned"))
        self.ok(self.release(self.rita_b, "A1", 1))
        again = self.release(self.rita_b, "A1", 2)
        self.assertEqual((again.status, again.code), (409, "not_assigned"))
        self.assertEqual(len(self.events()), 2)
        self.assertEqual([r["reason"] for r in self.refusals()],
                         ["revision_conflict", "revision_conflict", "already_assigned", "not_assigned", "not_assigned"])

    def test_n_browser_seed_contract(self) -> None:
        """The standalone real-API My Work browser seed, run end to end against this fixture's mounted application.

        Runs under the product role mapping (nobody holds ``work.assign``) and pins the records, roles and server
        answers ``workspaces.browser.mjs`` relies on with ``OAW_N_REAL_API=1``.
        """
        from app import operator_access as oa

        production = production_grant()
        production.__enter__()
        self.addCleanup(production.__exit__, None, None, None)
        self.assertFalse(any("work.assign" in oa.site_permissions(role) for role in oa.SITE_ROLES))
        self.assertNotIn("work.assign", oa.global_permissions(True))

        frontend = "http://127.0.0.1:3313"
        database_url = self.database_engine.url.render_as_string(hide_password=False)
        seeded_sites = "SELECT site_id FROM sites ORDER BY site_id"
        sites_before = self.rows(seeded_sites)
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)

        # Keep the shared synthetic credential in memory; rotate through the
        # mounted API to a fresh test-local passphrase before relaying it.
        administrator_password = secrets.token_urlsafe(32)
        changed = self.root.call("POST", "/auth/password", {
            "current_password": operators.ADMIN_PASSWORD, "new_password": administrator_password})
        self.assertEqual(changed.status, 200)

        def seed_dir(name: str) -> Path:
            directory = Path(scratch.name) / name
            directory.mkdir(mode=0o700)
            password_path = directory / "administrator-password"
            descriptor = os.open(password_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(administrator_password + "\n")
            self.assertEqual(stat.S_IMODE(password_path.stat().st_mode), 0o600)
            return directory

        first = seed_dir("first")
        env = {N_BROWSER_STANDALONE_FLAG: "1", "DATABASE_URL": database_url, "OAW_N_API_BASE": self.pg.server.base,
               "OAW_N_FRONTEND_ORIGIN": frontend, "OAW_N_ADMINISTRATOR": "admin", "OAW_N_SEED_DIR": str(first)}

        def standalone(**overrides: str) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err), \
                    patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: f"{operators.ORIGIN},{frontend}"}):
                code = n_browser_standalone_seed({**env, **overrides})
            return code, out.getvalue(), err.getvalue()

        # Refused before any change: no opt-in, or a non-loopback or non-http API, frontend or database.
        foreign_database = make_url(database_url).set(host="db.invalid").render_as_string(hide_password=False)
        for overrides in ({N_BROWSER_STANDALONE_FLAG: "0"}, {"OAW_N_API_BASE": "http://192.0.2.1:8000"},
                          {"OAW_N_API_BASE": "https://127.0.0.1:8000"}, {"OAW_N_API_BASE": "http://127.0.0.1"},
                          {"OAW_N_FRONTEND_ORIGIN": operators.ORIGIN}, {"OAW_N_FRONTEND_ORIGIN": frontend + "/path"},
                          {"OAW_N_FRONTEND_ORIGIN": self.pg.server.base}, {"DATABASE_URL": foreign_database},
                          {"OAW_N_SEED_DIR": str(first / "missing")}, {"OAW_N_SEED_DIR": "relative"},
                          {"OAW_N_ADMINISTRATOR": ""}):
            with self.subTest(refused=overrides):
                code, out, err = standalone(**overrides)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("nothing was changed", err)
        self.assertEqual(self.rows(seeded_sites), sites_before)
        self.assertEqual(sorted(path.name for path in first.iterdir()), ["administrator-password"])

        code, out, err = standalone()
        self.assertEqual((code, err), (0, ""), err)
        manifest_path, credentials_path = first / "manifest.json", first / "credentials.json"
        manifest_bytes = manifest_path.read_bytes()
        self.assertEqual(json.loads(out), {"result": "seeded", "contract": N_BROWSER_SEED_CONTRACT,
                                           "manifest": str(manifest_path),
                                           "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                                           "credentials": str(credentials_path)})
        for path in (manifest_path, credentials_path):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path.name)
        credentials = json.loads(credentials_path.read_text("utf-8"))
        self.assertEqual({role: entry["username"] for role, entry in credentials.items()},
                         {"administrator": "admin", **N_BROWSER_ROLES})
        self.assertTrue(credentials["administrator"]["password"] == administrator_password)
        generated = [credentials[role]["password"] for role in N_BROWSER_ROLES]
        self.assertEqual(len(set(generated)), len(generated))
        for password in (*generated, operators.ADMIN_PASSWORD, administrator_password):
            # Keep credentials and purportedly public output out of diagnostics.
            self.assertFalse(password in out, "a credential appeared on stdout")
            self.assertFalse(password in manifest_bytes.decode(), "a credential appeared in the manifest")

        # Seeding twice is refused before any change: the same output files, or the seeded sites, already exist.
        code, out, err = standalone()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("seed output already exists", err)
        code, out, err = standalone(OAW_N_SEED_DIR=str(seed_dir("second")))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("already holds the seeded sites", err)

        # The manifest names exactly the server-generated records; the database holds exactly those.
        accounts = {row["username"]: row for row in self.rows(
            "SELECT operator_id, username, status, administrator, must_change_password FROM operator_accounts")}
        for username in N_BROWSER_ROLES.values():
            self.assertEqual((accounts[username]["status"], accounts[username]["administrator"],
                              accounts[username]["must_change_password"]), ("active", False, False), username)
        operator_id = {role: accounts[username]["operator_id"] for role, username in N_BROWSER_ROLES.items()}
        self.assertEqual(self.rows("SELECT operator_id, site_id, role FROM operator_site_grants "
                                   "WHERE site_id LIKE 'n-browser-%' ORDER BY role"),
                         [{"operator_id": operator_id[role], "site_id": N_BROWSER_SITE, "role": role}
                          for role in ("responder", "reviewer", "viewer")])
        work_rows = {row["finding_id"]: row for row in self.rows(
            "SELECT work_item_id, finding_id, site_id, work_status FROM finding_work_items "
            "WHERE site_id LIKE 'n-browser-%'")}
        self.assertEqual({finding: (row["site_id"], row["work_status"]) for finding, row in work_rows.items()},
                         {finding: (site, "open") for finding, site, _, _ in N_BROWSER_FINDINGS.values()})
        work_id = {key: work_rows[finding]["work_item_id"] for key, (finding, *_) in N_BROWSER_FINDINGS.items()}
        assignments = self.rows("SELECT work_item_id, site_id, assignee_operator_id, revision, updated_by "
                                "FROM my_work_assignments WHERE site_id LIKE 'n-browser-%'")
        self.assertEqual(assignments, [{"work_item_id": work_id["held"], "site_id": N_BROWSER_SITE,
                                        "assignee_operator_id": operator_id["responder"], "revision": 1,
                                        "updated_by": operator_id["responder"]}])
        seeded_events = self.rows("SELECT event_id, work_item_id, revision, action, actor_operator_id, "
                                  "actor_authority, idempotency_key FROM my_work_assignment_events "
                                  "WHERE site_id LIKE 'n-browser-%'")
        self.assertEqual([(e["work_item_id"], e["revision"], e["action"], e["actor_operator_id"], e["actor_authority"],
                           e["idempotency_key"]) for e in seeded_events],
                         [(work_id["held"], 1, "assigned", operator_id["responder"], "self", N_BROWSER_HELD_KEY)])
        manifest = json.loads(manifest_bytes)
        self.assertEqual(manifest, {
            "contract": N_BROWSER_SEED_CONTRACT, "synthetic": True,
            "sites": {"primary": N_BROWSER_SITE, "foreign": N_BROWSER_FOREIGN_SITE},
            "work": {key: {"finding_id": finding, "site_id": site, "severity": severity, "title": title,
                           "work_item_id": work_id[key]}
                     for key, (finding, site, severity, title) in N_BROWSER_FINDINGS.items()},
            "operators": {"administrator": {"username": "admin", "operator_id": self.pg.admin_id, "administrator": True},
                          **{role: {"username": username, "operator_id": operator_id[role], "role": role,
                                    "site_id": N_BROWSER_SITE, "display_name": f"N browser {role}"}
                             for role, username in N_BROWSER_ROLES.items()}},
            "held": {"work_item_id": work_id["held"], "assignee_operator_id": operator_id["responder"], "revision": 1,
                     "event_id": seeded_events[0]["event_id"], "actor_authority": "self"},
            "unassigned": {"work_item_id": work_id["take"], "revision": 0},
            "finding_status": "active", "work_status": "open",
        })

        # Each role signs in with its generated password only; grants are exactly the seeded ones, without work.assign.
        clients: dict[str, Any] = {}
        for role, entry in credentials.items():
            with self.subTest(role=role):
                refused = self.pg.browser().login(entry["username"], "not the seeded password")
                self.assertEqual(refused.status, 401, refused.body)
                client = self.pg.browser()
                session = client.login(entry["username"], entry["password"])
                self.assertEqual(session.status, 200, session.body)
                self.assertFalse(session.body["account"]["must_change_password"])
                if role == "administrator":
                    self.assertIs(session.body["administrator"], True)
                    self.assertNotIn("work.assign", session.body["global_permissions"])
                else:
                    self.assertIs(session.body["administrator"], False)
                    self.assertEqual([(s["site_id"], s["role"], s["permissions"]) for s in session.body["sites"]],
                                     [(N_BROWSER_SITE, role, oa.site_permissions(role))])
                    self.assertNotIn("work.assign", session.body["sites"][0]["permissions"])
                clients[role] = client
        responder, viewer, reviewer, admin = (clients[r] for r in ("responder", "viewer", "reviewer", "administrator"))

        unchanged = ("findings", "finding_work_items", "finding_work_events", "finding_work_references")

        def protected_state() -> dict[str, Any]:
            return {table: self.rows(f"SELECT * FROM {table} WHERE site_id LIKE 'n-browser-%' ORDER BY 1")
                    for table in unchanged}

        before = protected_state()

        def answered(client: Any, method: str, path: str, body: Any = None, key: str | None = None) -> Any:
            reply = client.call(method, path, body, headers={"Idempotency-Key": key} if key else None)
            self.assertEqual(reply.header("Cache-Control"), "no-store", (method, path))
            return reply

        site_a, site_b = f"/sites/{N_BROWSER_SITE}", f"/sites/{N_BROWSER_FOREIGN_SITE}"
        me = operator_id["responder"]

        def assign(client: Any, work: str, target: str, revision: int, key: str, *, site: str = site_a,
                   reason: str = "Browser acceptance take") -> Any:
            return answered(client, "POST", f"{site}/work-assignments/{work_id[work]}/assign",
                            {"assignee_operator_id": target, "expected_revision": revision, "reason": reason}, key)

        def release(client: Any, work: str, revision: int, key: str) -> Any:
            return answered(client, "POST", f"{site_a}/work-assignments/{work_id[work]}/release",
                            {"expected_revision": revision, "reason": "Browser acceptance release"}, key)

        # Scoped reads: the responder's own work is exactly the held item; the foreign site is refused like a missing one.
        mine = answered(responder, "GET", "/my-work")
        self.assertEqual(mine.status, 200, mine.body)
        self.assertEqual([(i["work_item_id"], i["site_id"], i["assignee"]["operator_id"], i["revision"],
                           i["work_status"], i["finding_status"]) for i in mine.body["items"]],
                         [(work_id["held"], N_BROWSER_SITE, me, 1, "open", "active")])
        summary = answered(responder, "GET", "/my-work/summary").body
        self.assertEqual((summary["total_active"], summary["sites"]), (1, [{"site_id": N_BROWSER_SITE, "active": 1}]))
        queue = answered(responder, "GET", site_a + "/work-assignments?assignment=unassigned").body
        self.assertEqual([i["work_item_id"] for i in queue["items"]], [work_id["take"]])
        for path in (f"/my-work?site_id={N_BROWSER_FOREIGN_SITE}", site_b + "/work-assignments",
                     f"{site_b}/work-assignments/{work_id['foreign']}/history"):
            with self.subTest(foreign=path):
                self.assertEqual(answered(responder, "GET", path).status, 404)
        # The viewer reads the site but holds no work and cannot take any.
        self.assertEqual(answered(viewer, "GET", "/my-work").body["total"], 0)
        self.assertEqual(answered(viewer, "GET", site_a + "/work-assignments").status, 200)
        refused = assign(viewer, "take", operator_id["viewer"], 0, "n-contract-viewer-0001")
        self.assertEqual((refused.status, refused.code), (403, "permission_denied"))
        # Under the product mapping no reviewer or administrator assigns, displaces or lists candidates.
        for name, client in (("reviewer", reviewer), ("administrator", admin)):
            with self.subTest(manager=name):
                for reply in (assign(client, "take", me, 0, f"n-contract-{name}-assign1"),
                              release(client, "held", 1, f"n-contract-{name}-release1"),
                              answered(client, "GET", site_a + "/work-assignments/candidates")):
                    self.assertEqual((reply.status, reply.code), (403, "permission_denied"), reply.body)
        # The responder's self-take is replayed by its key, a reused key and a stale revision are conflicts.
        taken = assign(responder, "take", me, 0, "n-contract-take-0001")
        self.assertEqual(taken.status, 200, taken.body)
        self.assertEqual((taken.body["replayed"], taken.body["item"]["revision"], taken.body["event"]["actor_authority"]),
                         (False, 1, "self"))
        replayed = assign(responder, "take", me, 0, "n-contract-take-0001")
        self.assertEqual((replayed.status, replayed.body["replayed"], replayed.body["event"]["event_id"]),
                         (200, True, taken.body["event"]["event_id"]))
        reused = assign(responder, "take", me, 0, "n-contract-take-0001", reason="A different request")
        self.assertEqual((reused.status, reused.code), (409, "idempotency_key_reused"))
        stale = assign(responder, "take", me, 0, "n-contract-take-0002")
        self.assertEqual((stale.status, stale.code), (409, "revision_conflict"))
        released = release(responder, "take", 1, "n-contract-release-0001")
        self.assertEqual((released.status, released.body["item"]["assignee"], released.body["item"]["revision"]),
                         (200, None, 2))
        again = release(responder, "take", 2, "n-contract-release-0002")
        self.assertEqual((again.status, again.code), (409, "not_assigned"))
        # Foreign work is refused through either site.
        for site in (site_b, site_a):
            with self.subTest(foreign_write=site):
                reply = answered(responder, "POST", f"{site}/work-assignments/{work_id['foreign']}/assign",
                                 {"assignee_operator_id": me, "expected_revision": 0, "reason": "Foreign"},
                                 "n-contract-foreign-" + site[-1])
                self.assertEqual(reply.status, 404, reply.body)
        history = answered(responder, "GET", f"{site_a}/work-assignments/{work_id['take']}/history").body
        self.assertEqual([(e["revision"], e["action"], e["actor"]["operator_id"], e["actor_authority"],
                           e["work_status"], e["finding_status"]) for e in history["items"]],
                         [(1, "assigned", me, "self", "open", "active"), (2, "released", me, "self", "open", "active")])
        # Nothing changed a finding or the work store; the held seed is untouched; no foreign assignment exists.
        self.assertEqual(protected_state(), before)
        self.assertEqual(self.rows("SELECT assignee_operator_id, revision FROM my_work_assignments "
                                   "WHERE work_item_id = :w", w=work_id["held"]),
                         [{"assignee_operator_id": me, "revision": 1}])
        self.assertEqual(self.rows("SELECT count(*) AS n FROM my_work_assignment_events WHERE site_id = :s",
                                   s=N_BROWSER_FOREIGN_SITE), [{"n": 0}])

        # A database without the laboratory declaration is refused before any change.
        with self.pg.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'ALTER DATABASE "{self.pg.database_name}" RESET openassetwatch.isolation')
        before_sites = self.rows(seeded_sites)
        code, out, err = standalone(OAW_N_SEED_DIR=str(seed_dir("undeclared")))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("not declared an isolated laboratory", err)
        self.assertEqual(self.rows(seeded_sites), before_sites)


class ReplayAndConcurrencyTests(MyWorkPostgresTests):
    def test_a_replay_returns_the_original_receipt_and_a_reused_key_is_refused(self) -> None:
        first = self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], key=FIXED_KEY))
        replay = self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], key=FIXED_KEY))
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["event"], first["event"])
        self.assertEqual(len(self.events()), 1)
        reused = self.assign(self.ron_b, "A2", self.ron["operator_id"], key=FIXED_KEY)
        self.assertEqual((reused.status, reused.code), (409, "idempotency_key_reused"))
        changed_reason = self.assign(self.ron_b, "A1", self.ron["operator_id"], key=FIXED_KEY, reason="Other")
        self.assertEqual(changed_reason.code, "idempotency_key_reused")
        # A later change does not alter the receipt of the replayed request.
        self.ok(self.release(self.ron_b, "A1", 1))
        later = self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], key=FIXED_KEY))
        self.assertTrue(later["replayed"])
        self.assertEqual(later["event"], first["event"])
        self.assertEqual(later["item"]["revision"], 2, "the item shown is current")
        # Keys belong to their actor: another operator may use the same key for their own request.
        self.ok(self.assign(self.rosa_b, "A2", self.rosa["operator_id"], key=FIXED_KEY))
        self.assertEqual(len(self.events()), 3)

    def test_a_replay_is_refused_once_the_actor_loses_the_site(self) -> None:
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], key=FIXED_KEY))
        self.revoke(self.ron, "site-a")
        replay = self.assign(self.ron_b, "A1", self.ron["operator_id"], key=FIXED_KEY)
        self.assertEqual(replay.status, 404)

    def test_a_retry_with_the_same_key_while_the_first_is_in_flight_is_a_replay(self) -> None:
        from app.my_work_contracts import work_lock_key

        replies: list[Any] = [None, None]
        with self.database_engine.connect() as holder:
            transaction = holder.begin()
            holder.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": work_lock_key(self.work["A1"])})

            def send(index: int) -> None:
                replies[index] = self.assign(self.ron_b, "A1", self.ron["operator_id"], key=FIXED_KEY)

            threads = [threading.Thread(target=send, args=(index,)) for index in range(2)]
            for thread in threads:
                thread.start()
            threads[0].join(1.5)
            transaction.commit()
        for thread in threads:
            thread.join(60)
        outcomes = sorted((reply.status, reply.body.get("replayed")) for reply in replies)
        self.assertEqual(outcomes, [(200, False), (200, True)], [reply.body for reply in replies])
        self.assertEqual(len(self.events()), 1)

    def test_a_replay_needs_the_authority_the_change_needed(self) -> None:
        self.ok(self.assign(self.rita_b, "A1", self.ron["operator_id"], key=FIXED_KEY))
        self.grant(self.root.call("GET", f"/admin/operators/{self.rita['operator_id']}").body, "site-a", "responder")
        replay = self.assign(self.rita_b, "A1", self.ron["operator_id"], key=FIXED_KEY)
        self.assertEqual((replay.status, replay.code), (403, "permission_denied"))

    def test_simultaneous_first_assignments_have_exactly_one_winner(self) -> None:
        replies = self.at_once([
            lambda: self.assign(self.rita_b, "A1", self.ron["operator_id"]),
            lambda: self.assign(self.root, "A1", self.rosa["operator_id"]),
            lambda: self.assign(self.rosa_b, "A1", self.rosa["operator_id"]),
        ])
        outcomes = sorted((reply.status, reply.code) for reply in replies)
        self.assertEqual(outcomes, [(200, None), (409, "revision_conflict"), (409, "revision_conflict")],
                         [reply.body for reply in replies])
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(self.rows("SELECT revision FROM my_work_assignments")[0]["revision"], 1)

    def test_simultaneous_reassignments_have_exactly_one_winner(self) -> None:
        self.ok(self.assign(self.rita_b, "A1", self.ron["operator_id"]))
        replies = self.at_once([
            lambda: self.assign(self.rita_b, "A1", self.rosa["operator_id"], 1),
            lambda: self.assign(self.root, "A1", self.rita["operator_id"], 1),
            lambda: self.release(self.ron_b, "A1", 1),
        ])
        outcomes = sorted((reply.status, reply.code) for reply in replies)
        self.assertEqual(outcomes, [(200, None), (409, "revision_conflict"), (409, "revision_conflict")],
                         [reply.body for reply in replies])
        self.assertEqual([e["revision"] for e in self.events()], [1, 2])

    def test_a_request_waiting_behind_a_concurrent_first_assignment_is_a_conflict_not_an_error(self) -> None:
        from app.my_work_contracts import work_lock_key

        arrived, result = threading.Event(), {}
        with self.database_engine.connect() as holder:
            transaction = holder.begin()
            holder.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": work_lock_key(self.work["A1"])})
            holder.execute(text("""
                INSERT INTO my_work_assignments (assignment_id, work_item_id, finding_id, site_id,
                    assignee_operator_id, revision, updated_by, created_at, updated_at)
                VALUES (:a, :w, :f, 'site-a', :o, 1, :o, now(), now())
            """), {"a": "mwa_" + "9" * 32, "w": self.work["A1"], "f": self.findings["A1"],
                   "o": self.rosa["operator_id"]})

            def waiting() -> None:
                arrived.set()
                result["reply"] = self.assign(self.ron_b, "A1", self.ron["operator_id"])

            thread = threading.Thread(target=waiting)
            thread.start()
            arrived.wait(10)
            thread.join(1.5)
            self.assertTrue(thread.is_alive(), "the request must wait for the concurrent change")
            transaction.commit()
        thread.join(30)
        reply = result["reply"]
        self.assertEqual((reply.status, reply.code), (409, "revision_conflict"), reply.body)
        self.assertEqual(self.events(), [])

    def test_a_failed_history_write_rolls_the_assignment_back(self) -> None:
        from app import my_work_store

        def broken(*_args: Any, **_kwargs: Any) -> Any:
            raise my_work_store.SQLAlchemyError("history unavailable")

        with patch.object(my_work_store.SqlMyWorkStore, "_append_event", broken):
            reply = self.assign(self.ron_b, "A1", self.ron["operator_id"])
        self.assertEqual((reply.status, reply.body), (500, {"detail": "my work is unavailable"}))
        self.assertEqual(self.rows("SELECT * FROM my_work_assignments"), [])
        self.assertEqual(self.events(), [])


class RevocationTests(MyWorkPostgresTests):
    def test_a_revoked_owner_loses_the_site_from_their_work_and_counts_and_can_be_replaced(self) -> None:
        self.ok(self.assign(self.rosa_b, "A1", self.rosa["operator_id"]))
        self.ok(self.assign(self.rosa_b, "B1", self.rosa["operator_id"]))
        before = self.summary(self.rosa_b)
        self.assertEqual((before["total_active"], before["sites"]),
                         (2, [{"site_id": "site-a", "active": 1}, {"site_id": "site-b", "active": 1}]))

        self.revoke(self.rosa, "site-b")
        after = self.summary(self.rosa_b)
        self.assertEqual((after["total_active"], after["sites"]), (1, [{"site_id": "site-a", "active": 1}]))
        self.assertEqual(after["by_severity"]["critical"], 1)
        self.assertEqual(self.ids(self.ok(self.my(self.rosa_b))), ["A1"])
        hidden, unknown = self.my(self.rosa_b, "site_id=site-b"), self.my(self.rosa_b, "site_id=site-z")
        self.assertEqual((hidden.status, hidden.body), (404, unknown.body))

        queue = self.ok(self.queue(self.fred_b, "site-b", "assignment=ineligible"))
        self.assertEqual(self.ids(queue), ["B1"])
        self.assertEqual(queue["items"][0]["assignee"], {"operator_id": self.rosa["operator_id"], "display_name": None})
        self.assertEqual(queue["items"][0]["assignee_state"], "ineligible")
        moved = self.ok(self.assign(self.fred_b, "B1", self.fred["operator_id"], 1))
        self.assertEqual((moved["event"]["from"], moved["event"]["to"]["display_name"]),
                         ({"operator_id": self.rosa["operator_id"], "display_name": None}, "Fred"))

    def test_a_store_call_with_a_revoked_actor_writes_nothing(self) -> None:
        from app.my_work_store import MyWorkError, SqlMyWorkStore

        context = self.session_context(self.ron, "site-a")
        self.revoke(self.ron, "site-a")
        with self.assertRaises(MyWorkError):
            SqlMyWorkStore(context).assign(work_item_id=self.work["A1"], assignee=self.ron["operator_id"],
                                           expected_revision=0, reason="x", idempotency_key=FIXED_KEY)
        self.assertEqual(self.events(), [])

    def test_a_store_call_with_a_downgraded_actor_writes_nothing(self) -> None:
        from app.my_work_store import MyWorkError, SqlMyWorkStore

        context = self.session_context(self.ron, "site-a")
        self.grant(self.root.call("GET", f"/admin/operators/{self.ron['operator_id']}").body, "site-a", "viewer")
        # A stale revision as well: the permission refusal comes first, so a downgraded actor learns nothing about
        # the item's assignment state.
        with self.assertRaises(MyWorkError) as refused:
            SqlMyWorkStore(context).assign(work_item_id=self.work["A1"], assignee=self.ron["operator_id"],
                                           expected_revision=7, reason="x", idempotency_key=FIXED_KEY)
        self.assertEqual((refused.exception.status, refused.exception.code), (403, "permission_denied"))
        self.assertEqual(self.events(), [])

    def test_reads_prove_the_session_and_grants_in_their_own_transaction(self) -> None:
        from app.my_work_store import MyWorkError, SqlMyWorkStore

        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        context = self.session_context(self.ron, "site-a")
        self.assertEqual(SqlMyWorkStore(context).my_work(state="active", site_id=None, severity=None,
                                                         limit=50, offset=0)["total"], 1)
        self.revoke(self.ron, "site-a")
        self.assertEqual(SqlMyWorkStore(context).my_work(state="active", site_id=None, severity=None,
                                                         limit=50, offset=0)["total"], 0)
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE operator_sessions SET revoked_at = now(), revocation_reason = 'revoked' "
                                    "WHERE session_id = :s"), {"s": context["session_id"]})
        with self.assertRaises(MyWorkError) as caught:
            SqlMyWorkStore(context).summary()
        self.assertEqual(caught.exception.status, 401)


class ReadTests(MyWorkPostgresTests):
    def assign_spread(self) -> None:
        """Ron holds A1 (critical, open), A2 (high, in progress) and A3 (low, done); Fred holds B1 and B2."""

        from app.finding_work_store import SqlFindingWorkStore

        for name in ("A1", "A2", "A3"):
            self.ok(self.assign(self.rita_b, name, self.ron["operator_id"]))
        for name in ("B1", "B2"):
            self.ok(self.assign(self.fred_b, name, self.fred["operator_id"]))
        store = SqlFindingWorkStore()
        store.change_status(self.findings["A2"], actor="seed", status="in_progress", expected_revision=1, note=None,
                            at=datetime.now(timezone.utc))
        store.change_status(self.findings["A3"], actor="seed", status="done", expected_revision=1, note=None,
                            at=datetime.now(timezone.utc))

    def test_counts_equal_list_totals_for_the_same_filter(self) -> None:
        self.assign_spread()
        summary = self.summary(self.ron_b)
        self.assertEqual(summary["by_status"], {"open": 1, "in_progress": 1, "blocked": 0, "done": 1, "cancelled": 0})
        self.assertEqual(summary["by_severity"], {"critical": 1, "high": 1, "medium": 0, "low": 0, "informational": 0})
        self.assertEqual(summary["total_active"], 2)
        for status, count in summary["by_status"].items():
            with self.subTest(status=status):
                self.assertEqual(self.ok(self.my(self.ron_b, f"state={status}"))["total"], count)
        for severity, count in summary["by_severity"].items():
            with self.subTest(severity=severity):
                self.assertEqual(self.ok(self.my(self.ron_b, f"severity={severity}"))["total"], count)
        active = self.ok(self.my(self.ron_b))
        self.assertEqual((active["state"], active["total"], self.ids(active)), ("active", 2, ["A1", "A2"]))
        self.assertEqual(self.ids(self.ok(self.my(self.ron_b, "state=all"))), ["A1", "A2", "A3"])
        self.assertEqual(self.ok(self.my(self.ron_b, "site_id=site-a"))["total"], 2)
        fred = self.summary(self.fred_b)
        self.assertEqual((fred["total_active"], fred["sites"]), (2, [{"site_id": "site-b", "active": 2}]))

    def test_lists_are_bounded_and_paged(self) -> None:
        self.assign_spread()
        page = self.ok(self.my(self.ron_b, "state=all&limit=2&offset=0"))
        self.assertEqual((self.ids(page), page["total"], page["truncated"]), (["A1", "A2"], 3, True))
        rest = self.ok(self.my(self.ron_b, "state=all&limit=2&offset=2"))
        self.assertEqual((self.ids(rest), rest["truncated"]), (["A3"], False))
        for query in ("limit=0", "limit=101", "offset=-1", "offset=10001", "state=closed", "severity=urgent",
                      "site_id=site%2Fa"):
            with self.subTest(query=query):
                self.assertEqual(self.my(self.ron_b, query).status, 422)

    def test_the_site_queue_filters_by_assignment_and_shows_redacted_identities(self) -> None:
        self.ok(self.assign(self.rita_b, "A1", self.ron["operator_id"]))
        self.ok(self.assign(self.rita_b, "A2", self.rosa["operator_id"]))
        everything = self.ok(self.queue(self.vera_b))
        self.assertEqual((self.ids(everything), everything["total"]), (["A1", "A2", "A3"], 3))
        self.assertEqual(self.ids(self.ok(self.queue(self.vera_b, query="assignment=unassigned"))), ["A3"])
        self.assertEqual(self.ids(self.ok(self.queue(self.vera_b, query="assignment=assigned"))), ["A1", "A2"])
        by_owner = self.ok(self.queue(self.vera_b, query=f"assignee_id={self.rosa['operator_id']}"))
        self.assertEqual(self.ids(by_owner), ["A2"])
        self.assertEqual(by_owner["items"][0]["assignee"]["display_name"], "Rosa")
        self.assertEqual(self.ok(self.queue(self.vera_b, query=f"assignee_id={self.fred['operator_id']}"))["total"], 0)
        self.assertEqual(self.queue(self.vera_b, "site-b").status, 404)
        self.assertEqual(self.queue(self.vera_b, "site-a", "unknown=1").status, 400)
        self.assertEqual(self.queue(self.vera_b, "site-a", "assignment=mine").status, 422)

    def test_candidates_need_work_assign_and_list_only_operators_who_can_work_the_site(self) -> None:
        refused = self.ron_b.call("GET", "/sites/site-a/work-assignments/candidates")
        self.assertEqual((refused.status, refused.code), (403, "permission_denied"))
        listed = self.ok(self.rita_b.call("GET", "/sites/site-a/work-assignments/candidates"))
        self.assertEqual({c["display_name"] for c in listed["items"]}, {"Rita", "Ron", "Rosa"})
        self.assertEqual(self.fred_b.call("GET", "/sites/site-a/work-assignments/candidates").status, 404)

    def test_reads_need_one_operator_session(self) -> None:
        anonymous = self.browser()
        for path in ("/my-work", "/my-work/summary", "/sites/site-a/work-assignments"):
            with self.subTest(path=path):
                reply = anonymous.call("GET", path)
                self.assertEqual((reply.status, reply.code, reply.header("Cache-Control")),
                                 (401, "authentication_required", "no-store"))
                both = self.ron_b.call("GET", path, headers={"X-OpenAssetWatch-Admin-Token": "fixture"})
                self.assertEqual((both.status, both.code), (400, "ambiguous_principal"))

    def test_an_administrator_reads_every_site_but_cannot_hold_work_without_a_grant(self) -> None:
        self.ok(self.assign(self.rita_b, "A1", self.ron["operator_id"]))
        self.assertEqual(self.ok(self.queue(self.root, "site-b"))["total"], 2)
        self.assertEqual(self.summary(self.root)["total_active"], 0)
        refused = self.assign(self.root, "A2", self.pg.admin_id)
        self.assertEqual((refused.status, refused.code), (409, "assignee_ineligible"))
        moved = self.ok(self.assign(self.root, "A1", self.rosa["operator_id"], 1))
        self.assertEqual(moved["event"]["actor_authority"], "administrator")
        self.assertEqual(moved["event"]["actor"]["display_name"], "Administrator")

    def test_finding_titles_are_shown_without_control_characters(self) -> None:
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE findings SET title = :t WHERE finding_id = :f"),
                               {"t": "Line one\nline\ttwo\x07", "f": self.findings["A1"]})
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        self.assertEqual(self.ok(self.my(self.ron_b))["items"][0]["title"], "Line one line two ")

    def test_deleting_a_finding_removes_its_assignment_and_history_by_cascade(self) -> None:
        self.ok(self.assign(self.ron_b, "A2", self.ron["operator_id"]))
        self.ok(self.release(self.ron_b, "A2", 1))
        with self.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM findings WHERE finding_id = :f"), {"f": self.findings["A2"]})
        self.assertEqual(self.rows("SELECT * FROM my_work_assignments"), [])
        self.assertEqual(self.events(), [])


class WriteBoundaryTests(MyWorkPostgresTests):
    def test_writes_need_csrf_a_trusted_origin_a_key_and_a_strict_body(self) -> None:
        path = f"/sites/site-a/work-assignments/{self.work['A1']}/assign"
        body = {"assignee_operator_id": self.ron["operator_id"], "expected_revision": 0, "reason": "x"}
        key = {"Idempotency-Key": self.key()}
        self.assertEqual(self.ron_b.call("POST", path, body, csrf=False, headers=key).code, "csrf_failed")
        self.assertEqual(self.ron_b.call("POST", path, body, origin="https://evil.test", headers=key).code,
                         "csrf_failed")
        missing = self.ron_b.call("POST", path, body)
        self.assertEqual((missing.status, missing.code), (400, "idempotency_key_required"))
        # A request that may be forged (no CSRF token or a foreign origin) is not attributed to the session.
        self.assertEqual([r["reason"] for r in self.refusals()], ["idempotency_key_required"])
        self.assertEqual(self.ron_b.call("POST", path, {**body, "reason": "x" * 20_000}, headers=key).status, 413)
        self.assertEqual(self.browser().call("POST", path, body, headers=key).status, 401)
        # Routes outside My Work keep the framework's default validation answer (a list of located errors).
        other = self.root.call("POST", f"/admin/operators/{self.ron['operator_id']}/site-grants",
                               {"expected_revision": "SENTINEL-other-route", "site_id": "site-a", "role": "reviewer"})
        self.assertEqual(other.status, 422, other.body)
        self.assertIsInstance(other.body["detail"], list)
        # Every invalid My Work request is answered with one fixed, non-reflective 422 sent no-store: the refused
        # input is never echoed, so input the response cannot encode (a lone surrogate) cannot turn the refusal
        # into a server error. Nothing is stored and nothing is attributed to the session.
        release = f"/sites/site-a/work-assignments/{self.work['A1']}/release"
        sentinel = "SENTINEL-7f3a"
        malformed = [
            ("POST", path, {**body, "actor": self.rita["operator_id"]}),
            ("POST", path, {**body, "reason": "\ufeffok"}),
            ("POST", path, {**body, "reason": "a\u202eb"}),
            ("POST", path, {**body, "reason": "a\u2028b"}),
            ("POST", path, {**body, "reason": f"\u202e{sentinel}"}),
            ("POST", path, {**body, "expected_revision": sentinel}),
            ("POST", path, {**body, "reason": "\ud800"}),
            ("POST", path, {**body, "reason": f"{sentinel}\udfff"}),
            ("POST", path, {**body, "assignee_operator_id": "opr_\ud800"}),
            ("POST", path, {**body, "\udfff": sentinel}),
            ("POST", path, [sentinel, "\ud800"]),
            ("POST", release, {"expected_revision": 1, "reason": "\ud800"}),
            ("POST", f"/sites/site-a/work-assignments/{sentinel}!/assign", body),
            ("GET", f"/my-work?state={sentinel}", None),
            ("GET", f"/sites/site-a/work-assignments?assignment={sentinel}", None),
        ]
        for method, target, payload in malformed:
            with self.subTest(method=method, target=target, payload=ascii(payload)):
                reply = self.ron_b.call(method, target, payload, headers={"Idempotency-Key": self.key()})
                self.assertEqual(reply.status, 422, reply.raw)
                self.assertEqual(reply.body, {"detail": "the request is invalid", "code": "invalid_request"})
                self.assertEqual(reply.header("Cache-Control"), "no-store")
                self.assertNotIn(sentinel.encode(), reply.raw)
                self.assertNotIn(b"ud800", reply.raw.lower())
                self.assertNotIn(b"udfff", reply.raw.lower())
                self.assertNotIn(self.rita["operator_id"].encode(), reply.raw)
        self.assertEqual(self.events(), [])
        self.assertEqual(self.rows("SELECT * FROM my_work_assignments"), [])
        self.assertEqual([r["reason"] for r in self.refusals()], ["idempotency_key_required"])
        # The same session's valid neighboring write still succeeds afterwards.
        taken = self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        self.assertEqual((taken["item"]["assignee"]["operator_id"], taken["item"]["revision"]),
                         (self.ron["operator_id"], 1))
        self.assertEqual([r["action"] for r in self.events("A1")], ["assigned"])


class DefaultDenyTests(MyWorkPostgresTests):
    """Without the proposed work.assign grant nobody, administrators included, assigns another operator."""

    integrated = False

    def test_assigning_others_is_denied_but_taking_your_own_work_is_not(self) -> None:
        for browser in (self.rita_b, self.root):
            reply = self.assign(browser, "A1", self.ron["operator_id"])
            self.assertEqual((reply.status, reply.code), (403, "permission_denied"), reply.body)
        refused = self.rita_b.call("GET", "/sites/site-a/work-assignments/candidates")
        self.assertEqual(refused.status, 403)
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        self.ok(self.release(self.ron_b, "A1", 1))


# ----- regression coverage: stale revisions, ownership and request replay ------------------------------------------


class RegressionHelpers(MyWorkPostgresTests):
    def assignment(self, work: str) -> list[dict[str, Any]]:
        """The stored assignment row of one work item, every column a refusal must leave unchanged."""

        return self.rows("SELECT assignment_id, assignee_operator_id, revision, updated_by, created_at, updated_at "
                         "FROM my_work_assignments WHERE work_item_id = :w", w=self.work[work])

    def queued(self, browser: Any, work: str) -> dict[str, Any]:
        page = self.ok(self.queue(browser, self.site_of(work), "state=all"))
        return next(item for item in page["items"] if item["work_item_id"] == self.work[work])


class StaleRevisionTests(RegressionHelpers):
    def test_a_stale_reassignment_or_release_changes_nothing_and_the_current_revision_then_succeeds(self) -> None:
        self.ok(self.assign(self.rita_b, "A1", self.ron["operator_id"]))
        self.ok(self.assign(self.rita_b, "A1", self.rosa["operator_id"], 1))
        before = self.assignment("A1")
        self.assertEqual((before[0]["assignee_operator_id"], before[0]["revision"]), (self.rosa["operator_id"], 2))

        # A manager acting on the view from before the reassignment is refused, whatever the change.
        for reply in (self.assign(self.rita_b, "A1", self.ron["operator_id"], 1),
                      self.release(self.rita_b, "A1", 1), self.release(self.rita_b, "A1", 9)):
            self.assertEqual((reply.status, reply.code), (409, "revision_conflict"), reply.body)
            self.assertEqual(reply.header("Cache-Control"), "no-store")
        # A release can never expect revision 0: refused by the request contract, before any store code runs.
        self.assertEqual(self.release(self.rita_b, "A1", 0).status, 422)

        self.assertEqual(self.assignment("A1"), before, "a stale request leaves the assignment row untouched")
        self.assertEqual([e["revision"] for e in self.events("A1")], [1, 2])
        self.assertEqual([r["reason"] for r in self.refusals()], ["revision_conflict"] * 3)
        self.assertEqual(self.ids(self.ok(self.my(self.rosa_b))), ["A1"])

        moved = self.ok(self.assign(self.rita_b, "A1", self.ron["operator_id"], 2))
        self.assertEqual((moved["item"]["revision"], moved["event"]["revision"]), (3, 3))
        self.assertEqual(moved["event"]["from"]["operator_id"], self.rosa["operator_id"])

    def test_revisions_continue_after_a_release_and_never_restart_at_zero(self) -> None:
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        self.ok(self.release(self.ron_b, "A1", 1))
        shown = self.queued(self.ron_b, "A1")
        self.assertEqual((shown["revision"], shown["assignee"], shown["assignee_state"]), (2, None, "unassigned"))

        restarted = self.assign(self.ron_b, "A1", self.ron["operator_id"], 0)
        self.assertEqual((restarted.status, restarted.code), (409, "revision_conflict"), restarted.body)
        taken = self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], 2))
        self.assertEqual((taken["item"]["revision"], taken["event"]["action"], taken["event"]["from"]),
                         (3, "assigned", None))

        rows = self.events("A1")
        self.assertEqual([(r["revision"], r["action"]) for r in rows],
                         [(1, "assigned"), (2, "released"), (3, "assigned")])
        self.assertEqual({r["assignment_id"] for r in rows}, {self.assignment("A1")[0]["assignment_id"]},
                         "one assignment row carries the whole history of a work item")

    def test_a_revision_belongs_to_one_work_item(self) -> None:
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        self.ok(self.release(self.ron_b, "A1", 1))
        borrowed = self.assign(self.ron_b, "A2", self.ron["operator_id"], 2)
        self.assertEqual((borrowed.status, borrowed.code), (409, "revision_conflict"), borrowed.body)
        self.assertEqual(self.assignment("A2"), [])
        self.assertEqual(self.ok(self.assign(self.ron_b, "A2", self.ron["operator_id"], 0))["item"]["revision"], 1)


class OwnershipTests(RegressionHelpers):
    def test_a_manager_may_release_another_operators_work_as_a_manager(self) -> None:
        self.ok(self.assign(self.rita_b, "A1", self.ron["operator_id"]))
        released = self.ok(self.release(self.rita_b, "A1", 1))
        event = released["event"]
        self.assertEqual((event["action"], event["actor_authority"], event["actor"]["operator_id"]),
                         ("released", "manager", self.rita["operator_id"]))
        self.assertEqual((event["from"]["operator_id"], event["to"]), (self.ron["operator_id"], None))
        self.assertEqual((released["item"]["assignee"], released["item"]["updated_by"]["operator_id"]),
                         (None, self.rita["operator_id"]))
        self.assertEqual(self.ok(self.my(self.ron_b))["total"], 0)

    def test_ownership_comes_from_the_current_holder_not_from_who_assigned_the_work(self) -> None:
        self.ok(self.assign(self.rita_b, "A1", self.ron["operator_id"]))
        mine = self.ok(self.my(self.ron_b))["items"][0]
        self.assertEqual((mine["assignee"]["operator_id"], mine["updated_by"]["operator_id"]),
                         (self.ron["operator_id"], self.rita["operator_id"]))
        # The holder releases work a manager gave them on their own authority.
        released = self.ok(self.release(self.ron_b, "A1", 1))
        self.assertEqual((released["event"]["actor_authority"], released["event"]["from"]["operator_id"]),
                         ("self", self.ron["operator_id"]))

    def test_a_responder_cannot_hand_their_own_work_to_another_operator(self) -> None:
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        before = self.assignment("A1")
        handed = self.assign(self.ron_b, "A1", self.rosa["operator_id"], 1)
        self.assertEqual((handed.status, handed.code), (403, "permission_denied"), handed.body)
        self.assertEqual(self.assignment("A1"), before)
        self.assertEqual(self.ids(self.ok(self.my(self.ron_b))), ["A1"])
        self.assertEqual(self.ok(self.my(self.rosa_b))["total"], 0)
        self.assertEqual([(r["operator_id"], r["reason"]) for r in self.refusals()],
                         [(self.ron["operator_id"], "permission_denied")])

    def test_held_work_cannot_be_released_through_another_site(self) -> None:
        self.ok(self.assign(self.rosa_b, "B1", self.rosa["operator_id"]))
        before = self.assignment("B1")
        # Ron works site-a only: naming site-a with a site-b item, or naming site-b, are both unknown to him.
        crossed = self.release(self.ron_b, "B1", 1, site="site-a")
        foreign = self.release(self.ron_b, "B1", 1, site="site-b")
        self.assertEqual((crossed.status, foreign.status), (404, 404), (crossed.body, foreign.body))
        # Rosa holds the item but must still name the site it belongs to.
        misnamed = self.release(self.rosa_b, "B1", 1, site="site-a")
        self.assertEqual(misnamed.status, 404, misnamed.body)
        self.assertEqual(self.assignment("B1"), before)
        self.assertEqual(len(self.events("B1")), 1)
        self.assertEqual([(r["operator_id"], r["site_id"], r["reason"]) for r in self.refusals()],
                         [(self.ron["operator_id"], "site-a", "not_found"),
                          (self.ron["operator_id"], "site-b", "not_found"),
                          (self.rosa["operator_id"], "site-a", "not_found")])


class OwnershipDefaultDenyTests(RegressionHelpers):
    """Without the proposed work.assign grant, nobody displaces the holder of work, administrators included."""

    integrated = False

    def test_displacing_the_holder_is_denied_until_work_assign_is_granted(self) -> None:
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        before = self.assignment("A1")
        for browser in (self.rita_b, self.root):
            for reply in (self.release(browser, "A1", 1), self.assign(browser, "A1", self.rosa["operator_id"], 1)):
                self.assertEqual((reply.status, reply.code), (403, "permission_denied"), reply.body)
        taken = self.assign(self.rosa_b, "A1", self.rosa["operator_id"], 1)
        self.assertEqual((taken.status, taken.code), (403, "permission_denied"), taken.body)
        self.assertEqual(self.assignment("A1"), before)
        self.assertEqual(self.ids(self.ok(self.my(self.ron_b))), ["A1"])


class ReplayRegressionTests(RegressionHelpers):
    def test_a_release_replay_returns_the_receipt_and_never_releases_again(self) -> None:
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"]))
        first = self.ok(self.release(self.ron_b, "A1", 1, key=FIXED_KEY))
        replay = self.ok(self.release(self.ron_b, "A1", 1, key=FIXED_KEY))
        self.assertEqual((replay["replayed"], replay["event"]), (True, first["event"]))

        # Ron takes the work again; replaying the old release must not hand it back.
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], 2))
        later = self.ok(self.release(self.ron_b, "A1", 1, key=FIXED_KEY))
        self.assertEqual((later["replayed"], later["event"]["revision"]), (True, 2))
        self.assertEqual((later["item"]["revision"], later["item"]["assignee"]["operator_id"]),
                         (3, self.ron["operator_id"]))
        self.assertEqual(self.ids(self.ok(self.my(self.ron_b))), ["A1"])
        self.assertEqual([e["action"] for e in self.events("A1")], ["assigned", "released", "assigned"])
        self.assertEqual(self.refusals(), [], "a replay is neither a change nor a refusal")

    def test_a_replay_never_reverses_a_later_reassignment(self) -> None:
        first = self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], key=FIXED_KEY))
        self.ok(self.assign(self.rita_b, "A1", self.rosa["operator_id"], 1))
        replay = self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], key=FIXED_KEY))
        self.assertEqual((replay["replayed"], replay["event"]), (True, first["event"]))
        self.assertEqual((replay["item"]["revision"], replay["item"]["assignee"]["operator_id"]),
                         (2, self.rosa["operator_id"]))
        self.assertEqual(self.ok(self.my(self.ron_b))["total"], 0)
        self.assertEqual(self.ids(self.ok(self.my(self.rosa_b))), ["A1"])
        self.assertEqual(len(self.events("A1")), 2)

    def test_a_refused_request_does_not_consume_its_key(self) -> None:
        for _ in range(2):
            stale = self.assign(self.ron_b, "A1", self.ron["operator_id"], 5, key=FIXED_KEY)
            self.assertEqual((stale.status, stale.code), (409, "revision_conflict"), stale.body)
        denied_key = "denied-replay-key-0001"
        denied = self.assign(self.ron_b, "A2", self.rosa["operator_id"], key=denied_key)
        self.assertEqual((denied.status, denied.code), (403, "permission_denied"), denied.body)
        self.assertEqual(self.events(), [])

        taken = self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], 0, key=FIXED_KEY))
        self.assertFalse(taken["replayed"])
        other = self.ok(self.assign(self.ron_b, "A2", self.ron["operator_id"], key=denied_key))
        self.assertFalse(other["replayed"])
        self.assertEqual(len(self.events()), 2)
        self.assertEqual([r["reason"] for r in self.refusals()],
                         ["revision_conflict", "revision_conflict", "permission_denied"])

    def test_a_key_is_bound_to_the_site_work_item_action_and_revision(self) -> None:
        first = self.ok(self.assign(self.rosa_b, "A1", self.rosa["operator_id"], key=FIXED_KEY))
        before = self.assignment("A1")
        for label, reply in (
            ("other action", self.release(self.rosa_b, "A1", 1, key=FIXED_KEY)),
            ("other revision", self.assign(self.rosa_b, "A1", self.rosa["operator_id"], 1, key=FIXED_KEY)),
            ("other site and item", self.assign(self.rosa_b, "B1", self.rosa["operator_id"], key=FIXED_KEY)),
        ):
            with self.subTest(label):
                self.assertEqual((reply.status, reply.code), (409, "idempotency_key_reused"), reply.body)
        self.assertEqual(self.assignment("A1"), before)
        self.assertEqual(self.assignment("B1"), [])
        self.assertEqual(len(self.events()), 1)
        self.assertEqual([(r["site_id"], r["reason"]) for r in self.refusals()],
                         [("site-a", "idempotency_key_reused"), ("site-a", "idempotency_key_reused"),
                          ("site-b", "idempotency_key_reused")])
        replay = self.ok(self.assign(self.rosa_b, "A1", self.rosa["operator_id"], key=FIXED_KEY))
        self.assertEqual((replay["replayed"], replay["event"]), (True, first["event"]))

    def test_the_key_must_be_16_to_128_safe_characters(self) -> None:
        for key in ("k" * 15, "k" * 129, "fixed-replay-key/0001", "fixed replay key 0001", "fixed.replay.key.0001"):
            with self.subTest(key=key):
                reply = self.assign(self.ron_b, "A1", self.ron["operator_id"], key=key)
                self.assertEqual((reply.status, reply.code), (400, "idempotency_key_required"), reply.body)
        self.assertEqual(self.events(), [])
        self.ok(self.assign(self.ron_b, "A1", self.ron["operator_id"], key="k" * 16))
        self.ok(self.release(self.ron_b, "A1", 1, key="k" * 128))
        self.assertEqual([e["idempotency_key"] for e in self.events("A1")], ["k" * 16, "k" * 128])


class AdministratorReplayTests(RegressionHelpers):
    """An administrator who also holds an explicit site grant takes and releases their own work with work.update.

    The receipt keeps the administrator attribution, but a replay needs only the authority the original change
    needed, derived from the immutable event (actor, from, to), never from that attribution label. Runs under the
    product role mapping, where nobody, administrators included, holds work.assign."""

    integrated = False

    def grant_administrator(self, site: str, role: str) -> None:
        self.grant(self.root.call("GET", f"/admin/operators/{self.pg.admin_id}").body, site, role)

    def test_an_administrator_with_a_site_grant_replays_their_own_take_and_release(self) -> None:
        administrator = self.pg.admin_id
        for role, work, site, other, other_b in (("responder", "A1", "site-a", self.ron, self.ron_b),
                                                 ("reviewer", "B1", "site-b", self.rosa, self.rosa_b)):
            with self.subTest(role=role):
                self.grant_administrator(site, role)
                take_key, release_key = f"admin-take-{role}-0001", f"admin-release-{role}-0001"

                taken = self.ok(self.assign(self.root, work, administrator, key=take_key))
                self.assertFalse(taken["replayed"])
                event = taken["event"]
                self.assertEqual((event["action"], event["revision"], event["actor_authority"]),
                                 ("assigned", 1, "administrator"))
                self.assertIsNone(event["from"])
                self.assertEqual((event["to"]["operator_id"], event["actor"]["operator_id"]),
                                 (administrator, administrator))
                self.assertEqual(taken["item"]["assignee"]["operator_id"], administrator)

                replay = self.ok(self.assign(self.root, work, administrator, key=take_key))
                self.assertEqual((replay["replayed"], replay["event"]), (True, event))
                self.assertEqual((replay["item"]["revision"], replay["item"]["assignee"]["operator_id"]),
                                 (1, administrator))
                self.assertEqual(len(self.events(work)), 1, "a replay records nothing")

                released = self.ok(self.release(self.root, work, 1, key=release_key))
                self.assertFalse(released["replayed"])
                release_event = released["event"]
                self.assertEqual((release_event["action"], release_event["revision"],
                                  release_event["actor_authority"]), ("released", 2, "administrator"))
                self.assertEqual(release_event["from"]["operator_id"], administrator)
                self.assertIsNone(release_event["to"])
                again = self.ok(self.release(self.root, work, 1, key=release_key))
                self.assertEqual((again["replayed"], again["event"]), (True, release_event))
                self.assertEqual(len(self.events(work)), 2)

                # A later, legitimate change by another operator; the receipts stay exactly as recorded.
                self.ok(self.assign(other_b, work, other["operator_id"], 2))
                receipts = self.events(work)
                stored = self.assignment(work)
                self.assertEqual([(r["revision"], r["action"], r["actor_operator_id"], r["actor_authority"],
                                   r["from_operator_id"], r["to_operator_id"]) for r in receipts],
                                 [(1, "assigned", administrator, "administrator", None, administrator),
                                  (2, "released", administrator, "administrator", administrator, None),
                                  (3, "assigned", other["operator_id"], "self", None, other["operator_id"])])

                late_take = self.ok(self.assign(self.root, work, administrator, key=take_key))
                late_release = self.ok(self.release(self.root, work, 1, key=release_key))
                for late, original in ((late_take, event), (late_release, release_event)):
                    self.assertEqual((late["replayed"], late["event"]), (True, original))
                    self.assertEqual((late["item"]["revision"], late["item"]["assignee"]["operator_id"]),
                                     (3, other["operator_id"]), "the item shown is current; the replay changes nothing")
                self.assertEqual(self.events(work), receipts, "no new event and every receipt is unchanged")
                self.assertEqual(self.assignment(work), stored)
                self.assertEqual(self.ids(self.ok(self.my(other_b))), [work])

                history = self.ok(self.root.call("GET", f"/sites/{site}/work-assignments/{self.work[work]}/history"))
                self.assertEqual([(e["revision"], e["actor_authority"]) for e in history["items"]],
                                 [(1, "administrator"), (2, "administrator"), (3, "self")])
        self.assertEqual(len(self.events()), 6)
        self.assertEqual(self.refusals(), [], "a replay is neither a change nor a refusal")

    def test_an_administrator_replay_keeps_key_binding_and_manager_changes_stay_denied(self) -> None:
        administrator = self.pg.admin_id
        self.grant_administrator("site-a", "responder")
        first = self.ok(self.assign(self.root, "A1", administrator, key=FIXED_KEY))
        self.ok(self.assign(self.ron_b, "A3", self.ron["operator_id"]))
        receipts, held, other = self.events(), self.assignment("A1"), self.assignment("A3")

        for label, reply, expected in (
            ("same key, other reason", self.assign(self.root, "A1", administrator, key=FIXED_KEY, reason="Other"),
             (409, "idempotency_key_reused")),
            ("same key, other work", self.assign(self.root, "A2", administrator, key=FIXED_KEY),
             (409, "idempotency_key_reused")),
            ("same key, other action", self.release(self.root, "A1", 1, key=FIXED_KEY),
             (409, "idempotency_key_reused")),
            ("stale revision", self.assign(self.root, "A2", administrator, 5), (409, "revision_conflict")),
            ("naming another operator", self.assign(self.root, "A2", self.ron["operator_id"]),
             (403, "permission_denied")),
            ("handing own work to another", self.assign(self.root, "A1", self.ron["operator_id"], 1),
             (403, "permission_denied")),
            ("displacing the holder", self.release(self.root, "A3", 1), (403, "permission_denied")),
            ("taking held work", self.assign(self.root, "A3", administrator, 1), (403, "permission_denied")),
        ):
            with self.subTest(label):
                self.assertEqual((reply.status, reply.code), expected, reply.body)
        candidates = self.root.call("GET", "/sites/site-a/work-assignments/candidates")
        self.assertEqual((candidates.status, candidates.code), (403, "permission_denied"))
        self.assertEqual(self.events(), receipts)
        self.assertEqual((self.assignment("A1"), self.assignment("A3")), (held, other))

        # The original self take still replays after every refusal.
        replay = self.ok(self.assign(self.root, "A1", administrator, key=FIXED_KEY))
        self.assertEqual((replay["replayed"], replay["event"]), (True, first["event"]))

        # A change the administrator made as a manager keeps needing work.assign on replay, although its
        # attribution is the same administrator label as a self take.
        manager_key = "admin-manager-key-0001"
        with proposed_grant():
            named = self.ok(self.assign(self.root, "A2", self.ron["operator_id"], key=manager_key))
        self.assertEqual((named["event"]["actor_authority"], named["event"]["to"]["operator_id"]),
                         ("administrator", self.ron["operator_id"]))
        recorded = self.events()
        denied = self.assign(self.root, "A2", self.ron["operator_id"], key=manager_key)
        self.assertEqual((denied.status, denied.code), (403, "permission_denied"), denied.body)
        self.assertEqual(self.events(), recorded)
        self.assertEqual(len(recorded), 3)


if __name__ == "__main__":
    unittest.main()
