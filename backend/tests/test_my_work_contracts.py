"""Tests for the My Work assignment contracts and its mounting in the product application (no database).

My Work assigns existing finding work items to authenticated operators. These tests pin the request shapes,
the authority rule that decides which permission a change needs, the replay digest, the migration
``0024_my_work`` against the canonical migration contract, and the routes, body limit and no-store policy of the
product application. Every database connection fails in this module: nothing here may reach a database.
"""

from __future__ import annotations

import asyncio
import re
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from pydantic import ValidationError

from app import my_work_contracts as contracts
from app.operator_access import SITE_ROLES, global_permissions, site_permissions

APP = Path(__file__).resolve().parents[1] / "app"
FRONTEND = Path(__file__).resolve().parents[2] / "frontend"
MIGRATION = APP / "migration_sql" / "0024_my_work.sql"
LANE_LOCAL_SCHEMA = APP / "my_work_schema.sql"
ALICE = "opr_" + "a" * 32
BOB = "opr_" + "b" * 32
WORK = "fwi_" + "1" * 32
_DATABASE_ATTEMPTS: list[str] = []


def _no_database(engine: object, *_: object, **__: object) -> None:
    _DATABASE_ATTEMPTS.append(repr(engine))
    raise AssertionError("test_my_work_contracts must not reach a database")


def _check_no_database_attempts() -> None:
    if _DATABASE_ATTEMPTS:
        raise AssertionError(f"{len(_DATABASE_ATTEMPTS)} database connection attempts in an ungated unit test")


def setUpModule() -> None:
    _DATABASE_ATTEMPTS.clear()
    guard = patch("sqlalchemy.engine.base.Engine.connect", _no_database)
    guard.start()
    unittest.addModuleCleanup(_check_no_database_attempts)
    unittest.addModuleCleanup(guard.stop)


class RequestShapeTests(unittest.TestCase):
    def test_assign_needs_an_operator_a_revision_and_a_reason_and_nothing_else(self) -> None:
        body = contracts.AssignRequest(assignee_operator_id=ALICE, expected_revision=0, reason=" Take it ")
        self.assertEqual((body.assignee_operator_id, body.expected_revision, body.reason), (ALICE, 0, "Take it"))
        for extra in ({"actor": BOB}, {"assigned_by": BOB}, {"site_id": "site-a"}, {"work_status": "done"}):
            with self.subTest(extra=extra), self.assertRaises(ValidationError):
                contracts.AssignRequest(assignee_operator_id=ALICE, expected_revision=0, reason="x", **extra)

    def test_identifiers_revisions_and_reasons_are_bounded(self) -> None:
        bad = [
            {"assignee_operator_id": "alice", "expected_revision": 0, "reason": "x"},
            {"assignee_operator_id": ALICE.upper(), "expected_revision": 0, "reason": "x"},
            {"assignee_operator_id": ALICE, "expected_revision": -1, "reason": "x"},
            {"assignee_operator_id": ALICE, "expected_revision": 2_000_000_001, "reason": "x"},
            {"assignee_operator_id": ALICE, "expected_revision": "1", "reason": "x"},
            {"assignee_operator_id": ALICE, "expected_revision": True, "reason": "x"},
            {"assignee_operator_id": ALICE, "expected_revision": 0, "reason": ""},
            {"assignee_operator_id": ALICE, "expected_revision": 0, "reason": "   "},
            {"assignee_operator_id": ALICE, "expected_revision": 0, "reason": "x" * 501},
            {"assignee_operator_id": ALICE, "expected_revision": 0, "reason": "line\nbreak"},
            {"assignee_operator_id": ALICE, "expected_revision": 0, "reason": "bell\x07"},
            {"assignee_operator_id": ALICE, "expected_revision": 0, "reason": "\ufeffbom"},
            {"assignee_operator_id": ALICE, "expected_revision": 0, "reason": "right\u202eleft"},
            {"assignee_operator_id": ALICE, "expected_revision": 0, "reason": "line\u2028sep"},
            {"assignee_operator_id": ALICE, "expected_revision": 0, "reason": "lone\ud800"},
            {"assignee_operator_id": ALICE, "expected_revision": 0, "reason": "private\ue000"},
        ]
        for body in bad:
            with self.subTest(body=body), self.assertRaises(ValidationError):
                contracts.AssignRequest(**body)
        self.assertEqual(len(contracts.AssignRequest(assignee_operator_id=ALICE, expected_revision=0,
                                                     reason="é" * 500).reason), 500)

    def test_release_needs_a_current_revision(self) -> None:
        self.assertEqual(contracts.ReleaseRequest(expected_revision=1, reason="Done here").expected_revision, 1)
        for body in ({"expected_revision": 0, "reason": "x"}, {"expected_revision": 1},
                     {"expected_revision": 1, "reason": "x", "assignee_operator_id": ALICE}):
            with self.subTest(body=body), self.assertRaises(ValidationError):
                contracts.ReleaseRequest(**body)

    def test_idempotency_keys_are_bounded_tokens(self) -> None:
        self.assertTrue(contracts.valid_idempotency_key("my-work-key-0001"))
        self.assertTrue(contracts.valid_idempotency_key("A" * 128))
        for key in (None, "", "short-key", "A" * 129, "has space-0000000", "slash/0000000000000", "é" * 20):
            with self.subTest(key=key):
                self.assertFalse(contracts.valid_idempotency_key(key))

    def test_work_item_and_site_patterns_match_the_existing_store(self) -> None:
        from app.finding_work_contracts import WORK_ITEM_ID_PATTERN

        self.assertEqual(contracts.WORK_ITEM_ID_PATTERN, WORK_ITEM_ID_PATTERN)
        self.assertRegex("site-a", contracts.SITE_ID_PATTERN)
        self.assertNotRegex("site/a", contracts.SITE_ID_PATTERN)


class AuthorityTests(unittest.TestCase):
    """Which permission a change needs, decided from the current assignment, never from the request."""

    def test_taking_unassigned_work_for_yourself_needs_only_work_update(self) -> None:
        self.assertEqual(contracts.required_authority(actor=ALICE, current=None, target=ALICE), "self")

    def test_releasing_your_own_assignment_needs_only_work_update(self) -> None:
        self.assertEqual(contracts.required_authority(actor=ALICE, current=ALICE, target=None), "self")

    def test_assigning_someone_else_taking_held_work_or_releasing_theirs_needs_work_assign(self) -> None:
        self.assertEqual(contracts.required_authority(actor=ALICE, current=None, target=BOB), "manager")
        self.assertEqual(contracts.required_authority(actor=ALICE, current=BOB, target=ALICE), "manager")
        self.assertEqual(contracts.required_authority(actor=ALICE, current=BOB, target=None), "manager")
        self.assertEqual(contracts.required_authority(actor=ALICE, current=ALICE, target=BOB), "manager")

    def test_permission_names(self) -> None:
        self.assertEqual(contracts.permission_for("self"), "work.update")
        self.assertEqual(contracts.permission_for("manager"), contracts.ASSIGN_PERMISSION)
        self.assertEqual(contracts.ASSIGN_PERMISSION, "work.assign")

    def test_reader_and_assignee_roles_follow_the_current_role_table(self) -> None:
        readers = {role for role in SITE_ROLES
                   if {"work.read", "findings.read"} <= set(site_permissions(role))}
        self.assertEqual(set(contracts.roles_with("work.read", "findings.read")), readers)
        self.assertEqual(set(contracts.roles_with("work.update")), {"responder", "reviewer"})
        # Until WORK registers work.assign, no site role holds it: assigning others is denied by default.
        self.assertEqual(contracts.roles_with(contracts.ASSIGN_PERMISSION), ())

    def test_mounting_grants_no_one_the_power_to_name_or_displace_another_operator(self) -> None:
        # Mounting My Work maps work.assign to nothing: not a site role, not the administrator. Naming or displacing
        # another operator stays refused until the owner decides who may do it; existing work.update rights stay.
        for role in SITE_ROLES:
            with self.subTest(role=role):
                self.assertNotIn(contracts.ASSIGN_PERMISSION, site_permissions(role))
        self.assertNotIn(contracts.ASSIGN_PERMISSION, global_permissions(True))
        self.assertEqual(global_permissions(False), [])
        self.assertIn(contracts.TAKE_PERMISSION, global_permissions(True))
        self.assertEqual({role for role in SITE_ROLES if contracts.TAKE_PERMISSION in site_permissions(role)},
                         {"responder", "reviewer"})

    def test_the_store_refuses_manager_authority_to_every_role_and_the_administrator(self) -> None:
        from app.my_work_store import SqlMyWorkStore

        for administrator, role in ((False, "viewer"), (False, "responder"), (False, "reviewer"),
                                    (True, "administrator")):
            store = SqlMyWorkStore({"operator_id": ALICE, "session_id": "s", "administrator": administrator})
            with self.subTest(role=role):
                self.assertFalse(store._holds(role, contracts.permission_for("manager")))
                self.assertEqual(store._holds(role, contracts.permission_for("self")), role != "viewer")


class DigestTests(unittest.TestCase):
    def test_the_replay_digest_binds_every_field_of_the_request(self) -> None:
        base = dict(action="assign", site_id="site-a", work_item_id="fwi_" + "1" * 32, assignee=ALICE,
                    expected_revision=0, reason="Take it")
        digest = contracts.request_digest(**base)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(digest, contracts.request_digest(**dict(reversed(list(base.items())))))
        for key, value in (("action", "release"), ("site_id", "site-b"), ("work_item_id", "fwi_" + "2" * 32),
                           ("assignee", BOB), ("expected_revision", 1), ("reason", "Take it.")):
            with self.subTest(field=key):
                self.assertNotEqual(digest, contracts.request_digest(**{**base, key: value}))


class QueryTests(unittest.TestCase):
    def test_states_cover_the_work_statuses_and_active_means_unfinished(self) -> None:
        from app.finding_work_contracts import WORK_STATUS_TRANSITIONS

        self.assertEqual(set(contracts.WORK_STATUSES), set(WORK_STATUS_TRANSITIONS))
        self.assertEqual(contracts.statuses_for("active"), ("open", "in_progress", "blocked"))
        self.assertEqual(contracts.statuses_for("all"), contracts.WORK_STATUSES)
        self.assertEqual(contracts.statuses_for("done"), ("done",))
        with self.assertRaises(ValueError):
            contracts.statuses_for("closed")
        self.assertEqual(contracts.ASSIGNABLE_STATUSES, ("open", "in_progress", "blocked"))

    def test_pages_are_bounded(self) -> None:
        self.assertEqual((contracts.MAX_PAGE, contracts.MAX_OFFSET), (100, 10_000))


# PostgreSQL's own rendering (``pg_get_constraintdef(oid, true)``) of every check the schema declares. The canonical
# verifier compares the migration text with this rendering after normalization, so each declared check must
# normalize to exactly one of these. This is a static model of the rendering; the mounted PostgreSQL suite
# (MigrationTests in test_my_work_postgres) checks the real catalog.
_VARCHAR = "'{}'::character varying"
_ANY = "{col}::text = ANY (ARRAY[{values}]::text[])"
RENDERED_CHECKS = {
    "my_work_assignments": {
        "assignment_id::text ~ '^mwa_[0-9a-f]{32}$'::text",
        "revision >= 1",
        "updated_at >= created_at",
    },
    "my_work_assignment_events": {
        "revision >= 1",
        _ANY.format(col="action", values=", ".join(_VARCHAR.format(v) for v in ("assigned", "reassigned", "released"))),
        "action::text <> 'assigned'::text OR from_operator_id IS NULL AND to_operator_id IS NOT NULL",
        "action::text <> 'reassigned'::text OR from_operator_id IS NOT NULL AND to_operator_id IS NOT NULL "
        "AND from_operator_id::text <> to_operator_id::text",
        "action::text <> 'released'::text OR from_operator_id IS NOT NULL AND to_operator_id IS NULL",
        _ANY.format(col="actor_authority",
                    values=", ".join(_VARCHAR.format(v) for v in ("self", "manager", "administrator"))),
        _ANY.format(col="work_status", values=", ".join(_VARCHAR.format(v) for v in contracts.WORK_STATUSES)),
        _ANY.format(col="finding_status",
                    values=", ".join(_VARCHAR.format(v) for v in ("active", "acknowledged", "resolved", "suppressed"))),
        "idempotency_key::text ~ '^[A-Za-z0-9_-]{16,128}$'::text",
        "request_sha256::text ~ '^[0-9a-f]{64}$'::text",
        "char_length(reason::text) >= 1",
        "char_length(reason::text) <= 500",
    },
}


class MigrationContractTests(unittest.TestCase):
    """The schema is registered once, as canonical migration 0024 after 0021-0023, and the verifier accepts it."""

    def test_the_schema_is_migration_0024_and_nowhere_else(self) -> None:
        from app.schema_migrations import discover_migrations

        migrations = discover_migrations()
        self.assertEqual((migrations[23].version, migrations[23].name), (24, "my_work"))
        self.assertEqual(migrations[23].sql, MIGRATION.read_text(encoding="utf-8"))
        self.assertFalse(LANE_LOCAL_SCHEMA.exists())
        self.assertEqual([m.identifier for m in migrations if "my_work" in m.sql], ["0024_my_work"])

    def test_the_canonical_contract_parses_every_my_work_table_column_key_and_index(self) -> None:
        from app.schema_migrations import discover_migrations, schema_contract

        contract = schema_contract(discover_migrations())
        self.assertEqual(set(contract.columns["my_work_assignments"]),
                         {"assignment_id", "work_item_id", "finding_id", "site_id", "assignee_operator_id", "revision",
                          "updated_by", "created_at", "updated_at"})
        self.assertEqual(set(contract.columns["my_work_assignment_events"]),
                         {"event_id", "assignment_id", "work_item_id", "finding_id", "site_id", "revision", "action",
                          "from_operator_id", "to_operator_id", "actor_operator_id", "actor_authority", "reason",
                          "work_status", "finding_status", "idempotency_key", "request_sha256", "occurred_at"})
        self.assertTrue(contract.columns["my_work_assignments"]["assignee_operator_id"].nullable)
        self.assertEqual(contract.columns["my_work_assignment_events"]["reason"].maximum_length, 500)
        self.assertEqual(contract.primary_keys["my_work_assignment_events"], ("event_id",))
        self.assertEqual(contract.unique_constraints["my_work_assignments"],
                         {("work_item_id",), ("assignment_id", "work_item_id", "finding_id", "site_id")})
        self.assertEqual(contract.unique_constraints["my_work_assignment_events"],
                         {("assignment_id", "revision"), ("actor_operator_id", "idempotency_key")})
        self.assertIn((("work_item_id", "finding_id", "site_id"), "finding_work_items",
                       ("work_item_id", "finding_id", "site_id"), "cascade"),
                      contract.foreign_keys["my_work_assignments"])
        self.assertIn((("assignment_id", "work_item_id", "finding_id", "site_id"), "my_work_assignments",
                       ("assignment_id", "work_item_id", "finding_id", "site_id"), "cascade"),
                      contract.foreign_keys["my_work_assignment_events"])
        self.assertEqual(contract.indexes["idx_my_work_assignments_assignee"],
                         ("my_work_assignments", False, ("assignee_operator_id", "site_id"),
                          "assignee_operator_id is not null"))
        self.assertEqual(contract.indexes["idx_my_work_assignments_site"],
                         ("my_work_assignments", False, ("site_id", "updated_at desc"), None))

    def test_every_declared_check_matches_the_postgresql_rendering_the_verifier_reads(self) -> None:
        from app.schema_migrations import _normalize_sql_fragment, discover_migrations, schema_contract

        contract = schema_contract(discover_migrations())
        for table, rendered in RENDERED_CHECKS.items():
            with self.subTest(table=table):
                self.assertEqual(set(contract.check_constraints[table]),
                                 {_normalize_sql_fragment(item) for item in rendered})

    def test_the_schema_is_additive_and_never_changes_existing_tables(self) -> None:
        sql = MIGRATION.read_text(encoding="utf-8")
        self.assertNotRegex(sql, r"(?i)\b(ALTER|DROP)\s+TABLE\b")
        self.assertNotRegex(sql, r"(?i)\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s+(findings|finding_work_\w+|operator_\w+)\b")
        created = set(re.findall(r"(?i)CREATE TABLE IF NOT EXISTS (\w+)", sql))
        self.assertEqual(created, {"my_work_assignments", "my_work_assignment_events"})

    def test_the_history_is_append_only(self) -> None:
        sql = MIGRATION.read_text(encoding="utf-8")
        self.assertIn("BEFORE UPDATE OR DELETE ON my_work_assignment_events", sql)
        self.assertIn("BEFORE TRUNCATE ON my_work_assignment_events", sql)
        self.assertIn("BEFORE DELETE ON my_work_assignments", sql)


# ----- the product application ----------------------------------------------------------------------------------

MY_WORK_ROUTES = {
    ("GET", "/api/v1/my-work"),
    ("GET", "/api/v1/my-work/summary"),
    ("GET", "/api/v1/sites/{site_id}/work-assignments"),
    ("GET", "/api/v1/sites/{site_id}/work-assignments/candidates"),
    ("GET", "/api/v1/sites/{site_id}/work-assignments/{work_item_id}/history"),
    ("POST", "/api/v1/sites/{site_id}/work-assignments/{work_item_id}/assign"),
    ("POST", "/api/v1/sites/{site_id}/work-assignments/{work_item_id}/release"),
}
ASSIGN = f"/api/v1/sites/site-a/work-assignments/{WORK}/assign"
RELEASE = f"/api/v1/sites/site-a/work-assignments/{WORK}/release"


def call(method: str, path: str, *, chunks: tuple[bytes, ...] = (b"",), headers: dict[str, str] | None = None,
         query: str = "") -> tuple[int, list[tuple[str, str]], bytes]:
    """One request through the whole product application (every middleware), in memory."""

    from app import main

    async def run() -> list[dict[str, Any]]:
        pending = [{"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
                   for index, chunk in enumerate(chunks)]
        sent: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            return pending.pop(0) if pending else {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
                 "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": query.encode(),
                 "root_path": "", "client": ("127.0.0.1", 50000), "server": ("testserver", 80),
                 "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]}
        await main.app(scope, receive, send)
        return sent

    sent = asyncio.run(run())
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], [(k.decode().lower(), v.decode()) for k, v in start["headers"]], body


def cache_control(headers: list[tuple[str, str]]) -> list[str]:
    return [value for name, value in headers if name == "cache-control"]


def bridge_body_limit() -> int:
    source = (FRONTEND / "lib" / "my-work-bridge.ts").read_text(encoding="utf-8")
    return int(re.search(r"export const maxBodyBytes = (\d+);", source).group(1))


class ProductionRouterTests(unittest.TestCase):
    """The product application mounts exactly the My Work routes, each behind the protected-response marker."""

    def test_the_product_application_mounts_exactly_the_my_work_routes(self) -> None:
        from app import main
        from app.operator_access_api import mark_protected_request

        mounted = {(method, route.path): route for route in main.app.routes
                   if route.path == "/api/v1/my-work" or route.path.startswith("/api/v1/my-work/")
                   or "/work-assignments" in route.path
                   for method in (getattr(route, "methods", None) or ()) if method != "HEAD"}
        self.assertEqual(set(mounted), MY_WORK_ROUTES)
        for key, route in mounted.items():
            with self.subTest(route=key):
                self.assertTrue(any(d.dependency is mark_protected_request for d in route.dependencies))
                self.assertEqual(sum(r.path == route.path and key[0] in r.methods for r in main.app.routes), 1)

    def test_my_work_takes_no_operator_and_reads_take_only_their_filters(self) -> None:
        from app import main

        routes = {route.path: route for route in main.app.routes if route.path.startswith("/api/v1/my-work")}
        self.assertEqual([p.alias for p in routes["/api/v1/my-work"].dependant.query_params],
                         ["site_id", "state", "severity", "limit", "offset"])
        self.assertEqual(routes["/api/v1/my-work/summary"].dependant.query_params, [])
        for route in routes.values():
            self.assertFalse([p for p in route.dependant.query_params if "operator" in p.alias or "assignee" in p.alias])

    def test_every_read_needs_an_operator_session_and_refuses_the_administrative_token(self) -> None:
        reads = ("/api/v1/my-work", "/api/v1/my-work/summary", "/api/v1/sites/site-a/work-assignments",
                 "/api/v1/sites/site-a/work-assignments/candidates",
                 f"/api/v1/sites/site-a/work-assignments/{WORK}/history")
        for path in reads:
            for headers in ({}, {"X-OpenAssetWatch-Admin-Token": "t" * 40}):
                with self.subTest(path=path, token=bool(headers)):
                    status, sent, body = call("GET", path, headers=headers)
                    self.assertEqual(status, 401, body)
                    self.assertIn(b'"authentication_required"', body)
                    self.assertEqual(cache_control(sent), ["no-store"])

    def test_every_write_needs_an_operator_session(self) -> None:
        payloads = {ASSIGN: b'{"assignee_operator_id":"' + ALICE.encode() + b'","expected_revision":0,"reason":"x"}',
                    RELEASE: b'{"expected_revision":1,"reason":"x"}'}
        for path, payload in payloads.items():
            with self.subTest(path=path):
                status, sent, _ = call("POST", path, chunks=(payload,), headers={
                    "Content-Type": "application/json", "Content-Length": str(len(payload)),
                    "Origin": "http://localhost:3000", "Idempotency-Key": "my-work-key-0000000001"})
                self.assertIn(status, (401, 403))
                self.assertEqual(cache_control(sent), ["no-store"])


class RequestEntryPolicyTests(unittest.TestCase):
    """Refusals decided before routing or body validation are no-store too, and the body limit is exactly the bridge's."""

    def post(self, path: str, chunks: tuple[bytes, ...], length: str | None = "auto") -> tuple[int, list, bytes]:
        headers = {"Content-Type": "application/json"}
        if length == "auto":
            headers["Content-Length"] = str(sum(map(len, chunks)))
        elif length is not None:
            headers["Content-Length"] = length
        return call("POST", path, chunks=chunks, headers=headers)

    def test_the_write_body_limit_is_exactly_the_bridge_limit(self) -> None:
        limit = bridge_body_limit()
        self.assertEqual(limit, 4096)
        for path in (ASSIGN, RELEASE):
            with self.subTest(path=path):
                status, sent, _ = self.post(path, (b" " * (limit + 1),))
                self.assertEqual(status, 413)
                self.assertEqual(cache_control(sent), ["no-store"])
                status, sent, _ = self.post(path, (b" " * limit,))
                self.assertNotEqual(status, 413)
                self.assertEqual(cache_control(sent), ["no-store"])
                # A chunked body without a declared length is bounded the same way.
                status, sent, _ = self.post(path, (b" " * limit, b" "), length=None)
                self.assertEqual(status, 413)
                self.assertEqual(cache_control(sent), ["no-store"])

    def test_other_site_limits_are_unchanged(self) -> None:
        # Exclusions keep 32 KiB, every other site route keeps the 16 KiB site prefix limit.
        for path, allowed, refused in (("/api/v1/sites/site-a/exclusions", 32 << 10, (32 << 10) + 1),
                                       ("/api/v1/sites/site-a/work-assignments", 16 << 10, (16 << 10) + 1),
                                       (f"/api/v1/sites/site-a/work-assignments/{WORK}", 16 << 10, (16 << 10) + 1),
                                       ("/api/v1/sites/site-a/importance", 16 << 10, (16 << 10) + 1)):
            with self.subTest(path=path):
                self.assertNotEqual(self.post(path, (), length=str(allowed))[0], 413)
                self.assertEqual(self.post(path, (), length=str(refused))[0], 413)

    def test_refusals_before_routing_and_validation_are_no_store(self) -> None:
        cases = {
            "malformed length": self.post(ASSIGN, (b"{}",), length="nope"),
            "invalid json": self.post(ASSIGN, (b"{",)),
            "not an object": self.post(RELEASE, (b"[]",)),
            "unknown site route": call("GET", "/api/v1/sites/site-a/work-assignments/unknown/path/x"),
            "unknown my work route": call("GET", "/api/v1/my-work/other"),
            "invalid work item": call("GET", "/api/v1/sites/site-a/work-assignments/not-a-work-item/history"),
            "wrong method": call("PUT", ASSIGN),
        }
        for name, (status, sent, _) in cases.items():
            with self.subTest(case=name):
                self.assertGreaterEqual(status, 400)
                self.assertEqual(cache_control(sent), ["no-store"])

    def test_the_policy_is_scoped_to_my_work_paths(self) -> None:
        for path in ("/api/v1/my-workspace", "/api/v1/not-a-route", "/api/v1/sites/site-a/work-assignmentsx"):
            with self.subTest(path=path):
                status, sent, _ = call("GET", path)
                self.assertEqual(status, 404)
                self.assertEqual(cache_control(sent), [])


if __name__ == "__main__":
    unittest.main()
