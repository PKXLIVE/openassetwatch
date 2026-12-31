"""Ungated rules for site-scoped asset ownership: contracts, projection, permission mapping, the mounted routes,
their no-store policy, and migration 0025."""

from __future__ import annotations

import ast
import asyncio
import json
import re
import unittest
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from app import asset_owner_contracts as contracts

APP = Path(__file__).resolve().parents[1] / "app"
SCHEMA = APP / "asset_owner_schema.sql"
MIGRATION = APP / "migration_sql" / "0025_asset_ownership.sql"
OWNER_ROUTES = {
    ("/api/v1/sites/{site_id}/asset-owners", ("GET",)),
    ("/api/v1/sites/{site_id}/asset-owners/asset", ("GET",)),
    ("/api/v1/sites/{site_id}/asset-owners/history", ("GET",)),
    ("/api/v1/sites/{site_id}/asset-owners/candidates", ("GET",)),
    ("/api/v1/sites/{site_id}/asset-owners/assign", ("POST",)),
    ("/api/v1/sites/{site_id}/asset-owners/{link_id}/role", ("POST",)),
    ("/api/v1/sites/{site_id}/asset-owners/{link_id}/remove", ("POST",)),
}
VERA = "opr_" + "1" * 32
RITA = "opr_" + "2" * 32
AT = datetime(2026, 12, 15, tzinfo=timezone.utc)


def row(**overrides):
    base = dict(link_id="aol_" + "a" * 32, site_id="site-a", asset_id="asset-a1", owner_id=VERA, role="responsible",
                state="active", reason="On call", assigned_by=RITA, assigned_at=AT, removed_by=None, removed_at=None,
                owner_granted=True, owner_active=True, owner_name="Vera", actor_granted=True, actor_name="Rita",
                remover_granted=False, remover_name=None)
    base.update(overrides)
    return base


class ContractTests(unittest.TestCase):
    def test_roles_are_a_closed_vocabulary(self) -> None:
        self.assertEqual(contracts.OWNER_ROLES, ("accountable", "responsible", "stakeholder", "informed"))
        with self.assertRaises(ValidationError):
            contracts.AssignRequest(asset_id="a", owner_id=VERA, role="owner", reason="r", expected_revision=0)

    def test_requests_forbid_actor_fields_and_bound_every_value(self) -> None:
        good = dict(asset_id="asset-a1", owner_id=VERA, role="informed", reason="r", expected_revision=0)
        contracts.AssignRequest(**good)
        for bad in [{"actor_id": RITA}, {"assigned_by": RITA}, {"source": "import"}, {"reason": "r" * 501},
                    {"asset_id": ""}, {"asset_id": "a" * 161}, {"asset_id": "a\x00b"}, {"owner_id": "opr_x"},
                    {"expected_revision": -1}, {"expected_revision": "1"}, {"expected_revision": 2_000_000_001}]:
            with self.assertRaises(ValidationError, msg=bad):
                contracts.AssignRequest(**{**good, **bad})
        with self.assertRaises(ValidationError):
            contracts.RoleRequest(role="informed", reason="r", expected_revision=0, owner_id=VERA)
        with self.assertRaises(ValidationError):
            contracts.RemoveRequest(reason="r", expected_revision=0, role="informed")

    def test_reasons_are_trimmed_printable_text(self) -> None:
        self.assertEqual(contracts.clean_reason("  Moved   to\tops  "), "Moved to ops")
        for bad in ["", "   ", "\t\n", "a\x07b"]:
            with self.assertRaises(ValueError, msg=repr(bad)):
                contracts.clean_reason(bad)

    def test_idempotency_keys_are_bounded_and_digests_are_scoped_to_site_and_actor(self) -> None:
        for good in ["a" * 16, "A-b_" * 32]:
            self.assertTrue(contracts.valid_idempotency_key(good))
        for bad in [None, "", "a" * 15, "a" * 129, "has space-0000000", "é" * 16]:
            self.assertFalse(contracts.valid_idempotency_key(bad))
        key = "k" * 16
        digests = {contracts.idempotency_digest("site-a", VERA, key), contracts.idempotency_digest("site-b", VERA, key),
                   contracts.idempotency_digest("site-a", RITA, key)}
        self.assertEqual(len(digests), 3)
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}", d) for d in digests))
        one = contracts.payload_digest("assign", {"b": 1, "a": "x"})
        self.assertEqual(one, contracts.payload_digest("assign", {"a": "x", "b": 1}))
        self.assertNotEqual(one, contracts.payload_digest("remove", {"a": "x", "b": 1}))


class ProjectionTests(unittest.TestCase):
    def test_an_eligible_owner_is_named_and_attributed(self) -> None:
        link = contracts.project_link(row())
        self.assertEqual(link["owner"], {"operator_id": VERA, "display_name": "Vera"})
        self.assertEqual(link["assigned_by"], {"operator_id": RITA, "display_name": "Rita"})
        self.assertEqual((link["eligibility"], link["source"], link["removed_by"]), ("eligible", "operator", None))

    def test_identities_outside_the_site_are_never_named(self) -> None:
        for overrides in [{"owner_granted": False}, {"owner_active": False}]:
            link = contracts.project_link(row(**overrides))
            self.assertEqual((link["eligibility"], link["owner"]["display_name"]), ("ineligible", None))
            self.assertNotIn("Vera", str(link))
        link = contracts.project_link(row(actor_granted=False))
        self.assertEqual(link["assigned_by"], {"operator_id": RITA, "display_name": None})
        removed = contracts.project_link(row(state="removed", removed_by=RITA, removed_at=AT, remover_granted=True,
                                             remover_name="Rita"))
        self.assertEqual(removed["removed_by"], {"operator_id": RITA, "display_name": "Rita"})

    def test_responsibility_is_derived_only_from_active_links(self) -> None:
        def links(*pairs):
            return [contracts.project_link(row(role=role, owner_granted=ok)) for role, ok in pairs]

        self.assertEqual(contracts.responsibility([]), "unowned")
        self.assertEqual(contracts.responsibility(links(("informed", True))), "no_accountable")
        self.assertEqual(contracts.responsibility(links(("accountable", True), ("informed", False))), "accountable")
        self.assertEqual(contracts.responsibility(links(("accountable", False))), "accountable_ineligible")
        removed = [contracts.project_link(row(role="accountable", state="removed"))]
        self.assertEqual(contracts.responsibility(removed), "unowned")


class RouteTests(unittest.TestCase):
    def test_routes_are_site_scoped_marked_no_store_and_write_only_by_post(self) -> None:
        from fastapi.routing import APIRoute

        from app.asset_owner_api import build_asset_owner_router
        from app.operator_access_api import mark_protected_request

        routes = {(route.path, tuple(sorted(route.methods))): route for route in build_asset_owner_router().routes
                  if isinstance(route, APIRoute)}
        self.assertEqual(set(routes), OWNER_ROUTES)
        for route in routes.values():
            self.assertIn(mark_protected_request, [d.call for d in route.dependant.dependencies], route.path)

    def test_the_lane_never_loads_advisor_development_or_collection_code(self) -> None:
        forbidden = re.compile(r"ai_advisor|local_ai|advisory|transport|collector|AGENTS|CLAUDE|\.agents|\.claude")
        for name in ("asset_owner_contracts.py", "asset_owner_store.py", "asset_owner_api.py"):
            tree = ast.parse((APP / name).read_text(encoding="utf-8"))
            imported = [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
            imported += [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
            self.assertFalse([m for m in imported if forbidden.search(m)], name)


class SchemaTests(unittest.TestCase):
    sql = SCHEMA.read_text(encoding="utf-8")

    def test_the_reviewed_schema_is_the_provisional_migration_unchanged(self) -> None:
        self.assertEqual(MIGRATION.read_bytes(), SCHEMA.read_bytes())
        self.assertNotIn("DROP TABLE", self.sql.upper())

    def test_the_schema_enforces_scope_uniqueness_and_append_only_history(self) -> None:
        compact = " ".join(self.sql.split())
        self.assertIn("REFERENCES control_tower_assets(site_id, asset_id) ON DELETE CASCADE", compact)
        self.assertIn("REFERENCES operator_accounts(operator_id)", compact)
        self.assertRegex(compact, r"UNIQUE INDEX IF NOT EXISTS \w+ ON asset_owner_links \(site_id, asset_id, "
                                  r"owner_id\) WHERE state = 'active'")
        self.assertRegex(compact, r"UNIQUE INDEX IF NOT EXISTS \w+ ON asset_owner_links \(site_id, asset_id\) "
                                  r"WHERE state = 'active' AND role = 'accountable'")
        self.assertRegex(compact, r"UNIQUE \(site_id, actor_id, idempotency_digest\)")
        self.assertRegex(compact, r"BEFORE UPDATE OR DELETE ON asset_owner_events")
        self.assertRegex(compact, r"BEFORE TRUNCATE ON asset_owner_events")


class PermissionMappingTests(unittest.TestCase):
    """``ownership.manage`` is held by the least-privileged role that already manages site records."""

    def test_reviewers_and_administrators_manage_ownership_and_no_lesser_role_does(self) -> None:
        from app import operator_access as oa

        self.assertIn(contracts.MANAGE_PERMISSION, oa.site_permissions("reviewer"))
        self.assertIn(contracts.MANAGE_PERMISSION, oa.global_permissions(True))
        for role in ("viewer", "responder"):
            self.assertNotIn(contracts.MANAGE_PERMISSION, oa.site_permissions(role), role)
            self.assertIn(contracts.READ_PERMISSION, oa.site_permissions(role), role)
        self.assertEqual(oa.global_permissions(False), [])
        # It sits with the existing site-record managers; nothing else changed for any role.
        reviewer = set(oa.site_permissions("reviewer"))
        self.assertTrue({"scope.manage", "exposure.manage", "importance.manage"} <= reviewer)
        self.assertEqual(reviewer - set(oa.site_permissions("responder")),
                         {"findings.suppress", "scope.manage", "exposure.manage", "importance.manage",
                          contracts.MANAGE_PERMISSION})

    def test_ownership_never_feeds_an_access_decision(self) -> None:
        for name in ("operator_access.py", "operator_access_store.py", "operator_access_api.py"):
            source = (APP / name).read_text(encoding="utf-8")
            self.assertNotRegex(source, r"asset_owner", name)


async def _asgi(application, method: str, path: str, *, body: bytes = b"", headers=()) -> tuple[int, dict, bytes]:
    """One in-process HTTP exchange; no server, network or database."""

    sent = []
    chunks = [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return chunks.pop(0) if chunks else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    raw_headers = [(b"host", b"testserver"), *[(k.lower().encode(), v.encode()) for k, v in headers]]
    path_only, _, query = path.partition("?")
    await application({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
                       "scheme": "http", "path": path_only, "raw_path": path_only.encode(), "root_path": "",
                       "query_string": query.encode(), "headers": raw_headers, "client": ("127.0.0.1", 50000),
                       "server": ("testserver", 80), "state": {}}, receive, send)
    start = next(message for message in sent if message["type"] == "http.response.start")
    response_headers = {}
    for name, value in start.get("headers", []):
        response_headers.setdefault(name.decode().lower(), []).append(value.decode())
    payload = b"".join(message.get("body", b"") for message in sent if message["type"] == "http.response.body")
    return start["status"], response_headers, payload


class NoStoreMiddlewareTests(unittest.TestCase):
    """Every response on an ownership path is no-store from request entry, before routing or validation."""

    @staticmethod
    def inner(status: int, cache: bytes | None = None):
        async def application(scope, receive, send):
            headers = [(b"content-type", b"application/json")] + ([(b"cache-control", cache)] if cache else [])
            await send({"type": "http.response.start", "status": status, "headers": headers})
            await send({"type": "http.response.body", "body": b"{}"})
        return application

    def test_ownership_paths_are_stamped_and_other_paths_are_left_alone(self) -> None:
        from app.asset_owner_api import AssetOwnerNoStoreMiddleware

        for path in ("/api/v1/sites/site-a/asset-owners", "/api/v1/sites/site-a/asset-owners/assign",
                     "/api/v1/sites/x/asset-owners/aol_0/role", "/api/v1/sites/%2e%2e/asset-owners/nothing/here"):
            for status, cache in ((413, None), (400, None), (422, b"public, max-age=60"), (200, b"max-age=5")):
                code, headers, _ = asyncio.run(_asgi(AssetOwnerNoStoreMiddleware(self.inner(status, cache)), "POST", path))
                self.assertEqual((code, headers["cache-control"]), (status, ["no-store"]), (path, status))
        for path in ("/api/v1/sites/site-a/asset-ownersx", "/api/v1/sites/site-a/importance", "/asset-owners",
                     "/api/v1/sites/a/b/asset-owners", "/health"):
            _, headers, _ = asyncio.run(_asgi(AssetOwnerNoStoreMiddleware(self.inner(200, b"max-age=5")), "GET", path))
            self.assertEqual(headers["cache-control"], ["max-age=5"], path)

    def test_unhandled_fault_is_constant_no_store_only_before_protected_response_start(self) -> None:
        from app.asset_owner_api import AssetOwnerNoStoreMiddleware

        sentinel = "synthetic sensitive error marker"
        for path, prestarted in (
            ("/api/v1/sites/site-a/asset-owners", False),
            ("/api/v1/sites/site-a/asset-owners/assign", True),
            ("/api/v1/sites/site-a/asset-ownersx", False),
        ):
            with self.subTest(path=path, prestarted=prestarted):
                messages = []

                async def application(scope, receive, send):
                    if prestarted:
                        await send({"type": "http.response.start", "status": 200, "headers": []})
                    raise RuntimeError(sentinel)

                async def capture(message):
                    messages.append(message)

                with self.assertRaisesRegex(RuntimeError, sentinel):
                    asyncio.run(AssetOwnerNoStoreMiddleware(application)(
                        {"type": "http", "path": path}, None, capture))
                if prestarted:
                    self.assertEqual(len(messages), 1)
                    self.assertEqual(messages[0]["status"], 200)
                    self.assertEqual(messages[0]["headers"], [(b"cache-control", b"no-store")])
                elif path.endswith("asset-ownersx"):
                    self.assertEqual(messages, [])
                else:
                    self.assertEqual([message["type"] for message in messages],
                                     ["http.response.start", "http.response.body"])
                    self.assertEqual(messages[0]["status"], 500)
                    self.assertEqual([value for name, value in messages[0]["headers"]
                                      if name.lower() == b"cache-control"], [b"no-store"])
                    self.assertEqual(json.loads(messages[1]["body"]), {"detail": "internal server error"})
                    self.assertNotIn(sentinel.encode(), messages[1]["body"])

    def test_non_http_scopes_pass_through(self) -> None:
        from app.asset_owner_api import AssetOwnerNoStoreMiddleware

        seen = []

        async def application(scope, receive, send):
            seen.append(scope["type"])

        asyncio.run(AssetOwnerNoStoreMiddleware(application)({"type": "lifespan"}, None, None))
        self.assertEqual(seen, ["lifespan"])


class MountedApplicationTests(unittest.TestCase):
    """The product application serves the ownership router with its protections intact."""

    @classmethod
    def setUpClass(cls) -> None:
        from app.main import app

        cls.app = app

    def test_every_route_is_mounted_once_with_its_protected_dependency(self) -> None:
        from fastapi.routing import APIRoute

        from app.operator_access_api import mark_protected_request

        mounted = [route for route in self.app.routes if isinstance(route, APIRoute) and "/asset-owners" in route.path]
        self.assertEqual({(route.path, tuple(sorted(route.methods))) for route in mounted}, OWNER_ROUTES)
        self.assertEqual(len(mounted), len(OWNER_ROUTES))
        for route in mounted:
            self.assertIn(mark_protected_request, [d.call for d in route.dependant.dependencies], route.path)

    def test_the_no_store_middleware_is_registered_outermost(self) -> None:
        from app.asset_owner_api import AssetOwnerNoStoreMiddleware

        self.assertIs(self.app.user_middleware[0].cls, AssetOwnerNoStoreMiddleware)

    def assertNoStore(self, method: str, path: str, status: int, *, body: bytes = b"", headers=()) -> dict:
        code, response_headers, payload = asyncio.run(_asgi(self.app, method, path, body=body, headers=headers))
        self.assertEqual(code, status, payload[:200])
        self.assertEqual(response_headers.get("cache-control"), ["no-store"], (method, path))
        return json.loads(payload) if payload else {}

    def test_refusals_before_and_after_routing_are_no_store_and_never_reach_the_store(self) -> None:
        from unittest.mock import patch

        from app import asset_owner_store

        site = "/api/v1/sites/site-a/asset-owners"
        json_type = ("content-type", "application/json")
        with patch.object(asset_owner_store.SqlAssetOwnerStore, "_engine",
                          side_effect=AssertionError("no refusal may reach the database")):
            # Oversized and malformed bodies are refused by the body bound before any route runs.
            self.assertNoStore("POST", site + "/assign", 413, body=b"{}",
                               headers=[json_type, ("content-length", str(64 << 10))])
            self.assertNoStore("POST", site + "/assign", 413, body=b"x" * (17 << 10), headers=[json_type])
            self.assertNoStore("POST", site + "/assign", 400, body=b"{}",
                               headers=[json_type, ("content-length", "not-a-number")])
            # Unmatched methods and paths under the ownership prefix.
            self.assertNoStore("GET", site + "/assign", 405)
            self.assertNoStore("DELETE", site, 405)
            self.assertNoStore("GET", site + "/no/such/view", 404)
            # Body and path validation, then an unauthenticated read and write.
            self.assertNoStore("POST", site + "/assign", 422, body=b"{not json", headers=[json_type])
            self.assertNoStore("POST", site + "/assign", 422, body=b'{"actor_id": "opr_x"}', headers=[json_type])
            self.assertNoStore("GET", "/api/v1/sites/" + "x" * 200 + "/asset-owners", 422)
            refused = self.assertNoStore("GET", site, 401)
            self.assertEqual(refused.get("code"), "authentication_required")
            write = json.dumps({"asset_id": "asset-a1", "owner_id": "opr_" + "1" * 32, "role": "informed",
                                "reason": "r", "expected_revision": 0}).encode()
            # No trusted origin is configured here, so a write is refused before any session lookup.
            refused = self.assertNoStore("POST", site + "/assign", 403, headers=[json_type], body=write)
            self.assertEqual(refused.get("code"), "csrf_failed")


class MigrationTests(unittest.TestCase):
    """The ownership migration through the existing framework: version 25, after the current-main chain 1..24. The
    serially placed suppression review migration 26, web monitoring migration 27, provisional source retirement
    migration 28, the license policy migration at P's local provisional 29, the applied router connector migration
    30 and the asset GUID migration 31 follow it and change nothing it declares."""

    def test_the_framework_discovers_it_as_the_next_contiguous_version(self) -> None:
        from app.schema_migrations import discover_migrations

        migrations = discover_migrations()
        self.assertEqual([item.version for item in migrations], list(range(1, 32)))
        self.assertEqual(migrations[24].identifier, "0025_asset_ownership")
        self.assertEqual(migrations[23].identifier, "0024_my_work")
        self.assertEqual(migrations[25].identifier, "0026_suppression_review")
        self.assertEqual(migrations[26].identifier, "0027_web_monitoring")
        self.assertEqual(migrations[27].identifier, "0028_source_retirement")
        self.assertEqual(migrations[28].identifier, "0029_license_policy")
        self.assertEqual(migrations[29].identifier, "0030_router_connectors")
        self.assertEqual(migrations[30].identifier, "0031_asset_guid")
        self.assertEqual([item.identifier for item in migrations if "asset_owner" in item.sql], ["0025_asset_ownership"])

    def test_it_is_additive_and_writes_no_existing_row(self) -> None:
        from app.schema_migrations import discover_migrations, schema_contract

        migrations = discover_migrations()
        ownership = migrations[24]
        self.assertNotRegex(ownership.sql, r"(?i)\bALTER\s+TABLE\b")
        self.assertNotRegex(ownership.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN|FUNCTION)\b")
        self.assertNotRegex(ownership.sql, r"(?i)\bINSERT\s+INTO\b")
        self.assertNotRegex(ownership.sql, r"(?i)\bDELETE\s+FROM\b")
        self.assertNotRegex(ownership.sql, r"(?i)\bUPDATE\s+(?!OR\b)[a-z_]+\s+SET\b")
        self.assertNotRegex(ownership.sql, r"(?i)\bGRANT\b|\bREVOKE\b")
        previous = schema_contract(migrations[:24])
        contract = schema_contract(migrations[:25])
        self.assertEqual(set(contract.columns) - set(previous.columns),
                         {"asset_owner_sets", "asset_owner_links", "asset_owner_events"})
        # The later migration leaves every ownership table exactly as declared here.
        latest = schema_contract(migrations)
        for table in ("asset_owner_sets", "asset_owner_links", "asset_owner_events"):
            self.assertEqual(latest.columns[table], contract.columns[table], table)
        for table, columns in previous.columns.items():
            self.assertEqual(contract.columns[table], columns, table)
        self.assertEqual(previous.indexes, {key: contract.indexes[key] for key in previous.indexes})
        for name in ("uq_asset_owner_links_active_owner", "uq_asset_owner_links_accountable",
                     "idx_asset_owner_links_owner", "idx_asset_owner_events_asset"):
            self.assertIn(name, contract.indexes)

    def test_it_keeps_canonical_asset_and_operator_keys_and_history_outlives_its_asset(self) -> None:
        from app.schema_migrations import discover_migrations, schema_contract

        contract = schema_contract(discover_migrations())
        asset = (("site_id", "asset_id"), "control_tower_assets", ("site_id", "asset_id"), "cascade")
        self.assertIn(asset, contract.foreign_keys["asset_owner_sets"])
        self.assertIn(asset, contract.foreign_keys["asset_owner_links"])
        operators = {key[0] for key in contract.foreign_keys["asset_owner_links"] if key[1] == "operator_accounts"}
        self.assertEqual(operators, {("owner_id",), ("assigned_by",), ("removed_by",)})
        self.assertEqual(contract.foreign_keys["asset_owner_events"], frozenset())
        self.assertEqual(contract.primary_keys["asset_owner_sets"], ("site_id", "asset_id"))
        self.assertEqual(contract.unique_constraints["asset_owner_events"], frozenset({
            ("site_id", "asset_id", "revision"), ("site_id", "actor_id", "idempotency_digest")}))
        from app.schema_migrations import _normalize_sql_fragment
        for rendered in ("length(btrim(reason)) >= 1", "length(btrim(reason)) <= 500"):
            self.assertIn(_normalize_sql_fragment(rendered), contract.check_constraints["asset_owner_links"])
        self.assertEqual(contract.columns["asset_owner_links"]["owner_id"].maximum_length, 36)
        self.assertFalse(contract.columns["asset_owner_sets"]["base_revision"].nullable)


if __name__ == "__main__":
    unittest.main()
