"""License policy routes as mounted in the production application (no database).

Pins the lane's route inventory in ``app.main.app``, the no-store marking of the
whole ``/api/v1/sites/{site_id}/license-policy`` namespace (early 400, 404, 405,
413 and 422 refusals included), the 16 KiB body limit shared with the browser
bridge, the permission each route checks and the authority each write holds on
its own transaction. ``test_license_policy_postgres`` covers real sessions,
grants and data; every database connection here fails.
"""

from __future__ import annotations

import asyncio
import json
import unittest
from datetime import datetime, timezone
from http.client import HTTPConnection
from unittest.mock import patch
from urllib.parse import urlsplit

from fastapi.routing import APIRoute

from app import license_policy_api, main
from app.license_policy_api import build_license_policy_router
from app.license_policy_store import LicensePolicyConflict, LicensePolicyNotFound, LicensePolicyUnauthorized
from app.operator_access import RECENT_AUTHENTICATION
from app.operator_access_api import mark_protected_request
from tests.http_server import LiveServer

NAMESPACE = "/api/v1/sites/{site_id}/license-policy"
ROUTES = {
    NAMESPACE: "policy",
    NAMESPACE + "/findings": "findings",
    NAMESPACE + "/proposals": "propose",
    NAMESPACE + "/revisions/{revision}/approve": "approve",
    NAMESPACE + "/revisions/{revision}/reject": "reject",
    NAMESPACE + "/evaluate": "evaluate",
    NAMESPACE + "/findings/{finding_key}/close": "close",
}
BASE = "/api/v1/sites/site-a/license-policy"
KEY = "f" * 64
DIGEST = "d" * 64
LIMIT = 16 << 10

_DATABASE_ATTEMPTS: list[str] = []


def _no_database(engine: object, *_: object, **__: object) -> None:
    _DATABASE_ATTEMPTS.append(repr(engine))
    raise AssertionError("test_license_policy_integration must not reach a database")


def _check_no_database_attempts() -> None:
    if _DATABASE_ATTEMPTS:
        raise AssertionError(f"{len(_DATABASE_ATTEMPTS)} database connection attempts in an ungated unit test")


def setUpModule() -> None:
    _DATABASE_ATTEMPTS.clear()
    guard = patch("sqlalchemy.engine.base.Engine.connect", _no_database)
    guard.start()
    unittest.addModuleCleanup(_check_no_database_attempts)
    unittest.addModuleCleanup(guard.stop)


def lane_routes() -> list[APIRoute]:
    return [route for route in main.app.routes
            if isinstance(route, APIRoute) and (route.path == NAMESPACE or route.path.startswith(NAMESPACE + "/"))]


def asgi(method: str, path: str, *, headers: dict[str, str] | None = None, chunks: tuple[bytes, ...] = (b"",),
         query: bytes = b"") -> tuple[int, dict[str, str], bytes]:
    """One request through the full production middleware stack, in process."""

    events = iter([{"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
                   for index, chunk in enumerate(chunks)])
    sent: list[dict] = []

    async def receive() -> dict:
        return next(events, {"type": "http.disconnect"})

    async def send(message: dict) -> None:
        sent.append(message)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
             "path": path, "raw_path": path.encode(), "root_path": "", "query_string": query,
             "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
             "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 80), "state": {}}
    asyncio.run(main.app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], {k.decode().lower(): v.decode() for k, v in start["headers"]}, body


class RouteInventoryTests(unittest.TestCase):
    def test_the_lane_routes_are_mounted_once_each_as_post_only(self) -> None:
        mounted = lane_routes()
        self.assertEqual(sorted(route.path for route in mounted), sorted(ROUTES))
        for route in mounted:
            with self.subTest(route=route.path):
                self.assertEqual(route.methods, {"POST"})
                self.assertEqual(route.name, ROUTES[route.path])

    def test_mounting_preserves_router_dependencies_and_status_codes(self) -> None:
        reference = {route.path: route for route in build_license_policy_router().routes}
        for route in lane_routes():
            with self.subTest(route=route.path):
                original = reference[route.path]
                self.assertEqual(route.status_code, original.status_code)
                self.assertEqual(route.response_model, original.response_model)
                self.assertEqual([d.dependency for d in route.dependencies],
                                 [d.dependency for d in original.dependencies])
                self.assertIn(mark_protected_request, [d.call for d in route.dependant.dependencies])
                self.assertEqual(route.endpoint.__module__, original.endpoint.__module__)

    def test_registration_is_an_explicit_production_call(self) -> None:
        with open(main.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertEqual(source.count("build_license_policy_router()"), 1)
        self.assertIn("dependencies=_route.dependencies", source)


class NamespaceNoStoreTests(unittest.TestCase):
    def assert_no_store(self, status: int, headers: dict[str, str], expected: int) -> None:
        self.assertEqual(status, expected)
        self.assertEqual(headers.get("cache-control"), "no-store")

    def test_early_refusals_in_the_namespace_are_no_store(self) -> None:
        self.assert_no_store(*asgi("GET", BASE)[:2], 405)
        self.assert_no_store(*asgi("GET", BASE + "/findings")[:2], 405)
        self.assert_no_store(*asgi("POST", BASE + "/unknown")[:2], 404)
        self.assert_no_store(*asgi("POST", BASE + "/revisions/x/approve")[:2], 422)
        self.assert_no_store(*asgi("POST", BASE, headers={"content-length": "x"})[:2], 400)
        self.assert_no_store(*asgi("POST", BASE, headers={"content-length": str(LIMIT + 1)})[:2], 413)
        self.assert_no_store(*asgi("POST", BASE + "/proposals", chunks=(b" " * LIMIT, b" "))[:2], 413)
        self.assert_no_store(*asgi("POST", BASE + "/proposals", headers={"content-type": "application/json"},
                                   chunks=(b"{",))[:2], 422)

    def test_unauthenticated_calls_are_refused_no_store_without_any_store_call(self) -> None:
        stores = ("read_policy", "list_findings", "propose_policy", "decide_policy", "evaluate_site", "close_finding")
        with patch.multiple(license_policy_api, **{name: unittest.mock.DEFAULT for name in stores}) as called:
            for path, body in ((BASE, None), (BASE + "/findings", None),
                               (BASE + "/proposals", {"expected_revision": 0, "rules": {"deny": ["mit"]}}),
                               (BASE + "/revisions/1/approve", {"digest": DIGEST}),
                               (BASE + "/revisions/1/reject", {"digest": DIGEST, "reason": "no"}),
                               (BASE + "/evaluate", None),
                               (BASE + f"/findings/{KEY}/close", {"expected_revision": 1, "reason": "gone"})):
                for extra in ({}, {"x-openassetwatch-admin-token": "test-admin-token"}):
                    with self.subTest(path=path, extra=bool(extra)):
                        payload = json.dumps(body).encode() if body is not None else b""
                        status, headers, _ = asgi("POST", path, chunks=(payload,), headers={
                            "content-type": "application/json", "origin": "http://localhost:8080", **extra})
                        self.assertIn(status, (401, 403))
                        self.assertEqual(headers.get("cache-control"), "no-store")
            for mock in called.values():
                mock.assert_not_called()

    def test_marking_is_exact_to_the_namespace(self) -> None:
        for path in ("/api/v1/sites/site-a/license-policyx", "/api/v1/sites/site-a/license",
                     "/api/v1/sites/site-a/exclusions", "/api/v1/sites/a/b/license-policy"):
            with self.subTest(path=path):
                status, headers, _ = asgi("GET", path)
                self.assertIn(status, (404, 405))
                self.assertNotEqual(headers.get("cache-control"), "no-store")


class BodyLimitTests(unittest.TestCase):
    async def _limit_for(self, path: str, size: int) -> int:
        statuses: list[int] = []
        chunks = iter(((b" " * (size - 1), True), (b" ", False)))

        async def receive() -> dict:
            data, more = next(chunks)
            return {"type": "http.request", "body": data, "more_body": more}

        async def send(event: dict) -> None:
            if event["type"] == "http.response.start":
                statuses.append(event["status"])

        async def accepted(scope, replay, send) -> None:
            statuses.append(200)

        scope = {"type": "http", "method": "POST", "path": path, "headers": []}
        await main.BoundedRequestBodyMiddleware(accepted)(scope, receive, send)
        return statuses[0]

    def test_namespace_matches_the_bridge_cap_and_other_site_limits_are_unchanged(self) -> None:
        for path, limit in ((BASE, LIMIT), (BASE + "/proposals", LIMIT), (BASE + f"/findings/{KEY}/close", LIMIT),
                            ("/api/v1/sites/site-a/exclusions", 32 << 10),
                            ("/api/v1/sites/site-a/sbom/preview", 2 << 20),
                            ("/api/v1/sites/site-a/sbom/asset-a/history", 16 << 10)):
            with self.subTest(path=path):
                self.assertEqual(asyncio.run(self._limit_for(path, limit)), 200)
                self.assertEqual(asyncio.run(self._limit_for(path, limit + 1)), 413)

    def test_declared_length_over_the_cap_is_refused_over_real_http(self) -> None:
        with LiveServer(main.app) as server:
            endpoint = urlsplit(server.base)
            connection = HTTPConnection(endpoint.hostname, endpoint.port, timeout=10)
            try:
                connection.request("POST", BASE + "/proposals", headers={
                    "Content-Type": "application/json", "Content-Length": str(LIMIT + 1), "Expect": "100-continue"})
                response = connection.getresponse()
                self.assertEqual((response.status, response.getheader("Cache-Control")), (413, "no-store"))
            finally:
                connection.close()


def context(site: str = "site-a", administrator: bool = True) -> dict:
    now = datetime.now(timezone.utc)
    return {"operator_id": "opr_" + "1" * 32, "session_id": "ses-1", "administrator": administrator,
            "site_id": site, "now": now, "authenticated_at": now}


class AuthorityWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.gates = patch.multiple(license_policy_api, operator_site_post=unittest.mock.DEFAULT,
                                    operator_site_admin_post=unittest.mock.DEFAULT,
                                    operator_site_reconfirm=unittest.mock.DEFAULT,
                                    operator_site_done=unittest.mock.DEFAULT,
                                    hold_operator_authority=unittest.mock.DEFAULT)
        self.mocks = self.gates.start()
        self.addCleanup(self.gates.stop)
        self.mocks["operator_site_post"].side_effect = lambda request, permission, site: context(site, False)
        self.mocks["operator_site_admin_post"].side_effect = lambda request, permission, site: context(site)

    def call(self, path: str, body: object = None) -> tuple[int, dict[str, str], object]:
        payload = json.dumps(body).encode() if body is not None else b""
        status, headers, raw = asgi("POST", path, chunks=(payload,), headers={"content-type": "application/json"})
        return status, headers, json.loads(raw or b"null")

    def writes(self, store: str, result: dict):
        def run(*args, authorize, **kwargs):
            authorize("same-transaction")
            return result
        return patch.object(license_policy_api, store, side_effect=run)

    def test_reads_check_findings_and_inventory_before_disclosure(self) -> None:
        for path, store in ((BASE, "read_policy"), (BASE + "/findings", "list_findings")):
            with self.subTest(path=path), patch.object(license_policy_api, store,
                                                       return_value={"site_id": "site-a"}) as load:
                self.mocks["operator_site_post"].reset_mock()
                self.mocks["operator_site_reconfirm"].reset_mock()
                status, headers, body = self.call(path)
                self.assertEqual((status, body, headers["cache-control"]), (200, {"site_id": "site-a"}, "no-store"))
                load.assert_called_once_with("site-a")
                self.assertEqual(self.mocks["operator_site_post"].call_args.args[1:], ("findings.read", "site-a"))
                self.assertEqual([c.args[-1] for c in self.mocks["operator_site_reconfirm"].call_args_list],
                                 ["inventory.read", "findings.read", "inventory.read"])
                self.mocks["operator_site_admin_post"].assert_not_called()

    def test_policy_writes_are_administrator_only_with_recent_authentication_on_the_write_transaction(self) -> None:
        cases = ((BASE + "/proposals", {"expected_revision": 0, "rules": {"deny": ["GPL-3.0-only"]}}, "propose_policy"),
                 (BASE + "/revisions/2/approve", {"digest": DIGEST}, "decide_policy"),
                 (BASE + "/revisions/2/reject", {"digest": DIGEST, "reason": "too broad"}, "decide_policy"),
                 (BASE + "/evaluate", None, "evaluate_site"))
        for path, body, store in cases:
            with self.subTest(path=path), self.writes(store, {"site_id": "site-a"}) as write:
                self.mocks["hold_operator_authority"].reset_mock()
                self.mocks["operator_site_admin_post"].reset_mock()
                status, headers, reply = self.call(path, body)
                self.assertEqual((status, headers["cache-control"]), (200, "no-store"), reply)
                self.assertEqual(self.mocks["operator_site_admin_post"].call_args.args[1:],
                                 ("policies.manage", "site-a"))
                write.assert_called_once()
                held = self.mocks["hold_operator_authority"].call_args
                self.assertEqual(held.args, ("same-transaction",))
                self.assertEqual(held.kwargs, {"operator_id": "opr_" + "1" * 32, "session_id": "ses-1",
                                               "administrator": True, "site_id": "site-a",
                                               "permission": "policies.manage",
                                               "recent_authentication": RECENT_AUTHENTICATION})
                self.mocks["operator_site_post"].assert_not_called()

    def test_closure_needs_findings_suppress_and_holds_it_on_the_write_transaction(self) -> None:
        with self.writes("close_finding", {"site_id": "site-a"}) as write:
            status, _, _ = self.call(BASE + f"/findings/{KEY}/close", {"expected_revision": 1, "reason": "removed"})
        self.assertEqual(status, 200)
        self.assertEqual(self.mocks["operator_site_post"].call_args.args[1:], ("findings.suppress", "site-a"))
        self.assertEqual(write.call_args.kwargs["actor"], "opr_" + "1" * 32)
        held = self.mocks["hold_operator_authority"].call_args.kwargs
        self.assertEqual((held["permission"], held["recent_authentication"], held["administrator"]),
                         ("findings.suppress", None, False))

    def test_client_supplied_actor_evidence_or_evaluation_input_is_refused(self) -> None:
        with patch.object(license_policy_api, "propose_policy") as propose:
            status, headers, _ = self.call(BASE + "/proposals", {"expected_revision": 0, "rules": {"deny": ["mit"]},
                                                                 "actor": "someone"})
            self.assertEqual((status, headers["cache-control"]), (422, "no-store"))
            propose.assert_not_called()
        with patch.object(license_policy_api, "evaluate_site") as evaluate:
            status, headers, body = self.call(BASE + "/evaluate", {"declarations": []})
            self.assertEqual((status, body["code"], headers["cache-control"]), (400, "unexpected_input", "no-store"))
            self.assertEqual(asgi("POST", BASE + "/evaluate", query=b"site=x")[0], 400)
            evaluate.assert_not_called()

    def test_a_revocation_during_the_write_refuses_like_the_entry_checks(self) -> None:
        expected = {"session": (401, "session_expired"), "site": (404, None),
                    "permission": (403, "permission_denied"),
                    "recent_authentication": (403, "recent_authentication_required")}
        for reason, (code, name) in expected.items():
            with self.subTest(reason=reason), patch.object(
                    license_policy_api, "evaluate_site", side_effect=LicensePolicyUnauthorized(reason)):
                self.mocks["operator_site_done"].reset_mock()
                status, headers, body = self.call(BASE + "/evaluate")
                self.assertEqual((status, body.get("code"), headers["cache-control"]), (code, name, "no-store"))
                self.mocks["operator_site_done"].assert_not_called()
        with patch.object(license_policy_api, "evaluate_site", side_effect=LicensePolicyConflict("stale", "x")):
            self.assertEqual(self.call(BASE + "/evaluate")[0], 409)
        with patch.object(license_policy_api, "read_policy", side_effect=LicensePolicyNotFound()):
            status, headers, _ = self.call(BASE)
            self.assertEqual((status, headers["cache-control"]), (404, "no-store"))


if __name__ == "__main__":
    unittest.main()
