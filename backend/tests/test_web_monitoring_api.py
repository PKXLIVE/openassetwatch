"""HTTP tests of the web monitoring router (EXPERIMENTAL lane) with a fake store.

Reads go through the real operator read gate with a fixture session. Writes
go through stand-ins for the site POST gate that record the permissions asked
for; the real gate (origin, CSRF, grants) is covered by the operator access
suites, and the in-transaction recheck by the gated PostgreSQL suite.
"""

from __future__ import annotations

import ast
import asyncio
import json
import pathlib
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch

from fastapi import FastAPI
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError

from app.operator_access import OperatorAccessError
from app.operator_access_api import operator_access_error_response
from app.web_monitoring_api import build_web_monitoring_router
from app.web_monitoring_store import WebMonitoringError
from tests.operator_reads import OPERATOR_ID, SESSION_ID, operator_session

T = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
WATCH_ID = "wmw_" + "1" * 32
CAPTURE_ID = "wmc_" + "2" * 32
SCOPE_ID = "scp_" + "3" * 32
BASE = "/api/v1/sites/site-a/web-monitoring"
COOKIE = {"Cookie": "__Host-oaw_session=fixture"}


def watch(**overrides) -> dict[str, Any]:
    value = {"watch_id": WATCH_ID, "site_id": "site-a", "url": "https://www.example.com/login", "scheme": "https",
             "host": "www.example.com", "port": 443, "service_key": "tcp/443", "source": "fixture-import",
             "asset_id": None, "enabled": True, "revision": 1, "created_by": OPERATOR_ID, "created_at": T,
             "updated_at": T}
    value.update(overrides)
    return value


def event(**overrides) -> dict[str, Any]:
    value = {"event_id": 1, "watch_id": WATCH_ID, "site_id": "site-a", "revision": 1, "event_type": "created",
             "capture_id": None, "subject_digest": "a" * 64, "actor_id": OPERATOR_ID, "reason": "r",
             "occurred_at": T, "previous_digest": "0" * 64, "event_digest": "b" * 64}
    value.update(overrides)
    return value


def view(**watch_overrides) -> dict[str, Any]:
    return {"site_id": "site-a", "watch": watch(**watch_overrides), "integrity_state": "consistent",
            "scope": {"scope_id": SCOPE_ID, "reason_code": "SCOPE_AUTHORIZED", "current": True},
            "captures_total": 0, "asset_host_bound": watch_overrides.get("asset_id") is not None, "scope_approval_start": 2,
            "result": {"derivation_version": "oaw.web-monitoring.derivation.v1", "as_of": T,
                       "watch_state": "no-captures", "reason_codes": ["WEB_NO_CAPTURES"],
                       "limitations": ["REACHABILITY_NOT_INFERRED", "SCRIPT_HOST_OWNERSHIP_NOT_INFERRED"],
                       "latest_capture_id": None, "baseline_capture_id": None, "content_hash": None,
                       "unattributed_script_hosts": [], "latest_scripts": [], "dynamic": False,
                       "captures": [], "changes": [], "capture_count": 0, "change_count": 0,
                       "history_truncated": False, "withheld_captures": 0, "exposure_inference": "none", "ownership_inference": "none",
                       "decision_input": "not-used"}}


class Reply:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status_code, self.headers, self.content = status, headers, body
        self.text = body.decode("utf-8", "replace")

    def json(self) -> Any:
        return json.loads(self.content)


class AsgiClient:
    """Drives the ASGI app in process; no socket and no HTTP client library."""

    def __init__(self, app: Any) -> None:
        self.app = app

    def _call(self, method: str, url: str, headers: dict[str, str], body: bytes) -> Reply:
        path, _, query = url.partition("?")
        chunks = [body]
        out: dict[str, Any] = {"body": b""}

        async def receive():
            data = chunks.pop(0) if chunks else b""
            return {"type": "http.request", "body": data, "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                out["status"] = message["status"]
                out["headers"] = {k.decode().lower(): v.decode() for k, v in message.get("headers", [])}
            elif message["type"] == "http.response.body":
                out["body"] += message.get("body", b"")

        scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
                 "method": method, "scheme": "https", "path": path, "raw_path": path.encode(),
                 "query_string": query.encode(), "root_path": "", "server": ("oaw.test", 443),
                 "client": ("127.0.0.1", 50000),
                 "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]
                 + [(b"content-length", str(len(body)).encode())]}
        asyncio.run(self.app(scope, receive, send))
        return Reply(out["status"], out["headers"], out["body"])

    def get(self, url: str, headers: dict[str, str] | None = None) -> Reply:
        return self._call("GET", url, headers or {}, b"")

    def post(self, url: str, content: Any = b"", headers: dict[str, str] | None = None) -> Reply:
        body = content.encode("utf-8") if isinstance(content, str) else content
        return self._call("POST", url, headers or {}, body)


class FakeStore:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple, dict]] = []
        self.fail: Exception | None = None
        self.view: dict[str, Any] | None = view()

    def _call(self, name: str, args: tuple, kwargs: dict) -> None:
        self.calls.append((name, args, kwargs))
        if self.fail is not None:
            raise self.fail

    def list_watches(self, *args, **kwargs):
        self._call("list_watches", args, kwargs)
        return {"items": [watch()], "total": 1, "limit": kwargs["limit"], "offset": kwargs["offset"],
                "truncated": False}

    def watch_view(self, *args, **kwargs):
        self._call("watch_view", args, kwargs)
        return self.view

    def create_watch(self, *args, **kwargs):
        self._call("create_watch", args, kwargs)
        return {"watch": watch(), "event": event(), "capture": None, "replayed": False}

    def set_enabled(self, *args, **kwargs):
        self._call("set_enabled", args, kwargs)
        return {"watch": watch(enabled=kwargs["enabled"], revision=2),
                "event": event(revision=2, event_type="resumed" if kwargs["enabled"] else "paused"),
                "capture": None, "replayed": False}

    def record_capture(self, *args, **kwargs):
        self._call("record_capture", args, kwargs)
        return {"watch": watch(revision=2), "event": event(revision=2, event_type="capture-recorded",
                                                          capture_id=CAPTURE_ID), "capture": None,
                "replayed": False}

    def withdraw_capture(self, *args, **kwargs):
        self._call("withdraw_capture", args, kwargs)
        return {"watch": watch(revision=3), "event": event(revision=3, event_type="capture-withdrawn",
                                                          capture_id=CAPTURE_ID), "capture": None,
                "replayed": False}


class FakeExposure:
    def __init__(self, result=None, fail: Exception | None = None) -> None:
        self.result, self.fail, self.calls = result, fail, []

    def service_exposure(self, site_id, **kwargs):
        self.calls.append((site_id, kwargs))
        if self.fail is not None:
            raise self.fail
        return self.result


class WritesGate:
    """Stand-in for the site POST gate: records the permissions each write asks for."""

    def __init__(self) -> None:
        self.asked: list[str] = []
        self.refuse: OperatorAccessError | None = None
        self.done = 0

    def post(self, request, permission, site_id):
        self.asked.append(permission)
        if self.refuse is not None:
            raise self.refuse
        return {"operator_id": OPERATOR_ID, "session_id": SESSION_ID, "administrator": False, "site_id": site_id}

    def reconfirm(self, request, context, permission):
        self.asked.append(permission)

    def finish(self, context):
        self.done += 1


class RouterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = FakeStore()
        self.exposure = FakeExposure()
        app = FastAPI()
        app.add_exception_handler(OperatorAccessError, operator_access_error_response)
        app.include_router(build_web_monitoring_router(store=self.store, exposure_store=self.exposure))
        self.client = AsgiClient(app)
        self.stack = ExitStack()
        self.gate = WritesGate()
        self.stack.enter_context(patch("app.web_monitoring_api.operator_site_post", self.gate.post))
        self.stack.enter_context(patch("app.web_monitoring_api.operator_site_reconfirm", self.gate.reconfirm))
        self.stack.enter_context(patch("app.web_monitoring_api.operator_site_done", self.gate.finish))

    def tearDown(self) -> None:
        self.stack.close()

    def _as(self, *, administrator: bool = False, sites: dict[str, str] | None = None) -> None:
        self.stack.enter_context(operator_session(administrator=administrator,
                                                  sites={"site-a": "viewer"} if sites is None else sites))

    def _post(self, path: str, payload: Any, **headers) -> Any:
        body = payload if isinstance(payload, (bytes, str)) else json.dumps(payload)
        return self.client.post(BASE + path, content=body,
                                headers={"Content-Type": "application/json", **COOKIE, **headers})

    # --------------------------------------------------------------- reads

    def test_reads_need_a_session_and_hide_sites_outside_the_grants(self) -> None:
        self._as(sites={"site-b": "viewer"})
        response = self.client.get(BASE + "/watches")
        self.assertEqual(response.status_code, 401)
        for path in ("/watches", f"/watches/{WATCH_ID}"):
            response = self.client.get(BASE + path, headers=COOKIE)
            self.assertEqual(response.status_code, 404, path)
            self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(self.store.calls, [])

    def test_reads_need_scope_read_as_well_as_exposure_read(self) -> None:
        self._as()
        site_a = [{"site_id": "site-a", "name": "A", "role": "viewer"}]
        for path in ("/watches", f"/watches/{WATCH_ID}"):
            with self.subTest(path=path), patch("app.operator_access_api._store") as grants:
                # The first lookup is for exposure.read, the second for scope.read.
                grants.return_value.view_sites.side_effect = [site_a, []]
                self.assertEqual(self.client.get(BASE + path, headers=COOKIE).status_code, 404)
        self.assertEqual(self.store.calls, [])

    def test_viewer_reads_list_and_watch_with_no_store(self) -> None:
        self._as()
        listing = self.client.get(BASE + "/watches?limit=10&offset=5", headers=COOKIE)
        self.assertEqual(listing.status_code, 200, listing.text)
        self.assertEqual(self.store.calls[0], ("list_watches", ("site-a",), {"limit": 10, "offset": 5}))
        detail = self.client.get(BASE + f"/watches/{WATCH_ID}?as_of=2026-12-01T10:00:00Z", headers=COOKIE)
        self.assertEqual(detail.status_code, 200, detail.text)
        self.assertEqual(detail.headers["cache-control"], "no-store")
        self.assertEqual(self.store.calls[1][2]["as_of"], T - timedelta(hours=2))
        self.assertIsNone(detail.json()["exposure_context"])
        self.assertEqual(self.exposure.calls, [])

    def test_read_query_is_strict(self) -> None:
        self._as()
        for query in ("?limit=0", "?limit=201", "?offset=-1", "?foo=1", "?limit=1&limit=2"):
            self.assertEqual(self.client.get(BASE + "/watches" + query, headers=COOKIE).status_code, 400, query)
        for query in ("?as_of=2026-12-01T10:00:00", "?as_of=yesterday", "?as_of=x&as_of=y", "?bar=1"):
            self.assertEqual(self.client.get(BASE + f"/watches/{WATCH_ID}" + query, headers=COOKIE).status_code,
                             400, query)
        self.assertEqual(self.client.get(BASE + "/watches/not-a-watch", headers=COOKIE).status_code, 404)
        self.assertEqual(self.store.calls, [])

    def test_missing_watch_and_lost_grant_are_404(self) -> None:
        self._as()
        self.store.view = None
        self.assertEqual(self.client.get(BASE + f"/watches/{WATCH_ID}", headers=COOKIE).status_code, 404)
        self.store.view = view()
        with patch("app.operator_access_api._store") as revoked:
            revoked.return_value.view_sites.side_effect = [[{"site_id": "site-a", "name": "A", "role": "viewer"}],
                                                           [{"site_id": "site-a", "name": "A", "role": "viewer"}],
                                                           [], []]
            response = self.client.get(BASE + f"/watches/{WATCH_ID}", headers=COOKIE)
        # The answer was prepared, but the grant was gone before disclosure.
        self.assertEqual(response.status_code, 404)
        self.assertNotIn("www.example.com", response.text)
        with patch("app.operator_access_api._store") as revoked:
            revoked.return_value.view_sites.side_effect = [[{"site_id": "site-a", "name": "A", "role": "viewer"}],
                                                           [{"site_id": "site-a", "name": "A", "role": "viewer"}],
                                                           [], []]
            listing = self.client.get(BASE + "/watches", headers=COOKIE)
        self.assertEqual(listing.status_code, 404)
        self.assertNotIn("www.example.com", listing.text)

    def test_exposure_context_is_read_only_advisory_and_fails_closed(self) -> None:
        self._as()
        self.store.view = view(asset_id="asset-1", port=8443, service_key="tcp/8443")
        self.exposure.result = {"site_id": "site-a", "asset_id": "asset-1", "service_key": "tcp/8443",
                                "exposure_state": "internet-reachable",
                                "reason_codes": ["EXPOSURE_INTERNET_REACHABLE"],
                                "derivation_version": "oaw.exposure.derivation.v1"}
        body = self.client.get(BASE + f"/watches/{WATCH_ID}", headers=COOKIE).json()
        self.assertEqual(self.exposure.calls, [("site-a", {"asset_id": "asset-1", "protocol": "tcp", "port": 8443, "as_of": None})])
        self.assertEqual(body["exposure_context"]["exposure_state"], "internet-reachable")
        self.assertTrue(body["exposure_context"]["available"])
        self.assertEqual(body["result"]["exposure_inference"], "none")
        matched = self.exposure.result
        for result, fail in ((None, None), (None, OperationalError("x", {}, Exception("down"))),
                             ({**matched, "site_id": "site-b"}, None), ({**matched, "asset_id": "asset-2"}, None),
                             ({**matched, "service_key": "tcp/443"}, None)):
            self.exposure.result, self.exposure.fail = result, fail
            context = self.client.get(BASE + f"/watches/{WATCH_ID}", headers=COOKIE).json()["exposure_context"]
            self.assertEqual((context["available"], context["exposure_state"], context["reason_codes"]),
                             (False, None, []))

    def test_unverified_binding_or_untrusted_scope_never_requests_exposure(self) -> None:
        self._as()
        for overrides in ({"asset_host_bound": False}, {"integrity_state": "inconsistent"},
                          {"scope": {"scope_id": SCOPE_ID, "reason_code": "SCOPE_EXPIRED", "current": False}}):
            with self.subTest(overrides=overrides):
                self.store.view = {**view(asset_id="asset-1"), **overrides}
                reply = self.client.get(BASE + f"/watches/{WATCH_ID}", headers=COOKIE)
                self.assertEqual(reply.status_code, 200)
                self.assertIsNone(reply.json()["exposure_context"])
                self.assertNotIn("asset_host_bound", reply.json())
                self.assertEqual(self.exposure.calls, [])

    def test_exposure_context_withheld_when_binding_changes_during_separate_lookup(self) -> None:
        self._as()
        matched = {"site_id": "site-a", "asset_id": "asset-1", "service_key": "tcp/443",
                   "exposure_state": "internet-reachable", "reason_codes": ["EXPOSURE_INTERNET_REACHABLE"],
                   "derivation_version": "oaw.exposure.derivation.v1"}
        initial = view(asset_id="asset-1")
        expired = {**initial, "scope": {"scope_id": SCOPE_ID, "reason_code": "SCOPE_EXPIRED", "current": False},
                   "result": {**initial["result"], "watch_state": "unknown", "reason_codes": ["WEB_SCOPE_NOT_CURRENT"]}}
        for updated in ({**initial, "asset_host_bound": False}, expired, {**initial, "scope_approval_start": 4},
                        view(asset_id="asset-2")):
            with self.subTest(updated=updated):
                self.store.view = initial
                def lookup(*args, **kwargs):
                    self.store.view = updated
                    return matched
                with patch.object(self.exposure, "service_exposure", side_effect=lookup):
                    reply = self.client.get(BASE + f"/watches/{WATCH_ID}", headers=COOKIE)
                self.assertEqual(reply.status_code, 200)
                body = reply.json()
                self.assertIsNone(body["exposure_context"])
                self.assertEqual(body["scope"], updated["scope"])
                self.assertEqual(body["watch"]["asset_id"], updated["watch"]["asset_id"])
                self.assertNotIn("scope_approval_start", body)

    def test_a_historical_view_reads_exposure_at_the_same_cutoff(self) -> None:
        self._as()
        self.store.view = view(asset_id="asset-1", port=443, service_key="tcp/443")
        self.client.get(BASE + f"/watches/{WATCH_ID}?as_of=2026-01-02T03:04:05%2B00:00", headers=COOKIE)
        self.assertEqual(self.exposure.calls[-1][1]["as_of"], datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc))

    def test_store_refusals_and_missing_schema(self) -> None:
        self._as()
        self.store.fail = WebMonitoringError(400, "invalid_cutoff", "as_of cannot be in the future")
        response = self.client.get(BASE + f"/watches/{WATCH_ID}", headers=COOKIE)
        self.assertEqual((response.status_code, response.json()["code"]), (400, "invalid_cutoff"))
        missing = ProgrammingError("SELECT", {}, Exception("relation does not exist"))
        missing.orig.pgcode = "42P01"
        self.store.fail = missing
        response = self.client.get(BASE + "/watches", headers=COOKIE)
        self.assertEqual((response.status_code, response.json()["code"]), (503, "web_monitoring_unavailable"))
        self.store.fail = OperationalError("SELECT", {}, Exception("password=secret host=db"))
        response = self.client.get(BASE + "/watches", headers=COOKIE)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("secret", response.text)

    # -------------------------------------------------------------- writes

    def test_create_asks_for_manage_and_scope_and_takes_the_actor_from_the_session(self) -> None:
        response = self._post("/watches", {"url": "https://www.example.com/login", "source": "fixture-import",
                                           "reason": "sign-in page"})
        self.assertEqual(response.status_code, 201, response.text)
        self.assertEqual(self.gate.asked, ["exposure.manage", "scope.read", "exposure.manage", "scope.read"])
        name, args, kwargs = self.store.calls[0]
        self.assertEqual((name, args), ("create_watch", ("site-a",)))
        self.assertEqual(kwargs["operator"], {"operator_id": OPERATOR_ID, "session_id": SESSION_ID,
                                              "administrator": False})
        self.assertEqual(self.gate.done, 1)
        self.assertEqual(response.headers["cache-control"], "no-store")

    def test_write_bodies_are_strict_and_read_only_after_authorization(self) -> None:
        self.gate.refuse = OperatorAccessError(401, "authentication_required", "sign in")
        self.assertEqual(self._post("/watches", "not json").status_code, 401)
        self.gate.refuse = None
        cases = [
            ("/watches", {"url": "https://www.example.com/", "source": "fixture-import", "reason": "r",
                          "actor": "someone-else"}, 422),
            ("/watches", {"url": "https://www.example.com/", "source": "Fixture", "reason": "r"}, 422),
            ("/watches", "{", 422),
            ("/watches", b"\xff\xfe", 422),
            (f"/watches/{WATCH_ID}/pause", {"expected_revision": "1", "reason": "r"}, 422),
            (f"/watches/{WATCH_ID}/pause", {"expected_revision": True, "reason": "r"}, 422),
            (f"/watches/{WATCH_ID}/captures", {"source": "fixture-import", "source_record_id": "r1",
                                               "captured_at": "2026-12-01T00:00:00Z", "status_code": 200,
                                               "body": "<html>"}, 422),
            (f"/watches/{WATCH_ID}/captures", {"source": "fixture-import", "source_record_id": "r1",
                                               "captured_at": "2026-12-01T00:00:00Z", "status_code": 200,
                                               "screenshot_png": "iVBOR"}, 422),
        ]
        for path, payload, status in cases:
            with self.subTest(path=path, payload=payload):
                self.assertEqual(self._post(path, payload).status_code, status)
        self.assertEqual(self.store.calls, [])
        response = self.client.post(BASE + "/watches", content="{}", headers={"Content-Type": "text/plain", **COOKIE})
        self.assertEqual(response.status_code, 415)
        response = self._post("/watches", "x" * (1_048_576 + 1))
        self.assertEqual(response.status_code, 413)

    def test_pause_resume_capture_and_withdraw_reach_the_store(self) -> None:
        self.assertEqual(self._post(f"/watches/{WATCH_ID}/pause", {"expected_revision": 1, "reason": "r"}).status_code,
                         200)
        self.assertEqual(self._post(f"/watches/{WATCH_ID}/resume", {"expected_revision": 2, "reason": "r"}).status_code,
                         200)
        capture = {"source": "fixture-import", "source_record_id": "r1", "captured_at": "2026-12-01T00:00:00Z",
                   "status_code": 200, "body_sha256": "a" * 64,
                   "scripts": [{"src": "https://cdn.vendor.example/x.js"}, {"inline_sha256": "b" * 64}]}
        self.assertEqual(self._post(f"/watches/{WATCH_ID}/captures", capture).status_code, 201)
        self.assertEqual(self._post(f"/captures/{CAPTURE_ID}/withdraw",
                                    {"expected_revision": 2, "reason": "wrong page"}).status_code, 200)
        names = [call[0] for call in self.store.calls]
        self.assertEqual(names, ["set_enabled", "set_enabled", "record_capture", "withdraw_capture"])
        self.assertEqual([self.store.calls[0][2]["enabled"], self.store.calls[1][2]["enabled"]], [False, True])
        raw = self.store.calls[2][2]["raw"]
        self.assertEqual(raw["scripts"], [{"src": "https://cdn.vendor.example/x.js"}, {"inline_sha256": "b" * 64}])
        self.assertEqual(raw["captured_at"], datetime(2026, 12, 1, tzinfo=timezone.utc))
        self.assertEqual(self.gate.done, 4)

    def test_replayed_capture_is_200_and_store_conflicts_keep_their_code(self) -> None:
        original = self.store.record_capture
        self.store.record_capture = lambda *a, **k: {**original(*a, **k), "replayed": True}
        capture = {"source": "fixture-import", "source_record_id": "r1", "captured_at": "2026-12-01T00:00:00Z",
                   "status_code": 200, "body_sha256": "a" * 64}
        self.assertEqual(self._post(f"/watches/{WATCH_ID}/captures", capture).status_code, 200)
        self.store.record_capture = original
        self.store.fail = WebMonitoringError(409, "replay_mismatch", "this source record was recorded differently")
        response = self._post(f"/watches/{WATCH_ID}/captures", capture)
        self.assertEqual((response.status_code, response.json()["code"]), (409, "replay_mismatch"))
        self.assertEqual(self.gate.done, 1)

    def test_path_identifiers_are_validated_before_the_store(self) -> None:
        for path in ("/watches/wmw_XYZ/pause", "/captures/../withdraw", "/captures/wmc_1/withdraw"):
            self.assertIn(self._post(path, {"expected_revision": 1, "reason": "r"}).status_code, (404, 422), path)
        self.assertEqual(self.store.calls, [])


class BoundaryTests(unittest.TestCase):
    def test_lane_modules_import_no_network_or_process_capability(self) -> None:
        root = pathlib.Path(__file__).resolve().parents[1] / "app"
        for name in ("web_monitoring_api.py", "web_monitoring_store.py", "web_monitoring_contracts.py"):
            imported = set()
            for node in ast.walk(ast.parse((root / name).read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    imported.add(node.module.split(".")[0])
            with self.subTest(module=name):
                self.assertFalse(imported & {"socket", "http", "urllib", "urllib3", "requests", "httpx",
                                             "subprocess", "ssl", "aiohttp", "smtplib", "ftplib"})

    def test_schema_is_registered_only_as_the_canonical_migration(self) -> None:
        from app.schema_migrations import MIGRATION_DIRECTORY, discover_migrations, schema_contract

        root = pathlib.Path(__file__).resolve().parents[1] / "app"
        self.assertFalse((root / "web_monitoring_schema.sql").exists())
        self.assertTrue((MIGRATION_DIRECTORY / "0027_web_monitoring.sql").is_file())
        # No test-only or lane-only path applies the schema beside the registered migration.
        for path in (root / "web_monitoring_store.py", pathlib.Path(__file__).with_name("test_web_monitoring_postgres.py")):
            source = path.read_text(encoding="utf-8")
            with self.subTest(path=path.name):
                self.assertNotIn("web_monitoring_schema", source)
                self.assertNotIn("apply_lane_schema", source)
        migrations = discover_migrations()
        self.assertEqual(migrations[26].identifier, "0027_web_monitoring")
        contract = schema_contract(migrations[:27])
        self.assertEqual(contract.primary_keys["web_monitor_watches"], ("watch_id",))
        self.assertEqual(contract.primary_keys["web_monitor_captures"], ("capture_id",))
        self.assertEqual(contract.primary_keys["web_monitor_events"], ("event_id",))
        self.assertIn((("site_id",), "sites", ("site_id",), "cascade"), contract.foreign_keys["web_monitor_watches"])
        self.assertIn((("watch_id", "site_id"), "web_monitor_watches", ("watch_id", "site_id"), "cascade"),
                      contract.foreign_keys["web_monitor_captures"])
        self.assertEqual({name for name, value in contract.indexes.items() if value[0].startswith("web_monitor_")},
                         {"idx_web_monitor_watches_site", "idx_web_monitor_captures_watch",
                          "idx_web_monitor_events_site_occurred"})
        # The additive migration creates only its own tables.
        before = schema_contract(migrations[:26])
        self.assertEqual(set(contract.columns) - set(before.columns),
                         {"web_monitor_watches", "web_monitor_captures", "web_monitor_events"})
        for table, columns in before.columns.items():
            self.assertEqual(contract.columns[table], columns, table)


def _drive(app: Any, method: str, path: str, *, headers: tuple[tuple[str, str], ...] = (),
           chunks: tuple[bytes, ...] = (b"",),
           expected_fault: Exception | None = None) -> tuple[int, list[str], bytes]:
    """One in-process ASGI exchange; only a named expected fault may re-raise after sending its response."""

    pending = list(chunks)
    out: dict[str, Any] = {"body": b"", "headers": []}

    async def receive():
        if pending:
            data = pending.pop(0)
            return {"type": "http.request", "body": data, "more_body": bool(pending)}
        return {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            if "status" in out:
                raise AssertionError("ASGI response started twice")
            out["status"], out["headers"] = message["status"], message.get("headers", [])
        elif message["type"] == "http.response.body":
            out["body"] += message.get("body", b"")

    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
             "method": method, "scheme": "https", "path": path, "raw_path": path.encode(), "query_string": b"",
             "root_path": "", "server": ("oaw.test", 443), "client": ("127.0.0.1", 50000),
             "headers": [(name.lower().encode(), value.encode()) for name, value in headers]}
    try:
        asyncio.run(app(scope, receive, send))
    except Exception as exc:
        if exc is not expected_fault:
            raise
    else:
        if expected_fault is not None:
            raise AssertionError("the expected ASGI fault was not propagated")
    cache = [value.decode() for name, value in out["headers"] if name.lower() == b"cache-control"]
    return out["status"], cache, out["body"]


class MountedApplicationTests(unittest.TestCase):
    """The router as the application mounts it: real middleware, real read gate, no database."""

    SITE = "/api/v1/sites/site-a/web-monitoring"
    CAPTURES = SITE + "/watches/" + WATCH_ID + "/captures"
    ROUTES = {
        ("GET", "/api/v1/sites/{site_id}/web-monitoring/watches"),
        ("GET", "/api/v1/sites/{site_id}/web-monitoring/watches/{watch_id}"),
        ("POST", "/api/v1/sites/{site_id}/web-monitoring/watches"),
        ("POST", "/api/v1/sites/{site_id}/web-monitoring/watches/{watch_id}/pause"),
        ("POST", "/api/v1/sites/{site_id}/web-monitoring/watches/{watch_id}/resume"),
        ("POST", "/api/v1/sites/{site_id}/web-monitoring/watches/{watch_id}/captures"),
        ("POST", "/api/v1/sites/{site_id}/web-monitoring/captures/{capture_id}/withdraw"),
    }

    def setUp(self) -> None:
        from app import main

        self.main = main

    def _post(self, path: str, size: int, *, declared: bool = True, cookie: bool = False) -> tuple[int, list[str], bytes]:
        headers = [("content-type", "application/json")]
        if declared:
            headers.append(("content-length", str(size)))
        if cookie:
            headers.append(("cookie", COOKIE["Cookie"]))
        half = size // 2
        return _drive(self.main.app, "POST", path, headers=tuple(headers), chunks=(b" " * half, b" " * (size - half)))

    def test_every_route_is_mounted_exactly_once(self) -> None:
        mounted = [(method, route.path) for route in self.main.app.routes
                   for method in getattr(route, "methods", None) or ()
                   if "/web-monitoring" in route.path]
        self.assertEqual(sorted(mounted), sorted(self.ROUTES))

    def test_reads_use_the_real_gate_and_stay_within_the_granted_site(self) -> None:
        status, cache, _ = _drive(self.main.app, "GET", self.SITE + "/watches")
        self.assertEqual((status, cache), (401, ["no-store"]))
        listing = {"items": [watch()], "total": 1, "limit": 50, "offset": 0, "truncated": False}
        with operator_session(administrator=False, sites={"site-a": "viewer"}), \
                patch("app.web_monitoring_store.SqlWebMonitoringStore.list_watches", return_value=listing) as read:
            status, cache, body = _drive(self.main.app, "GET", "/api/v1/sites/site-b/web-monitoring/watches",
                                         headers=(("cookie", COOKIE["Cookie"]),))
            self.assertEqual((status, cache), (404, ["no-store"]))
            self.assertNotIn(b"site-b", body)
            read.assert_not_called()
            status, cache, body = _drive(self.main.app, "GET", self.SITE + "/watches",
                                         headers=(("cookie", COOKIE["Cookie"]),))
            self.assertEqual((status, cache), (200, ["no-store"]))
            self.assertEqual(json.loads(body)["items"][0]["site_id"], "site-a")
            self.assertEqual(read.call_args.args[-1], "site-a")

    def test_writes_without_a_session_never_reach_the_store(self) -> None:
        with patch("app.web_monitoring_store.SqlWebMonitoringStore.set_enabled") as write:
            status, cache, _ = self._post(self.SITE + "/watches/" + WATCH_ID + "/pause", 2)
        self.assertIn(status, (401, 403))
        self.assertEqual(cache, ["no-store"])
        write.assert_not_called()

    def test_refusals_before_routing_are_no_store(self) -> None:
        pause = self.SITE + "/watches/" + WATCH_ID + "/pause"
        oversized = self._post(pause, (16 << 10) + 1)
        self.assertEqual(oversized[:2], (413, ["no-store"]))
        streamed = self._post(pause, (16 << 10) + 1, declared=False)
        self.assertEqual(streamed[:2], (413, ["no-store"]))
        malformed = _drive(self.main.app, "POST", pause, headers=(("content-type", "application/json"),
                                                                  ("content-length", "x")))
        self.assertEqual(malformed[:2], (400, ["no-store"]))
        self.assertEqual(_drive(self.main.app, "GET", pause)[:2], (405, ["no-store"]))
        self.assertEqual(_drive(self.main.app, "GET", self.SITE + "/unknown")[:2], (404, ["no-store"]))
        for response in (oversized, streamed, malformed):
            self.assertNotIn(b"site-a", response[2])

    def test_only_the_capture_path_takes_a_larger_body(self) -> None:
        larger = 20 << 10
        for declared in (True, False):
            with self.subTest(declared=declared):
                status, cache, _ = self._post(self.CAPTURES, larger, declared=declared)
                self.assertIn(status, (401, 403))
                self.assertEqual(cache, ["no-store"])
                self.assertIn(self._post(self.CAPTURES, 1 << 20, declared=declared)[0], (401, 403))
                self.assertEqual(self._post(self.CAPTURES, (1 << 20) + 1, declared=declared)[:2], (413, ["no-store"]))
        for path in (self.SITE + "/watches", self.SITE + "/watches/" + WATCH_ID + "/pause",
                     self.SITE + "/watches/" + WATCH_ID + "/resume", self.SITE + "/captures/" + CAPTURE_ID + "/withdraw",
                     self.CAPTURES + "/", self.CAPTURES + "/x", self.SITE + "/watches/wmw_" + "A" * 32 + "/captures",
                     self.SITE + "/watches/" + WATCH_ID + "x/captures", "/api/v1/sites/site-a/sbom/" + WATCH_ID + "/captures",
                     "/api/v1/sites/site-a/web-monitoringx/watches/" + WATCH_ID + "/captures",
                     "/api/v1/sites/site-a/b/web-monitoring/watches/" + WATCH_ID + "/captures"):
            with self.subTest(path=path):
                self.assertEqual(self._post(path, larger)[0], 413)

    def test_no_store_stamping_is_limited_to_web_monitoring_paths(self) -> None:
        async def downstream(scope, receive, send):
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"cache-control", b"max-age=60"), (b"content-type", b"text/plain")]})
            await send({"type": "http.response.body", "body": b"ok"})

        stamped = self.main.WebMonitoringNoStoreMiddleware(downstream)
        for path, expected in (("/api/v1/sites/site-a/web-monitoring", ["no-store"]),
                               ("/api/v1/sites/site-a/web-monitoring/watches", ["no-store"]),
                               ("/api/v1/sites/site-a/web-monitoringx", ["max-age=60"]),
                               ("/api/v1/sites/site-a/exclusions", ["max-age=60"]),
                               ("/api/v1/sites/web-monitoring", ["max-age=60"]),
                               ("/health", ["max-age=60"])):
            with self.subTest(path=path):
                self.assertEqual(_drive(stamped, "GET", path)[1], expected)


    def test_no_store_faults_before_start_are_private_and_after_start_are_not_replaced(self) -> None:
        sentinel = RuntimeError("synthetic private monitoring fault")
        scenarios = (
            (self.SITE + "/watches", False, True),
            (self.SITE + "/watches", True, True),
            ("/api/v1/sites/site-a/web-monitoringx/watches", False, False),
            ("/health", False, False),
            ("/health", True, False),
        )
        for path, start_first, protected in scenarios:
            with self.subTest(path=path, start_first=start_first):
                messages = []

                async def downstream(scope, receive, send):
                    if start_first:
                        await send({"type": "http.response.start", "status": 200,
                                    "headers": [(b"cache-control", b"max-age=60"),
                                                (b"content-type", b"text/plain")]})
                    raise sentinel

                async def receive():
                    return {"type": "http.request", "body": b"", "more_body": False}

                async def send(message):
                    messages.append(message)

                app = self.main.WebMonitoringNoStoreMiddleware(downstream)
                with self.assertRaises(RuntimeError) as raised:
                    asyncio.run(app({"type": "http", "path": path}, receive, send))
                self.assertIs(raised.exception, sentinel, "preserve fault observability")
                starts = [m for m in messages if m["type"] == "http.response.start"]
                if not start_first and not protected:
                    self.assertEqual(messages, [], "unrelated fault must remain with the outer server")
                    continue
                self.assertEqual(len(starts), 1, "never replace a response that already started")
                cache = [value for name, value in starts[0]["headers"] if name.lower() == b"cache-control"]
                if start_first:
                    self.assertEqual(starts[0]["status"], 200)
                    self.assertEqual(cache, [b"no-store" if protected else b"max-age=60"])
                    self.assertEqual(len(messages), 1)
                else:
                    self.assertEqual(starts[0]["status"], 500)
                    self.assertEqual(cache, [b"private, no-store"])
                    self.assertEqual(dict(starts[0]["headers"])[b"content-type"], b"application/json")
                    self.assertEqual(len(messages), 2)
                    self.assertEqual(messages[1]["type"], "http.response.body")
                    self.assertEqual(json.loads(messages[1]["body"]), {"detail": "Internal server error"})
                    self.assertNotIn(str(sentinel).encode(), messages[1]["body"])


class ComposedFaultPrecedenceTests(unittest.TestCase):
    """Unexpected faults through the application's own middleware stack, with no database.

    The stack is the one the application builds, server error layer included; only routing is replaced by a
    synthetic handler, so the precedence between the web monitoring fault reply and the generic protected-read
    fault reply is checked as composed, not layer by layer.
    """

    WM = "/api/v1/sites/site-a/web-monitoring/watches"
    MONITORING_500 = b'{"detail":"Internal server error"}'
    PROTECTED_500 = b'{"detail":"internal server error"}'
    DETAIL = "synthetic-private-fault-detail wmw_" + "9" * 32

    def setUp(self) -> None:
        from app import main
        from app.operator_access_api import PROTECTED_READ_STATE

        self.main, self.mark = main, PROTECTED_READ_STATE

    class DistinctFault(LookupError):
        """A synthetic unexpected fault outside the RuntimeError family."""

    def _exchange(self, path: str, *, mark: bool = False, start: bool = False, complete: bool = False,
                  fault: bool = True, fault_type: type[Exception] = RuntimeError) -> dict[str, Any]:
        sentinel = fault_type(self.DETAIL)

        async def handler(scope, receive, send):
            if mark:
                scope.setdefault("state", {})[self.mark] = True
            if start:
                await send({"type": "http.response.start", "status": 200,
                            "headers": [(b"cache-control", b"max-age=60"), (b"content-type", b"application/json")]})
                if complete:
                    await send({"type": "http.response.body", "body": b'{"ok":true}'})
            if fault:
                raise sentinel
            if not start:
                await send({"type": "http.response.start", "status": 200,
                            "headers": [(b"cache-control", b"max-age=60"), (b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"ok":true}'})

        with patch.object(self.main.app, "router", handler):
            stack = self.main.app.build_middleware_stack()
        messages: list[dict[str, Any]] = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            messages.append(message)

        scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
                 "method": "GET", "scheme": "https", "path": path, "raw_path": path.encode(), "query_string": b"",
                 "root_path": "", "server": ("oaw.test", 443), "client": ("127.0.0.1", 50000), "headers": [],
                 "state": {}}
        raised = None
        try:
            asyncio.run(stack(scope, receive, send))
        except Exception as exc:  # noqa: BLE001 - the identity of the propagated fault is asserted below
            raised = exc
        self.assertIn(raised, (None, sentinel), "only the synthetic fault itself may propagate")
        starts = [m for m in messages if m["type"] == "http.response.start"]
        self.assertEqual(len(starts), 1, "exactly one response start, never a replacement")
        headers = starts[0].get("headers", [])
        body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
        self.assertNotIn(self.DETAIL.encode(), body)
        return {"status": starts[0]["status"], "body": body, "raised": raised is sentinel,
                "cache": [v.decode() for n, v in headers if n.lower() == b"cache-control"],
                "headers": {n.lower().decode(): v.decode() for n, v in headers},
                "marked": scope["state"].get(self.mark)}

    def test_monitoring_fault_before_start_gets_the_fixed_private_reply(self) -> None:
        for mark in (True, False):
            with self.subTest(marked=mark):
                got = self._exchange(self.WM, mark=mark)
                self.assertTrue(got["raised"], "preserve fault observability")
                self.assertEqual((got["status"], got["cache"], got["body"]),
                                 (500, ["private, no-store"], self.MONITORING_500))
                self.assertEqual(got["headers"]["content-type"], "application/json")
                self.assertEqual(got["headers"]["x-content-type-options"], "nosniff")
                self.assertEqual(got["headers"]["content-length"], str(len(self.MONITORING_500)))
        with self.subTest(fault="distinct non-RuntimeError"):
            self.assertFalse(issubclass(self.DistinctFault, RuntimeError))
            for mark in (True, False):
                got = self._exchange(self.WM, mark=mark, fault_type=self.DistinctFault)
                self.assertTrue(got["raised"], f"preserve fault observability (marked={mark})")
                self.assertEqual((got["status"], got["cache"], got["body"]),
                                 (500, ["private, no-store"], self.MONITORING_500), f"marked={mark}")
                self.assertEqual(got["headers"], {"cache-control": "private, no-store",
                                                  "content-type": "application/json",
                                                  "content-length": str(len(self.MONITORING_500)),
                                                  "x-content-type-options": "nosniff"}, f"marked={mark}")
                for leak in (self.DETAIL, "wmw_", "DistinctFault", "LookupError", "Traceback"):
                    self.assertNotIn(leak.encode(), got["body"])
                    self.assertFalse(any(leak in value for value in got["headers"].values()))

    def test_monitoring_fault_after_start_propagates_without_replacement(self) -> None:
        for complete, body in ((False, b""), (True, b'{"ok":true}')):
            with self.subTest(complete=complete):
                got = self._exchange(self.WM, mark=True, start=True, complete=complete)
                self.assertTrue(got["raised"])
                self.assertEqual((got["status"], got["cache"], got["body"]), (200, ["no-store"], body))
                self.assertIs(got["marked"], True, "a started response keeps its protected mark")

    def test_monitoring_success_is_unchanged(self) -> None:
        got = self._exchange(self.WM, mark=True, fault=False)
        self.assertFalse(got["raised"])
        self.assertEqual((got["status"], got["cache"], got["body"], got["marked"]),
                         (200, ["no-store"], b'{"ok":true}', True))

    def test_sibling_and_lookalike_protected_faults_keep_the_generic_reply(self) -> None:
        for path, mark in (("/api/v1/sites/site-a/license-policy", False),
                           ("/api/v1/sites/site-a/source-retirements", False),
                           ("/api/v1/sites/site-a/exclusions", True),
                           ("/api/v1/sites/site-a/web-monitoringx/watches", True),
                           ("/api/v1/sites/site-a/b/web-monitoring/watches", True),
                           (self.WM + "/x\n", True)):
            with self.subTest(path=path):
                got = self._exchange(path, mark=mark)
                self.assertTrue(got["raised"])
                self.assertEqual((got["status"], got["cache"], got["body"], got["marked"]),
                                 (500, ["no-store"], self.PROTECTED_500, True))
                started = self._exchange(path, mark=mark, start=True)
                self.assertTrue(started["raised"])
                self.assertEqual((started["status"], started["cache"], started["body"], started["marked"]),
                                 (200, ["no-store"], b"", True))

    def test_unprotected_fault_keeps_the_server_reply(self) -> None:
        got = self._exchange("/health")
        self.assertTrue(got["raised"])
        self.assertEqual((got["status"], got["cache"], got["marked"]), (500, [], None))
        self.assertNotIn(b"detail", got["body"])


class StoreIntegrityErrorTests(unittest.TestCase):
    """Only a duplicate source record is a replay mismatch; other integrity failures keep their meaning."""

    @staticmethod
    def _error(pgcode: str, constraint: str | None) -> IntegrityError:
        orig = Exception("integrity")
        orig.pgcode = pgcode
        orig.diag = type("Diag", (), {"constraint_name": constraint})()
        return IntegrityError("INSERT", {}, orig)

    def test_mapping(self) -> None:
        from app.web_monitoring_store import integrity_refusal

        duplicate = integrity_refusal(self._error("23505", "web_monitor_captures_site_id_source_source_record_id_key"))
        self.assertEqual((duplicate.status, duplicate.code), (409, "replay_mismatch"))
        gone = integrity_refusal(self._error("23503", "web_monitor_captures_watch_id_site_id_fkey"))
        self.assertEqual((gone.status, gone.code), (404, "not_found"))
        for pgcode, constraint in (("23505", "web_monitor_events_watch_id_revision_key"), ("23514", None),
                                   ("P0001", None)):
            with self.subTest(pgcode=pgcode):
                self.assertIsNone(integrity_refusal(self._error(pgcode, constraint)))


class ApprovalStartTests(unittest.TestCase):
    """A renewal continues an approval only before it expires."""

    def test_rule(self) -> None:
        from app.web_monitoring_store import approval_start

        def event(revision, kind, at, expires=None):
            return {"revision": revision, "event_type": kind, "occurred_at": T + timedelta(days=at),
                    "expires_at": T + timedelta(days=expires) if expires is not None else None}

        proposed = event(1, "proposed", 0)
        verified = event(2, "verified", 0, 30)
        self.assertIsNone(approval_start([proposed]))
        self.assertEqual(approval_start([proposed, verified, event(3, "renewed", 29, 60)]), 2)
        self.assertEqual(approval_start([proposed, verified, event(3, "renewed", 30, 60)]), 3)
        self.assertEqual(approval_start([proposed, verified, event(3, "renewed", 29, 60), event(4, "renewed", 61, 90)]), 4)
        self.assertEqual(approval_start([proposed, verified, event(3, "rejected", 1, 30), event(4, "proposed", 2),
                                         event(5, "verified", 2, 32)]), 5)

if __name__ == "__main__":
    unittest.main()
