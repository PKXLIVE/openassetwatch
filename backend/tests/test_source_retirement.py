"""Source retirement contracts, production wiring, cache policy, admission seams and migration (no database)."""
import re
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException, Request
from pydantic import ValidationError

from app import source_retirement_store as store
from app.source_retirement_store import (
    ChangeRequest, ConnectorSource, IngestionSource, PreviewRequest, SourceRetired, guarded_admission,
    request_digest, source_key,
)

SCHEMA = Path(store.__file__).with_name("source_retirement_schema.sql")
INGESTION = {"kind": "ingestion", "source_id": "src_" + "a" * 32}
CONNECTOR = {"kind": "connector", "connector_id": "alpha", "tool": "zap"}


def change(**overrides):
    body = dict(action="retire", source=INGESTION, expected_revision=0,
                reason="Scanner reports are unreliable", request_id="req-" + "1" * 20)
    body.update(overrides)
    return ChangeRequest.model_validate(body)


class SourceContracts(unittest.TestCase):
    def test_admission_refuses_when_retirement_schema_is_unavailable(self):
        source = IngestionSource.model_validate(INGESTION)
        with patch.object(store, "available", return_value=False):
            with self.assertRaises(store.SourceRetirementError) as result:
                store.check_admission(None, "site-a", source)
        self.assertEqual(result.exception.code, "source_retirement_unavailable")

    def test_source_keys_are_kind_qualified_and_unambiguous(self):
        self.assertEqual(source_key(IngestionSource.model_validate(INGESTION)), "ingestion:src_" + "a" * 32)
        self.assertEqual(source_key(ConnectorSource.model_validate(CONNECTOR)), "connector:alpha:zap")
        # A connector identifier cannot contain the separator, so keys never collide across tools.
        with self.assertRaises(ValidationError):
            ConnectorSource.model_validate(dict(CONNECTOR, connector_id="alpha:zap"))

    def test_unknown_fields_kinds_and_tools_are_refused(self):
        for body in (dict(INGESTION, site_id="site-b"), dict(INGESTION, kind="sensor"),
                     dict(CONNECTOR, tool="scanner"), dict(INGESTION, source_id="src_" + "A" * 32),
                     dict(INGESTION, source_id="src_" + "a" * 31), {"kind": "connector", "connector_id": "alpha"}):
            with self.subTest(body=body), self.assertRaises(ValidationError):
                PreviewRequest.model_validate({"source": body})

    def test_change_request_bounds(self):
        self.assertEqual(change().reason, "Scanner reports are unreliable")
        self.assertEqual(change(reason="  padded reason text  ").reason, "padded reason text")
        refused = [
            dict(action="delete"), dict(action="archive"), dict(expected_revision=-1),
            dict(expected_revision=1000), dict(expected_revision="0"), dict(expected_revision=True),
            dict(reason="too short"), dict(reason="x" * 501), dict(reason="line\nbreak in reason"),
            dict(reason="tab\tinside reason"), dict(reason="null\x00inside reason"), dict(reason="del\x7finside reason"),
            dict(request_id="short"), dict(request_id="x" * 65), dict(request_id="has space in identifier"),
            dict(actor_id="opr_" + "1" * 32), dict(close_findings=True), dict(site_id="site-b"),
        ]
        for overrides in refused:
            with self.subTest(overrides=overrides), self.assertRaises(ValidationError):
                change(**overrides)
        self.assertEqual(len(change(reason="x" * 500).reason), 500)
        self.assertEqual(change(reason="exactly 10").reason, "exactly 10")

    def test_request_digest_binds_site_action_source_revision_and_reason(self):
        base = request_digest("site-a", change())
        self.assertRegex(base, r"^[0-9a-f]{64}$")
        self.assertEqual(base, request_digest("site-a", change()))
        # The request identifier names the attempt; it is not part of what was asked.
        self.assertEqual(base, request_digest("site-a", change(request_id="req-" + "2" * 20)))
        variants = [request_digest("site-b", change()), request_digest("site-a", change(action="reenable")),
                    request_digest("site-a", change(source=CONNECTOR)), request_digest("site-a", change(expected_revision=1)),
                    request_digest("site-a", change(reason="Scanner reports are unreliable!"))]
        self.assertEqual(len({base, *variants}), 6)


class SchemaText(unittest.TestCase):
    def setUp(self):
        self.sql = SCHEMA.read_text(encoding="utf-8")

    def test_schema_is_idempotent_and_runner_safe(self):
        self.assertNotIn("%", self.sql)
        for statement in re.findall(r"CREATE\s+(TABLE|INDEX|UNIQUE INDEX)\s+(\S+)", self.sql):
            self.assertEqual(statement[1], "IF", statement)
        # No destructive statement; "BEFORE TRUNCATE" in a trigger definition is a guard, not a statement.
        self.assertNotRegex(self.sql, r"(?im)^\s*(DROP\s+TABLE|TRUNCATE|DELETE\s+FROM)\b")

    def test_both_journals_are_append_only(self):
        for table in ("source_retirement_events", "source_retirement_refusals"):
            with self.subTest(table=table):
                self.assertRegex(self.sql, rf"(?is)CREATE TRIGGER \w+\s+BEFORE UPDATE OR DELETE ON {table}")
                # Row triggers do not fire on TRUNCATE; a statement trigger must refuse it too.
                self.assertRegex(self.sql, rf"(?is)CREATE TRIGGER \w+\s+BEFORE TRUNCATE ON {table}\s+FOR EACH STATEMENT")

    def test_whole_site_deletion_is_the_only_append_only_exception(self):
        for table in ("source_retirement_events", "source_retirement_refusals"):
            with self.subTest(table=table):
                self.assertRegex(self.sql, rf"(?is)CREATE TABLE IF NOT EXISTS {table}\s*\([^;]*"
                                 r"site_id TEXT NOT NULL REFERENCES sites\(site_id\) ON DELETE CASCADE")
        # No cascade from the event to its refusals: both site foreign keys remove their own rows.
        self.assertNotRegex(self.sql, r"(?is)REFERENCES source_retirement_events\s*\([^)]*\)\s*ON DELETE CASCADE")
        self.assertRegex(self.sql, r"(?is)IF TG_OP = 'DELETE' AND pg_trigger_depth\(\) > 1 THEN\s*"
                         r"IF NOT EXISTS \(SELECT 1 FROM public\.sites WHERE site_id = OLD\.site_id\) THEN\s*"
                         r"RETURN OLD;\s*END IF;\s*END IF;\s*RAISE EXCEPTION")

    def test_schema_never_touches_shared_feed_or_connector_stores(self):
        shared = ("connector_credentials", "connector_evidence", "canonical_ingestion_sources",
                  "canonical_inventory_collections", "findings", "advisory_feed", "operator_auth_events")
        for name in shared:
            with self.subTest(table=name):
                self.assertNotRegex(self.sql, rf"(?i)(ALTER|UPDATE|INSERT INTO|REFERENCES)\s+{name}\b")


class FakeConnection:
    def __init__(self, log, name):
        self.log, self.name = log, name


class FakeEngine:
    """Records transaction boundaries; a raised exception rolls the transaction back."""

    def __init__(self):
        self.log = []
        self.count = 0

    @contextmanager
    def begin(self):
        self.count += 1
        name = f"tx{self.count}"
        self.log.append(("begin", name))
        try:
            yield FakeConnection(self.log, name)
        except BaseException:
            self.log.append(("rollback", name))
            raise
        self.log.append(("commit", name))


class AdmissionGuard(unittest.TestCase):
    def patch(self, **replacements):
        for name, value in replacements.items():
            original = getattr(store, name)
            setattr(store, name, value)
            self.addCleanup(setattr, store, name, original)

    def guard(self, engine, authenticate, work, **overrides):
        arguments = dict(route_name="test.route", submission_sha256="b" * 64, item_count=3)
        arguments.update(overrides)
        return guarded_admission(engine, authenticate=authenticate, work=work, **arguments)

    def test_authentication_then_check_then_work_in_one_transaction(self):
        engine, seen = FakeEngine(), []
        source = IngestionSource.model_validate(INGESTION)
        self.patch(check_admission=lambda conn, site, src: seen.append(("check", conn.name, site, source_key(src))))
        result = self.guard(engine, lambda conn: seen.append(("auth", conn.name)) or ("site-a", source),
                            lambda conn: seen.append(("work", conn.name)) or "stored")
        self.assertEqual(result, "stored")
        self.assertEqual(seen, [("auth", "tx1"), ("check", "tx1", "site-a", source_key(source)), ("work", "tx1")])
        self.assertEqual(engine.log, [("begin", "tx1"), ("commit", "tx1")])

    def test_the_checked_scope_is_the_authenticated_one(self):
        engine, seen = FakeEngine(), []
        verified = ConnectorSource.model_validate(dict(CONNECTOR, connector_id="verified"))
        self.patch(check_admission=lambda conn, site, src: seen.append((site, source_key(src))))
        self.guard(engine, lambda conn: ("site-b", verified), lambda conn: None)
        self.assertEqual(seen, [("site-b", "connector:verified:zap")])

    def test_unauthenticated_submissions_are_neither_checked_nor_journaled(self):
        engine, seen = FakeEngine(), []

        class Rejected(Exception):
            pass

        def reject(conn):
            raise Rejected()

        self.patch(check_admission=lambda *a: seen.append("check"), journal_refusal=lambda *a, **k: seen.append("journal"))
        with self.assertRaises(Rejected):
            self.guard(engine, reject, lambda conn: seen.append("work"))
        self.assertEqual(seen, [])
        self.assertEqual(engine.log, [("begin", "tx1"), ("rollback", "tx1")])

    def test_refused_work_never_runs_and_is_journaled_after_rollback(self):
        engine, seen = FakeEngine(), []
        source = ConnectorSource.model_validate(CONNECTOR)

        def refuse(conn, site, src):
            raise SourceRetired(site, source_key(src), 3)

        self.patch(check_admission=refuse,
                   journal_refusal=lambda conn, refused, **kw: seen.append(("journal", conn.name, refused.revision, kw)))
        with self.assertRaises(SourceRetired) as raised:
            self.guard(engine, lambda conn: ("site-a", source), lambda conn: seen.append("work"),
                       route_name="connectors.evidence", submission_sha256="c" * 64, item_count=1)
        self.assertEqual((raised.exception.site_id, raised.exception.source_key, raised.exception.revision),
                         ("site-a", "connector:alpha:zap", 3))
        self.assertNotIn("work", seen)
        self.assertEqual(seen, [("journal", "tx2", 3, dict(route_name="connectors.evidence",
                                                           submission_sha256="c" * 64, item_count=1))])
        self.assertEqual(engine.log, [("begin", "tx1"), ("rollback", "tx1"), ("begin", "tx2"), ("commit", "tx2")])

    def test_refusal_details_are_validated_before_any_transaction(self):
        engine = FakeEngine()
        for kwargs in (dict(route_name="Bad Route"), dict(submission_sha256="z" * 64), dict(item_count=-1),
                       dict(item_count=10_000_001), dict(item_count=True)):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.guard(engine, lambda conn: None, lambda conn: None, **kwargs)
        self.assertEqual(engine.log, [])


class JournalConnection:
    """Records each statement; the journal insert answers with a scripted refusal_id (None: deduplicated or full)."""

    def __init__(self, inserted):
        self.inserted, self.calls = inserted, []

    def execute(self, statement, params=None):
        self.calls.append((str(statement), dict(params or {})))
        inserted = self.inserted

        class Result:
            def scalar_one_or_none(self):
                return inserted

        return Result()


class RefusalReplayAndBound(unittest.TestCase):
    """Replayed refused submissions stay refused; the journal is bounded and deduplicated, never the authority."""

    def patch(self, **replacements):
        for name, value in replacements.items():
            original = getattr(store, name)
            setattr(store, name, value)
            self.addCleanup(setattr, store, name, original)

    def test_replayed_refusals_are_rechecked_and_refused_even_when_the_journal_is_full(self):
        engine, seen = FakeEngine(), []
        source = ConnectorSource.model_validate(CONNECTOR)

        def refuse(conn, site, src):
            seen.append(("check", conn.name))
            raise SourceRetired(site, source_key(src), 1)

        # First refusal is journaled; replays are deduplicated or past the bound, so the journal adds nothing.
        added = iter((True, False, False))
        self.patch(check_admission=refuse,
                   journal_refusal=lambda conn, refused, **kw: seen.append(("journal", conn.name, kw)) or next(added))
        for _ in range(3):
            with self.assertRaises(SourceRetired) as raised:
                guarded_admission(engine, authenticate=lambda conn: ("site-a", source),
                                  work=lambda conn: seen.append("work"), route_name="connectors.evidence",
                                  submission_sha256="d" * 64, item_count=2)
            self.assertEqual((raised.exception.source_key, raised.exception.revision), ("connector:alpha:zap", 1))
        self.assertNotIn("work", seen)
        details = dict(route_name="connectors.evidence", submission_sha256="d" * 64, item_count=2)
        # Every replay is checked again under its own admission transaction; no earlier answer is reused.
        self.assertEqual(seen, [("check", "tx1"), ("journal", "tx2", details), ("check", "tx3"),
                                ("journal", "tx4", details), ("check", "tx5"), ("journal", "tx6", details)])
        self.assertEqual(engine.log, [(event, f"tx{n}") for n in range(1, 7)
                                      for event in (("begin", "rollback") if n % 2 else ("begin", "commit"))])

    def test_journal_insert_is_serialized_bounded_and_deduplicated_per_retirement(self):
        refused = SourceRetired("site-a", "connector:alpha:zap", 4)
        self.patch(MAX_REFUSALS_PER_RETIREMENT=7)
        for inserted, expected in ((11, True), (None, False)):
            with self.subTest(inserted=inserted):
                conn = JournalConnection(inserted)
                self.assertIs(store.journal_refusal(conn, refused, route_name="connectors.evidence",
                                                    submission_sha256="e" * 64, item_count=5), expected)
                (lock_sql, lock_params), (insert_sql, insert_params) = conn.calls
                # Journal writers for one source take an exclusive lock distinct from the admission lock.
                self.assertIn("pg_advisory_xact_lock(", lock_sql)
                self.assertNotIn("_shared", lock_sql)
                self.assertEqual(lock_params, {"lock": "source-retirement|site-a|journal|connector:alpha:zap"})
                self.assertRegex(insert_sql, r"(?s)retirement_revision=:revision\)\s*<\s*:cap")
                self.assertRegex(insert_sql, r"ON CONFLICT \(site_id, source_key, retirement_revision, "
                                             r"submission_sha256\) DO NOTHING")
                self.assertEqual(insert_params, dict(site="site-a", key="connector:alpha:zap", revision=4,
                                                     route="connectors.evidence", digest="e" * 64, count=5, cap=7))


class HonestEffect(unittest.TestCase):
    def test_preview_effect_keeps_findings_evidence_and_credentials(self):
        self.assertEqual(store.EFFECT, {
            "new_data": "refused-and-journaled-where-guarded", "historical_evidence": "preserved",
            "findings": "unchanged", "finding_attribution": "not-established", "credentials": "unchanged",
            "dispatch": "not-enforced"})

    def test_enforcement_is_claimed_only_where_the_source_identity_is_authenticated(self):
        # Connectors and bound-credential ingestion are refused at their admission seam; legacy and transitional
        # identities are claimed by the submitter, so their retirement records the decision only.
        cases = [({"kind": "connector"}, "enforced"),
                 ({"kind": "ingestion", "authentication_class": "bound-credential"}, "enforced"),
                 ({"kind": "ingestion", "authentication_class": "legacy-shared"}, "not-wired"),
                 ({"kind": "ingestion", "authentication_class": "unauthenticated"}, "not-wired"),
                 ({"kind": "ingestion", "authentication_class": "development-shared"}, "not-wired"),
                 ({"kind": "ingestion", "authentication_class": None}, "not-wired")]
        for descriptor, expected in cases:
            with self.subTest(descriptor=descriptor):
                self.assertEqual(store.admission_enforcement(descriptor), expected)


class Routes(unittest.TestCase):
    def test_router_exposes_only_site_scoped_routes(self):
        from app.source_retirement_api import router

        routes = sorted((sorted(r.methods)[0], r.path) for r in router.routes)
        self.assertEqual(routes, [
            ("GET", "/api/v1/sites/{site_id}/source-retirements"),
            ("POST", "/api/v1/sites/{site_id}/source-retirements"),
            ("POST", "/api/v1/sites/{site_id}/source-retirements/preview"),
        ])


SITE_PATH = "/api/v1/sites/site-a/source-retirements"


def _no_database(*args, **kwargs):
    raise AssertionError("this request must be answered without a database")


def call_app(method, path, body=b"", headers=(), chunks=None):
    """Drive the production ASGI application in memory: no server, socket or lifespan."""
    import asyncio

    from app.main import app

    parts = chunks if chunks is not None else [body]
    messages = [{"type": "http.request", "body": part, "more_body": index < len(parts) - 1}
                for index, part in enumerate(parts)]
    sent = []

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "headers": [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in headers],
             "client": ("127.0.0.1", 50000), "server": ("testserver", 80)}
    with patch("sqlalchemy.engine.base.Engine.connect", _no_database):
        asyncio.run(app(scope, receive, send))
    start = next(message for message in sent if message["type"] == "http.response.start")
    response_headers = {name.decode("latin-1").lower(): value.decode("latin-1") for name, value in start["headers"]}
    payload = b"".join(message.get("body", b"") for message in sent if message["type"] == "http.response.body")
    return start["status"], response_headers, payload


class ProductionRouter(unittest.TestCase):
    def test_application_mounts_each_route_once_with_the_protected_marker(self):
        from app.main import app
        from app.operator_access_api import mark_protected_request

        template = "/api/v1/sites/{site_id}/source-retirements"
        mounted = {(method.upper(), path) for path, operations in app.openapi()["paths"].items()
                   if "source-retirements" in path for method in operations
                   if method in {"get", "post", "put", "patch", "delete", "head", "options", "trace"}}
        self.assertEqual(mounted, {("GET", template), ("POST", template), ("POST", template + "/preview")})
        # Mounted flat like every other router, so route inventories that read app.routes see each route once.
        self.assertTrue(all(hasattr(route, "path") for route in app.routes))
        flat = sorted((sorted(route.methods)[0], route.path) for route in app.routes
                      if "source-retirements" in route.path)
        self.assertEqual(flat, [("GET", template), ("POST", template), ("POST", template + "/preview")])

        calls = []
        def mark(request: Request):
            calls.append(dict(request.path_params))
            mark_protected_request(request)
            raise HTTPException(status_code=418, detail="protected dependency test")

        with patch.dict(app.dependency_overrides, {mark_protected_request: mark}):
            for method, path, body in (
                ("GET", SITE_PATH, b""),
                ("POST", SITE_PATH, change().model_dump_json().encode()),
                ("POST", SITE_PATH + "/preview", PreviewRequest.model_validate({"source": INGESTION}).model_dump_json().encode()),
            ):
                with self.subTest(method=method, path=path):
                    calls.clear()
                    status, headers, _ = call_app(method, path, body=body,
                        headers=[("content-type", "application/json"), ("content-length", str(len(body)))])
                    self.assertEqual(status, 418)
                    self.assertEqual(headers.get("cache-control"), "no-store")
                    self.assertEqual(calls, [{"site_id": "site-a"}])

    def test_the_list_read_uses_the_site_gate_with_the_administrator_permission(self):
        # Observe the production mounted GET's actual gate call and out-of-scope refusal.
        from app import source_retirement_api

        @contextmanager
        def other_site(request, permission):
            yield {"site-b"}

        with patch.object(source_retirement_api, "operator_read_sites", side_effect=other_site) as gate:
            status, headers, _ = call_app("GET", SITE_PATH)
        self.assertEqual(status, 404)
        self.assertEqual(headers.get("cache-control"), "no-store")
        gate.assert_called_once()
        self.assertEqual(gate.call_args.args[1], "ingestion.manage")


class CachePolicyBeforeAndAfterRouting(unittest.TestCase):
    """Every answer on the exact source-retirement paths is no-store, including refusals sent before routing."""

    def test_early_body_refusals_are_no_store(self):
        for path in (SITE_PATH, SITE_PATH + "/preview"):
            for case, headers, chunks in (
                    ("declared too large", [("content-length", "4097"), ("content-type", "application/json")], [b""]),
                    ("streamed too large", [("content-type", "application/json")], [b"{" * 4000, b" " * 97]),
                    ("invalid length", [("content-length", "4x"), ("content-type", "application/json")], [b""])):
                with self.subTest(path=path, case=case):
                    status, response, _ = call_app("POST", path, headers=headers, chunks=chunks)
                    self.assertEqual(status, 400 if case == "invalid length" else 413)
                    self.assertEqual(response.get("cache-control"), "no-store")

    def test_routed_refusals_and_validation_errors_are_no_store(self):
        for method, path, body in (("GET", SITE_PATH, b""), ("POST", SITE_PATH, b"{}"),
                                   ("POST", SITE_PATH + "/preview", b'{"source": {"kind": "sensor"}}'),
                                   ("POST", SITE_PATH + "/preview", b"not json"),
                                   ("PUT", SITE_PATH, b"{}"), ("DELETE", SITE_PATH + "/preview", b"")):
            with self.subTest(method=method, path=path, body=body):
                status, response, _ = call_app(method, path, body=body, headers=[
                    ("content-type", "application/json"), ("content-length", str(len(body)))])
                self.assertIn(status, (401, 403, 405, 422))
                self.assertEqual(response.get("cache-control"), "no-store")

    def test_exact_limit_matches_the_bridge_and_is_accepted(self):
        from app.main import BoundedRequestBodyMiddleware

        self.assertEqual(BoundedRequestBodyMiddleware.SOURCE_RETIREMENT_LIMIT, 4096)
        body = b"{" + b" " * 4094 + b"}"
        status, response, _ = call_app("POST", SITE_PATH, body=body, headers=[
            ("content-type", "application/json"), ("content-length", str(len(body)))])
        self.assertNotEqual(status, 413)
        self.assertEqual(response.get("cache-control"), "no-store")

    def test_other_site_limits_and_cache_policy_are_unchanged(self):
        from app.main import BoundedRequestBodyMiddleware

        self.assertEqual(BoundedRequestBodyMiddleware.PREFIX_LIMITS["/api/v1/sites/"], 16 << 10)
        for path, size, refused in (("/api/v1/sites/site-a/exclusions", 20_000, False),
                                    ("/api/v1/sites/site-a/other", 10_000, False),
                                    ("/api/v1/sites/site-a/other", 17_000, True),
                                    ("/api/v1/sites/site-a/source-retirements/", 10_000, False),
                                    ("/api/v1/sites/site-a/source-retirements/preview/x", 10_000, False),
                                    ("/api/v1/sites/a/b/source-retirements", 10_000, False)):
            with self.subTest(path=path, size=size):
                status, response, _ = call_app("POST", path, headers=[("content-length", str(size))], chunks=[b""])
                self.assertEqual(status == 413, refused)
                if refused:
                    # Not a source-retirement path: its early refusal keeps the existing headers.
                    self.assertNotIn("cache-control", response)


class ConnectorSeam(unittest.TestCase):
    def receipt(self, **overrides):
        from app.connector_contracts import ConnectorReceipt

        body = dict(site_id="site-a", connector_id="alpha", tool="zap", receipt_id="a" * 64, subject_sha256="b" * 64,
                    artifact_sha256="c" * 64, observed_at="2026-12-18T00:00:00+00:00", rule="10038")
        body.update(overrides)
        return ConnectorReceipt.model_validate(body)

    def test_the_authenticated_scope_must_be_the_receipt_scope(self):
        from app.connector_store import CredentialRejected

        verified = ("site-a", ConnectorSource.model_validate(CONNECTOR))
        with patch.object(store, "connector_authenticator", return_value=lambda conn: verified):
            authenticate = store.connector_receipt_authenticator("token", self.receipt())
            self.assertEqual(authenticate(None), verified)
            for overrides in (dict(site_id="site-b"), dict(connector_id="beta"), dict(tool="nuclei", count=1)):
                with self.subTest(overrides=overrides), self.assertRaises(CredentialRejected):
                    store.connector_receipt_authenticator("token", self.receipt(**overrides))(None)

    def test_submission_digest_is_the_canonical_receipt_digest(self):
        import hashlib
        import json

        receipt = self.receipt()
        encoded = json.dumps(receipt.model_dump(mode="json", exclude_none=True), sort_keys=True, separators=(",", ":"))
        self.assertEqual(store.connector_submission_digest(receipt), hashlib.sha256(encoded.encode()).hexdigest())
        self.assertNotEqual(store.connector_submission_digest(receipt),
                            store.connector_submission_digest(self.receipt(rule="10039")))

    def post(self, guard):
        import json

        body = json.dumps(self.receipt().model_dump(mode="json")).encode()
        with patch.object(store, "guarded_admission", side_effect=guard):
            return call_app("POST", "/api/v1/connectors/evidence", body=body, headers=[
                ("content-type", "application/json"), ("content-length", str(len(body))),
                ("x-openassetwatch-connector-token", "oaw_evidence_v1.lookup.secret")])

    def test_the_route_admits_through_the_guard_with_the_receipt_bound_authenticator(self):
        seen = {}

        def guard(engine, **kwargs):
            seen.update(kwargs)
            return True

        with patch.object(store, "connector_receipt_authenticator", return_value="bound") as bound:
            status, _, payload = self.post(guard)
        self.assertEqual(status, 200, payload)
        self.assertEqual(bound.call_args.args[0], "oaw_evidence_v1.lookup.secret")
        self.assertEqual(bound.call_args.args[1].receipt_id, "a" * 64)
        self.assertEqual((seen["authenticate"], seen["route_name"], seen["item_count"]), ("bound", "connectors.evidence", 1))
        self.assertEqual(seen["submission_sha256"], store.connector_submission_digest(self.receipt()))
        self.assertTrue(callable(seen["work"]))

    def test_a_retired_source_gets_a_fixed_refusal(self):
        def guard(engine, **kwargs):
            raise SourceRetired("site-a", "connector:alpha:zap", 3)

        status, response, payload = self.post(guard)
        self.assertEqual(status, 403)
        self.assertEqual(response.get("cache-control"), "no-store")
        self.assertEqual(payload, b'{"detail":"source retired"}')

    def test_unauthenticated_and_mismatched_callers_learn_nothing_about_retirement(self):
        from app.connector_store import CredentialRejected

        def guard(engine, **kwargs):
            raise CredentialRejected()

        status, _, payload = self.post(guard)
        self.assertEqual((status, payload), (401, b'{"detail":"connector credential required"}'))

    def test_unavailable_retirement_schema_fails_closed(self):
        def guard(engine, **kwargs):
            raise store.SourceRetirementError(503, "source_retirement_unavailable", "source retirement is unavailable")

        status, _, payload = self.post(guard)
        self.assertEqual((status, payload), (503, b'{"detail":"connector evidence unavailable"}'))


class SeamConnection:
    def __init__(self, log, name):
        self.log, self.name = log, name

    def execute(self, statement, params=None):
        self.log.append(("sql", self.name, " ".join(str(statement).split())[:60]))

        class Result:
            def scalar_one_or_none(self):
                return "site-a"

        return Result()


class SeamEngine(FakeEngine):
    @contextmanager
    def begin(self):
        self.count += 1
        name = f"tx{self.count}"
        self.log.append(("begin", name))
        try:
            yield SeamConnection(self.log, name)
        except BaseException:
            self.log.append(("rollback", name))
            raise
        self.log.append(("commit", name))


class Stop(Exception):
    pass


class CanonicalIngestionSeam(unittest.TestCase):
    """The guard runs inside the one canonical write transaction, after the bound credential is re-verified."""

    def envelope(self, authority):
        from types import SimpleNamespace

        return SimpleNamespace(
            adapter_type="endpoint-agent", site_id="site-a", source_id="src_" + "c" * 32, source_authority=authority,
            source_authenticated=authority.startswith("authenticated-"), assets=[object(), object()],
            payload_sha256="d" * 64, ingested_at=None, persistence_payload=lambda: {})

    def run_persist(self, authority, *, retired, historical=None):
        from app import canonical_ingestion_store as canonical

        engine = SeamEngine()
        log = engine.log

        def record(name):
            def step(connection, **kwargs):
                log.append((name, connection.name))
                if name == "_admit_collection":
                    raise Stop()
                if name == "_retired_identical_replay":
                    return historical
                return None
            return step

        def check(conn, site, source):
            log.append(("check", conn.name, site, source_key(source)))
            if retired:
                raise SourceRetired(site, source_key(source), 5)

        patches = [patch.object(canonical.db, "ensure_database_schema"),
                   patch.object(canonical.db, "normalize_local_inventory_assets", return_value=[]),
                   patch.object(canonical.db, "get_engine", return_value=engine),
                   patch.object(store, "check_admission", side_effect=check),
                   patch.object(store, "journal_refusal", side_effect=lambda conn, refused, **kw: log.append(
                       ("journal", conn.name, refused.revision, kw)))]
        patches += [patch.object(canonical, name, side_effect=record(name)) for name in (
            "_verify_bound_credential", "_upsert_source", "_update_sensor_status", "_existing_replay",
            "_admit_collection", "_retired_identical_replay")]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        if retired and historical is not None:
            self.assertIs(canonical.persist_canonical_inventory(envelope=self.envelope(authority)), historical)
        else:
            with self.assertRaises(SourceRetired if retired else Stop):
                canonical.persist_canonical_inventory(envelope=self.envelope(authority))
        return [entry for entry in log if entry[0] != "sql"]

    def test_authenticated_sources_are_checked_after_credential_verification_before_any_write(self):
        for authority, route in (("authenticated-endpoint", "agents.inventory"),
                                 ("authenticated-passive-sensor", "observations.batches")):
            with self.subTest(authority=authority):
                key = "ingestion:src_" + "c" * 32
                self.assertEqual(self.run_persist(authority, retired=False), [
                    ("begin", "tx1"), ("_verify_bound_credential", "tx1"), ("check", "tx1", "site-a", key),
                    ("_upsert_source", "tx1"), ("_update_sensor_status", "tx1"), ("_existing_replay", "tx1"),
                    ("_admit_collection", "tx1"), ("rollback", "tx1")])
                # Retired: only the read-only historical lookup runs after the check; with no identical accepted
                # collection the write rolls back, then the refusal is journaled.
                self.assertEqual(self.run_persist(authority, retired=True), [
                    ("begin", "tx1"), ("_verify_bound_credential", "tx1"), ("check", "tx1", "site-a", key),
                    ("_retired_identical_replay", "tx1"), ("rollback", "tx1"), ("begin", "tx2"),
                    ("journal", "tx2", 5, dict(route_name=route, submission_sha256="d" * 64, item_count=2)),
                    ("commit", "tx2")])

    def test_only_an_identical_accepted_redelivery_escapes_a_retired_refusal_and_writes_nothing(self):
        ack = {"duplicate": True, "compatibility_collection_id": 7}
        for authority in ("authenticated-endpoint", "authenticated-passive-sensor"):
            with self.subTest(authority=authority):
                # Verification and the retirement lock precede the lookup; no source, heartbeat, replay audit,
                # admission or journal step runs, and the read-only transaction ends without a refusal.
                self.assertEqual(self.run_persist(authority, retired=True, historical=ack), [
                    ("begin", "tx1"), ("_verify_bound_credential", "tx1"),
                    ("check", "tx1", "site-a", "ingestion:src_" + "c" * 32),
                    ("_retired_identical_replay", "tx1"), ("commit", "tx1")])

    def test_the_retired_lookup_matches_exactly_and_only_reads(self):
        from types import SimpleNamespace

        from app import canonical_ingestion_store as canonical

        stored = {"canonical_collection_id": "col-1", "payload_sha256": "d" * 64, "compatibility_collection_id": 7,
                  "legacy_submission_id": None, "canonical_asset_count": 1, "evidence_count": 2,
                  "component_count": 0, "evaluation_state": "queued", "evaluation_asset_ids_json": ["a-1"],
                  "replay_count": 3}

        class Reader:
            def __init__(self, row):
                self.row, self.statements = row, []

            def execute(self, statement, params=None):
                self.statements.append(" ".join(str(statement).split()))
                row = self.row

                class Result:
                    def mappings(self):
                        return self

                    def one_or_none(self):
                        return row

                    def scalar_one(self):
                        return 41

                return Result()

        def envelope(**overrides):
            values = dict(source_id="src_" + "c" * 32, idempotency_key="batch-1", canonical_collection_id="col-1",
                          payload_sha256="d" * 64, adapter_type="endpoint-agent", site_id="site-a",
                          bound_identity_id="agt-1", original_identifier="batch-1")
            values.update(overrides)
            return SimpleNamespace(**values)

        reader = Reader(dict(stored))
        self.assertEqual(canonical._retired_identical_replay(reader, envelope=envelope()), {
            "duplicate": True, "compatibility_collection_id": 7, "legacy_submission_id": None,
            "endpoint_storage_id": 41, "normalized_asset_count": 1, "evidence_count": 2, "component_count": 0,
            "evaluation_state": "queued", "asset_ids": ["a-1"]})
        self.assertTrue(reader.statements)
        self.assertTrue(all(sql.startswith("SELECT ") and "FOR UPDATE" not in sql for sql in reader.statements),
                        reader.statements)
        # A changed digest, another collection ID, an unmapped or missing collection: refused, still read-only.
        for row, changed in ((stored, {"payload_sha256": "e" * 64}), (stored, {"canonical_collection_id": "col-2"}),
                             (dict(stored, compatibility_collection_id=None), {}), (None, {})):
            with self.subTest(row=row is not None, changed=changed):
                reader = Reader(None if row is None else dict(row))
                self.assertIsNone(canonical._retired_identical_replay(reader, envelope=envelope(**changed)))
                self.assertEqual(len(reader.statements), 1)
                self.assertTrue(reader.statements[0].startswith("SELECT "))

    def test_the_retired_branch_is_the_only_refusal_escape_and_admits_nothing(self):
        import ast
        import inspect

        from app import canonical_ingestion_store as canonical

        tree = ast.parse(inspect.getsource(canonical.persist_canonical_inventory))
        handlers = [node for node in ast.walk(tree) if isinstance(node, ast.ExceptHandler)]
        self.assertEqual([ast.unparse(h.type) for h in handlers], ["retirement.SourceRetired"])
        called = {node.func.id for node in ast.walk(handlers[0]) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Name)}
        self.assertEqual(called, {"_retired_identical_replay"})
        # The read-only helpers never write, emit replay audit or touch the journal.
        for helper in (canonical._retired_identical_replay, canonical._stored_collection,
                       canonical._replay_acknowledgement, canonical._is_identical):
            source = inspect.getsource(helper).upper()
            with self.subTest(helper=helper.__name__):
                for write in ("INSERT", "UPDATE ", "DELETE", "_EVENT(", "JOURNAL", "FOR UPDATE"):
                    self.assertNotIn(write, source)

    def test_claimed_identities_are_not_checked_or_journaled(self):
        for authority in ("legacy-collector", "untrusted-transitional"):
            with self.subTest(authority=authority):
                steps = self.run_persist(authority, retired=False)
                self.assertNotIn("check", [step[0] for step in steps])
                self.assertNotIn("journal", [step[0] for step in steps])

    def ingest_route(self, path, body, headers, ingest_patch):
        import json

        payload = json.dumps(body).encode()
        with ingest_patch:
            return call_app("POST", path, body=payload, headers=[
                ("content-type", "application/json"), ("content-length", str(len(payload))), *headers])

    def test_authenticated_ingestion_routes_answer_a_retired_source_with_a_fixed_refusal(self):
        from types import SimpleNamespace

        from app import main

        retired = patch.object(main, "ingest_canonical_inventory",
                               side_effect=SourceRetired("site-a", "ingestion:src_" + "c" * 32, 1))
        agent = SimpleNamespace(mode="bound-agent", site_id="site-a", agent_id="agt_" + "1" * 32,
                                credential_id="cred-1", deployment_id="dep-1")
        endpoint = {"schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": "batch-retired-0001",
                    "observed_at": datetime.now(timezone.utc).isoformat(), "inventory_mode": "partial",
                    "assets": [{"asset_id": "asset-1", "hostname": "asset-1.example.test"}]}
        with patch.object(main, "authenticate_agent_request", return_value=agent), \
                patch.object(main, "endpoint_envelope", return_value=None):
            status, _, payload = self.ingest_route("/api/v1/agents/inventory", endpoint,
                                                   [("x-openassetwatch-agent-credential", "credential")], retired)
        self.assertEqual((status, payload), (403, b'{"detail":"source retired"}'))


class RetirementLockOrder(unittest.TestCase):
    def test_a_change_takes_the_site_row_before_the_source_lock(self):
        # Canonical ingestion holds the site row and then the source lock; a change must take them in that order,
        # or its journal insert would wait on the site row while the ingestion waits on the source lock.
        calls = []

        class Conn:
            def execute(self, statement, params=None):
                calls.append(" ".join(str(statement).split()))
                raise Stop()

        with patch.object(store, "available", return_value=True), self.assertRaises(Stop):
            store.change(Conn(), "site-a", change(), actor_id="opr_" + "1" * 32)
        self.assertRegex(calls[0], r"^SELECT 1 FROM sites WHERE site_id=:site FOR KEY SHARE$")


class MigrationContract(unittest.TestCase):
    def test_reviewed_schema_is_registered_as_provisional_migration_0028(self):
        from app.schema_migrations import MIGRATION_DIRECTORY, discover_migrations

        registered = MIGRATION_DIRECTORY / "0028_source_retirement.sql"
        self.assertEqual(registered.read_bytes(), SCHEMA.read_bytes())
        self.assertFalse((MIGRATION_DIRECTORY / "0021_source_retirement.sql").exists())
        self.assertTrue(registered.read_bytes().startswith(
            b"-- Provisional lane-local migration 0026; the final number awaits central reconciliation.\n"))
        migrations = discover_migrations()
        # Serially placed: the provisional license policy migration 0029 follows this lane's 0028, then 0030 and 0031.
        self.assertEqual((migrations[27].version, migrations[27].name), (28, "source_retirement"))
        self.assertEqual((migrations[28].version, migrations[28].name), (29, "license_policy"))
        self.assertEqual([m.version for m in migrations], list(range(1, 32)))

    def test_canonical_verifier_parses_the_migration_contract(self):
        from app.schema_migrations import _normalize_sql_fragment, discover_migrations, schema_contract

        contract = schema_contract(discover_migrations())
        events = contract.columns["source_retirement_events"]
        self.assertEqual(set(events), {"site_id", "source_key", "revision", "action", "reason", "actor_id", "actor_role",
                                       "request_id", "request_sha256", "recorded_at"})
        self.assertEqual(set(contract.columns["source_retirement_refusals"]), {
            "refusal_id", "site_id", "source_key", "retirement_revision", "route_name", "submission_sha256",
            "item_count", "refused_at"})
        self.assertEqual(contract.primary_keys["source_retirement_events"], ("site_id", "source_key", "revision"))
        self.assertEqual(contract.primary_keys["source_retirement_refusals"], ("refusal_id",))
        site = (("site_id",), "sites", ("site_id",), "cascade")
        self.assertEqual(set(contract.foreign_keys["source_retirement_events"]), {site})
        self.assertEqual(set(contract.foreign_keys["source_retirement_refusals"]), {
            site, (("site_id", "source_key", "retirement_revision"), "source_retirement_events",
                   ("site_id", "source_key", "revision"), "no action")})
        self.assertIn(("site_id", "request_id"), contract.unique_constraints["source_retirement_events"])
        self.assertIn(_normalize_sql_fragment("(action = 'retired') = (mod(revision, 2) = 1)"),
                      contract.check_constraints["source_retirement_events"])
        for rendered in ("char_length(reason) >= 10", "char_length(reason) <= 500"):
            self.assertIn(_normalize_sql_fragment(rendered), contract.check_constraints["source_retirement_events"])
        self.assertIn("idx_source_retirement_refusals_source", contract.indexes)
        # Additive only: no existing table gains or changes a column.
        self.assertFalse({table for table, _ in contract.safely_addable_columns}
                         & {"source_retirement_events", "source_retirement_refusals"})

    def test_postgres_suite_uses_the_production_router_migration_and_seams(self):
        import ast

        path = Path(__file__).with_name("test_source_retirement_postgres.py")
        source = path.read_text(encoding="utf-8")
        ast.parse(source)
        for stand_in in ("add_api_route", "source_retirement_schema.sql", "exec_driver_sql(sql)",
                         "authenticate=lambda conn"):
            with self.subTest(stand_in=stand_in):
                self.assertNotIn(stand_in, source)


if __name__ == "__main__":
    unittest.main()
