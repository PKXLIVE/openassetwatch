"""AI data masking preview route (EXPERIMENTAL) without PostgreSQL.

``POST /api/v1/ai/masking/preview`` shows what the Advisor's model input for
one site would look like once masked. It takes the same gate as an Advisor
query: one operator session, a trusted ``Origin``, the session's CSRF token
and ``advisor.query`` on exactly one site. Nothing is sent to a model, no
provider is configured or contacted, the placeholder mapping is discarded,
and no masked value is returned, logged or audited.

These tests call the route as ``app.main`` registers it, through the real HTTP
stack with a stand-in session and stores. Every answer on the exact preview
path, early refusals included, is sent with ``Cache-Control: no-store``, and
its body is bounded before it is read.
``test_ai_masking_postgres`` covers real sessions, grants and audit rows.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import unittest
import urllib.request
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator
from unittest.mock import patch

from fastapi.routing import APIRoute

from app import main
from app.ai_advisor import MAX_PROVIDER_CONTEXT_CHARS, ReadOnlyHubTools
from app.ai_masking import MASKING_CLASSES, MAX_OPERATOR_TERMS, MAX_TERM_LENGTH, POLICY_VERSION
from app.ai_masking_api import (
    MAX_PREVIEW_BODY_BYTES,
    PREVIEW_PATH,
    PREVIEW_VERSION,
    MaskingPreviewResponse,
    _known,
)
from app.operator_access import CSRF_HEADER, SESSION_COOKIE, TRUSTED_ORIGINS_ENV
from app.operator_access_api import mark_protected_request
from tests.http_server import LiveServer
from tests.test_operator_advisor import ADMIN_TOKEN, NONCE, ORIGIN, TOKEN, Session, csrf_token

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
FINDING_A = "fnd_" + "a" * 32
FINDING_B = "fnd_" + "b" * 32
SECRET = "Zq8vR3nT6yW1pL4sK7dF0gH2jM5bX9cV"
# Every identifying value in the fixture. None may reach the masked output, a log record or the audit trail.
CANARIES = ("payroll-db01", "payroll-db01.corp.acme.test", "10.20.30.40", "00:1a:2b:3c:4d:5e", "Acme Paris HQ",
            "jdoe", "it@acme.test", "Paris Sensor", SECRET)
_DATABASE_ATTEMPTS: list[str] = []


def _no_database(engine: object, *_: object, **__: object) -> None:
    _DATABASE_ATTEMPTS.append(repr(engine))
    raise AssertionError("test_ai_masking_api must not reach a database")


def setUpModule() -> None:
    _DATABASE_ATTEMPTS.clear()
    guard = patch("sqlalchemy.engine.base.Engine.connect", _no_database)
    guard.start()
    unittest.addModuleCleanup(lambda: _DATABASE_ATTEMPTS and (_ for _ in ()).throw(
        AssertionError(f"{len(_DATABASE_ATTEMPTS)} database connection attempts")))
    unittest.addModuleCleanup(guard.stop)


def site_a_tools(*, sites: list[dict[str, Any]] | None = None) -> ReadOnlyHubTools:
    return ReadOnlyHubTools(
        now=NOW,
        sites=[{"site_id": "site-a", "name": "Acme Paris HQ", "description": "Main office"}] if sites is None else sites,
        sensors=[{"agent_id": "sensor-paris", "site_id": "site-a", "display_name": "Paris Sensor",
                  "agent_type": "network-sensor", "version": "1.0", "mode": "passive-network",
                  "last_seen_at": NOW}],
        assets=[{
            "asset_id": "payroll-db01", "site_id": "site-a", "hostname": "payroll-db01",
            "source_agent_id": "sensor-paris", "observed_at": NOW, "last_seen_at": NOW, "created_at": NOW,
            "source_authority": "authenticated-endpoint", "confidence": 0.9,
            "metadata": {"category": "server", "owner": "jdoe", "evidence": [
                {"protocol": "dns", "kind": "address-record",
                 "value": "payroll-db01.corp.acme.test=10.20.30.40", "confidence": 0.8},
                {"protocol": "dhcp", "kind": "lease", "value": "client 00:1A:2B:3C:4D:5E contact it@acme.test",
                 "confidence": 0.8},
                {"protocol": "http", "kind": "header", "value": f"Authorization: Bearer {SECRET}", "confidence": 0.5},
            ]},
        }],
        findings=[{
            "finding_id": FINDING_A, "site_id": "site-a", "asset_id": "payroll-db01", "sensor_id": None,
            "rule_id": "unknown-asset", "title": "Unknown asset requires review", "severity": "medium",
            "confidence": 0.9, "status": "active", "evidence_observed_at": NOW, "evidence_freshness": "fresh",
            "description": "payroll-db01 was seen without an owner", "recommendation": "Review it",
            "category": "inventory",
        }],
        asset_risks=[],
        site_risks=[],
    )


def _oversized_preview(*, declared: bool, cookie: bool) -> tuple[int, dict[str, str], bytes]:
    """One in-process exchange with a body one byte over the limit, declared or streamed in two parts.

    Driven without a socket, so an answer sent before the whole body is read cannot break the client's pipe.
    """

    size = MAX_PREVIEW_BODY_BYTES + 1
    headers = [(b"content-type", b"application/json"), (b"origin", ORIGIN.encode())]
    if declared:
        headers.append((b"content-length", str(size).encode()))
    if cookie:
        headers.append((b"cookie", f"{SESSION_COOKIE}={TOKEN}".encode()))
    pending = [b" " * (size // 2), b" " * (size - size // 2)]
    out: dict[str, Any] = {"body": b""}

    async def receive() -> dict[str, Any]:
        if pending:
            return {"type": "http.request", "body": pending.pop(0), "more_body": bool(pending)}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            out["status"] = message["status"]
            out["headers"] = {name.decode().lower(): value.decode() for name, value in message.get("headers", [])}
        elif message["type"] == "http.response.body":
            out["body"] += message.get("body", b"")

    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
             "method": "POST", "scheme": "http", "path": PREVIEW_PATH, "raw_path": PREVIEW_PATH.encode(),
             "query_string": b"", "root_path": "", "server": ("127.0.0.1", 80), "client": ("127.0.0.1", 50000),
             "headers": headers}
    asyncio.run(main.app(scope, receive, send))
    return out["status"], out["headers"], out["body"]


class LogCapture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.text: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.text.append(self.format(record))


@contextmanager
def captured_logs() -> Iterator[LogCapture]:
    handler = LogCapture()
    handler.setFormatter(logging.Formatter("%(name)s %(message)s %(exc_text)s"))
    root = logging.getLogger()
    level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield handler
    finally:
        root.removeHandler(handler)
        root.setLevel(level)


class MaskingPreviewRouteTests(unittest.TestCase):
    QUESTION = {"question": "Why is payroll-db01 at risk and who owns it?", "site_id": "site-a"}

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = cls.enterClassContext(LiveServer(main.app))

    def setUp(self) -> None:
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {TRUSTED_ORIGINS_ENV: ORIGIN, "OPENASSETWATCH_ADMIN_TOKEN": ""}))
        self.builder = stack.enter_context(patch("app.main.build_site_advisor_tools", return_value=site_a_tools()))
        self.findings = stack.enter_context(patch("app.main._finding_store"))
        self.findings.return_value.finding_site.side_effect = (
            lambda finding_id: {FINDING_A: "site-a", FINDING_B: "site-b"}.get(finding_id))
        self.findings.return_value.get_finding.side_effect = (
            lambda finding_id: {"finding_id": FINDING_A, "site_id": "site-a", "asset_id": "payroll-db01"}
            if finding_id == FINDING_A else None)
        # No provider may be configured, probed or contacted.
        self.local_transport = stack.enter_context(patch("app.ai_advisor.local_ai_request"))
        self.hosted_opener = stack.enter_context(patch("app.ai_advisor._hosted_provider_opener"))
        self.probe = stack.enter_context(patch("app.ai_advisor._probe_local_provider"))
        self.configured = stack.enter_context(patch("app.ai_advisor.configured_provider"))
        self.deployment = stack.enter_context(patch("app.operator_access_api.deployment_advisor"))

    # ----- helpers -------------------------------------------------------------

    def post(self, body: Any, *, session: bool = True, origin: str | None = ORIGIN, csrf: str | None | bool = True,
             admin_token: str | None = None, raw: bytes | None = None) -> tuple[int, Any, Any]:
        headers = {"Content-Type": "application/json"}
        if session:
            headers["Cookie"] = f"{SESSION_COOKIE}={TOKEN}"
        if origin:
            headers["Origin"] = origin
        if csrf is True:
            headers[CSRF_HEADER] = csrf_token(TOKEN, NONCE)
        elif isinstance(csrf, str):
            headers[CSRF_HEADER] = csrf
        if admin_token is not None:
            headers["X-OpenAssetWatch-Admin-Token"] = admin_token
        data = raw if raw is not None else json.dumps(body).encode()
        return self.server._send(urllib.request.Request(self.server.base + PREVIEW_PATH, data=data, method="POST",
                                                        headers=headers))

    def assertNoProvider(self) -> None:
        for mock in (self.local_transport, self.hosted_opener, self.probe, self.configured, self.deployment):
            mock.assert_not_called()

    def assertNothingRead(self) -> None:
        self.builder.assert_not_called()
        self.assertNoProvider()

    def assertNoCanary(self, text: str) -> None:
        for value in CANARIES:
            self.assertNotIn(value.casefold(), text.casefold(), value)

    def events(self, session: Session) -> list[dict[str, Any]]:
        return [call.kwargs for call in session.store.record_event.call_args_list]

    # ----- the operator gate ---------------------------------------------------

    def test_anonymous_and_token_only_requests_are_refused(self) -> None:
        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": ADMIN_TOKEN}), Session(administrator=True).active():
            anonymous = self.post(self.QUESTION, session=False, csrf=None)
            token_only = self.post(self.QUESTION, session=False, csrf=None, admin_token=ADMIN_TOKEN)
            mixed = self.post(self.QUESTION, admin_token=ADMIN_TOKEN)
        self.assertEqual((anonymous[0], anonymous[2].get("code")), (401, "authentication_required"))
        self.assertEqual((token_only[0], token_only[2].get("code")), (401, "authentication_required"))
        self.assertEqual((mixed[0], mixed[2].get("code")), (400, "ambiguous_principal"))
        for _, headers, _ in (anonymous, token_only, mixed):
            self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNothingRead()

    def test_origin_and_csrf_are_required(self) -> None:
        with Session(grants={"site-a": "responder"}).active():
            for arguments in ({"origin": None}, {"origin": "https://elsewhere.test"}, {"csrf": None},
                              {"csrf": "0" * 64}):
                with self.subTest(**{key: str(value) for key, value in arguments.items()}):
                    status, headers, body = self.post(self.QUESTION, **arguments)
                    self.assertEqual((status, body.get("code")), (403, "csrf_failed"))
                    self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNothingRead()

    def test_the_advisor_grant_on_exactly_one_site_is_required(self) -> None:
        session = Session(grants={"site-a": "viewer", "site-b": "responder"}, all_sites=("site-a", "site-b"))
        with session.active():
            viewer = self.post(self.QUESTION)
            no_site = self.post({"question": "Why is it at risk?"})
            foreign = self.post({**self.QUESTION, "site_id": "site-c"})
        self.assertEqual((viewer[0], viewer[2].get("code")), (403, "permission_denied"))
        self.assertEqual((no_site[0], no_site[2].get("code")), (400, "site_required"))
        self.assertEqual(foreign[0], 404)
        for _, headers, _ in (viewer, no_site, foreign):
            self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNothingRead()
        self.assertEqual(self.events(session), [])

    def test_a_foreign_or_missing_finding_and_a_foreign_asset_are_refused_alike(self) -> None:
        with Session(grants={"site-a": "responder"}).active():
            foreign = self.post({**self.QUESTION, "finding_id": FINDING_B})
            missing = self.post({**self.QUESTION, "finding_id": "fnd_" + "0" * 32})
            asset = self.post({**self.QUESTION, "asset_id": "not-in-site-a"})
            # A finding outside the granted site is never loaded.
            self.findings.return_value.get_finding.assert_not_called()
            mismatch = self.post({**self.QUESTION, "finding_id": FINDING_A, "asset_id": "other"})
        self.assertEqual((foreign[0], foreign[2]), (missing[0], missing[2]))
        self.assertEqual(foreign[0], 404)
        self.assertEqual(asset[0], 404)
        self.assertEqual((mismatch[0], mismatch[2].get("code")), (400, "ambiguous_scope"))
        self.assertNoProvider()

    def test_unexpected_fields_are_refused(self) -> None:
        with Session(grants={"site-a": "responder"}).active():
            for extra in ({"tenant_id": "site-b"}, {"provider": "openai-compatible"}, {"send": True}):
                status, headers, _ = self.post({**self.QUESTION, **extra})
                self.assertEqual(status, 422, extra)
                self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNothingRead()

    def test_a_refused_body_echoes_nothing_and_is_never_a_server_error(self) -> None:
        # The default refusal echoes the input, and input it cannot encode becomes a logged server error.
        session = Session(grants={"site-a": "responder"})
        canary = "payroll-db01.corp.acme.test"
        cases = {
            "too_long": json.dumps({"question": (canary + " ") * 20, "site_id": "site-a"}).encode(),
            "lone_surrogate": json.dumps({"question": "Why is \ud800 " + canary + " at risk?",
                                          "site_id": "site-a"}).encode(),  # ASCII-escaped lone surrogate
            "bad_asset": json.dumps({"question": "Why is it at risk?", "site_id": "site-a",
                                     "asset_id": canary + "x" * 200}).encode(),
        }
        server_log = logging.getLogger("uvicorn.error")  # does not propagate to the root logger
        with captured_logs() as logs, session.active():
            server_log.addHandler(logs)
            self.addCleanup(server_log.removeHandler, logs)
            for name, raw in cases.items():
                for signed_in in (True, False):
                    with self.subTest(case=name, signed_in=signed_in):
                        status, headers, body = self.post(None, raw=raw, session=signed_in,
                                                          csrf=True if signed_in else None)
                        self.assertEqual((status, headers.get("Cache-Control")), (422, "no-store"))
                        self.assertEqual(body, {"detail": "the masking preview request is invalid",
                                                "code": "invalid_request"})
        self.assertNotIn(canary.casefold(), "\n".join(logs.text).casefold())
        self.assertNothingRead()
        self.assertEqual(self.events(session), [])

    # ----- registration and early refusals --------------------------------------

    def test_the_preview_is_registered_once_flat_with_its_gate_and_contract(self) -> None:
        mounted = [route for route in main.app.routes if getattr(route, "path", None) == PREVIEW_PATH]
        self.assertEqual(len(mounted), 1)
        route = mounted[0]
        self.assertIsInstance(route, APIRoute)
        self.assertEqual(route.methods, {"POST"})
        self.assertIs(route.response_model, MaskingPreviewResponse)
        self.assertIn(mark_protected_request, [dependency.dependency for dependency in route.dependencies])
        # Mounted flat, so route inventories that read app.routes see it.
        self.assertTrue(all(hasattr(item, "path") for item in main.app.routes))

    def test_one_validation_handler_answers_the_preview_and_delegates_every_other_path(self) -> None:
        # One handler is kept per exception class. The preview's exact path gets its own fixed refusal, My Work paths
        # keep My Work's fixed refusal, and every other path, the preview's slash alias included, keeps the default.
        from fastapi.exception_handlers import request_validation_exception_handler
        from fastapi.exceptions import RequestValidationError
        from starlette.requests import Request

        from app import my_work_api

        handler = main.app.exception_handlers[RequestValidationError]
        error = RequestValidationError([{"type": "missing", "loc": ("body", "question"), "msg": "Field required",
                                         "input": "SENTINEL-W"}])

        def answer(path: str, respond: Any) -> tuple[int, str | None, Any]:
            request = Request({"type": "http", "method": "POST", "path": path, "headers": [], "query_string": b""})
            response = asyncio.run(respond(request, error))
            return response.status_code, response.headers.get("cache-control"), json.loads(response.body)

        self.assertEqual(answer(PREVIEW_PATH, handler),
                         (422, "no-store", {"detail": "the masking preview request is invalid",
                                            "code": "invalid_request"}))
        for path in ("/api/v1/my-work", "/api/v1/sites/site-a/work-assignments/x/assign"):
            with self.subTest(path=path):
                self.assertEqual(answer(path, handler), (422, "no-store", my_work_api.INVALID_REQUEST))
        for path in ("/api/v1/ai/advisor/query", PREVIEW_PATH + "/"):
            with self.subTest(path=path):
                default = answer(path, request_validation_exception_handler)
                self.assertEqual(answer(path, handler), default)
                self.assertEqual(default[:2], (422, None))

    def test_early_refusals_on_the_preview_path_are_no_store_and_read_nothing(self) -> None:
        session = Session(grants={"site-a": "responder"})
        with session.active():
            # Refused while the body is decoded, before any route dependency runs.
            malformed = self.post(None, raw=b'{"question": ')
            wrong_method = self.server.exchange("GET", PREVIEW_PATH, session=True)
            oversized = []
            for declared in (True, False):
                for cookie in (True, False):
                    with self.subTest(declared=declared, cookie=cookie):
                        status, headers, body = _oversized_preview(declared=declared, cookie=cookie)
                        self.assertEqual((status, json.loads(body)), (413, {"detail": "request body is too large"}))
                        oversized.append(headers)
        self.assertEqual(malformed[0], 422)
        self.assertEqual(wrong_method[0], 405)
        for headers in (malformed[1], wrong_method[1]):
            self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual([headers.get("cache-control") for headers in oversized], ["no-store"] * 4)
        self.assertNothingRead()
        self.assertEqual(self.events(session), [])

    def test_the_largest_valid_request_fits_the_body_limit(self) -> None:
        wide = "\U0001F512"  # Four bytes in UTF-8 and twelve once escaped as a JSON surrogate pair.
        terms = [f"{index:03d}" + wide * (MAX_TERM_LENGTH - 3) for index in range(MAX_OPERATOR_TERMS)]
        body = {"question": "Q" + wide * 499, "previous_question": "P" + wide * 499, "site_id": "site-a",
                "policy": {"version": POLICY_VERSION, "operator_terms": terms}}
        raw = json.dumps(body).encode()  # ASCII-escaped, the largest encoding of this request.
        self.assertLess(len(raw), MAX_PREVIEW_BODY_BYTES)
        with Session(grants={"site-a": "responder"}).active():
            status, headers, reply = self.post(None, raw=raw)
        self.assertEqual(status, 200, reply)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(reply["policy"]["operator_term_count"], MAX_OPERATOR_TERMS)

    # ----- policy ---------------------------------------------------------------

    def test_an_unknown_or_unmasking_policy_fails_closed_before_any_read(self) -> None:
        session = Session(grants={"site-a": "responder"})
        cases = (
            ({"version": "oaw.ai-masking.policy.v0"}, "masking_policy_unknown"),
            ({"version": POLICY_VERSION, "classes": {"everything": False}}, "masking_policy_unknown"),
            ({"version": POLICY_VERSION, "classes": {"secrets": False}}, "masking_policy_locked"),
            ({"version": POLICY_VERSION, "classes": {"hostnames": "no"}}, "masking_policy_invalid"),
        )
        with session.active():
            for policy, code in cases:
                with self.subTest(code=code):
                    status, headers, body = self.post({**self.QUESTION, "policy": policy})
                    self.assertEqual((status, body.get("code")), (400, code))
                    self.assertEqual(headers["Cache-Control"], "no-store")
                    self.assertNotIn("question", body)
        self.assertNothingRead()
        self.assertEqual([(event["event_type"], event["outcome"]) for event in self.events(session)],
                         [("advisor-masking-preview", "refused")] * len(cases))

    # ----- the preview ----------------------------------------------------------

    def test_an_entitled_responder_sees_masked_input_and_nothing_is_sent(self) -> None:
        session = Session(grants={"site-a": "responder"})
        with captured_logs() as logs, session.active():
            status, headers, body = self.post(self.QUESTION)
        self.assertEqual(status, 200, body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(body["preview_version"], PREVIEW_VERSION)
        self.assertEqual(body["status"], "experimental")
        self.assertEqual(body["site_id"], "site-a")
        self.assertEqual((body["sent_to_model"], body["mapping_retained"], body["applied_to_advisor_runs"]),
                         (False, False, False))
        self.builder.assert_called_once_with("site-a", administrator=False, finding=None)
        self.assertNoProvider()
        self.assertNoCanary(body["question"] + body["context"] + json.dumps(body["placeholders"]))
        self.assertRegex(body["question"], r"^Why is HOST_1 at risk and who owns it\?$")
        context = json.loads(body["context"])
        self.assertIn("tool_results", context)
        self.assertEqual(body["context_chars"], len(body["context"]))
        self.assertEqual(body["provider_context_limit"], MAX_PROVIDER_CONTEXT_CHARS)
        self.assertTrue(body["within_provider_limit"])
        for item in body["placeholders"]:
            self.assertEqual(set(item) - {"kind"}, {"token", "masking_class"})
            self.assertIn(item["masking_class"], (*MASKING_CLASSES, "reserved"))
        classes = {item["masking_class"] for item in body["placeholders"]}
        # The Advisor projection carries no owner field, so no user name reaches the model input here.
        self.assertTrue({"hostnames", "ip_addresses", "hardware_addresses", "email_addresses",
                         "asset_identifiers", "site_names", "secrets"} <= classes, classes)
        self.assertEqual(body["class_counts"], {name: sum(1 for item in body["placeholders"]
                                                          if item["masking_class"] == name) for name in classes})
        self.assertEqual(body["policy"]["version"], POLICY_VERSION)
        self.assertEqual([(item["masking_class"], item["masked"], item["locked"]) for item in body["policy"]["classes"]],
                         [(name, True, name == "secrets") for name in MASKING_CLASSES])
        self.assertIn("findings_by_site", body["tools_used"])
        self.assertTrue(body["limitations"])
        events = self.events(session)
        self.assertEqual([(event["event_type"], event["outcome"], event["site_id"]) for event in events],
                         [("advisor-masking-preview", "succeeded", "site-a")])
        self.assertNoCanary(json.dumps(events, default=str))
        self.assertNoCanary("\n".join(logs.text))

    def test_the_same_request_gives_the_same_preview(self) -> None:
        with Session(grants={"site-a": "responder"}).active():
            first = self.post(self.QUESTION)
            second = self.post(self.QUESTION)
        self.assertEqual(first[0], 200)
        self.assertEqual(first[2], second[2])

    def test_a_policy_switch_leaves_its_class_readable_and_terms_are_masked(self) -> None:
        policy = {"version": POLICY_VERSION, "classes": {"ip_addresses": False},
                  "operator_terms": ["Main office"]}
        with Session(grants={"site-a": "responder"}).active():
            status, _, body = self.post({**self.QUESTION, "question": "Is the Main office address 10.20.30.40 safe?",
                                         "policy": policy})
        self.assertEqual(status, 200, body)
        self.assertIn("10.20.30.40", body["question"])
        self.assertNotIn("Main office", body["question"] + body["context"])
        self.assertEqual(body["policy"]["operator_term_count"], 1)
        self.assertNotIn("Main office", json.dumps(body["policy"]))
        self.assertIn(("ip_addresses", False, False),
                      [(item["masking_class"], item["masked"], item["locked"]) for item in body["policy"]["classes"]])

    def test_a_selected_finding_is_previewed_in_its_own_scope(self) -> None:
        with Session(grants={"site-a": "responder"}).active():
            status, _, body = self.post({**self.QUESTION, "finding_id": FINDING_A})
        self.assertEqual(status, 200, body)
        self.builder.assert_called_once_with(
            "site-a", administrator=False,
            finding={"finding_id": FINDING_A, "site_id": "site-a", "asset_id": "payroll-db01"})
        scope = json.loads(body["context"])["scope"]
        self.assertEqual(scope["finding_id"], FINDING_A)
        self.assertRegex(scope["asset_id"], r"^HOST_\d+$")

    def test_without_the_site_record_the_preview_fails_closed(self) -> None:
        self.builder.return_value = site_a_tools(sites=[])
        session = Session(grants={"site-a": "responder"})
        with session.active():
            status, headers, body = self.post(self.QUESTION)
        self.assertEqual((status, body.get("code")), (422, "masking_context_incomplete"))
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("question", body)
        self.assertEqual([(event["event_type"], event["outcome"]) for event in self.events(session)],
                         [("advisor-masking-preview", "refused")])

    def test_a_masking_failure_discloses_nothing(self) -> None:
        session = Session(grants={"site-a": "responder"})
        with captured_logs() as logs, session.active(), \
                patch("app.ai_masking._replace_values", side_effect=lambda text, state: text):
            status, headers, body = self.post(self.QUESTION)
        self.assertEqual((status, body.get("code")), (500, "masking_verification_failed"))
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNoCanary(json.dumps(body))
        self.assertNoCanary("\n".join(logs.text))
        events = self.events(session)
        self.assertEqual([(event["event_type"], event["outcome"]) for event in events],
                         [("advisor-masking-preview", "refused")])
        self.assertIn("masking_verification_failed", events[0]["reason"])

    def test_an_unexpected_masking_error_is_a_value_free_audited_refusal(self) -> None:
        session = Session(grants={"site-a": "responder"})
        with captured_logs() as logs, session.active(), \
                patch("app.ai_masking_api.mask_model_input", side_effect=KeyError("payroll-db01.corp.acme.test")):
            status, headers, body = self.post(self.QUESTION)
        self.assertEqual((status, body.get("code")), (500, "masking_verification_failed"))
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("question", body)
        self.assertNoCanary(json.dumps(body))
        self.assertNoCanary("\n".join(logs.text))
        events = self.events(session)
        self.assertEqual([(event["event_type"], event["outcome"]) for event in events],
                         [("advisor-masking-preview", "refused")])
        self.assertNoCanary(json.dumps(events, default=str))

    def test_access_lost_before_disclosure_withholds_the_preview(self) -> None:
        session = Session(grants={"site-a": "responder"})

        def revoke(*args: Any, **kwargs: Any) -> ReadOnlyHubTools:
            session.grants.clear()
            return site_a_tools()

        self.builder.side_effect = revoke
        with session.active():
            status, headers, body = self.post(self.QUESTION)
        self.assertEqual(status, 404)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("question", body)
        self.assertEqual([(event["event_type"], event["outcome"]) for event in self.events(session)],
                         [("advisor-masking-preview", "refused")])

    def test_an_administrator_names_one_site_and_keeps_the_administrator_projection(self) -> None:
        with Session(administrator=True).active():
            status, _, body = self.post(self.QUESTION)
        self.assertEqual(status, 200, body)
        self.builder.assert_called_once_with("site-a", administrator=True, finding=None)

    def test_the_preview_module_has_no_network_path(self) -> None:
        import app.ai_masking as engine
        import app.ai_masking_api as api

        for module in (engine, api):
            with open(module.__file__, encoding="utf-8") as handle:
                source = handle.read()
            for name in ("local_ai_transport", "local_ai_request", "urllib", "http.client", "socket", "requests",
                         "httpx", "configured_provider", "deployment_advisor", "operator_advisor_provider",
                         "logging", "print("):
                self.assertNotIn(name, source, f"{module.__name__} must not use {name}")


class KnownIdentifierTests(unittest.TestCase):
    def test_the_site_and_its_records_seed_the_values_to_mask(self) -> None:
        known = _known(site_a_tools(), "site-a")
        for pair in (("site_names", "site-a"), ("site_names", "Acme Paris HQ"), ("site_names", "Main office"),
                     ("asset_identifiers", "payroll-db01"), ("hostnames", "payroll-db01"),
                     ("asset_identifiers", "sensor-paris"), ("asset_identifiers", "Paris Sensor")):
            self.assertIn(pair, known)

    def test_a_site_without_records_still_masks_its_own_identifier(self) -> None:
        tools = site_a_tools()
        tools.assets, tools.sensors, tools.findings = [], [], []
        self.assertEqual(_known(tools, "site-a"),
                         [("site_names", "site-a"), ("site_names", "Acme Paris HQ"), ("site_names", "Main office")])


if __name__ == "__main__":
    unittest.main()
