"""Authenticated deterministic Advisor queries (A1): route contract without PostgreSQL.

``POST /api/v1/ai/advisor/query`` takes one operator session, a trusted
``Origin`` and the session's CSRF token, and ``advisor.query`` on exactly one
selected site. The shared administrative token is never a credential here.
Evidence is read for that site only, before any limit, and the answer is
produced by the deterministic local provider.

These tests run through the real HTTP stack with a stand-in session and
stores, and never reach a database. ``test_operator_access_postgres`` covers
real sessions, grants and data.
"""

from __future__ import annotations

import json
import os
import unittest
import urllib.request
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator
from unittest.mock import Mock, patch

from app import main
from app.ai_advisor import ReadOnlyHubTools
from app.operator_access import CSRF_HEADER, SESSION_COOKIE, TRUSTED_ORIGINS_ENV, OperatorAccessError, csrf_token
from tests.http_server import LiveServer

PATH = "/api/v1/ai/advisor/query"
ORIGIN = "https://oaw.test"
TOKEN = "fixture-session-token"
NONCE = "fixture-nonce"
ADMIN_TOKEN = "test-admin-token"
OPERATOR_ID = "opr_" + "1" * 32
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
FINDING_A = "fnd_" + "a" * 32
FINDING_B = "fnd_" + "b" * 32
MISSING_FINDING = "fnd_" + "0" * 32

_DATABASE_ATTEMPTS: list[str] = []


def _no_database(engine: object, *_: object, **__: object) -> None:
    _DATABASE_ATTEMPTS.append(repr(engine))
    raise AssertionError("test_operator_advisor must not reach a database")


def setUpModule() -> None:
    _DATABASE_ATTEMPTS.clear()
    guard = patch("sqlalchemy.engine.base.Engine.connect", _no_database)
    guard.start()
    unittest.addModuleCleanup(lambda: _DATABASE_ATTEMPTS and (_ for _ in ()).throw(
        AssertionError(f"{len(_DATABASE_ATTEMPTS)} database connection attempts")))
    unittest.addModuleCleanup(guard.stop)


def site_a_tools() -> ReadOnlyHubTools:
    """What the scoped builder returns for site-a: site-a rows only, no feed administration data."""

    return ReadOnlyHubTools(
        now=NOW,
        sites=[{"site_id": "site-a", "name": "Site A"}],
        sensors=[],
        assets=[{
            "asset_id": "shared-host", "site_id": "site-a", "hostname": "shared-host",
            "observed_at": NOW, "last_seen_at": NOW, "created_at": NOW, "confidence": 0.9,
            "metadata": {"category": "server"},
        }],
        findings=[{
            "finding_id": FINDING_A, "site_id": "site-a", "asset_id": "shared-host", "sensor_id": None,
            "rule_id": "unknown-asset", "title": "Unknown asset requires review", "severity": "medium",
            "confidence": 0.9, "status": "active", "evidence_observed_at": NOW, "evidence_freshness": "fresh",
            "description": "fixture", "recommendation": "fixture", "category": "inventory",
        }],
        asset_risks=[],
        site_risks=[],
    )


class Session:
    """A stand-in operator session and grant store for the route's gate."""

    def __init__(self, *, administrator: bool = False, grants: dict[str, str] | None = None,
                 all_sites: tuple[str, ...] = ("site-a", "site-b")) -> None:
        self.administrator = administrator
        self.grants = dict(grants or {})
        self.all_sites = all_sites
        self.expired = False
        self.store = Mock()
        self.store.advisor_configuration.return_value = {"provider": "demo", "model": None, "revision": 1}
        self.store.view_sites.side_effect = self.view_sites

    def view_sites(self, operator_id: str, administrator: bool) -> list[dict[str, str]]:
        if administrator:
            return [{"site_id": site, "name": site, "role": "reviewer"} for site in self.all_sites]
        return [{"site_id": site, "name": site, "role": role} for site, role in self.grants.items()]

    def resolve(self, request: Any, **_: object) -> dict[str, Any]:
        if not request.cookies.get(SESSION_COOKIE):
            raise OperatorAccessError(401, "authentication_required", "sign in to continue")
        if self.expired:
            raise OperatorAccessError(401, "session_expired", "the session has ended; sign in again")
        return {"operator_id": OPERATOR_ID, "session_id": "ses_" + "1" * 32, "administrator": self.administrator,
                "must_change_password": False, "token": TOKEN, "csrf_nonce": NONCE}

    @contextmanager
    def active(self) -> Iterator[None]:
        with patch("app.operator_access_api._session", side_effect=self.resolve), \
                patch("app.operator_access_api._activity"), \
                patch("app.operator_access_api._store", return_value=self.store):
            yield


class AdvisorRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = cls.enterClassContext(LiveServer(main.app))

    def setUp(self) -> None:
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {TRUSTED_ORIGINS_ENV: ORIGIN, "OPENASSETWATCH_ADMIN_TOKEN": ""}))
        self.builder = stack.enter_context(patch("app.main.build_site_advisor_tools", return_value=site_a_tools()))
        self.global_builder = stack.enter_context(patch("app.main.build_read_only_hub_tools"))
        self.audit = stack.enter_context(patch("app.main.record_ai_advisor_run"))
        self.finding_site = stack.enter_context(patch("app.main._finding_store"))
        self.finding_site.return_value.finding_site.side_effect = (
            lambda finding_id: {FINDING_A: "site-a", FINDING_B: "site-b"}.get(finding_id))
        self.finding_site.return_value.get_finding.return_value = None
        # Every provider transport: none may be used by this route.
        self.local_transport = stack.enter_context(patch("app.ai_advisor.local_ai_request"))
        self.hosted_opener = stack.enter_context(patch("app.ai_advisor._hosted_provider_opener"))
        self.probe = stack.enter_context(patch("app.ai_advisor._probe_local_provider"))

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
        return self.server._send(urllib.request.Request(self.server.base + PATH, data=data, method="POST",
                                                        headers=headers))

    def assertNothingRead(self) -> None:
        self.builder.assert_not_called()
        self.global_builder.assert_not_called()
        self.audit.assert_not_called()
        self.assertNoTransport()

    def assertNoTransport(self) -> None:
        self.local_transport.assert_not_called()
        self.hosted_opener.assert_not_called()
        self.probe.assert_not_called()

    QUESTION = {"question": "Summarize the findings for this site.", "site_id": "site-a"}

    # ----- authentication, origin and CSRF ----------------------------------------

    def test_anonymous_with_the_administrative_token_unset_is_refused(self) -> None:
        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": ""}), Session(grants={"site-a": "responder"}).active():
            status, headers, body = self.post(self.QUESTION, session=False, csrf=None)
        self.assertEqual((status, body.get("code")), (401, "authentication_required"))
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNothingRead()

    def test_the_administrative_token_alone_is_not_a_credential(self) -> None:
        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": ADMIN_TOKEN}), \
                Session(administrator=True).active():
            alone = self.post(self.QUESTION, session=False, csrf=None, admin_token=ADMIN_TOKEN)
            mixed = self.post(self.QUESTION, admin_token=ADMIN_TOKEN)
        self.assertEqual((alone[0], alone[2].get("code")), (401, "authentication_required"))
        self.assertEqual((mixed[0], mixed[2].get("code")), (400, "ambiguous_principal"))
        for status, headers, _ in (alone, mixed):
            self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNothingRead()

    def test_origin_and_csrf_are_required(self) -> None:
        cases = (
            ({"origin": None}, 403, "csrf_failed"),
            ({"origin": "https://elsewhere.test"}, 403, "csrf_failed"),
            ({"csrf": None}, 403, "csrf_failed"),
            ({"csrf": "0" * 64}, 403, "csrf_failed"),
        )
        with Session(grants={"site-a": "responder"}).active():
            for arguments, status, code in cases:
                with self.subTest(**{key: str(value) for key, value in arguments.items()}):
                    reply_status, headers, body = self.post(self.QUESTION, **arguments)
                    self.assertEqual((reply_status, body.get("code")), (status, code))
                    self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNothingRead()

    def test_an_ended_session_is_refused(self) -> None:
        session = Session(grants={"site-a": "responder"})
        session.expired = True
        with session.active():
            status, headers, body = self.post(self.QUESTION)
        self.assertEqual((status, body.get("code")), (401, "session_expired"))
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNothingRead()

    # ----- request contract ----------------------------------------------------------

    def test_a_request_cannot_supply_credentials_endpoints_tools_or_provider_settings(self) -> None:
        with Session(grants={"site-a": "responder"}).active():
            for field, value in (("admin_token", ADMIN_TOKEN), ("api_key", "secret"), ("base_url", "http://x.test"),
                                 ("endpoint", "http://x.test"), ("provider", "openai-compatible"),
                                 ("tools", ["advisory_feed_status"]), ("tool_names", ["kev_catalog_status"]),
                                 ("model", "any"), ("site_ids", ["site-a", "site-b"])):
                with self.subTest(field=field):
                    status, headers, _ = self.post({**self.QUESTION, field: value})
                    self.assertEqual(status, 422)
                    self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNothingRead()

    def test_exactly_one_site_must_be_selected_even_by_an_administrator(self) -> None:
        for session in (Session(grants={"site-a": "responder"}), Session(administrator=True)):
            with self.subTest(administrator=session.administrator), session.active():
                status, headers, body = self.post({"question": "Summarize the findings."})
                self.assertEqual((status, body.get("code")), (400, "site_required"))
                self.assertEqual(headers["Cache-Control"], "no-store")
                blank = self.post({"question": "Summarize the findings.", "site_id": ""})
                self.assertEqual(blank[0], 422)
                self.assertEqual(blank[1]["Cache-Control"], "no-store")
        self.assertNothingRead()

    # ----- site entitlement ------------------------------------------------------------

    def test_a_viewer_is_refused_and_foreign_sites_match_unknown_sites(self) -> None:
        with Session(grants={"site-a": "viewer"}).active():
            viewer = self.post(self.QUESTION)
        self.assertEqual((viewer[0], viewer[2].get("code")), (403, "permission_denied"))
        with Session(grants={"site-a": "responder"}).active():
            foreign = self.post({**self.QUESTION, "site_id": "site-b"})
            unknown = self.post({**self.QUESTION, "site_id": "nowhere"})
        with Session(administrator=True).active():
            admin_unknown = self.post({**self.QUESTION, "site_id": "nowhere"})
        self.assertEqual(foreign[0], 404)
        for reply in (unknown, admin_unknown):
            self.assertEqual((reply[0], reply[2]), (foreign[0], foreign[2]))
        for reply in (viewer, foreign, unknown, admin_unknown):
            self.assertEqual(reply[1]["Cache-Control"], "no-store")
        self.assertNothingRead()

    def test_an_entitled_responder_gets_in_scope_deterministic_evidence(self) -> None:
        session = Session(grants={"site-a": "responder", "site-b": "viewer"})
        with session.active():
            status, headers, body = self.post(self.QUESTION)
        self.assertEqual(status, 200, body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.builder.assert_called_once_with("site-a", administrator=False, finding=None)
        self.global_builder.assert_not_called()
        self.assertTrue(body["evidence"])
        self.assertEqual({item["site_id"] for item in body["evidence"]}, {"site-a"})
        self.assertEqual(body["affected_sites"], ["site-a"])
        self.assertEqual((body["provider"], body["mode"], body["advisory_only"]), ("demo", "demo", True))
        self.assertEqual(self.audit.call_args.kwargs["site_id"], "site-a")
        event = session.store.record_event.call_args.kwargs
        self.assertEqual((event["event_type"], event["outcome"], event["operator_id"], event["site_id"]),
                         ("advisor-query", "succeeded", OPERATOR_ID, "site-a"))
        self.assertIn(body["run_id"], event["reason"])
        self.assertNoTransport()

    def test_an_administrator_uses_global_semantics_for_one_selected_site(self) -> None:
        with Session(administrator=True).active():
            status, _, body = self.post({**self.QUESTION, "site_id": "site-a"})
        self.assertEqual(status, 200, body)
        self.builder.assert_called_once_with("site-a", administrator=True, finding=None)

    def test_a_configured_hosted_or_local_provider_is_never_called(self) -> None:
        environment = {"OPENASSETWATCH_AI_PROVIDER": "openai-compatible", "OPENASSETWATCH_AI_EXTERNAL_ENABLED": "true",
                       "OPENASSETWATCH_AI_BASE_URL": "https://provider.test/v1", "OPENASSETWATCH_AI_API_KEY": "secret",
                       "OPENASSETWATCH_AI_MODEL": "fixture"}
        with patch.dict(os.environ, environment), Session(grants={"site-a": "responder"}).active():
            status, _, body = self.post(self.QUESTION)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["mode"], "demo")
        self.assertNotIn("secret", json.dumps(body))
        self.assertNoTransport()

    # ----- object selectors --------------------------------------------------------------

    def test_an_asset_outside_the_site_is_refused_like_a_missing_one(self) -> None:
        with Session(grants={"site-a": "responder"}).active():
            known = self.post({**self.QUESTION, "asset_id": "shared-host"})
            foreign = self.post({**self.QUESTION, "asset_id": "site-b-only-host"})
            missing = self.post({**self.QUESTION, "asset_id": "no-such-host"})
        self.assertEqual(known[0], 200, known[2])
        self.assertEqual({item["asset_id"] for item in known[2]["evidence"]} - {None}, {"shared-host"})
        self.assertEqual(foreign[0], 404)
        self.assertEqual((foreign[0], foreign[2]), (missing[0], missing[2]))
        self.assertEqual(foreign[1]["Cache-Control"], "no-store")

    def test_a_finding_outside_the_site_is_refused_like_a_missing_one(self) -> None:
        with Session(grants={"site-a": "responder"}).active():
            foreign = self.post({**self.QUESTION, "finding_id": FINDING_B})
            missing = self.post({**self.QUESTION, "finding_id": MISSING_FINDING})
        self.assertEqual(foreign[0], 404)
        self.assertEqual((foreign[0], foreign[2]), (missing[0], missing[2]))
        self.assertEqual(foreign[1]["Cache-Control"], "no-store")
        self.builder.assert_not_called()

    def test_a_finding_in_the_site_selects_that_finding(self) -> None:
        record = dict(site_a_tools().findings[0])
        self.finding_site.return_value.get_finding.return_value = {**record, "status": "active"}
        with Session(grants={"site-a": "responder"}).active():
            status, _, body = self.post({**self.QUESTION, "finding_id": FINDING_A})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.builder.call_args.kwargs["finding"]["finding_id"], FINDING_A)
        self.assertEqual(body["evidence"][0]["finding_id"], FINDING_A)

    def test_a_finding_and_a_different_asset_are_ambiguous(self) -> None:
        self.finding_site.return_value.get_finding.return_value = dict(site_a_tools().findings[0])
        with Session(grants={"site-a": "responder"}).active():
            status, headers, body = self.post({**self.QUESTION, "finding_id": FINDING_A, "asset_id": "other-host"})
        self.assertEqual((status, body.get("code")), (400, "ambiguous_scope"))
        self.assertEqual(headers["Cache-Control"], "no-store")

    # ----- re-authorization before disclosure ---------------------------------------------

    def test_a_grant_revoked_before_disclosure_withholds_the_answer(self) -> None:
        session = Session(grants={"site-a": "responder"})

        def revoke_during_generation(**kwargs: Any) -> Any:
            session.grants.clear()
            from app.ai_advisor import run_advisor
            return run_advisor(**kwargs)

        with patch("app.main.run_advisor", side_effect=revoke_during_generation), session.active():
            status, headers, body = self.post(self.QUESTION)
        self.assertEqual(status, 404)
        self.assertEqual(body, {"detail": "site not found"})
        self.assertEqual(headers["Cache-Control"], "no-store")
        event = session.store.record_event.call_args.kwargs
        self.assertEqual((event["outcome"], event["site_id"]), ("refused", "site-a"))
        self.assertNoTransport()

    def test_a_session_ended_before_disclosure_withholds_the_answer(self) -> None:
        session = Session(grants={"site-a": "responder"})

        def expire_during_generation(**kwargs: Any) -> Any:
            session.expired = True
            from app.ai_advisor import run_advisor
            return run_advisor(**kwargs)

        with patch("app.main.run_advisor", side_effect=expire_during_generation), session.active():
            status, headers, body = self.post(self.QUESTION)
        self.assertEqual((status, body.get("code")), (401, "session_expired"))
        self.assertNotIn("answer", body)
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_a_selected_sensor_finding_is_answered_even_when_the_question_names_an_asset(self) -> None:
        sensor_finding = {
            "finding_id": FINDING_A, "site_id": "site-a", "asset_id": None, "sensor_id": "sensor-1",
            "rule_id": "sensor-offline", "title": "Sensor stopped reporting", "severity": "low", "confidence": 0.8,
            "status": "active", "evidence_observed_at": NOW, "evidence_freshness": "fresh", "category": "sensor",
        }
        tools = site_a_tools()
        tools = ReadOnlyHubTools(
            now=NOW, sites=tools.sites, sensors=[],
            assets=[{**tools.assets[0], "source_authority": "authenticated-endpoint"}],
            findings=[sensor_finding], asset_risks=[], site_risks=[],
        )
        self.builder.return_value = tools
        self.finding_site.return_value.get_finding.return_value = sensor_finding
        with Session(grants={"site-a": "responder"}).active():
            status, _, body = self.post({"question": "Does this finding affect shared-host?", "site_id": "site-a",
                                         "finding_id": FINDING_A})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["evidence"][0]["finding_id"], FINDING_A)
        self.assertIn("Sensor stopped reporting", body["answer"])
        self.assertEqual(body["mode"], "demo")
        self.assertNoTransport()

    def test_an_administrator_demoted_before_disclosure_is_not_given_the_administrator_answer(self) -> None:
        # The demoted operator still holds a responder grant, so only the change of authority refuses.
        session = Session(administrator=True, grants={"site-a": "responder"})

        def demote_during_generation(**kwargs: Any) -> Any:
            session.administrator = False
            from app.ai_advisor import run_advisor
            return run_advisor(**kwargs)

        with patch("app.main.run_advisor", side_effect=demote_during_generation), session.active():
            status, headers, body = self.post(self.QUESTION)
        self.assertEqual(self.builder.call_args.kwargs["administrator"], True)
        self.assertEqual((status, body.get("code")), (401, "session_expired"))
        self.assertNotIn("answer", body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        event = session.store.record_event.call_args.kwargs
        self.assertEqual((event["outcome"], event["site_id"]), ("refused", "site-a"))
        self.audit.assert_not_called()
        self.assertNoTransport()


class ScopedToolBuilderTests(unittest.TestCase):
    """The builder reads one site at the store, before any limit, and carries no feed administration data."""

    def test_every_read_is_narrowed_to_the_site_and_the_grant(self) -> None:
        finding_store, classification, component, vulnerability, kev = Mock(), Mock(), Mock(), Mock(), Mock()
        finding_store.list_findings.return_value = {"items": []}
        finding_store.risk_summary.return_value = {"assets": [], "sites": []}
        classification.evidence_snapshot.return_value = []
        component.component_snapshot.return_value = []
        vulnerability.active_match_snapshot.return_value = []
        # The tenant-wide status aggregates every site's priority factors; only catalog freshness may be read.
        kev.status.side_effect = AssertionError("tenant-wide KEV status read")
        kev.public_catalog_status.return_value = {
            "status": "current", "source_id": "cisa-kev-official", "freshness": "fresh",
            "active_catalog": {"catalog_version": "2026.12.01", "catalog_date_released": "2026-12-01"},
        }
        with patch("app.main._finding_store", return_value=finding_store), \
                patch("app.main._classification_store", return_value=classification), \
                patch("app.main._component_store", return_value=component), \
                patch("app.main._vulnerability_store", return_value=vulnerability), \
                patch("app.main._kev_store", return_value=kev), \
                patch("app.main._advisory_sync_store") as feeds, \
                patch("app.main.list_sites", return_value=[]) as sites, \
                patch("app.main.list_agent_enrollments", return_value=[]) as sensors, \
                patch("app.main.list_control_tower_assets", return_value=[]) as assets:
            tools = main.build_site_advisor_tools("site-a", administrator=False)
            main.build_site_advisor_tools("site-a", administrator=True)

        granted = ("site-a",)
        for call, expected in ((sites.call_args_list[0], granted), (sensors.call_args_list[0], granted),
                               (assets.call_args_list[0], granted), (sites.call_args_list[1], None),
                               (sensors.call_args_list[1], None), (assets.call_args_list[1], None)):
            self.assertEqual(call.kwargs["site_id"], "site-a")
            self.assertEqual(call.kwargs["authorized_sites"], expected)
        for call in finding_store.list_findings.call_args_list:
            self.assertEqual(call.kwargs["site_id"], "site-a")
        self.assertEqual(sorted(call.kwargs["status"] for call in finding_store.list_findings.call_args_list[:2]),
                         ["acknowledged", "active"])
        self.assertEqual(finding_store.risk_summary.call_args_list[0].kwargs["site_id"], "site-a")
        self.assertEqual(finding_store.risk_summary.call_args_list[0].kwargs["authorized_sites"], granted)
        for store, method in ((classification, "evidence_snapshot"), (component, "component_snapshot"),
                              (vulnerability, "active_match_snapshot")):
            for call in getattr(store, method).call_args_list:
                self.assertEqual(call.kwargs["site_id"], "site-a")
        feeds.assert_not_called()
        self.assertEqual(tools.advisory_feed_evidence, [])
        kev.status.assert_not_called()
        self.assertEqual(kev.public_catalog_status.call_count, 2)
        status = tools.run("kev_catalog_status")
        self.assertEqual((status["catalog_version"], status["status"], status["freshness"]),
                         ("2026.12.01", "current", "fresh"))
        for withheld in ("catalog_import_id", "payload_sha256", "current_factor_count", "current_match_count"):
            self.assertIsNone(status[withheld], withheld)

    def test_rows_of_another_site_are_dropped_even_if_a_store_returns_them(self) -> None:
        finding_store = Mock()
        foreign = {"finding_id": FINDING_B, "site_id": "site-b", "asset_id": "x", "sensor_id": None,
                   "title": "t", "severity": "high", "confidence": 1.0, "status": "active"}
        finding_store.list_findings.return_value = {"items": [foreign]}
        finding_store.risk_summary.return_value = {"assets": [{"site_id": "site-b", "asset_id": "x"}],
                                                   "sites": [{"site_id": "site-b"}]}
        empty = Mock(**{"evidence_snapshot.return_value": [{"site_id": "site-b"}],
                        "component_snapshot.return_value": [{"site_id": "site-b"}],
                        "active_match_snapshot.return_value": [{"site_id": "site-b"}]})
        with patch("app.main._finding_store", return_value=finding_store), \
                patch("app.main._classification_store", return_value=empty), \
                patch("app.main._component_store", return_value=empty), \
                patch("app.main._vulnerability_store", return_value=empty), \
                patch("app.main._kev_store", return_value=Mock(**{"status.return_value": {}})), \
                patch("app.main.list_sites", return_value=[{"site_id": "site-b", "name": "B"}]), \
                patch("app.main.list_agent_enrollments", return_value=[{"site_id": "site-b", "agent_id": "x"}]), \
                patch("app.main.list_control_tower_assets", return_value=[{"site_id": "site-b", "asset_id": "x"}]):
            tools = main.build_site_advisor_tools("site-a", administrator=True)
        self.assertEqual((tools.sites, tools.sensors, tools.assets, tools.findings), ([], [], [], []))
        self.assertEqual((tools.asset_risks, tools.site_risks), ({}, {}))
        self.assertEqual((tools.classification_evidence, tools.components, tools.vulnerability_matches), ([], [], []))


if __name__ == "__main__":
    unittest.main()
