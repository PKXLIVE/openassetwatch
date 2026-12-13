"""Service exposure API: authorization, strict contracts, cutoffs, and error mapping."""

from __future__ import annotations

import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError, OperationalError

from app.exposure_evidence import ExposureValueError, derive_service_exposure, evidence_digest
from app.exposure_evidence_contracts import (
    ExposureEvidenceMutationResponse,
    ExposureEvidenceRecordRequest,
    ExposureEvidenceWithdrawRequest,
    ServiceExposureResponse,
)
from app.exposure_evidence_store import ExposureEvidenceError, project_event, project_evidence
from app.main import (
    admin_record_exposure_evidence,
    admin_service_exposure,
    admin_withdraw_exposure_evidence,
    app,
)
from tests.http_server import LiveServer
from tests.test_exposure_evidence import ev
from app.operator_access import OperatorAccessError
from tests.operator_reads import operator_request, operator_session

# A fixed time in the past: the route refuses cutoffs later than the real current time.
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
TOKEN = "test-admin-token"
# Direct calls of the read route carry no query parameters beyond its arguments.
# A read with no query string, carrying a fixture operator session.
NO_QUERY = operator_request()
EVIDENCE_ID = "exv_" + "a" * 32


def setUpModule() -> None:
    # Protected reads take the operator session (checkpoint 2).
    unittest.enterModuleContext(operator_session())


class _DatabaseError(Exception):
    def __init__(self, pgcode: str) -> None:
        super().__init__("database error")
        self.pgcode = pgcode


def record_request(**overrides):
    payload = {"actor": "sam", "asset_id": "asset-1", "protocol": "tcp", "port": 443, "boundary": "internet",
               "assertion": "reachable", "evidence_reference": "CFG-1", "observed_at": NOW - timedelta(hours=1),
               "valid_until": NOW + timedelta(days=30), "reason": "edge firewall rule reviewed"}
    payload.update(overrides)
    return ExposureEvidenceRecordRequest(**payload)


def mutation_result():
    record = ev("internet", "reachable", evidence_id=EVIDENCE_ID)
    event = {"event_id": 1, "site_id": "site-a", "asset_id": "asset-1", "service_key": "tcp/443", "revision": 1,
             "event_type": "recorded", "evidence_id": EVIDENCE_ID, "record_digest": evidence_digest(record),
             "actor_label": "sam",
             "reason": record["reason"], "principal": "api-admin-token", "actor_verification": "unverified",
             "occurred_at": record["recorded_at"]}
    return project_evidence(record), project_event(event)


def exposure_result():
    record = ev("internet", "reachable", evidence_id=EVIDENCE_ID, observed=NOW - timedelta(days=1))
    return {"site_id": "site-a", "asset_id": "asset-1", "service_key": "tcp/443", "current_revision": 1,
            **derive_service_exposure([record], [], as_of=NOW, history_consistent=True),
            "decision_input": "not-used"}


class ExposureEvidenceApiTests(unittest.TestCase):
    def setUp(self) -> None:
        environment = patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": TOKEN})
        environment.start()
        self.addCleanup(environment.stop)
        self.store = Mock()
        store_patch = patch("app.main._exposure_evidence_store", return_value=self.store)
        store_patch.start()
        self.addCleanup(store_patch.stop)

    def calls(self):
        # The read takes the operator session instead; see test_the_read_requires_an_operator_session.
        return (
            lambda token: admin_record_exposure_evidence(record_request(), "site-a", admin_token=token),
            lambda token: admin_withdraw_exposure_evidence(
                ExposureEvidenceWithdrawRequest(actor="sam", reason="wrong service", expected_revision=1),
                "site-a", EVIDENCE_ID, admin_token=token),
        )

    def test_every_route_requires_a_configured_admin_token(self) -> None:
        for call in self.calls():
            with self.assertRaises(HTTPException) as raised:
                call("wrong")
            self.assertEqual(raised.exception.status_code, 401)
        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": ""}):
            for call in self.calls():
                with self.assertRaises(HTTPException) as raised:
                    call(TOKEN)
                self.assertEqual(raised.exception.status_code, 503)
        self.store.assert_not_called()
        self.assertFalse(self.store.method_calls)

    def test_the_read_requires_an_operator_session(self) -> None:
        for request, refusal in ((operator_request(session=False), (401, "authentication_required")),
                                 (operator_request(session=False, admin_token=TOKEN), (401, "authentication_required")),
                                 (operator_request(admin_token=TOKEN), (400, "ambiguous_principal"))):
            with self.subTest(refusal=refusal):
                with self.assertRaises(OperatorAccessError) as raised:
                    admin_service_exposure(request, "site-a", asset_id="asset-1", protocol="tcp", port=443,
                                           as_of=None)
                self.assertEqual((raised.exception.status, raised.exception.code), refusal)
        self.assertFalse(self.store.method_calls)

    def test_a_site_outside_the_grants_is_refused_like_an_asset_outside_the_site(self) -> None:
        with operator_session(administrator=False, sites={"site-a": "viewer"}):
            with self.assertRaises(HTTPException) as raised:
                admin_service_exposure(NO_QUERY, "site-b", asset_id="asset-1", protocol="tcp", port=443, as_of=None)
        self.assertEqual((raised.exception.status_code, raised.exception.detail),
                         (404, "asset not found in this site"))
        self.assertFalse(self.store.method_calls)

    def test_read_leaves_the_default_cutoff_to_the_store_and_validates_the_result(self) -> None:
        self.store.service_exposure.return_value = exposure_result()
        result = admin_service_exposure(NO_QUERY, "site-a", asset_id="asset-1", protocol="tcp", port=443, as_of=None)
        ServiceExposureResponse.model_validate(result)
        kwargs = self.store.service_exposure.call_args.kwargs
        self.assertEqual((kwargs["asset_id"], kwargs["protocol"], kwargs["port"]), ("asset-1", "tcp", 443))
        # The store reads the database clock while it holds the service's lock.
        self.assertIsNone(kwargs["as_of"])

    def test_an_aware_cutoff_goes_to_the_store_and_a_naive_one_is_refused(self) -> None:
        self.store.service_exposure.return_value = exposure_result()
        # The handler does not compare a cutoff with the application clock;
        # the store compares it with database time.
        for as_of in (NOW, datetime.now(timezone.utc) + timedelta(hours=1)):
            admin_service_exposure(NO_QUERY, "site-a", asset_id="asset-1", protocol="tcp", port=443, as_of=as_of)
            self.assertEqual(self.store.service_exposure.call_args.kwargs["as_of"], as_of)
        self.store.service_exposure.side_effect = ExposureValueError("as_of cannot be in the future")
        with self.assertRaises(HTTPException) as raised:
            admin_service_exposure(NO_QUERY, "site-a", asset_id="asset-1", protocol="tcp", port=443,
                                   as_of=datetime.now(timezone.utc) + timedelta(hours=1))
        self.assertEqual((raised.exception.status_code, raised.exception.detail),
                         (400, "as_of cannot be in the future"))
        self.store.reset_mock(side_effect=True)
        with self.assertRaises(HTTPException) as raised:
            admin_service_exposure(NO_QUERY, "site-a", asset_id="asset-1", protocol="tcp", port=443,
                                   as_of=NOW.replace(tzinfo=None))
        self.assertEqual(raised.exception.status_code, 400)
        self.store.service_exposure.assert_not_called()

    def test_an_asset_outside_the_site_is_not_found(self) -> None:
        self.store.service_exposure.return_value = None
        with self.assertRaises(HTTPException) as raised:
            admin_service_exposure(NO_QUERY, "site-a", asset_id="asset-1", protocol="tcp", port=443, as_of=None)
        self.assertEqual(raised.exception.status_code, 404)

    def test_record_and_withdraw_leave_the_time_to_the_store_and_return_the_audit_event(self) -> None:
        self.store.record.return_value = mutation_result()
        self.store.withdraw.return_value = mutation_result()
        result = admin_record_exposure_evidence(record_request(supersedes_evidence_id=EVIDENCE_ID,
                                                               expected_revision=3), "site-a", admin_token=TOKEN)
        ExposureEvidenceMutationResponse.model_validate(result)
        kwargs = self.store.record.call_args.kwargs
        self.assertEqual((kwargs["actor"], kwargs["evidence_kind"], kwargs["supersedes_evidence_id"],
                          kwargs["expected_revision"]), ("sam", "configuration-review", EVIDENCE_ID, 3))
        # The store takes the recording time from the database clock under the service's lock.
        self.assertNotIn("at", kwargs)
        admin_withdraw_exposure_evidence(
            ExposureEvidenceWithdrawRequest(actor="sam", reason="wrong service", expected_revision=4),
            "site-a", EVIDENCE_ID, admin_token=TOKEN)
        self.assertEqual(self.store.withdraw.call_args.args, ("site-a", EVIDENCE_ID))
        self.assertEqual(self.store.withdraw.call_args.kwargs["expected_revision"], 4)
        self.assertNotIn("at", self.store.withdraw.call_args.kwargs)

    def test_errors_map_to_bounded_statuses(self) -> None:
        cases = (
            (ExposureEvidenceError("site_not_found", "site not found"), 404),
            (ExposureEvidenceError("asset_not_found", "asset not found in this site"), 404),
            (ExposureEvidenceError("not_found", "evidence not found"), 404),
            (ExposureEvidenceError("conflict", "revision"), 409),
            (ExposureValueError("bad window"), 400),
            # Only a duplicate key (a concurrent first record) is a retryable conflict.
            (IntegrityError("stmt", {}, _DatabaseError("23505")), 409),
            (IntegrityError("stmt", {}, _DatabaseError("23514")), 500),
            (IntegrityError("stmt", {}, Exception("no code")), 500),
            (OperationalError("stmt", {}, Exception("down")), 500),
        )
        for error, status in cases:
            self.store.record.side_effect = error
            with self.subTest(error=type(error).__name__), self.assertRaises(HTTPException) as raised:
                admin_record_exposure_evidence(record_request(), "site-a", admin_token=TOKEN)
            self.assertEqual(raised.exception.status_code, status)
            if status == 500:
                self.assertNotIn("down", str(raised.exception.detail))

    def test_contracts_are_strict_and_accept_only_configuration_reviews(self) -> None:
        for overrides in ({"evidence_kind": "listener-observation"}, {"boundary": "dmz"}, {"port": 0},
                          {"protocol": "icmp"}, {"assertion": "open"}, {"unexpected": True},
                          {"supersedes_evidence_id": "exv_bad"}, {"actor": ""}):
            with self.subTest(overrides=overrides), self.assertRaises(ValidationError):
                record_request(**overrides)
        with self.assertRaises(ValidationError):
            ExposureEvidenceWithdrawRequest(actor="sam", reason="x")

    def test_routes_are_registered_with_one_read_only_result_route(self) -> None:
        routes = {(route.path, tuple(sorted(route.methods))) for route in app.routes if hasattr(route, "methods")}
        self.assertIn(("/api/v1/admin/sites/{site_id}/service-exposure", ("GET",)), routes)
        self.assertIn(("/api/v1/admin/sites/{site_id}/exposure-evidence", ("POST",)), routes)
        self.assertIn(("/api/v1/admin/sites/{site_id}/exposure-evidence/{evidence_id}/withdraw", ("POST",)), routes)
        # Critical exposure decisions are separate read-only projections, not exposure evidence routes.
        exposure_routes = [path for path, _ in routes
                           if "exposure" in path and not path.startswith("/api/v1/critical-exposures")]
        self.assertEqual(len(exposure_routes), 3)


READ_PATH = "/api/v1/admin/sites/site-a/service-exposure"
RECORD_PATH = "/api/v1/admin/sites/site-a/exposure-evidence"
WITHDRAW_PATH = f"/api/v1/admin/sites/site-a/exposure-evidence/{EVIDENCE_ID}/withdraw"


def record_body(**overrides) -> dict:
    body = record_request().model_dump(mode="json")
    body.update(overrides)
    return body


class ExposureEvidenceHttpTests(unittest.TestCase):
    """Real HTTP requests to the application, with the store replaced."""

    server: LiveServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = LiveServer(app).__enter__()
        cls.addClassCleanup(cls.server.__exit__, None, None, None)

    def setUp(self) -> None:
        environment = patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": TOKEN})
        environment.start()
        self.addCleanup(environment.stop)
        self.store = Mock()
        self.store.service_exposure.return_value = exposure_result()
        self.store.record.return_value = mutation_result()
        self.store.withdraw.return_value = mutation_result()
        store_patch = patch("app.main._exposure_evidence_store", return_value=self.store)
        store_patch.start()
        self.addCleanup(store_patch.stop)

    def get(self, query: str, *, session: bool = True) -> tuple[int, object]:
        return self.server.request("GET", f"{READ_PATH}?{query}", session=session)

    def test_unknown_query_parameters_are_refused_before_the_store_is_called(self) -> None:
        for query in ("asset_id=asset-1&protocol=tcp&port=443&asof=2026-01-01T00:00:00Z",
                      "asset_id=asset-1&protocol=tcp&port=443&site=site-b",
                      "asset_id=asset-1&protocol=tcp&port=443&as_of=2026-01-15T12:00:00Z&AS_OF=x"):
            with self.subTest(query=query):
                status, body = self.get(query)
                self.assertEqual(status, 400)
                self.assertRegex(body["detail"], r"^unsupported query parameter: ")
        # A repeated parameter is refused too: the last value never silently wins.
        for query in ("asset_id=asset-1&protocol=tcp&port=443&as_of=2026-01-15T12:00:00Z&as_of=2026-01-14T12:00:00Z",
                      "asset_id=asset-1&asset_id=asset-2&protocol=tcp&port=443"):
            with self.subTest(query=query):
                status, body = self.get(query)
                self.assertEqual(status, 400)
                self.assertRegex(body["detail"], r"^repeated query parameter: ")
        self.store.service_exposure.assert_not_called()
        # Authentication is checked first, as on the other protected reads.
        self.assertEqual(self.get("asset_id=asset-1&protocol=tcp&port=443&asof=x", session=False)[0], 401)

    def test_a_valid_read_returns_the_store_result(self) -> None:
        status, body = self.get("asset_id=asset-1&protocol=tcp&port=443&as_of=2026-01-15T12%3A00%3A00%2B00%3A00")
        self.assertEqual(status, 200)
        ServiceExposureResponse.model_validate(body)
        kwargs = self.store.service_exposure.call_args.kwargs
        self.assertEqual((kwargs["asset_id"], kwargs["protocol"], kwargs["port"], kwargs["as_of"]),
                         ("asset-1", "tcp", 443, NOW))
        self.assertEqual(self.get("asset_id=asset-1&protocol=tcp&port=443")[0], 200)
        self.assertIsNone(self.store.service_exposure.call_args.kwargs["as_of"])

    def test_invalid_read_parameters_and_cutoffs_are_refused(self) -> None:
        cases = {
            "asset_id=asset-1&protocol=tcp&port=true": 422,
            "asset_id=asset-1&protocol=tcp&port=0": 422,
            "asset_id=asset-1&protocol=icmp&port=443": 422,
            "asset_id=asset-1&protocol=tcp&port=443&as_of=2026-01-15T12:00:00": 400,
        }
        for query, expected in cases.items():
            with self.subTest(query=query):
                self.assertEqual(self.get(query)[0], expected)
        self.store.service_exposure.assert_not_called()
        self.store.service_exposure.side_effect = ExposureValueError("as_of cannot be in the future")
        status, body = self.get("asset_id=asset-1&protocol=tcp&port=443&as_of=2099-01-01T00%3A00%3A00Z")
        self.assertEqual((status, body["detail"]), (400, "as_of cannot be in the future"))

    def test_booleans_and_invalid_integers_are_refused_in_mutations(self) -> None:
        for field, value in (("port", True), ("port", False), ("port", "443"), ("port", 443.5), ("port", 0),
                             ("expected_revision", True), ("expected_revision", "3"), ("expected_revision", 0),
                             ("expected_revision", -1), ("expected_revision", 1.5)):
            with self.subTest(field=field, value=value):
                status, _ = self.server.request("POST", RECORD_PATH, token=TOKEN, body=record_body(**{field: value}))
                self.assertEqual(status, 422)
        for value in (True, False, "1", 0, 1.5, None):
            with self.subTest(withdraw_revision=value):
                status, _ = self.server.request("POST", WITHDRAW_PATH, token=TOKEN, body={
                    "actor": "sam", "reason": "wrong service", "expected_revision": value})
                self.assertEqual(status, 422)
        self.store.record.assert_not_called()
        self.store.withdraw.assert_not_called()

    def test_valid_documented_mutations_are_accepted(self) -> None:
        status, body = self.server.request("POST", RECORD_PATH, token=TOKEN, body=record_body())
        self.assertEqual(status, 200)
        ExposureEvidenceMutationResponse.model_validate(body)
        status, _ = self.server.request("POST", RECORD_PATH, token=TOKEN, body=record_body(
            expected_revision=3, supersedes_evidence_id=EVIDENCE_ID))
        self.assertEqual(status, 200)
        self.assertEqual((self.store.record.call_args.kwargs["port"],
                          self.store.record.call_args.kwargs["expected_revision"]), (443, 3))
        status, _ = self.server.request("POST", WITHDRAW_PATH, token=TOKEN, body={
            "actor": "sam", "reason": "wrong service", "expected_revision": 4})
        self.assertEqual(status, 200)
        self.assertEqual(self.store.withdraw.call_args.kwargs["expected_revision"], 4)

    def test_every_route_requires_the_admin_token_over_http(self) -> None:
        requests = (("GET", f"{READ_PATH}?asset_id=asset-1&protocol=tcp&port=443", None),
                    ("POST", RECORD_PATH, record_body()),
                    ("POST", WITHDRAW_PATH, {"actor": "sam", "reason": "x", "expected_revision": 1}))
        for method, path, body in requests:
            for token in (None, "wrong"):
                with self.subTest(path=path, token=token):
                    self.assertEqual(self.server.request(method, path, token=token, body=body)[0], 401)
        self.assertFalse(self.store.method_calls)


if __name__ == "__main__":
    unittest.main()
