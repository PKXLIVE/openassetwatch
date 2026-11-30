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
from tests.test_exposure_evidence import ev

# A fixed time in the past: the route refuses cutoffs later than the real current time.
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
TOKEN = "test-admin-token"
EVIDENCE_ID = "exv_" + "a" * 32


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
        return (
            lambda token: admin_service_exposure("site-a", asset_id="asset-1", protocol="tcp", port=443,
                                                 as_of=None, admin_token=token),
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

    def test_read_leaves_the_default_cutoff_to_the_store_and_validates_the_result(self) -> None:
        self.store.service_exposure.return_value = exposure_result()
        result = admin_service_exposure("site-a", asset_id="asset-1", protocol="tcp", port=443, as_of=None,
                                        admin_token=TOKEN)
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
            admin_service_exposure("site-a", asset_id="asset-1", protocol="tcp", port=443, as_of=as_of,
                                   admin_token=TOKEN)
            self.assertEqual(self.store.service_exposure.call_args.kwargs["as_of"], as_of)
        self.store.service_exposure.side_effect = ExposureValueError("as_of cannot be in the future")
        with self.assertRaises(HTTPException) as raised:
            admin_service_exposure("site-a", asset_id="asset-1", protocol="tcp", port=443,
                                   as_of=datetime.now(timezone.utc) + timedelta(hours=1), admin_token=TOKEN)
        self.assertEqual((raised.exception.status_code, raised.exception.detail),
                         (400, "as_of cannot be in the future"))
        self.store.reset_mock(side_effect=True)
        with self.assertRaises(HTTPException) as raised:
            admin_service_exposure("site-a", asset_id="asset-1", protocol="tcp", port=443,
                                   as_of=NOW.replace(tzinfo=None), admin_token=TOKEN)
        self.assertEqual(raised.exception.status_code, 400)
        self.store.service_exposure.assert_not_called()

    def test_an_asset_outside_the_site_is_not_found(self) -> None:
        self.store.service_exposure.return_value = None
        with self.assertRaises(HTTPException) as raised:
            admin_service_exposure("site-a", asset_id="asset-1", protocol="tcp", port=443, as_of=None,
                                   admin_token=TOKEN)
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
        exposure_routes = [path for path, _ in routes if "exposure" in path]
        self.assertEqual(len(exposure_routes), 3)


if __name__ == "__main__":
    unittest.main()
