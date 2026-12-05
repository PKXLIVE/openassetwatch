"""External scope registry API: authorization, strict contracts, and error mapping."""

from __future__ import annotations

import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError, OperationalError

from app.external_scope import ScopeValueError
from app.external_scope_contracts import (
    ExternalScopeMutationResponse,
    ExternalScopeProposeRequest,
    ExternalScopeRejectRequest,
    ExternalScopeVerifyRequest,
)
from app.external_scope_store import ExternalScopeError, project_event, project_scope
from app.main import (
    admin_external_scope_history,
    admin_external_scope_list,
    admin_propose_external_scope,
    admin_reject_external_scope,
    admin_verify_external_scope,
    app,
)
from tests.test_external_scope import event_for, verified_row
from app.operator_access import OperatorAccessError
from tests.operator_reads import operator_request, operator_session, session_refusals

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
TOKEN = "test-admin-token"
SCOPE_ID = "scp_" + "a" * 32


def mutation_result():
    row = verified_row()
    event = dict(event_for(row), event_id=2, event_type="verified", previous_status="proposed")
    return project_scope(row, event_for(row), now=NOW), project_event(event)


def propose_request(**overrides):
    payload = {"actor": "alex", "scope_type": "fqdn", "scope_value": "portal.example.com",
               "allowed_capabilities": ["certificate-transparency-lookup"], "retention_days": 90,
               "reason": "customer portal"}
    payload.update(overrides)
    return ExternalScopeProposeRequest(**payload)


def verify_request(**overrides):
    payload = {"actor": "sam", "verification_method": "owner-attestation", "evidence_reference": "DOC-1",
               "evidence_covers": ["portal.example.com"], "expires_at": NOW + timedelta(days=30),
               "reason": "attested", "expected_revision": 1}
    payload.update(overrides)
    return ExternalScopeVerifyRequest(**payload)


def setUpModule() -> None:
    # Protected reads take the operator session (checkpoint 2).
    unittest.enterModuleContext(operator_session())


class ExternalScopeApiTests(unittest.TestCase):
    def setUp(self) -> None:
        environment = patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": TOKEN})
        environment.start()
        self.addCleanup(environment.stop)
        self.store = Mock()
        store_patch = patch("app.main._external_scope_store", return_value=self.store)
        store_patch.start()
        self.addCleanup(store_patch.stop)

    def calls(self):
        return (
            lambda token: admin_propose_external_scope(propose_request(), "site-a", admin_token=token),
            lambda token: admin_verify_external_scope(verify_request(), "site-a", SCOPE_ID, admin_token=token),
            lambda token: admin_reject_external_scope(
                ExternalScopeRejectRequest(actor="sam", reason="no record", expected_revision=1),
                "site-a", SCOPE_ID, admin_token=token),
        )

    def test_every_read_requires_an_operator_session(self) -> None:
        reads = (
            lambda request: admin_external_scope_list(site_id="site-a", request=request),
            lambda request: admin_external_scope_history("site-a", SCOPE_ID, request=request),
        )
        for call in reads:
            for request, refusal in session_refusals(TOKEN):
                with self.subTest(call=call, refusal=refusal), self.assertRaises(OperatorAccessError) as raised:
                    call(request)
                self.assertEqual((raised.exception.status, raised.exception.code), refusal)
        self.assertEqual(self.store.method_calls, [])

    def test_every_mutation_requires_a_configured_admin_token(self) -> None:
        for call in self.calls():
            for token in (None, "wrong"):
                with self.subTest(token=token), self.assertRaises(HTTPException) as raised:
                    call(token)
                self.assertEqual(raised.exception.status_code, 401)
        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": ""}):
            for call in self.calls():
                with self.assertRaises(HTTPException) as raised:
                    call(TOKEN)
                self.assertEqual(raised.exception.status_code, 503)
        self.assertEqual(self.store.method_calls, [])

    def test_route_surface_has_no_delete_and_no_external_operation(self) -> None:
        routes = {
            (route.path, method)
            for route in app.routes
            if "external-scopes" in getattr(route, "path", "")
            for method in getattr(route, "methods", set())
        }
        self.assertEqual(routes, {
            ("/api/v1/admin/external-scopes", "GET"),
            ("/api/v1/admin/sites/{site_id}/external-scopes", "POST"),
            ("/api/v1/admin/sites/{site_id}/external-scopes/{scope_id}/verify", "POST"),
            ("/api/v1/admin/sites/{site_id}/external-scopes/{scope_id}/reject", "POST"),
            ("/api/v1/admin/sites/{site_id}/external-scopes/{scope_id}/history", "GET"),
        })

    def test_propose_passes_typed_values_and_site_from_the_path(self) -> None:
        self.store.propose.return_value = mutation_result()
        response = admin_propose_external_scope(
            propose_request(blocked_providers=["provider-x"], raw_payload_retention="retain"), "site-a",
            admin_token=TOKEN)
        ExternalScopeMutationResponse.model_validate(response)
        kwargs = self.store.propose.call_args.kwargs
        self.assertEqual(self.store.propose.call_args.args, ("site-a",))
        self.assertEqual((kwargs["scope_type"], kwargs["scope_value"], kwargs["allowed_capabilities"],
                          kwargs["blocked_providers"], kwargs["retention_days"], kwargs["raw_payload_retention"],
                          kwargs["actor"], kwargs["expected_revision"]),
                         ("fqdn", "portal.example.com", ["certificate-transparency-lookup"], ["provider-x"], 90,
                          "retain", "alex", None))
        self.assertIsNotNone(kwargs["at"].tzinfo)

    def test_verify_and_reject_pass_the_revision_and_evidence(self) -> None:
        self.store.verify.return_value = mutation_result()
        self.store.reject.return_value = mutation_result()
        admin_verify_external_scope(verify_request(expected_revision=3), "site-a", SCOPE_ID, admin_token=TOKEN)
        kwargs = self.store.verify.call_args.kwargs
        self.assertEqual(self.store.verify.call_args.args, ("site-a", SCOPE_ID))
        self.assertEqual((kwargs["verification_method"], kwargs["evidence_reference"], kwargs["evidence_covers"],
                          kwargs["expected_revision"], kwargs["actor"]),
                         ("owner-attestation", "DOC-1", ["portal.example.com"], 3, "sam"))
        admin_reject_external_scope(ExternalScopeRejectRequest(actor="sam", reason="r", expected_revision=4),
                                    "site-a", SCOPE_ID, admin_token=TOKEN)
        self.assertEqual(self.store.reject.call_args.kwargs["expected_revision"], 4)

    def test_store_errors_map_to_bounded_statuses(self) -> None:
        cases = (
            (ExternalScopeError("site_not_found", "site not found"), 404),
            (ExternalScopeError("not_found", "scope not found in this site"), 404),
            (ExternalScopeError("conflict", "scope revision does not match expected_revision"), 409),
            (ScopeValueError("the evidence does not cover the requested scope"), 400),
            (ValueError("unsupported capability"), 400),
            (IntegrityError("INSERT", {}, Exception("duplicate")), 409),
            (OperationalError("SELECT", {}, Exception("down")), 500),
        )
        for error, status in cases:
            with self.subTest(error=type(error).__name__, status=status):
                self.store.verify.side_effect = error
                with self.assertRaises(HTTPException) as raised:
                    admin_verify_external_scope(verify_request(), "site-a", SCOPE_ID, admin_token=TOKEN)
                self.assertEqual(raised.exception.status_code, status)
                if status == 500:
                    self.assertNotIn("down", str(raised.exception.detail))

    def test_missing_history_is_not_found(self) -> None:
        self.store.list_history.return_value = None
        with self.assertRaises(HTTPException) as raised:
            admin_external_scope_history("site-a", SCOPE_ID, request=operator_request())
        self.assertEqual(raised.exception.status_code, 404)

    def test_list_passes_filters(self) -> None:
        self.store.list_scopes.return_value = {"items": [], "total": 0, "limit": 50, "offset": 0, "truncated": False}
        admin_external_scope_list(site_id="site-a", status="expired", limit=50, offset=0, request=operator_request())
        kwargs = self.store.list_scopes.call_args.kwargs
        self.assertEqual((kwargs["site_id"], kwargs["status"]), ("site-a", "expired"))

    def test_list_requires_a_site(self) -> None:
        operation = app.openapi()["paths"]["/api/v1/admin/external-scopes"]["get"]
        site = next(item for item in operation["parameters"] if item["name"] == "site_id")
        # The HTTP contract requires it; an omitted site never reaches the store.
        self.assertTrue(site["required"])
        self.assertEqual((site["schema"].get("minLength"), site["in"]), (1, "query"))

    def test_contracts_are_strict(self) -> None:
        invalid = (
            lambda: propose_request(scope_type="url"),
            lambda: propose_request(allowed_capabilities=[]),
            lambda: propose_request(allowed_capabilities=["active-scan"]),
            lambda: propose_request(retention_days=0),
            lambda: propose_request(approver="sam"),  # unknown field
            lambda: propose_request(status="verified"),
            lambda: verify_request(verification_method="dns-record"),
            lambda: verify_request(verification_method="certificate-association"),
            lambda: verify_request(evidence_covers=[]),
            lambda: verify_request(expected_revision=None),
            lambda: verify_request(approved_at=NOW.isoformat()),
        )
        for build in invalid:
            with self.assertRaises(ValidationError):
                build()

    def test_scope_ids_and_values_are_bounded(self) -> None:
        import re

        from app.external_scope_contracts import SCOPE_ID_PATTERN, SCOPE_VALUE_PATTERN

        self.assertRegex(SCOPE_ID, SCOPE_ID_PATTERN)
        for value in ("not-a-scope-id", "scp_" + "A" * 32, "scp_" + "a" * 31, "../" + SCOPE_ID):
            self.assertIsNone(re.match(SCOPE_ID_PATTERN, value))
        self.assertIsNone(re.match(SCOPE_VALUE_PATTERN, "example.com\nX-Injected: 1"))


if __name__ == "__main__":
    unittest.main()
