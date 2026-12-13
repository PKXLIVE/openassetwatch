"""Outcome metrics API: authorization, bounded parameters, errors, contracts."""

from __future__ import annotations

import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from fastapi import HTTPException
from sqlalchemy.exc import OperationalError

from app.main import api_metric, api_metric_catalog
from app.operator_access import OperatorAccessError
from app.outcome_metrics import METRICS_BY_ID, MetricFilters, MetricInputs, compute_metric, resolve_window
from app.outcome_metrics_contracts import MetricCatalogResponse, MetricResultResponse
from app.outcome_metrics_store import MetricNotFound
from tests.operator_reads import operator_request, operator_session

TOKEN = "test-admin-token"
NOW = datetime(2026, 11, 20, tzinfo=timezone.utc)


def call(metric_id: str = "remediation.reports", query: dict | None = None, *, session: bool = True,
         admin_token: str | None = None, **kwargs):
    # Called directly, so every parameter is passed as FastAPI would.
    params = {"site_id": None, "start": None, "end": None, "action_band": None, "verification_state": None, **kwargs}
    request = operator_request(session=session, admin_token=admin_token, query=query)
    return api_metric(request, metric_id, **params)


def setUpModule() -> None:
    # Protected reads take the operator session (checkpoint 2).
    unittest.enterModuleContext(operator_session())


class OutcomeMetricsApiTests(unittest.TestCase):
    def setUp(self) -> None:
        environment = patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": TOKEN})
        environment.start()
        self.addCleanup(environment.stop)
        self.store = Mock()
        store_patch = patch("app.main._outcome_metrics_store", return_value=self.store)
        store_patch.start()
        self.addCleanup(store_patch.stop)

    def test_every_route_fails_closed(self) -> None:
        catalog = lambda **kwargs: api_metric_catalog(  # noqa: E731
            site_id=None, request=operator_request(session=kwargs.get("session", True),
                                                   admin_token=kwargs.get("admin_token")))
        for route in (catalog, call):
            for kwargs, refusal in (({"session": False}, (401, "authentication_required")),
                                    ({"session": False, "admin_token": TOKEN}, (401, "authentication_required")),
                                    ({"admin_token": TOKEN}, (400, "ambiguous_principal"))):
                with self.subTest(route=route, kwargs=kwargs):
                    with self.assertRaises(OperatorAccessError) as raised:
                        route(**kwargs)
                    self.assertEqual((raised.exception.status, raised.exception.code), refusal)
        self.assertEqual(self.store.method_calls, [])

    def test_operators_without_global_access_name_one_of_their_sites(self) -> None:
        self.store.compute.return_value = {"ok": True}
        with operator_session(administrator=False, sites={"site-a": "viewer"}):
            for route in (lambda site_id: api_metric_catalog(site_id=site_id, request=operator_request()),
                          lambda site_id: call(site_id=site_id, query={"site_id": site_id} if site_id else None)):
                with self.subTest(route=route):
                    with self.assertRaises(HTTPException) as missing:
                        route(None)
                    self.assertEqual((missing.exception.status_code, missing.exception.detail),
                                     (400, "site_id is required"))
                    for foreign in ("site-b", "site-unknown"):
                        with self.assertRaises(HTTPException) as hidden:
                            route(foreign)
                        self.assertEqual((hidden.exception.status_code, hidden.exception.detail),
                                         (404, "site not found"))
                    self.assertIsNotNone(route("site-a"))
        self.store.compute.assert_called_once_with(
            "remediation.reports", site_id="site-a", start=None, end=None, action_band=None, verification_state=None)

    def test_catalog_matches_its_contract(self) -> None:
        catalog = MetricCatalogResponse.model_validate(api_metric_catalog(site_id=None, request=operator_request()))
        self.assertEqual(len(catalog.metrics), len(METRICS_BY_ID))

    def test_filters_are_typed_and_forwarded(self) -> None:
        self.store.compute.return_value = {"ok": True}
        start, end = NOW - timedelta(days=7), NOW
        call("remediation.outcomes-by-state", site_id="site-a", start=start, end=end, verification_state="verified",
             query={"site_id": "site-a", "start": "x", "end": "y", "verification_state": "verified"})
        self.store.compute.assert_called_once_with(
            "remediation.outcomes-by-state", site_id="site-a", start=start, end=end, action_band=None,
            verification_state="verified",
        )

    def test_unknown_query_parameters_are_rejected(self) -> None:
        for query in ({"asset_id": "asset-a"}, {"sql": "select 1"}, {"site": "site-a"}):
            with self.subTest(query=query):
                with self.assertRaises(HTTPException) as raised:
                    call(query=query)
                self.assertEqual(raised.exception.status_code, 400)
        self.assertEqual(self.store.method_calls, [])

    def test_errors_are_mapped_without_leaking_details(self) -> None:
        self.store.compute.side_effect = MetricNotFound("remediation.unknown")
        with self.assertRaises(HTTPException) as raised:
            call("remediation.unknown")
        self.assertEqual(raised.exception.status_code, 404)
        self.store.compute.side_effect = ValueError("time window must not exceed 366 days")
        with self.assertRaises(HTTPException) as raised:
            call()
        self.assertEqual((raised.exception.status_code, raised.exception.detail),
                         (400, "time window must not exceed 366 days"))
        self.store.compute.side_effect = OperationalError("SELECT secret", {}, Exception("host db01"))
        with self.assertRaises(HTTPException) as raised:
            call()
        self.assertEqual((raised.exception.status_code, raised.exception.detail), (500, "failed to compute metric"))

    def test_every_metric_result_shape_matches_the_contract(self) -> None:
        for definition in METRICS_BY_ID.values():
            with self.subTest(metric=definition.metric_id):
                window = resolve_window(definition, start=None, end=None, now=NOW)
                value = compute_metric(definition, window=window, filters=MetricFilters(), now=NOW,
                                       inputs=MetricInputs(recording_since={key: NOW - timedelta(days=90) for key in (
                                           "work-events", "decision-history", "verification-history",
                                           "verification-runs")}))
                payload = {
                    "catalog_version": "oaw.metrics.catalog.v1", "metric_id": definition.metric_id,
                    "metric_version": definition.version, "display_name": definition.display_name,
                    "unit": definition.unit, "value_kind": definition.value_kind,
                    "counting_grain": definition.counting_grain, "population": definition.population,
                    "numerator_definition": definition.numerator, "denominator_definition": definition.denominator,
                    "time_semantics": definition.time_semantics,
                    "time_range": {"start": window.start, "end": window.end},
                    "filters": {"site_id": None, "action_band": None, "verification_state": None},
                    **value,
                    "source_freshness": [{"source": "finding-evaluation", "latest_record_at": None}],
                    "limitations": list(definition.limitations), "computed_at": NOW,
                }
                MetricResultResponse.model_validate(payload)


if __name__ == "__main__":
    unittest.main()
