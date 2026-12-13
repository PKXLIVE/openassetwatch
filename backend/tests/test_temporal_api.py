from __future__ import annotations

import inspect
import os
import unittest
from datetime import datetime, timezone
from unittest.mock import Mock, patch

from fastapi import HTTPException
from sqlalchemy.exc import SQLAlchemyError

from app.main import (
    app,
    api_temporal_deviation_assessment,
    api_temporal_expectation,
    api_temporal_metrics,
    api_temporal_signals,
)
from app.temporal_projection import TemporalProjectionError, TemporalSiteNotFound
from app.operator_access import OperatorAccessError
from tests.operator_reads import held_route_body, held_route_refusal, operator_request, operator_session


START = datetime(2026, 8, 1, tzinfo=timezone.utc)
END = datetime(2026, 8, 31, tzinfo=timezone.utc)


def setUpModule() -> None:
    # Protected reads take the operator session (checkpoint 2).
    unittest.enterModuleContext(operator_session())
    # Held reads refuse every session; these tests exercise their retained bodies.
    unittest.enterModuleContext(held_route_body())


class TemporalApiTests(unittest.TestCase):
    def setUp(self) -> None:
        environment = patch.dict(
            os.environ,
            {"OPENASSETWATCH_ADMIN_TOKEN": "test-admin-token"},
        )
        environment.start()
        self.addCleanup(environment.stop)

    def test_registry_and_series_are_held_for_every_session(self) -> None:
        calls = (
            lambda request: api_temporal_metrics(request=request),
            lambda request: api_temporal_signals(
                metric_key="site.assets.new.count",
                site_id="site-a",
                start=START,
                end=END,
                granularity="daily",
                asset_id=None,
                request=request,
            ),
            lambda request: api_temporal_expectation(
                metric_key="site.assets.new.count",
                site_id="site-a",
                target_start=END,
                granularity="daily",
                asset_id=None,
                request=request,
            ),
            lambda request: api_temporal_deviation_assessment(
                metric_key="site.assets.new.count",
                site_id="site-a",
                target_start=END,
                granularity="daily",
                asset_id=None,
                request=request,
            ),
        )
        refusals = (
            (operator_request(session=False), (401, "authentication_required")),
            (operator_request(session=False, admin_token="test-admin-token"), (401, "authentication_required")),
            (operator_request(admin_token="test-admin-token"), (400, "ambiguous_principal")),
            (operator_request(), (403, "permission_denied")),
        )
        with held_route_refusal():
            for call in calls:
                for request, refusal in refusals:
                    with self.subTest(call=call, refusal=refusal):
                        with self.assertRaises(OperatorAccessError) as raised:
                            call(request)
                        self.assertEqual((raised.exception.status, raised.exception.code), refusal)
                        self.assertNotIn("private", raised.exception.detail)

    def test_registry_exposes_only_the_governed_metrics(self) -> None:
        response = api_temporal_metrics(request=operator_request())
        self.assertEqual(response["schema_version"], "oaw.temporal-metric-registry.v1")
        self.assertEqual(len(response["metrics"]), 6)
        self.assertEqual(
            len({metric["metric_key"] for metric in response["metrics"]}),
            6,
        )

    def test_series_forwards_exact_site_scope_and_bounded_parameters(self) -> None:
        service = Mock()
        service.series.return_value = {"schema_version": "oaw.temporal-series.v1"}
        with patch("app.main._temporal_service", return_value=service):
            response = api_temporal_signals(
                metric_key="site.assets.new.count",
                site_id="site-a",
                start=START,
                end=END,
                granularity="daily",
                asset_id=None,
                request=operator_request(),
            )

        self.assertEqual(response["schema_version"], "oaw.temporal-series.v1")
        self.assertEqual(service.series.call_args.kwargs["site_id"], "site-a")
        self.assertEqual(service.series.call_args.kwargs["metric_key"], "site.assets.new.count")
        self.assertEqual(service.series.call_args.kwargs["start"], START)
        self.assertEqual(service.series.call_args.kwargs["end"], END)
        self.assertIsNone(service.series.call_args.kwargs["asset_id"])

    def test_projection_rejections_are_bounded_api_errors(self) -> None:
        cases = (
            (TemporalProjectionError("unknown-metric", "unknown temporal metric"), 400),
            (TemporalProjectionError("window-too-large", "history is bounded"), 400),
            (TemporalSiteNotFound(), 404),
        )
        for error, status in cases:
            service = Mock()
            service.series.side_effect = error
            with self.subTest(error=error):
                with patch("app.main._temporal_service", return_value=service):
                    with self.assertRaises(HTTPException) as raised:
                        api_temporal_signals(
                            metric_key="site.assets.new.count",
                            site_id="site-a",
                            start=START,
                            end=END,
                            granularity="daily",
                            asset_id=None,
                            request=operator_request(),
                        )
                self.assertEqual(raised.exception.status_code, status)

    def test_expectation_forwards_only_governed_scope_and_target(self) -> None:
        service = Mock()
        service.expectation.return_value = {
            "schema_version": "oaw.temporal-expectation.v1"
        }
        with patch("app.main._temporal_expectation_service", return_value=service):
            response = api_temporal_expectation(
                metric_key="site.assets.new.count",
                site_id="site-a",
                target_start=END,
                granularity="daily",
                asset_id=None,
                request=operator_request(),
            )

        self.assertEqual(response["schema_version"], "oaw.temporal-expectation.v1")
        self.assertEqual(service.expectation.call_args.kwargs["site_id"], "site-a")
        self.assertEqual(
            service.expectation.call_args.kwargs["metric_key"],
            "site.assets.new.count",
        )
        self.assertEqual(service.expectation.call_args.kwargs["target_start"], END)
        self.assertIsNone(service.expectation.call_args.kwargs["asset_id"])

    def test_deviation_forwards_only_governed_scope_and_closed_target(self) -> None:
        service = Mock()
        service.assessment.return_value = {
            "schema_version": "oaw.temporal-deviation-assessment.v1"
        }
        with patch("app.main._temporal_deviation_service", return_value=service):
            response = api_temporal_deviation_assessment(
                metric_key="site.assets.new.count",
                site_id="site-a",
                target_start=END,
                granularity="daily",
                asset_id=None,
                request=operator_request(),
            )

        self.assertEqual(
            response["schema_version"],
            "oaw.temporal-deviation-assessment.v1",
        )
        self.assertEqual(service.assessment.call_args.kwargs["site_id"], "site-a")
        self.assertEqual(
            service.assessment.call_args.kwargs["metric_key"],
            "site.assets.new.count",
        )
        self.assertEqual(service.assessment.call_args.kwargs["target_start"], END)
        self.assertIsNone(service.assessment.call_args.kwargs["asset_id"])

    def test_expectation_api_schema_exposes_required_history_digest(self) -> None:
        schema = app.openapi()["components"]["schemas"]["TemporalExpectation"]

        self.assertIn("history_digest", schema["required"])
        self.assertEqual(
            schema["properties"]["history_digest"]["pattern"],
            "^[0-9a-f]{64}$",
        )

    def test_expectation_errors_are_bounded_and_database_details_are_hidden(self) -> None:
        cases = (
            (TemporalProjectionError("future-target", "future target"), 400),
            (TemporalSiteNotFound(), 404),
            (SQLAlchemyError("password=secret host=private"), 500),
        )
        for error, status in cases:
            service = Mock()
            service.expectation.side_effect = error
            with self.subTest(error=error):
                with patch(
                    "app.main._temporal_expectation_service",
                    return_value=service,
                ):
                    with self.assertRaises(HTTPException) as raised:
                        api_temporal_expectation(
                            metric_key="site.assets.new.count",
                            site_id="site-a",
                            target_start=END,
                            granularity="daily",
                            asset_id=None,
                            request=operator_request(),
                        )
                self.assertEqual(raised.exception.status_code, status)
                if status == 500:
                    self.assertNotIn("secret", str(raised.exception.detail))
                    self.assertNotIn("private", str(raised.exception.detail))

    def test_deviation_errors_are_bounded_and_database_details_are_hidden(self) -> None:
        cases = (
            (TemporalProjectionError("open-or-future-target", "closed target required"), 400),
            (TemporalSiteNotFound(), 404),
            (SQLAlchemyError("password=secret host=private"), 500),
        )
        for error, status in cases:
            service = Mock()
            service.assessment.side_effect = error
            with self.subTest(error=error):
                with patch(
                    "app.main._temporal_deviation_service",
                    return_value=service,
                ):
                    with self.assertRaises(HTTPException) as raised:
                        api_temporal_deviation_assessment(
                            metric_key="site.assets.new.count",
                            site_id="site-a",
                            target_start=END,
                            granularity="daily",
                            asset_id=None,
                            request=operator_request(),
                        )
                self.assertEqual(raised.exception.status_code, status)
                if status == 500:
                    self.assertNotIn("secret", str(raised.exception.detail))
                    self.assertNotIn("private", str(raised.exception.detail))

    def test_database_failures_do_not_expose_driver_details(self) -> None:
        service = Mock()
        service.series.side_effect = SQLAlchemyError("password=secret host=private")
        with patch("app.main._temporal_service", return_value=service):
            with self.assertRaises(HTTPException) as raised:
                api_temporal_signals(
                    metric_key="site.assets.new.count",
                    site_id="site-a",
                    start=START,
                    end=END,
                    granularity="daily",
                    asset_id=None,
                    request=operator_request(),
                )
        self.assertEqual(raised.exception.status_code, 500)
        self.assertNotIn("secret", str(raised.exception.detail))
        self.assertNotIn("private", str(raised.exception.detail))

    def test_api_does_not_accept_tenant_or_arbitrary_aggregation_parameters(self) -> None:
        parameters = inspect.signature(api_temporal_signals).parameters
        self.assertNotIn("tenant_id", parameters)
        self.assertNotIn("group_by", parameters)
        self.assertNotIn("aggregation", parameters)
        self.assertIn("site_id", parameters)
        expectation_parameters = inspect.signature(api_temporal_expectation).parameters
        self.assertNotIn("tenant_id", expectation_parameters)
        self.assertNotIn("method", expectation_parameters)
        self.assertNotIn("history_days", expectation_parameters)
        self.assertIn("site_id", expectation_parameters)
        deviation_parameters = inspect.signature(
            api_temporal_deviation_assessment
        ).parameters
        for forbidden in (
            "tenant_id",
            "global_scope",
            "direction",
            "persistence",
            "confidence_threshold",
            "quality_threshold",
            "method",
            "history_days",
            "multiplier",
            "formula",
            "sql",
            "group_by",
            "aggregation",
            "severity",
            "risk",
        ):
            self.assertNotIn(forbidden, deviation_parameters)
        self.assertEqual(
            set(deviation_parameters),
            {
                "metric_key",
                "site_id",
                "target_start",
                "granularity",
                "asset_id",
                "request",
            },
        )

    def test_deviation_route_is_get_only_and_has_no_global_variant(self) -> None:
        routes = {
            route.path: route.methods
            for route in app.routes
            if route.path.startswith("/api/v1/temporal/deviation")
        }
        self.assertEqual(
            routes,
            {"/api/v1/temporal/deviation-assessments": {"GET"}},
        )
        self.assertNotIn("/api/v1/temporal/deviation-assessments/global", routes)

    def test_deviation_openapi_contract_exposes_strict_identity_and_authority(self) -> None:
        schema = app.openapi()["components"]["schemas"]["TemporalDeviationAssessment"]
        self.assertFalse(schema["additionalProperties"])
        for required in (
            "assessment_id",
            "input_digest",
            "observation_digest",
            "expectation_id",
            "history_digest",
            "assessment_state",
            "candidate",
            "authority",
        ):
            self.assertIn(required, schema["required"])


if __name__ == "__main__":
    unittest.main()
