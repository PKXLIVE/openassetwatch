"""Gated PostgreSQL tests for durable evaluation recovery (P0-B evaluation recovery).

They reuse the operator access harness: each test creates and drops its own
randomly named database, applies the packaged migrations and, where a route is
exercised, calls the real application over HTTP on a loopback port.
"""

from __future__ import annotations

import json
import threading
import unittest
from typing import Any
from unittest.mock import patch

from sqlalchemy import text

from tests.test_operator_access_postgres import ENABLED, OperatorAccessPostgresTests


@unittest.skipUnless(ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class EvaluationRecoveryPostgresTests(OperatorAccessPostgresTests):
    """Only the tests defined here run in this module (see ``load_tests``)."""

    def setUp(self) -> None:
        super().setUp(synthetic_recovery=True)
        from datetime import timedelta

        from app import finding_obligations

        self.clock_offset = timedelta(0)
        real = finding_obligations.current_time

        def shifted(connection: Any) -> Any:
            return real(connection) + self.clock_offset

        clock = patch("app.finding_obligations.current_time", side_effect=shifted)
        clock.start()
        self.addCleanup(clock.stop)

    def advance(self, seconds: float) -> None:
        """Move the obligation clock (database time plus an offset) forward."""

        from datetime import timedelta

        self.clock_offset += timedelta(seconds=seconds)

    def _coverage_catalog(self, *, other=False):
        # Disposable fixture mirrors the retained metadata after signed import.
        advisory = self.lifecycle_advisory(self.LIFECYCLE_A, name="other-package" if other else None)
        self.lifecycle_sites("site-a", "site-b", advisories=(
            self.lifecycle_advisory(self.LIFECYCLE_B, name="unrelated-control"),))
        self.import_lifecycle_catalog(advisory)
        with self.database_engine.begin() as db:
            db.exec_driver_sql("""
                INSERT INTO advisory_feed_runs (run_id,source_id,request_mode,state,requested_by,created_at)
                VALUES ('feed','fixture','local-reviewed-bundle','activated','fixture',now());
                INSERT INTO advisory_feed_catalogs
                  (catalog_id,run_id,source_id,catalog_version,catalog_sequence,manifest_digest,
                   payload_digest,catalog_checksum,publisher_key_id,license_identifier,attribution,
                   provenance_json,manifest_created_at,manifest_expires_at,manifest_bytes,
                   signature_bytes,payload_bytes,catalog_bytes,preview_json,active,activation_count,
                   first_activated_at,last_activated_at,retained_at)
                SELECT 'catalog','feed','fixture',catalog_version,1,repeat('a',64),repeat('b',64),
                       checksum,'fixture','fixture','fixture','{}',now()-interval '1 hour',
                       now()+interval '1 day','','','','','{}',true,1,now(),now(),now()
                FROM advisory_catalog_imports WHERE source='OpenAssetWatch Controlled Fixture'
                AND import_id IN (SELECT catalog_import_id FROM advisories WHERE current);
                INSERT INTO advisory_catalog_activations
                  (activation_id,action,source_id,catalog_id,requested_by,created_at)
                VALUES ('activation','activate','fixture','catalog','fixture',now());
            """)

    def test_coverage_no_candidate_is_accounted_and_isolated(self):
        from app.vulnerability_service import evaluate_vulnerabilities
        self._coverage_catalog(other=True)
        admin = self.admin()
        _, viewer = self.ready_operator(admin, "coverage-reader", site="site-a", role="viewer")
        route = "/vulnerabilities/coverage?site_id="
        self.assertRefused(viewer.call("GET", route + "site-b"), 404, None)
        self.assertEqual(admin.call("GET", route + "site-a").body["fully_assessed_components"], 0)
        run = evaluate_vulnerabilities(trigger_type="fixture", site_id="site-a")
        self.assertEqual(run.candidate_count, 0)
        page = viewer.call("GET", route + "site-a")
        self.assertEqual(page.status, 200, page.body)
        self.assertEqual(page.body["fully_assessed_components"], 1)
        self.assertEqual(page.body["details"][0]["attempt_reason"], "no-candidate")
        self.assertEqual(admin.call("GET", route + "site-b").body["fully_assessed_components"], 0)
        from sqlalchemy.exc import IntegrityError
        with self.database_engine.begin() as db:
            with self.assertRaises(IntegrityError), db.begin_nested():
                db.exec_driver_sql("INSERT INTO vulnerability_source_attempts SELECT * FROM vulnerability_source_attempts")
            with self.assertRaises(IntegrityError), db.begin_nested():
                db.exec_driver_sql("UPDATE vulnerability_source_attempts SET run_id='absent'")
            db.exec_driver_sql("UPDATE asset_components SET normalized_version='2.0' WHERE site_id='site-a'")
        self.assertEqual(viewer.call("GET", route + "site-a").body["fully_assessed_components"], 0)

    def test_coverage_empty_replacement_preserves_source(self):
        from app.vulnerability_service import evaluate_vulnerabilities
        self._coverage_catalog()
        self.import_lifecycle_catalog()
        with self.database_engine.begin() as db:
            db.exec_driver_sql("""
                UPDATE advisory_feed_catalogs SET active=false;
                INSERT INTO advisory_feed_runs (run_id,source_id,request_mode,state,requested_by,created_at)
                VALUES ('empty','fixture','local-reviewed-bundle','activated','fixture',now());
                INSERT INTO advisory_feed_catalogs
                  (catalog_id,run_id,source_id,catalog_version,catalog_sequence,manifest_digest,
                   payload_digest,catalog_checksum,publisher_key_id,license_identifier,attribution,
                   provenance_json,manifest_created_at,manifest_expires_at,manifest_bytes,
                   signature_bytes,payload_bytes,catalog_bytes,preview_json,active,activation_count,
                   first_activated_at,last_activated_at,retained_at)
                SELECT 'empty','empty','fixture',catalog_version,2,repeat('c',64),repeat('d',64),
                       checksum,'fixture','fixture','fixture','{}',now()-interval '1 hour',
                       now()+interval '1 day','','','','','{}',true,1,now(),now(),now()
                FROM advisory_catalog_imports WHERE advisory_count=0 AND source='OpenAssetWatch Controlled Fixture';
                INSERT INTO advisory_catalog_activations
                  (activation_id,action,source_id,catalog_id,requested_by,created_at)
                VALUES ('empty','activate','fixture','empty','fixture',now());
            """)
        evaluate_vulnerabilities(trigger_type="source-coverage", coverage_activation="empty")
        report = self.admin().call("GET", "/vulnerabilities/coverage?site_id=site-a").body
        self.assertEqual(report["by_source"][0]["activation_id"], "empty")
        self.assertEqual(report["by_source"][0]["scope"], "no-current-advisories")
        self.assertEqual(report["totals"]["assessed"], 0)

    def test_coverage_activation_does_not_mutate_findings(self):
        from app.vulnerability_service import evaluate_vulnerabilities
        self._coverage_catalog()
        before = self.rows("SELECT * FROM findings ORDER BY finding_id")
        evaluate_vulnerabilities(trigger_type="source-coverage", coverage_activation="activation")
        self.assertEqual(before, self.rows("SELECT * FROM findings ORDER BY finding_id"))
        self.assertEqual(len(self.rows("SELECT * FROM vulnerability_source_attempts")), 2)
        with self.database_engine.begin() as db:
            db.exec_driver_sql("""
                UPDATE advisory_feed_catalogs SET last_activated_at=now(), activation_count=2;
                INSERT INTO advisory_catalog_activations
                  (activation_id, action, source_id, catalog_id, requested_by, created_at)
                VALUES ('second', 'rollback','fixture','catalog','fixture',now());
            """)
        admin = self.admin()
        response = admin.call("GET", "/vulnerabilities/coverage?site_id=site-a")
        self.assertEqual(response.body["fully_assessed_components"], 0)

    def test_retry_is_bound_to_one_catalog_and_does_not_starve_other_sites(self):
        from datetime import datetime, timezone

        from app import vulnerability_service as service
        from app.source_attempts import recover_source_attempts
        from app.vulnerability_store import SqlVulnerabilityStore

        from app.advisory_catalog import parse_catalog_bytes
        from app.advisory_store import SqlAdvisoryStore

        self._coverage_catalog()
        catalog, checksum = parse_catalog_bytes(json.dumps({
            "schema_version": "oaw.advisory-catalog.v1", "catalog_version": "controlled-second-1",
            "source": {"name": "OpenAssetWatch Second Fixture", "version": "2026.1", "license": "Apache-2.0",
                       "provenance": "Controlled synthetic records for lifecycle tests; not real advisories."},
            "generated_at": "2026-12-01T00:00:00Z", "advisories": [self.lifecycle_advisory("OAW-SYNTHETIC-2099-0103")]}).encode("utf-8"))
        SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=datetime.now(timezone.utc))
        with self.database_engine.begin() as db:
            db.exec_driver_sql("""
                INSERT INTO advisory_feed_runs (run_id,source_id,request_mode,state,requested_by,created_at)
                VALUES ('extra','second','local-reviewed-bundle','activated','fixture',now());
                INSERT INTO advisory_feed_catalogs
                  (catalog_id,run_id,source_id,catalog_version,catalog_sequence,manifest_digest,
                   payload_digest,catalog_checksum,publisher_key_id,license_identifier,attribution,
                   provenance_json,manifest_created_at,manifest_expires_at,manifest_bytes,
                   signature_bytes,payload_bytes,catalog_bytes,preview_json,active,activation_count,
                   first_activated_at,last_activated_at,retained_at)
                SELECT 'extra','extra','second',catalog_version,1,repeat('c',64),repeat('d',64),
                       checksum,'fixture','fixture','fixture','{}',now()-interval '1 hour',
                       now()+interval '1 day','','','','','{}',true,1,now(),now(),now()
                FROM advisory_catalog_imports WHERE source='OpenAssetWatch Second Fixture';
                INSERT INTO advisory_catalog_activations
                  (activation_id,action,source_id,catalog_id,requested_by,created_at)
                VALUES ('extra','activate','second','extra','fixture',now());
            """)
        # Seed both prior matches without attesting source coverage.
        service.evaluate_vulnerabilities(trigger_type="fixture", site_id="site-a", product_mappings=None)
        self.assertEqual(len(self.rows("SELECT DISTINCT advisory_id FROM vulnerability_matches "
                                       "WHERE site_id='site-a'")), 2)
        with patch.object(service, "match_component", side_effect=RuntimeError("controlled")):
            for site, activation in (("site-a", "extra"), ("site-a", "activation"), ("site-b", "activation")):
                with self.assertRaises(RuntimeError):
                    service.evaluate_vulnerabilities(
                        trigger_type="fixture", site_id=site, coverage_activation=activation)
        self.advance(3600)
        match = service.match_component

        calls = []

        def fail_first(row, entry, **kwargs):
            calls.append((row["site_id"], entry["source_record_id"]))
            if entry["source_record_id"] == "OAW-SYNTHETIC-2099-0103":
                raise RuntimeError("controlled")
            return match(row, entry, **kwargs)

        with (patch.object(service, "match_component", side_effect=fail_first),
              patch.object(service, "MAX_RECONCILIATION_ADVISORIES", 1),
              patch.object(service, "MAX_EVALUATION_ADVISORY_ROWS", 1)):
            with self.assertRaises(RuntimeError):
                recover_source_attempts(SqlVulnerabilityStore())
        self.assertEqual(calls, [("site-a", "OAW-SYNTHETIC-2099-0103"),
                                 ("site-a", self.LIFECYCLE_A), ("site-b", self.LIFECYCLE_A)])
        rows = self.rows("SELECT site_id, activation_id, outcome FROM vulnerability_source_attempts")
        self.assertEqual(len(rows), 6)
        self.assertEqual(sum(r["activation_id"] == "extra" and r["outcome"] == "failed" for r in rows), 2)
        self.assertIn({"site_id": "site-a", "activation_id": "activation", "outcome": "evaluated"}, rows)
        self.assertIn({"site_id": "site-b", "activation_id": "activation", "outcome": "evaluated"}, rows)

    def test_coverage_retries_serialize_and_exhaust(self):
        from app.finding_obligations import MAX_AUTOMATIC_ATTEMPTS
        from app.source_attempts import recover_source_attempts
        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore
        self._coverage_catalog()
        store = SqlVulnerabilityStore()
        with patch("app.vulnerability_service.match_component", side_effect=RuntimeError("controlled")):
            with self.assertRaises(RuntimeError):
                evaluate_vulnerabilities(trigger_type="fixture", site_id="site-a")
            self.advance(3600)
            with self.database_engine.begin() as db:
                db.exec_driver_sql("SELECT pg_advisory_xact_lock(hashtext('openassetwatch-source-retry')::bigint)")
                self.assertEqual(recover_source_attempts(store), 0)
            for _ in range(MAX_AUTOMATIC_ATTEMPTS - 1):
                with self.assertRaises(RuntimeError):
                    recover_source_attempts(store)
            self.assertEqual(recover_source_attempts(store), 0)
        report = self.admin().call("GET", "/vulnerabilities/coverage?site_id=site-a").body
        self.assertEqual(report["source_recovery"], {"pending": 0, "exhausted": 1})
        evaluate_vulnerabilities(trigger_type="admin-request", site_id="site-a")
        report = self.admin().call("GET", "/vulnerabilities/coverage?site_id=site-a").body
        self.assertEqual(report["source_recovery"]["exhausted"], 0)

    def test_coverage_failure_recovery_and_withdrawal(self):
        from app.vulnerability_service import evaluate_vulnerabilities
        self._coverage_catalog()
        admin = self.admin()
        route = "/vulnerabilities/coverage?site_id=site-a"
        with patch("app.vulnerability_service.match_component", side_effect=RuntimeError("private fixture")):
            with self.assertRaises(RuntimeError):
                evaluate_vulnerabilities(trigger_type="fixture", site_id="site-a")
        page = admin.call("GET", route)
        self.assertEqual(page.body["totals"]["failed"], 1)
        self.assertNotIn("private fixture", str(page.body))
        from app.source_attempts import recover_source_attempts
        from app.vulnerability_store import SqlVulnerabilityStore
        self.assertEqual(page.body["source_recovery"]["pending"], 1)
        self.assertFalse(self.rows("SELECT * FROM vulnerability_matches WHERE site_id='site-a'"))
        store = SqlVulnerabilityStore()
        self.assertEqual(recover_source_attempts(store), 0)
        self.advance(3600)
        self.assertEqual(recover_source_attempts(store), 1)
        recovered = self.pair_state("site-a", self.LIFECYCLE_A)
        self.assertTrue(recovered["finding"])
        self.assertTrue(recovered["evidence"])
        self.assertEqual(recover_source_attempts(store), 0)
        self.assertEqual(admin.call("GET", route).body["fully_assessed_components"], 1)
        with self.database_engine.begin() as db:
            db.exec_driver_sql("UPDATE advisories SET withdrawn_at=now()")
        withdrawn = admin.call("GET", route).body
        self.assertEqual(withdrawn["by_source"][0]["scope"], "no-current-advisories")
        self.assertEqual(withdrawn["totals"]["assessed"], 0)
        self.assertEqual(withdrawn["totals"]["unsupported"], 0)

    def failing_obligation(self) -> Any:
        """A completed run whose pair changed and whose finding evaluation failed once."""

        from app import vulnerability_service

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a")
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0"),
                                      default_b)
        with patch("app.finding_service.evaluate_findings", side_effect=RuntimeError("injected failure")):
            return vulnerability_service.evaluate_vulnerabilities(trigger_type="manual",
                                                                 advisory_id=self.advisory_id(a))

    def attempts_charged(self) -> int:
        """Every attempt charged to any finding obligation, from whichever record holds them."""

        tables = {row["table_name"] for row in self.rows(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")}
        if "finding_obligations" in tables:
            return int(self.rows("SELECT COALESCE(SUM(attempts), 0) AS n FROM finding_obligations")[0]["n"])
        return int(self.rows("SELECT COALESCE(SUM(findings_attempts), 0) AS n FROM vulnerability_evaluation_runs")
                   [0]["n"])

    def obligation_states(self, run_id: str) -> list[str]:
        """The finding obligation states of one run, from whichever record holds them."""

        tables = {row["table_name"] for row in self.rows(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")}
        if "finding_obligations" in tables:
            return [row["state"] for row in self.rows(
                "SELECT state FROM finding_obligations WHERE run_id = :r ORDER BY site_id", r=run_id)]
        return [row["findings_status"] for row in self.rows(
            "SELECT findings_status FROM vulnerability_evaluation_runs WHERE run_id = :r", r=run_id)]

    # ----- red witnesses named by the amendment ---------------------------------

    def test_owner_and_drainer_share_capacity(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from app import vulnerability_service as vs
        from app.finding_obligations import SqlFindingObligationStore
        store = SqlFindingObligationStore()
        with self.database_engine.begin() as conn:
            conn.execute(text("INSERT INTO sites(site_id,name) VALUES ('site-c','C')"))
        self.lifecycle_sites("site-a","site-b","site-c")
        a = self.LIFECYCLE_A
        self.import_lifecycle_catalog(self.lifecycle_advisory(a,severity="medium",cvss=5.5,fixed="1.2.0"),self.lifecycle_defaults()[1])
        with patch.object(SqlFindingObligationStore,"claim_owned",return_value=None):
            run = vs.evaluate_vulnerabilities(trigger_type="manual",advisory_id=self.advisory_id(a))
        self.assertEqual(self.obligation_states(run.run_id),["pending"]*3)
        self.advance(3600)
        # Mixed ownership: a drainer occupies one slot before two owners compete.
        claimed = store.claim_due(limit=1)
        self.assertEqual(len(claimed),1)
        barrier = Barrier(2)
        def owner():
            barrier.wait(20)
            return store.claim_owned(run.run_id)
        with ThreadPoolExecutor(max_workers=2) as pool:
            owners = [item for item in pool.map(lambda _:owner(),range(2)) if item]
        self.assertEqual(len(owners),1)
        self.assertNotEqual(owners[0].site_id,claimed[0].site_id)
        self.assertIsNone(store.claim_owned(run.run_id))
        self.assertEqual(store.claim_due(),[])

    def test_stale_risk_does_not_settle_and_retry_commits_risk(self):
        from app import vulnerability_service as vs
        from datetime import timedelta
        from app.finding_store import SqlFindingStore
        run = self.failing_obligation()
        (before,) = self.rows("SELECT r.started_at FROM site_risk_scores s JOIN finding_evaluation_runs r ON r.run_id=s.evaluation_run_id WHERE s.site_id='site-a'")
        old = SqlFindingStore.replace_risk
        def stale(store,**kw):
            return old(store,**{**kw,"snapshot_at":before["started_at"]-timedelta(seconds=1)})
        self.advance(3600)
        with patch.object(SqlFindingStore,"replace_risk",stale):
            vs.recover_finding_obligations(requested_by="alpha-qualification")
        failed=self.unit_of(run.run_id)
        self.assertEqual(failed["state"],"failed")
        self.assertIsNone(failed["risk_stage_at"])
        self.assertIsNone(failed["settled_at"])
        self.advance(3600)
        vs.recover_finding_obligations(requested_by="alpha-qualification")
        unit=self.unit_of(run.run_id)
        self.assertEqual(unit["state"],"completed")
        self.assertIsNotNone(unit["risk_stage_at"])
        (score,)=self.rows("SELECT evaluation_run_id FROM site_risk_scores WHERE site_id='site-a'")
        self.assertEqual(score["evaluation_run_id"],unit["findings_receipt"])

    def test_an_overlapping_recoverer_never_charges_a_second_attempt_for_work_in_flight(self) -> None:
        """Two recoverers, the first still evaluating: the obligation is attempted, and charged, once."""

        from app import vulnerability_service

        self.failing_obligation()
        self.assertEqual(self.attempts_charged(), 1)
        inside = threading.Event()
        release = threading.Event()

        def evaluate(**_: Any) -> Any:
            if threading.current_thread().name == "first-recoverer":
                inside.set()
                self.assertTrue(release.wait(30))
            raise RuntimeError("still failing")

        outcome: dict[str, Any] = {}
        self.advance(3600)

        def first() -> None:
            outcome["first"] = vulnerability_service.recover_finding_obligations(requested_by="unit-test")

        with patch("app.finding_service.evaluate_findings", side_effect=evaluate), \
                patch("app.finding_obligations.RETRY_BASE_SECONDS", 0):
            worker = threading.Thread(target=first, name="first-recoverer")
            worker.start()
            self.assertTrue(inside.wait(30))
            # The first recoverer holds the attempt; a second pass (another process, a timer, an
            # ingestion) must not start the same work again.
            vulnerability_service.recover_finding_obligations(requested_by="unit-test")
            release.set()
            worker.join(30)
        self.assertFalse(worker.is_alive())
        self.assertEqual(self.attempts_charged(), 2)

    def test_a_pair_decided_again_by_a_later_run_is_still_evaluated_for_the_earlier_obligation(self) -> None:
        """A later run taking the pair (``last_run_id``) and failing downstream proves nothing for the earlier one."""

        from app import vulnerability_service

        first = self.failing_obligation()
        (pair,) = self.rows("SELECT match_id, last_run_id FROM vulnerability_matches WHERE site_id = 'site-a' "
                            "AND advisory_id = :a", a=self.advisory_id(self.LIFECYCLE_A))
        self.assertEqual(pair["last_run_id"], first.run_id)
        # A later run decides the same pair again (new advisory content) and its caller, which owned the
        # finding evaluation, fails before evaluating it.
        self.import_lifecycle_catalog(self.lifecycle_advisory(self.LIFECYCLE_A, severity="high", cvss=7.7,
                                                              fixed="1.2.0"), self.lifecycle_defaults()[1])
        later = vulnerability_service.evaluate_vulnerabilities(trigger_type="manual",
                                                              advisory_id=self.advisory_id(self.LIFECYCLE_A),
                                                              update_findings=False)
        vulnerability_service.record_finding_obligations([later.run_id], status="failed", error_code="Lost")
        self.assertEqual(self.rows("SELECT last_run_id FROM vulnerability_matches WHERE match_id = :m",
                                   m=pair["match_id"]), [{"last_run_id": later.run_id}])
        scopes: list[list[str]] = []

        def evaluate(**options: Any) -> Any:
            scopes.append(sorted(options.get("match_scope") or []))
            raise RuntimeError("downstream still failing")

        self.advance(3600)
        with patch("app.finding_service.evaluate_findings", side_effect=evaluate), \
                patch("app.finding_obligations.RETRY_BASE_SECONDS", 0):
            vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        # Recovery evaluated the pair (for whichever obligation) and that evaluation failed, so neither
        # obligation is settled: the earlier one is never completed on an empty scope.
        self.assertIn([pair["match_id"]], scopes)
        self.assertNotIn("completed", self.obligation_states(first.run_id))
        self.assertNotIn("completed", self.obligation_states(later.run_id))


    # ----- helpers for the remaining witnesses --------------------------------

    def unit_of(self, run_id: str) -> dict[str, Any]:
        (row,) = self.rows("SELECT * FROM finding_obligations WHERE run_id = :r", r=run_id)
        return row

    def exhaust(self, run_id: str) -> dict[str, Any]:
        """Fail the unit's remaining automatic attempts, each after its backoff."""

        from app import vulnerability_service
        from app.finding_obligations import MAX_AUTOMATIC_ATTEMPTS

        with patch("app.finding_service.evaluate_findings", side_effect=RuntimeError("still failing")):
            while self.unit_of(run_id)["attempts"] < MAX_AUTOMATIC_ATTEMPTS:
                self.advance(3600)
                vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        unit = self.unit_of(run_id)
        self.assertEqual((unit["state"], unit["attempts"]), ("exhausted", MAX_AUTOMATIC_ATTEMPTS))
        return unit

    def retry(self, browser: Any, obligation_id: str, *, key: str, site: str = "site-a", version: int,
              reason: str = "feed outage resolved") -> Any:
        return browser.call("POST", f"/vulnerabilities/evaluation-obligations/{obligation_id}/retry",
                            {"site_id": site, "reason": reason, "expected_version": version},
                            headers={"Idempotency-Key": key})

    # ----- leases, fencing and charges --------------------------------------

    def test_missing_join_leaves_pair_outstanding_until_visible(self) -> None:
        from app import finding_service, vulnerability_service

        run = self.failing_obligation()
        from app.finding_obligations import InputsChanged
        risk_sql = "SELECT * FROM asset_risk_scores WHERE site_id='site-a' ORDER BY asset_id"
        factors_sql = "SELECT * FROM risk_factors WHERE site_id='site-a' ORDER BY asset_id, risk_factor_id"
        risk = self.rows(risk_sql)
        factors = self.rows(factors_sql)
        self.assertTrue(risk and factors)
        original = finding_service._load_inputs

        def omit_assets(**kwargs):
            sites, sensors, _ = original(**kwargs)
            return sites, sensors, []

        self.advance(3600)
        with patch.object(finding_service, "_load_inputs", side_effect=omit_assets):
            vulnerability_service.recover_finding_obligations(requested_by="omitted-pair")
            with self.assertRaises(InputsChanged):
                finding_service.evaluate_findings(trigger_type="manual", site_id="site-a")
        self.assertEqual(self.rows(risk_sql), risk)
        self.assertEqual(self.rows(factors_sql), factors)
        unit = self.unit_of(run.run_id)
        self.assertIsNone(unit["settled_at"])
        pairs = self.rows("SELECT covered_at FROM finding_obligation_pairs WHERE obligation_id = :id",
                          id=unit["obligation_id"])
        self.assertTrue(pairs)
        self.assertTrue(all(row["covered_at"] is None for row in pairs))
        self.advance(3600)
        vulnerability_service.recover_finding_obligations(requested_by="pair-visible")
        self.assertEqual(self.unit_of(run.run_id)["state"], "completed")

    def test_a_lost_lease_releases_unstarted_work_free_and_charges_started_work_once(self) -> None:
        from app import finding_service
        from app.finding_obligations import LEASE_SECONDS, SqlFindingObligationStore, StaleAttempt

        run = self.failing_obligation()
        obligations = SqlFindingObligationStore()
        self.advance(3600)
        claims = obligations.claim_due()
        self.assertEqual(len(claims), 1, claims)
        first = claims[0]
        # The claimer dies before starting: once the lease passes the unit is claimable again, uncharged.
        self.advance(LEASE_SECONDS + 1)
        claims = obligations.claim_due()
        self.assertEqual(len(claims), 1, self.unit_of(run.run_id))
        second = claims[0]
        self.assertGreater(second.fence, first.fence)
        self.assertNotEqual(second.attempt_id, first.attempt_id)
        self.assertEqual(self.unit_of(run.run_id)["attempts"], 1)
        # The first claimer wakes up: it can neither start nor be charged.
        self.assertFalse(obligations.start(first))
        self.assertTrue(obligations.start(second))
        self.assertEqual(self.unit_of(run.run_id)["attempts"], 2)
        # The 900 s boundary: a lease is live until, not at, its expiry.
        self.advance(LEASE_SECONDS - 1)
        self.assertEqual(obligations.claim_due(), [])
        self.advance(1)
        # The second attempt started and was lost: recorded as interrupted, charged once (already), not twice.
        self.assertEqual(obligations.claim_due(), [])
        unit = self.unit_of(run.run_id)
        self.assertEqual((unit["state"], unit["attempts"], unit["failure_class"]), ("failed", 2, "interrupted"))
        # A stale worker's stage writes nothing at all: its findings transaction is refused.
        before = self.pair_state("site-a", self.LIFECYCLE_A)["finding"]
        with self.assertRaises(StaleAttempt):
            finding_service.evaluate_findings(trigger_type="finding-obligation-recovery", requested_by="unit-test",
                                              site_id="site-a", match_scope=[self.pair_state(
                                                  "site-a", self.LIFECYCLE_A)["match"]["match_id"]],
                                              obligation_attempt=second)
        self.assertEqual(self.pair_state("site-a", self.LIFECYCLE_A)["finding"], before)
        self.assertEqual([event["event"] for event in self.rows(
            "SELECT event FROM finding_obligation_events WHERE obligation_id = :o ORDER BY event_id",
            o=unit["obligation_id"])],
            ["created", "claimed", "started", "failed", "claimed", "released", "claimed", "started", "interrupted"])

    def test_an_evaluation_never_credits_work_committed_after_its_snapshot(self) -> None:
        from app import finding_obligations, finding_service, vulnerability_service

        run = self.failing_obligation()
        late: dict[str, Any] = {}
        real = finding_obligations.visible_outstanding

        def visible_then_commit_more(connection: Any, site_id: str | None) -> list[str]:
            seen = real(connection, site_id)
            if "run" not in late:
                # Another run decides the pair again and commits after this evaluation's snapshot.
                def decide() -> None:
                    self.import_lifecycle_catalog(self.lifecycle_advisory(self.LIFECYCLE_A, severity="high",
                                                                          cvss=8.1, fixed="1.2.0"),
                                                  self.lifecycle_defaults()[1])
                    late["run"] = vulnerability_service.evaluate_vulnerabilities(
                        trigger_type="manual", advisory_id=self.advisory_id(self.LIFECYCLE_A),
                        update_findings=False)

                worker = threading.Thread(target=decide)
                worker.start()
                worker.join(60)
                self.assertFalse(worker.is_alive())
            return seen

        with patch("app.finding_obligations.visible_outstanding", side_effect=visible_then_commit_more):
            finding_service.evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a")
        # The earlier unit, seen by the snapshot, is settled by the whole-site evaluation;
        # the unit committed after the snapshot is still owed.
        self.assertEqual(self.unit_of(run.run_id)["state"], "superseded")
        self.assertEqual(self.unit_of(late["run"].run_id)["state"], "pending")

    def test_concurrent_drains_respect_the_site_and_deployment_bounds(self) -> None:
        from app import vulnerability_service
        from app.finding_obligations import SqlFindingObligationStore

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        with self.database_engine.begin() as connection:
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES ('site-c', 'Site C')"))
        self.lifecycle_sites("site-a", "site-b", "site-c")
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0"),
                                      default_b)
        with patch("app.finding_service.evaluate_findings", side_effect=RuntimeError("injected failure")):
            run = vulnerability_service.evaluate_vulnerabilities(trigger_type="manual", advisory_id=self.advisory_id(a))
        # One global run owes one unit per site, each settled independently.
        self.assertEqual([row["site_id"] for row in self.rows(
            "SELECT site_id FROM finding_obligations WHERE run_id = :r ORDER BY site_id", r=run.run_id)],
            ["site-a", "site-b", "site-c"])
        self.advance(3600)
        store = SqlFindingObligationStore()
        claims: list[Any] = []
        barrier = threading.Barrier(4)

        def drain() -> None:
            barrier.wait(30)
            claims.extend(store.claim_due())

        workers = [threading.Thread(target=drain) for _ in range(4)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(60)
        # Four concurrent drains: at most two running deployment-wide, never two on one site.
        self.assertEqual(len(claims), 2)
        self.assertEqual(len({claim.site_id for claim in claims}), 2)
        self.assertEqual(store.claim_due(), [])

    def test_a_site_already_running_a_unit_is_not_given_a_second_one(self) -> None:
        from app.finding_obligations import SqlFindingObligationStore

        from app import vulnerability_service

        first = self.failing_obligation()
        # A second advisory on the same site owes its own, disjoint unit: neither supersedes the other.
        b = self.LIFECYCLE_B
        self.import_lifecycle_catalog(
            self.lifecycle_advisory(self.LIFECYCLE_A, severity="medium", cvss=5.5, fixed="1.2.0"),
            self.lifecycle_advisory(b, severity="critical", cvss=9.8, fixed="2.0.0"))
        with patch("app.finding_service.evaluate_findings", side_effect=RuntimeError("injected failure")):
            second = vulnerability_service.evaluate_vulnerabilities(trigger_type="manual",
                                                                   advisory_id=self.advisory_id(b))
        units = self.rows("SELECT run_id, state FROM finding_obligations ORDER BY created_at")
        self.advance(3600)
        eligible = self.rows("SELECT run_id FROM finding_obligations WHERE site_id = 'site-a' "
                             "AND state IN ('pending', 'failed') AND next_due_at <= now() + interval '1 hour'")
        # Precondition: two independent due units on one site, so only the per-site bound can refuse the second.
        self.assertEqual({row["run_id"] for row in eligible}, {first.run_id, second.run_id})
        store = SqlFindingObligationStore()
        (running,) = store.claim_due(limit=1)
        self.assertEqual(running.site_id, "site-a")
        # Deployment capacity remains, but every due unit is on a site already running one.
        self.assertEqual(store.claim_due(), [])
        states = [row["state"] for row in self.rows("SELECT state FROM finding_obligations")]
        self.assertEqual(states.count("running"), 1)
        self.assertEqual(len(states), len(units))

    # ----- operator visibility and authorized recovery -------------------------

    def test_only_an_administrator_approves_a_retry_even_with_a_site_grant_of_the_permission(self) -> None:
        from app import operator_access

        run = self.failing_obligation()
        exhausted = self.exhaust(run.run_id)
        admin = self.admin()
        _, reviewer = self.ready_operator(admin, "reviewer-a", site="site-a", role="reviewer")
        widened = {**operator_access._ROLE_PERMISSIONS,
                   "reviewer": operator_access._REVIEWER + ("catalog.manage",)}
        with patch.object(operator_access, "_ROLE_PERMISSIONS", widened):
            self.assertRefused(self.retry(reviewer, exhausted["obligation_id"], key="key-0101-abcdefghij",
                                          version=exhausted["version"]), 403, "permission_denied")
        self.assertEqual(self.unit_of(run.run_id)["manual_requested_by"], None)

    def test_a_retry_needs_authentication_within_five_minutes(self) -> None:
        from datetime import timedelta

        from tests.test_operator_access_postgres import ADMIN_PASSWORD

        run = self.failing_obligation()
        exhausted = self.exhaust(run.run_id)
        admin = self.admin()
        self.offset = timedelta(minutes=5, seconds=1)
        self.assertRefused(self.retry(admin, exhausted["obligation_id"], key="key-0201-abcdefghij",
                                      version=exhausted["version"]), 403, "recent_authentication_required")
        self.assertEqual(self.unit_of(run.run_id)["manual_requested_by"], None)
        self.assertEqual(admin.call("POST", "/auth/reauthenticate", {"password": ADMIN_PASSWORD}).status, 200)
        self.assertEqual(self.retry(admin, exhausted["obligation_id"], key="key-0201-abcdefghij",
                                    version=exhausted["version"]).status, 202)

    def test_silent_exhaustion_is_visible_and_an_authorized_retry_recovers_it_through_the_routes(self) -> None:
        run = self.failing_obligation()
        exhausted = self.exhaust(run.run_id)
        admin = self.admin()
        _, viewer = self.ready_operator(admin, "viewer-a", site="site-a", role="viewer")
        seen = viewer.call("GET", "/vulnerabilities/evaluation-obligations?site_id=site-a")
        self.assertEqual(seen.status, 200, seen.body)
        self.assertEqual(seen.header("Cache-Control"), "no-store")
        self.assertEqual(seen.body["coverage"]["state"], "incomplete")
        self.assertEqual(seen.body["outstanding"]["exhausted"], 1)
        (item,) = seen.body["items"]
        self.assertEqual((item["obligation_id"], item["state"], item["automatic_attempts"], item["retry_available"]),
                         (exhausted["obligation_id"], "exhausted", 5, True))
        self.assertEqual(item["failure_class"], "RuntimeError")
        # Redacted: no run identifiers, raw errors or global metadata.
        self.assertNotIn(run.run_id, json.dumps(seen.body))
        self.assertNotIn("still failing", json.dumps(seen.body))
        self.assertNotIn("run_id", json.dumps(seen.body))
        # The held global status route stays held.
        self.assertEqual(viewer.call("GET", "/vulnerabilities/catalog/status").status, 403)
        # A viewer cannot retry; the administrator can, once per key.
        self.assertRefused(self.retry(viewer, item["obligation_id"], key="k" * 24, version=item["version"]),
                           403, "permission_denied")
        accepted = self.retry(admin, item["obligation_id"], key="key-0001-abcdefghij", version=item["version"])
        self.assertEqual(accepted.status, 202, accepted.body)
        replay = self.retry(admin, item["obligation_id"], key="key-0001-abcdefghij", version=item["version"])
        self.assertEqual((replay.status, replay.body), (202, accepted.body))
        reused = self.retry(admin, item["obligation_id"], key="key-0001-abcdefghij", version=item["version"],
                            reason="a different reason")
        self.assertRefused(reused, 409, "idempotency_key_reused")
        duplicate = self.retry(admin, item["obligation_id"], key="key-0002-abcdefghij",
                               version=self.unit_of(run.run_id)["version"])
        self.assertRefused(duplicate, 409, "retry_already_queued")
        audited = self.events("finding-obligation-retry")
        self.assertEqual([(event["outcome"], event["site_id"]) for event in audited],
                         [("succeeded", "site-a"), ("succeeded", "site-a"), ("refused", "site-a"),
                          ("refused", "site-a")])
        self.assertTrue(all(event["attempt_key"] and event["operator_id"] == self.admin_id for event in audited))
        # The drain runs the approved attempt (unpatched evaluation) and the unit completes.
        from app import vulnerability_service

        vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        unit = self.unit_of(run.run_id)
        self.assertEqual((unit["state"], unit["settled_by"], unit["attempts"], unit["manual_attempts"]),
                         ("completed", "own-attempt", 5, 1))
        self.assertIsNotNone(unit["exhausted_at"])
        self.assertIsNotNone(unit["recovered_at"])
        self.assertEqual(exhausted["exhausted_at"], unit["exhausted_at"])
        self.assertEqual([f["status"] for f in self.pair_state("site-a", self.LIFECYCLE_A)["finding"]], ["resolved"])
        settled = viewer.call("GET", "/vulnerabilities/evaluation-obligations?site_id=site-a")
        self.assertEqual(settled.body["coverage"]["state"], "complete")
        self.assertEqual(settled.body["outstanding_total"], 0)
        # Settled work is not retried again.
        self.assertRefused(self.retry(admin, item["obligation_id"], key="key-0003-abcdefghij",
                                      version=unit["version"]), 409, "already_settled")

    def test_a_failed_manual_attempt_needs_a_new_approval_and_lost_authority_withdraws_a_queued_one(self) -> None:
        from app import vulnerability_service

        run = self.failing_obligation()
        exhausted = self.exhaust(run.run_id)
        admin = self.admin()
        accepted = self.retry(admin, exhausted["obligation_id"], key="key-0001-abcdefghij",
                              version=exhausted["version"])
        self.assertEqual(accepted.status, 202, accepted.body)
        with patch("app.finding_service.evaluate_findings", side_effect=RuntimeError("still failing")):
            vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        unit = self.unit_of(run.run_id)
        # Back to exhausted; the automatic budget is untouched; nothing runs again without a new approval.
        self.assertEqual((unit["state"], unit["attempts"], unit["manual_attempts"], unit["manual_requested_by"]),
                         ("exhausted", 5, 1, None))
        self.advance(3600)
        self.assertEqual(vulnerability_service.recover_finding_obligations(requested_by="unit-test")["settled"], [])
        # A second approval by an administrator who loses the role before dispatch is withdrawn.
        summary, other = self.ready_operator(admin, "admin-two", administrator=True)
        queued = self.retry(other, unit["obligation_id"], key="key-0002-abcdefghij", version=unit["version"])
        self.assertEqual(queued.status, 202, queued.body)
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE operator_accounts SET status = 'disabled' WHERE operator_id = :o"),
                               {"o": summary["operator_id"]})
        self.assertEqual(vulnerability_service.recover_finding_obligations(requested_by="unit-test")["revoked"],
                         [unit["obligation_id"]])
        withdrawn = self.unit_of(run.run_id)
        self.assertEqual((withdrawn["state"], withdrawn["manual_attempts"], withdrawn["manual_requested_by"]),
                         ("exhausted", 1, None))

    def test_retry_authorization_is_checked_before_the_unit_is_read(self) -> None:
        run = self.failing_obligation()
        exhausted = self.exhaust(run.run_id)
        admin = self.admin()
        _, responder = self.ready_operator(admin, "responder-a", site="site-a", role="reviewer")
        unknown = "obl_" + "0" * 32
        # A site operator without catalog.manage is refused alike for a real and an unknown unit.
        for target in (exhausted["obligation_id"], unknown):
            self.assertRefused(self.retry(responder, target, key="key-0001-abcdefghij", version=1),
                               403, "permission_denied")
        # The administrator: the unit's own site only; any other site is "not found", like an unknown unit.
        self.assertRefused(self.retry(admin, exhausted["obligation_id"], key="key-0002-abcdefghij", site="site-b",
                                      version=exhausted["version"]), 404, None)
        self.assertRefused(self.retry(admin, unknown, key="key-0003-abcdefghij", version=1), 404, None)
        self.assertRefused(self.retry(admin, exhausted["obligation_id"], key="key-0004-abcdefghij",
                                      site="no-such-site", version=1), 404, None)
        # Stale version, missing key, missing CSRF and a foreign origin.
        self.assertRefused(self.retry(admin, exhausted["obligation_id"], key="key-0005-abcdefghij",
                                      version=exhausted["version"] - 1), 409, "version_conflict")
        missing_key = admin.call("POST", f"/vulnerabilities/evaluation-obligations/{exhausted['obligation_id']}/retry",
                                 {"site_id": "site-a", "reason": "x", "expected_version": exhausted["version"]})
        self.assertRefused(missing_key, 400, "idempotency_key_required")
        no_csrf = admin.call("POST", f"/vulnerabilities/evaluation-obligations/{exhausted['obligation_id']}/retry",
                             {"site_id": "site-a", "reason": "x", "expected_version": exhausted["version"]},
                             headers={"Idempotency-Key": "key-0006-abcdefghij"}, csrf=False)
        self.assertEqual(no_csrf.status, 403)
        foreign = admin.call("POST", f"/vulnerabilities/evaluation-obligations/{exhausted['obligation_id']}/retry",
                             {"site_id": "site-a", "reason": "x", "expected_version": exhausted["version"]},
                             headers={"Idempotency-Key": "key-0007-abcdefghij"}, origin="https://evil.example")
        self.assertEqual(foreign.status, 403)
        self.assertEqual(self.unit_of(run.run_id)["manual_requested_by"], None)
        # Reads: one named, visible site, the administrator included; a cursor is bound to its site.
        self.assertRefused(admin.call("GET", "/vulnerabilities/evaluation-obligations"), 400, "site_required")
        self.assertRefused(responder.call("GET", "/vulnerabilities/evaluation-obligations?site_id=site-b"), 404, None)
        self.assertRefused(admin.call("GET", "/vulnerabilities/evaluation-obligations?site_id=no-such-site"),
                           404, None)
        page = admin.call("GET", "/vulnerabilities/evaluation-obligations?site_id=site-a&state=exhausted&limit=1")
        self.assertEqual(page.status, 200, page.body)
        self.assertIsNone(page.body["next_cursor"])
        forged = admin.call("GET", "/vulnerabilities/evaluation-obligations?site_id=site-b&cursor=bm90LWEtY3Vyc29y")
        self.assertRefused(forged, 400, "invalid_cursor")

    # ----- scoped downstream writes ------------------------------------------

    def test_a_pair_scoped_evaluation_rewrites_no_unchanged_asset_risk(self) -> None:
        from app import finding_service

        self.lifecycle_sites("site-a")
        match = self.rows("SELECT match_id FROM vulnerability_matches WHERE site_id = 'site-a' "
                          "ORDER BY match_id LIMIT 1")[0]
        finding_service.evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a")
        baseline = self.rows("SELECT asset_id, evaluation_run_id, calculated_at FROM asset_risk_scores "
                             "WHERE site_id = 'site-a' ORDER BY asset_id")
        factors = self.rows("SELECT risk_factor_id, evaluation_run_id FROM risk_factors "
                            "WHERE site_id = 'site-a' AND subject_type = 'asset' ORDER BY risk_factor_id")
        self.assertTrue(baseline)
        self.assertTrue(factors)
        scoped = finding_service.evaluate_findings(trigger_type="manual", requested_by="unit-test",
                                                   site_id="site-a", match_scope=[match["match_id"]])
        # Nothing changed for any asset: no asset row or factor is rewritten; the site row records the run.
        self.assertEqual(self.rows("SELECT asset_id, evaluation_run_id, calculated_at FROM asset_risk_scores "
                                   "WHERE site_id = 'site-a' ORDER BY asset_id"), baseline)
        self.assertEqual(self.rows("SELECT risk_factor_id, evaluation_run_id FROM risk_factors "
                                   "WHERE site_id = 'site-a' AND subject_type = 'asset' ORDER BY risk_factor_id"),
                         factors)
        self.assertEqual(self.rows("SELECT evaluation_run_id FROM site_risk_scores WHERE site_id = 'site-a'"),
                         [{"evaluation_run_id": scoped.run_id}])

    # ----- review findings: leases, permanence, ledger, consistency -----------

    def test_a_started_attempt_keeps_its_lease_while_it_works_up_to_its_deadline(self) -> None:
        """An evaluation longer than one lease is not lost or charged twice; renewal stops at the deadline."""

        import time

        from app import finding_service, vulnerability_service
        from app.finding_obligations import DEADLINE_SECONDS, LEASE_SECONDS, SqlFindingObligationStore

        run = self.failing_obligation()
        self.advance(3600)
        real = finding_service.evaluate_findings

        def slow(**options: Any) -> Any:
            leased = self.unit_of(run.run_id)["lease_expires_at"]
            self.advance(LEASE_SECONDS * 2 // 3)
            waited = time.monotonic() + 20
            while self.unit_of(run.run_id)["lease_expires_at"] <= leased and time.monotonic() < waited:
                time.sleep(0.05)
            # Past the first lease: only a renewal keeps this attempt the owner.
            self.advance(LEASE_SECONDS * 2 // 3)
            return real(**options)

        with patch("app.finding_service.evaluate_findings", side_effect=slow), \
                patch("app.finding_obligations.HEARTBEAT_SECONDS", 0.05, create=True):
            result = vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        unit = self.unit_of(run.run_id)
        self.assertEqual(result["settled"], [unit["obligation_id"]])
        self.assertEqual((unit["state"], unit["settled_by"], unit["attempts"]), ("completed", "own-attempt", 2))
        # A renewal never extends a lease past the attempt's hard deadline.
        failing = self.failing_obligation_on("site-b")
        self.advance(3600)
        store = SqlFindingObligationStore()
        claims = store.claim_due()
        self.assertEqual(len(claims), 1, claims)
        self.assertTrue(store.start(claims[0]))
        # Renewed within each lease, the attempt holds until its deadline and not a moment longer.
        elapsed = 0
        while elapsed + LEASE_SECONDS // 2 < DEADLINE_SECONDS:
            self.advance(LEASE_SECONDS // 2)
            elapsed += LEASE_SECONDS // 2
            self.assertTrue(store.renew(claims[0]), elapsed)
            held = self.unit_of(failing.run_id)
            self.assertLessEqual(held["lease_expires_at"], held["deadline_at"])
        self.assertEqual(held["lease_expires_at"], held["deadline_at"])
        self.advance(DEADLINE_SECONDS - elapsed)
        self.assertFalse(store.renew(claims[0]))

    def advance_with_renewal(self, obligation_id: str, seconds: int) -> None:
        """Move the clock forward, then wait until the attempt's heartbeat has renewed its lease."""

        import time

        def lease() -> Any:
            return self.rows("SELECT lease_expires_at FROM finding_obligations WHERE obligation_id = :o",
                             o=obligation_id)[0]["lease_expires_at"]

        leased = lease()
        self.advance(seconds)
        waited = time.monotonic() + 20
        while time.monotonic() < waited and lease() <= leased:
            time.sleep(0.05)

    def failing_obligation_on(self, site: str) -> Any:
        """A second site's own failed unit for an advisory already decided elsewhere."""

        from app import vulnerability_service

        self.ingest_linux_packages(site, self.lifecycle_sites_time(), {self.FIXTURE_PACKAGE: "1.4.2"},
                                   f"lin-{site}-extra")
        self.import_lifecycle_catalog(self.lifecycle_advisory(self.LIFECYCLE_A, severity="high", cvss=8.8,
                                                              fixed="1.3.0"), self.lifecycle_defaults()[1])
        with patch("app.finding_service.evaluate_findings", side_effect=RuntimeError("injected failure")):
            return vulnerability_service.evaluate_vulnerabilities(trigger_type="manual", site_id=site,
                                                                 advisory_id=self.advisory_id(self.LIFECYCLE_A))

    def lifecycle_sites_time(self) -> Any:
        from datetime import datetime, timedelta, timezone

        return datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=20)

    def test_a_run_owner_claims_each_unit_only_when_it_starts_it(self) -> None:
        """A slow first site does not make the owner lose (or later fail) the units of the other sites."""

        from app import finding_service, vulnerability_service
        from app.finding_obligations import LEASE_SECONDS

        a = self.LIFECYCLE_A
        _, default_b = self.lifecycle_defaults()
        self.lifecycle_sites("site-a", "site-b")
        self.import_lifecycle_catalog(self.lifecycle_advisory(a, severity="medium", cvss=5.5, fixed="1.2.0"),
                                      default_b)
        real = finding_service.evaluate_findings
        calls: list[str] = []

        def first_is_slow(**options: Any) -> Any:
            calls.append(options["site_id"])
            if len(calls) == 1:
                # The first site takes longer than one lease; its own attempt keeps renewing.
                attempt = options["obligation_attempt"]
                for _ in range(2):
                    self.advance_with_renewal(attempt.obligation_id, LEASE_SECONDS * 2 // 3)
            return real(**options)

        with patch("app.finding_service.evaluate_findings", side_effect=first_is_slow), \
                patch("app.finding_obligations.HEARTBEAT_SECONDS", 0.05, create=True):
            try:
                vulnerability_service.evaluate_vulnerabilities(trigger_type="manual", advisory_id=self.advisory_id(a),
                                                               raise_finding_errors=True)
            except Exception as exc:  # noqa: BLE001 - a lost or failed unit is the defect under test.
                self.fail(f"the owner did not settle its units: {type(exc).__name__}")
        units = self.rows("SELECT f.site_id, f.state, f.settled_by, f.attempts FROM finding_obligations f "
                          "JOIN vulnerability_evaluation_runs r ON r.run_id = f.run_id "
                          "WHERE r.trigger_type = 'manual' ORDER BY f.site_id")
        self.assertEqual([(row["state"], row["attempts"]) for row in units],
                         [("completed", 1), ("completed", 1)], units)

    def test_only_a_known_limit_stops_a_unit_and_an_administrator_may_retry_a_stopped_one(self) -> None:
        from app import vulnerability_service
        from app.evaluation_limits import EvaluationLimitExceeded
        from app.finding_obligations import SqlFindingObligationStore

        run = self.failing_obligation()
        self.advance(3600)
        # An incidental ValueError is an ordinary, retried failure.
        with patch("app.finding_service.evaluate_findings", side_effect=ValueError("unexpected input")):
            vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        self.assertEqual((self.unit_of(run.run_id)["state"], self.unit_of(run.run_id)["attempts"]), ("failed", 2))
        self.advance(3600)
        with patch("app.finding_service.evaluate_findings",
                   side_effect=EvaluationLimitExceeded("vulnerability snapshot limit exceeded")):
            vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        stopped = self.unit_of(run.run_id)
        self.assertEqual((stopped["state"], stopped["failure_class"]), ("stopped", "EvaluationLimitExceeded"))
        # Never retried automatically; counted once among recent failures.
        self.advance(3600)
        self.assertEqual(vulnerability_service.recover_finding_obligations(requested_by="unit-test")["settled"], [])
        view = SqlFindingObligationStore().site_view(site_id="site-a")
        self.assertEqual(view["failures_in_window"]["count"], 3)
        (item,) = view["items"]
        self.assertTrue(item["retry_available"])
        # Once the limit is resolved an administrator approves one attempt, which settles it.
        admin = self.admin()
        accepted = self.retry(admin, item["obligation_id"], key="key-stop-abcdefghij", version=item["version"])
        self.assertEqual(accepted.status, 202, accepted.body)
        vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        unit = self.unit_of(run.run_id)
        self.assertEqual((unit["state"], unit["attempts"], unit["manual_attempts"]), ("completed", 3, 1))

    def test_a_retry_request_on_a_busy_unit_is_refused_as_a_conflict(self) -> None:
        run = self.failing_obligation()
        exhausted = self.exhaust(run.run_id)
        admin = self.admin()
        with self.database_engine.connect() as holder:
            transaction = holder.begin()
            holder.execute(text("SELECT 1 FROM finding_obligations WHERE obligation_id = :o FOR UPDATE"),
                           {"o": exhausted["obligation_id"]})
            busy = self.retry(admin, exhausted["obligation_id"], key="key-busy-abcdefghij",
                              version=exhausted["version"])
            transaction.rollback()
        self.assertRefused(busy, 409, "obligation_busy")
        self.assertEqual(self.unit_of(run.run_id)["manual_requested_by"], None)
        # The refusal is audited although its request transaction rolled back.
        (event,) = self.events("finding-obligation-retry")
        self.assertEqual(event["outcome"], "refused")
        self.assertIn("obligation-busy", event["reason"])

    def test_the_attempt_ledger_and_retry_receipts_are_append_only(self) -> None:
        from sqlalchemy.exc import DBAPIError

        run = self.failing_obligation()
        exhausted = self.exhaust(run.run_id)
        admin = self.admin()
        self.assertEqual(self.retry(admin, exhausted["obligation_id"], key="key-0001-abcdefghij",
                                    version=exhausted["version"]).status, 202)
        for statement in ("UPDATE finding_obligation_events SET event = 'started'",
                          "DELETE FROM finding_obligation_events",
                          "TRUNCATE finding_obligation_events",
                          "UPDATE finding_obligation_retry_requests SET expected_version = 0",
                          "DELETE FROM finding_obligation_retry_requests",
                          "TRUNCATE finding_obligation_retry_requests"):
            with self.subTest(statement=statement), self.assertRaises(DBAPIError):
                with self.database_engine.begin() as connection:
                    connection.execute(text(statement))
        self.assertGreater(len(self.rows("SELECT event_id FROM finding_obligation_events")), 0)
        self.assertEqual(len(self.rows("SELECT request_id FROM finding_obligation_retry_requests")), 1)

    def test_an_attempt_starts_and_is_charged_at_most_once(self) -> None:
        from app.finding_obligations import SqlFindingObligationStore

        run = self.failing_obligation()
        self.advance(3600)
        store = SqlFindingObligationStore()
        claims = store.claim_due()
        self.assertEqual(len(claims), 1, claims)
        self.assertTrue(store.start(claims[0]))
        self.assertFalse(store.start(claims[0]))
        self.assertEqual(self.unit_of(run.run_id)["attempts"], 2)

    def test_recovery_never_writes_findings_older_than_a_decision_committed_before_its_write(self) -> None:
        """A pair decided again after the attempt's snapshot is evaluated again against the newer decision."""

        from app import finding_obligations, vulnerability_service

        run = self.failing_obligation()
        late: dict[str, Any] = {}
        real = finding_obligations.visible_outstanding

        def snapshot_then_decide_again(connection: Any, site_id: str | None) -> list[str]:
            seen = real(connection, site_id)
            if "run" not in late:
                def decide() -> None:
                    # Affected again (fixed only in 3.0.0); its owner defers and fails the finding work.
                    self.import_lifecycle_catalog(self.lifecycle_advisory(self.LIFECYCLE_A, severity="high",
                                                                          cvss=8.4, fixed="3.0.0"),
                                                  self.lifecycle_defaults()[1])
                    late["run"] = vulnerability_service.evaluate_vulnerabilities(
                        trigger_type="manual", advisory_id=self.advisory_id(self.LIFECYCLE_A), update_findings=False)

                worker = threading.Thread(target=decide)
                worker.start()
                worker.join(120)
                self.assertFalse(worker.is_alive())
            return seen

        self.advance(3600)
        with patch("app.finding_obligations.visible_outstanding", side_effect=snapshot_then_decide_again):
            vulnerability_service.recover_finding_obligations(requested_by="unit-test")
        state = self.pair_state("site-a", self.LIFECYCLE_A)
        self.assertEqual(state["match"]["match_status"], "affected")
        # The finding follows the committed decision, never the snapshot that preceded it.
        self.assertEqual([finding["status"] for finding in state["finding"]], ["active"])
        self.assertEqual(self.unit_of(run.run_id)["state"], "completed")

    # ----- commit-time observation fence ---------------------------------------

    def test_every_stored_matcher_input_changed_after_the_read_fences_the_run(self) -> None:
        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        self.lifecycle_sites("site-a")

        def written() -> list[dict[str, Any]]:
            return self.rows("SELECT match_id, match_status, last_run_id, evaluated_at FROM vulnerability_matches "
                             "WHERE site_id = 'site-a' ORDER BY match_id")

        changes = {
            "asset platform": "UPDATE control_tower_assets SET platform = 'windows' WHERE site_id = 'site-a'",
            "confidence": "UPDATE asset_components SET confidence = confidence / 2 WHERE site_id = 'site-a'",
            "source type": "UPDATE asset_components SET source_type = 'reviewed-connector' WHERE site_id = 'site-a'",
            "component type": "UPDATE asset_components SET component_type = 'firmware' WHERE site_id = 'site-a'",
            "firmware evidence": "UPDATE asset_components SET firmware_evidence_type = 'inferred' "
                                 "WHERE site_id = 'site-a'",
        }
        for label, change in changes.items():
            with self.subTest(change=label):
                stale = SqlVulnerabilityStore().components_for_matching(site_id="site-a")
                before = written()
                with self.database_engine.begin() as connection:
                    connection.execute(text(change))
                fenced = evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", components=stale,
                                                  raise_finding_errors=True)
                # The run read an observation that is no longer current: it decides nothing and owes nothing.
                self.assertEqual(written(), before)
                self.assertNotIn(fenced.run_id, [row["last_run_id"] for row in written()])
                self.assertEqual(self.rows("SELECT COUNT(*) AS n FROM finding_obligations WHERE run_id = :r",
                                           r=fenced.run_id), [{"n": 0}])
        # Unchanged inputs are not fenced.
        current = SqlVulnerabilityStore().components_for_matching(site_id="site-a")
        applied = evaluate_vulnerabilities(trigger_type="manual", site_id="site-a", components=current,
                                           raise_finding_errors=True)
        self.assertIn(applied.run_id, [row["last_run_id"] for row in written()])

    # ----- migration from the 0012 run columns --------------------------------

    def test_upgrading_from_0012_keeps_every_outstanding_obligation_as_an_explicitly_unscoped_unit(self) -> None:
        from sqlalchemy import create_engine
        from sqlalchemy.pool import NullPool

        from app.schema_migrations import (
            MIGRATION_LOCK_ID,
            SchemaMigrationError,
            discover_migrations,
            migrate_database_schema,
        )

        migrations = discover_migrations()
        name = f"{self.database_name}_up"
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{name}"')
        engine = create_engine(self.database_engine.url.set(database=name), poolclass=NullPool)
        try:
            self.assertEqual(migrate_database_schema(engine, migrations=migrations[:12]).current_version, 12)
            statuses = {"run-pending": ("pending", None, 0), "run-deferred": ("deferred", None, 0),
                        "run-failed": ("failed", "site-a", 2), "run-exhausted": ("exhausted", "site-b", 5),
                        "run-completed": ("completed", None, 1), "run-none": ("not-required", None, 0)}
            with engine.begin() as connection:
                connection.execute(text("INSERT INTO sites (site_id, name) VALUES ('site-a', 'A'), ('site-b', 'B')"))
                for run_id, (status, site, attempts) in statuses.items():
                    connection.execute(text(
                        "INSERT INTO vulnerability_evaluation_runs (run_id, trigger_type, scope_site_id, "
                        "engine_version, status, started_at, completed_at, findings_status, findings_error_code, "
                        "findings_attempts, findings_attempted_at) VALUES (:r, 'manual', :s, 'v1', 'completed', "
                        "NOW(), NOW(), :f, CASE WHEN :n > 0 THEN 'RuntimeError' END, :n, "
                        "CASE WHEN :n > 0 THEN NOW() END)"),
                        {"r": run_id, "s": site, "f": status, "n": attempts})

            def runs() -> list[dict[str, Any]]:
                with engine.connect() as connection:
                    return [dict(row) for row in connection.execute(
                        text("SELECT * FROM vulnerability_evaluation_runs ORDER BY run_id")).mappings()]

            def version() -> int:
                with engine.connect() as connection:
                    return int(connection.execute(text("SELECT MAX(version) FROM oaw_schema_migrations")).scalar())

            runs_before = runs()
            # A held migration lock fails the upgrade with no change.
            with engine.connect() as holder:
                holder.execute(text("SELECT pg_advisory_lock(:l)"), {"l": MIGRATION_LOCK_ID})
                holder.commit()
                with self.assertRaises(SchemaMigrationError):
                    migrate_database_schema(engine, migrations=migrations, lock_timeout_seconds=0.2)
                holder.execute(text("SELECT pg_advisory_unlock(:l)"), {"l": MIGRATION_LOCK_ID})
                holder.commit()
            self.assertEqual(version(), 12)
            # A conflicting object fails the contract check: the whole migration rolls back.
            with engine.begin() as connection:
                connection.execute(text("CREATE TABLE finding_obligation_events (event_id INTEGER)"))
            with self.assertRaises(SchemaMigrationError):
                migrate_database_schema(engine, migrations=migrations)
            self.assertEqual(version(), 12)
            with engine.begin() as connection:
                self.assertIsNone(connection.execute(text("SELECT to_regclass('finding_obligations')")).scalar())
                connection.execute(text("DROP TABLE finding_obligation_events"))
            # Restart: the upgrade completes and a rerun changes nothing.
            upgraded = migrate_database_schema(engine, migrations=migrations)
            self.assertEqual(upgraded.current_version, 27)
            self.assertEqual(migrate_database_schema(engine, migrations=migrations), upgraded)
            with engine.connect() as connection:
                units = [dict(row) for row in connection.execute(text(
                    "SELECT run_id, site_id, scope_kind, state, attempts, failure_class, "
                    "exhausted_at IS NOT NULL AS was_exhausted FROM finding_obligations ORDER BY run_id, site_id"
                )).mappings()]
                pairs = connection.execute(text("SELECT COUNT(*) FROM finding_obligation_pairs")).scalar()
            unscoped = {"scope_kind": "legacy-site", "attempts": 0, "failure_class": None, "was_exhausted": False}
            # Outstanding work only; a run without a site scope owes every site; nothing inferred complete.
            self.assertEqual(units, [
                {"run_id": "run-deferred", "site_id": "site-a", "state": "pending", **unscoped},
                {"run_id": "run-deferred", "site_id": "site-b", "state": "pending", **unscoped},
                {"run_id": "run-exhausted", "site_id": "site-b", "scope_kind": "legacy-site", "state": "exhausted",
                 "attempts": 5, "failure_class": "RuntimeError", "was_exhausted": True},
                {"run_id": "run-failed", "site_id": "site-a", "scope_kind": "legacy-site", "state": "pending",
                 "attempts": 2, "failure_class": "RuntimeError", "was_exhausted": False},
                {"run_id": "run-pending", "site_id": "site-a", "state": "pending", **unscoped},
                {"run_id": "run-pending", "site_id": "site-b", "state": "pending", **unscoped},
            ])
            self.assertEqual(pairs, 0)
            # Existing rows are not rewritten.
            self.assertEqual(runs(), runs_before)
        finally:
            engine.dispose()
            with self.admin_engine.connect() as connection:
                connection.exec_driver_sql(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')

    def test_a_legacy_unit_is_settled_only_by_a_whole_site_evaluation(self) -> None:
        from app import finding_service, vulnerability_service

        self.lifecycle_sites("site-a")
        run = {"run_id": "vrun_legacy_0012"}
        legacy = "obl_" + self.rows("SELECT md5('legacy') AS h")[0]["h"]
        with self.database_engine.begin() as connection:
            # A run recorded before 0013, whose obligation the migration imported without pairs.
            connection.execute(text(
                "INSERT INTO vulnerability_evaluation_runs (run_id, trigger_type, engine_version, status, "
                "started_at, completed_at, findings_status) VALUES (:r, 'manual', 'v1', 'completed', NOW(), NOW(), "
                "'pending')"), {"r": run["run_id"]})
            connection.execute(text(
                "INSERT INTO finding_obligations (obligation_id, run_id, site_id, trigger_type, scope_kind, state, "
                "next_due_at, created_at) VALUES (:o, :r, 'site-a', 'manual', 'legacy-site', 'pending', "
                "NOW() + INTERVAL '1 day', NOW())"), {"o": legacy, "r": run["run_id"]})
        match = self.rows("SELECT match_id, asset_id FROM vulnerability_matches WHERE site_id = 'site-a' "
                          "ORDER BY match_id LIMIT 1")[0]

        def state() -> str:
            return self.rows("SELECT state FROM finding_obligations WHERE obligation_id = :o", o=legacy)[0]["state"]

        # Pair, asset and partial-rule evaluations prove nothing about a unit without an exact scope.
        finding_service.evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a",
                                          match_scope=[match["match_id"]])
        finding_service.evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a",
                                          asset_id=match["asset_id"])
        finding_service.evaluate_findings(trigger_type="manual", requested_by="unit-test", site_id="site-a",
                                          rule_ids=("vulnerable-component",))
        self.assertEqual(state(), "pending")
        # Its own attempt evaluates the whole site and completes it.
        self.advance(2 * 86400)
        self.assertEqual(vulnerability_service.recover_finding_obligations(requested_by="unit-test")["settled"],
                         [legacy])
        self.assertEqual(state(), "completed")


def load_tests(loader: unittest.TestLoader, standard_tests: unittest.TestSuite, pattern: str | None
               ) -> unittest.TestSuite:
    """Run only this module's own tests, not the inherited operator access suite."""

    suite = unittest.TestSuite()
    for name in sorted(name for name in EvaluationRecoveryPostgresTests.__dict__ if name.startswith("test_")):
        suite.addTest(EvaluationRecoveryPostgresTests(name))
    return suite
