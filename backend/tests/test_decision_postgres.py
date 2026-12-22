from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.pool import NullPool

from app.decision_store import SqlDecisionStore
from app.finding_service import evaluate_findings
from app.finding_store import SqlFindingStore
from app.finding_work_store import SqlFindingWorkStore
from app.schema_migrations import migrate_database_schema
from app.vulnerability_matching import identity_basis


ENABLED = os.getenv("OPENASSETWATCH_DECISION_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_decision_test_[0-9a-f]{16}$")
NOW = datetime(2026, 11, 24, 12, 0, tzinfo=timezone.utc)
MATCH_ID = "vmt_" + "a" * 32


def kev_record(*, ransomware: bool = False) -> dict[str, Any]:
    return {
        "kev_record_id": "kevr_" + "b" * 32,
        "cve_id": "CVE-2099-0001",
        "ransomware_campaign_status": "Known" if ransomware else "Unknown",
        "cisa_due_date": "2099-01-01",
        "required_action": "Apply vendor update.",
        "source_freshness": "fresh",
    }


def vulnerable_asset(
    at: datetime,
    *,
    status: str = "affected",
    kev: bool = True,
    severity: str = "high",
    asset_id: str = "asset-a",
    match_id: str = MATCH_ID,
) -> dict:
    return {
        "asset_id": asset_id,
        "site_id": "site-a",
        "source_agent_id": "agent-a",
        "mac": None,
        "observed_at": at,
        "last_seen_at": at,
        "first_seen_at": at - timedelta(hours=1),
        "confidence": 0.95,
        "metadata": {"category": "server"},
        "vulnerability_matches": [
            {
                "match_id": match_id,
                "component_id": "cmp_" + "c" * 32,
                "advisory_id": "adv_" + "d" * 32,
                "match_status": status,
                # The store's shared evidence rule verified this revision.
                "advisory_evidence_state": "verified",
                "match_confidence": 1.0,
                "component_name": "example-agent",
                # A fixed match reflects an installed version at the fix, with
                # the matcher's reason, as the production matcher reports it.
                "installed_version": "1.4.2" if status == "fixed" else "1.2.0",
                "fixed_version": "1.4.2",
                "reason_codes": ["at-or-after-fixed-boundary"]
                if status == "fixed"
                else ["installed-version-in-affected-range"],
                "severity": severity,
                "known_exploited": False,
                "component_freshness": "fresh",
                "component_last_seen_at": at,
                "evaluated_at": at,
                # The status the store's KEV projection gives (an active catalog is held).
                "kev": {"records": [kev_record()] if kev else [],
                        "status": "not-currently-affected" if status != "affected"
                        else "known_exploited" if kev else "not_in_active_kev"},
            }
        ],
    }


@unittest.skipUnless(ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class DecisionPostgresTests(unittest.TestCase):
    admin_engine: Engine
    database_engine: Engine
    database_name: str

    # The synthetic advisory catalog behind every vulnerable_asset() match. The vulnerability store's results
    # (inventory, component, evaluation run, current match and its history) are published per evaluation by
    # ``_publish``, so advisory admission (advisory_projection.allowed_candidates) decides on real rows.
    FIXTURE_IMPORT_ID = "acimp_decision_test"
    FIXTURE_ADVISORY_ID = vulnerable_asset(NOW)["vulnerability_matches"][0]["advisory_id"]
    FIXTURE_AFFECTED_ID = "aff_decision_test"
    FIXTURE_SOURCE = "Synthetic Advisory Laboratory"
    FIXTURE_ASSET_LIMIT = 8  # bounded: no test publishes more than five assets

    @staticmethod
    def _advisory_checksum(severity: str) -> str:
        """One content checksum per synthetic advisory revision (its severity is the only varying content)."""

        return hashlib.sha256(f"oaw-synthetic-decision-advisory:{severity}".encode("ascii")).hexdigest()

    @staticmethod
    def _component_id(site_id: str, asset_id: str) -> str:
        """Deterministic synthetic component identity: stable for one asset, distinct for distinct assets."""

        digest = hashlib.sha256(f"oaw-synthetic-decision-component:{site_id}:{asset_id}".encode("utf-8"))
        return "cmp_" + digest.hexdigest()[:32]

    def setUp(self) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_decision_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(
            parsed.set(database="postgres"), isolation_level="AUTOCOMMIT", poolclass=NullPool
        )
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
            # Only this fixture owns this newly created, disposable database. Declaring it an isolated laboratory
            # lets advisory admission evaluate its synthetic catalog rows (advisory_store.AdvisoryEvaluationScope);
            # nothing outside this database is touched, and the declaration is dropped with the database.
            if not DATABASE_NAME.fullmatch(self.database_name):
                self.fail("refusing to declare a database outside the disposable prefix")
            connection.exec_driver_sql(
                f"ALTER DATABASE \"{self.database_name}\" SET openassetwatch.isolation = 'isolated-laboratory'"
            )
        self.database_engine = create_engine(parsed.set(database=self.database_name), poolclass=NullPool)
        self.assertEqual(migrate_database_schema(self.database_engine).current_version, 27)
        self.patchers = [
            patch("app.database.get_engine", return_value=self.database_engine),
            patch("app.database.ensure_database_schema"),
        ]
        for patcher in self.patchers:
            patcher.start()
        with self.database_engine.begin() as connection:
            connection.execute(
                text("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A'), ('site-b', 'Site B')")
            )
            self._seed_catalog(connection)
        self.publications = 0
        self.inventory_keys: set[str] = set()
        self.findings = SqlFindingStore()
        self.decisions = SqlDecisionStore()
        self.sites = [{"site_id": "site-a", "name": "Site A"}]
        self.sensors = [
            {
                "agent_id": "agent-a",
                "site_id": "site-a",
                "agent_type": "endpoint-agent",
                "identity_status": "active",
                "last_seen_at": NOW,
            }
        ]

    def tearDown(self) -> None:
        for patcher in reversed(self.patchers):
            patcher.stop()
        self.database_engine.dispose()
        if not DATABASE_NAME.fullmatch(self.database_name):
            self.fail("refusing to drop a database outside the disposable prefix")
        with self.admin_engine.connect() as connection:
            connection.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :name AND pid <> pg_backend_pid()"
                ),
                {"name": self.database_name},
            )
            connection.exec_driver_sql(f'DROP DATABASE "{self.database_name}"')
        self.admin_engine.dispose()

    # ----------------------------------------------------------------- helpers

    def _seed_catalog(self, connection) -> None:
        """The synthetic advisory catalog behind vulnerable_asset()'s match.

        Same shape as the authoritative seeds of the verification, KEV and asset importance PostgreSQL suites,
        labelled synthetic in its version, license and provenance. The values mirror vulnerable_asset(): an
        example-agent advisory without known exploitation, affected below and fixed in 1.4.2."""

        sample = vulnerable_asset(NOW)["vulnerability_matches"][0]
        catalog_at = NOW - timedelta(hours=2)
        connection.execute(text("""
            INSERT INTO advisory_catalog_imports (
                import_id, catalog_version, source, source_version, source_license, provenance,
                checksum, generated_at, imported_at, advisory_count, status
            ) VALUES (:i, 'synthetic-decision-1', :source, 'synthetic-1', 'LicenseRef-Internal-Test-Synthetic',
                      'Fictional synthetic offline decision test data; no real advisory content.', :c, :t, :t, 1,
                      'completed')
        """), {"i": self.FIXTURE_IMPORT_ID, "source": self.FIXTURE_SOURCE, "t": catalog_at,
               "c": hashlib.sha256(b"oaw-synthetic-decision-catalog:1").hexdigest()})
        connection.execute(text("""
            INSERT INTO advisories (
                advisory_id, source, source_record_id, source_version, title, summary, severity,
                known_exploited, published_at, modified_at, current, catalog_import_id, checksum
            ) VALUES (:a, :source, 'OAW-SYNTH-DECISION-0001', 'synthetic-1', 'Synthetic example-agent flaw',
                      'Fictional offline test advisory.', :s, :k, :t, :t, TRUE, :i, :c)
        """), {"a": self.FIXTURE_ADVISORY_ID, "source": self.FIXTURE_SOURCE, "s": sample["severity"],
               "k": sample["known_exploited"], "t": catalog_at, "i": self.FIXTURE_IMPORT_ID,
               "c": self._advisory_checksum(sample["severity"])})
        connection.execute(text("""
            INSERT INTO advisory_affected_components (
                affected_id, advisory_id, ecosystem, name, normalized_name, fixed_versions_json
            ) VALUES (:f, :a, 'pypi', :n, :n, CAST(:fixed AS JSONB))
        """), {"f": self.FIXTURE_AFFECTED_ID, "a": self.FIXTURE_ADVISORY_ID, "n": sample["component_name"],
               "fixed": json.dumps([sample["fixed_version"]])})
        connection.execute(text("""
            INSERT INTO advisory_version_ranges (range_id, affected_id, ordinal, introduced_unbounded, fixed)
            VALUES ('rng_decision_test', :f, 0, TRUE, :fixed)
        """), {"f": self.FIXTURE_AFFECTED_ID, "fixed": sample["fixed_version"]})

    def _publish(self, assets: list[dict[str, Any]]) -> None:
        """Publish the in-memory match results as the vulnerability store does, in one transaction.

        For each asset: its inventory row (only where the component foreign key needs one), its component under
        a deterministic per-asset identity (recorded on the in-memory match too), the current match row for the
        exact (site, asset, match) triple, and appended component and match history naming the advisory revision
        and activation evaluated against. One completed evaluation run records the publication."""

        self.publications += 1
        run_id = f"vrun_decision_test_{self.publications:04d}"
        matches = [(asset, match) for asset in assets for match in asset["vulnerability_matches"]]
        at = max(match["evaluated_at"] for _, match in matches)
        with self.database_engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO vulnerability_evaluation_runs (
                    run_id, trigger_type, requested_by, scope_site_id, engine_version, status, started_at,
                    completed_at, component_count, advisory_count, candidate_count, affected_count
                ) VALUES (:r, 'synthetic-test', 'unit-test', 'site-a', 'test', 'completed', :t, :t, :n, 1, :n,
                          :affected)
            """), {"r": run_id, "t": at, "n": len(matches),
                   "affected": sum(match["match_status"] == "affected" for _, match in matches)})
            for asset, match in matches:
                site_id, asset_id, at = asset["site_id"], asset["asset_id"], match["evaluated_at"]
                self.assertEqual((site_id, match["advisory_id"]), ("site-a", self.FIXTURE_ADVISORY_ID),
                                 "only the synthetic site-a advisory is published")
                component_id = self._component_id(site_id, asset_id)
                match["component_id"] = component_id
                key = f"{site_id}:{asset_id}"
                if key not in self.inventory_keys:
                    self.assertLess(len(self.inventory_keys), self.FIXTURE_ASSET_LIMIT)
                    connection.execute(text("""
                        INSERT INTO control_tower_assets (
                            asset_key, asset_id, site_id, source_agent_id, first_seen_at, last_seen_at, observed_at
                        ) VALUES (:k, :asset, :site, :agent, :first, :t, :t)
                    """), {"k": key, "asset": asset_id, "site": site_id, "agent": asset["source_agent_id"],
                           "first": asset["first_seen_at"], "t": at})
                    self.inventory_keys.add(key)
                else:
                    connection.execute(text(
                        "UPDATE control_tower_assets SET last_seen_at = GREATEST(last_seen_at, :t),"
                        " observed_at = GREATEST(observed_at, :t) WHERE asset_key = :k"
                    ), {"k": key, "t": at})
                previous_component = connection.execute(text(
                    "SELECT version FROM asset_components WHERE component_id = :c"
                ), {"c": component_id}).mappings().one_or_none()
                connection.execute(text("""
                    INSERT INTO asset_components (
                        component_id, asset_id, site_id, component_type, ecosystem, name, normalized_name,
                        version, normalized_version, install_scope, source_type, source_id,
                        firmware_evidence_type, first_seen_at, last_seen_at, observed_at, freshness,
                        confidence, normalization_status, model_version
                    ) VALUES (:c, :asset, :site, 'package', 'pypi', :n, :n, :v, :v, 'system', 'endpoint-collector',
                              :agent, 'direct', :first, :t, :t, :freshness, 1.0, 'normalized', 'test')
                    ON CONFLICT (component_id) DO UPDATE SET
                        version = EXCLUDED.version, normalized_version = EXCLUDED.normalized_version,
                        last_seen_at = EXCLUDED.last_seen_at, observed_at = EXCLUDED.observed_at,
                        freshness = EXCLUDED.freshness, updated_at = EXCLUDED.observed_at
                """), {"c": component_id, "asset": asset_id, "site": site_id, "n": match["component_name"],
                       "v": match["installed_version"], "agent": asset["source_agent_id"],
                       "first": asset["first_seen_at"], "t": match["component_last_seen_at"],
                       "freshness": match["component_freshness"]})
                component = connection.execute(text("SELECT * FROM asset_components WHERE component_id = :c"),
                                               {"c": component_id}).mappings().one()
                if previous_component is None or previous_component["version"] != component["version"]:
                    connection.execute(text("""
                        INSERT INTO asset_component_history (
                            component_id, site_id, asset_id, event_type, previous_version, current_version,
                            snapshot_json, observed_at
                        ) VALUES (:c, :site, :asset, :event, :previous, :current, CAST(:snapshot AS JSONB), :t)
                    """), {"c": component_id, "site": site_id, "asset": asset_id,
                           "event": "first-observed" if previous_component is None else "version-changed",
                           "previous": None if previous_component is None else previous_component["version"],
                           "current": component["version"],
                           "snapshot": json.dumps({"component_identity": identity_basis(dict(component))}),
                           "t": component["observed_at"]})
                # A different severity is a new advisory revision: new content checksum and activation.
                connection.execute(text("""
                    UPDATE advisories SET severity = :s, checksum = :c, activation = activation + 1,
                        modified_at = :t, updated_at = :t
                    WHERE advisory_id = :a AND severity <> :s
                """), {"a": self.FIXTURE_ADVISORY_ID, "s": match["severity"],
                       "c": self._advisory_checksum(match["severity"]), "t": at})
                advisory = connection.execute(text(
                    "SELECT checksum, activation FROM advisories WHERE advisory_id = :a"
                ), {"a": self.FIXTURE_ADVISORY_ID}).mappings().one()
                previous = connection.execute(text("""
                    SELECT h.current_status, h.current_version, h.current_advisory_checksum
                    FROM vulnerability_match_history h WHERE h.match_id = :m
                    ORDER BY h.evaluated_at DESC, h.history_id DESC LIMIT 1
                """), {"m": match["match_id"]}).mappings().one_or_none()
                connection.execute(text("""
                    INSERT INTO vulnerability_matches (
                        match_id, asset_id, site_id, component_id, advisory_id, affected_id, match_status,
                        match_confidence, installed_version, affected_range, fixed_version, first_matched_at,
                        last_matched_at, evaluated_at, resolved_at, reason_codes_json, engine_version, last_run_id
                    ) VALUES (:m, :asset, :site, :c, :a, :f, :status, :confidence, :installed, :range, :fixed,
                              :t, :t, :t, :resolved, CAST(:reasons AS JSONB), 'test', :r)
                    ON CONFLICT (match_id) DO UPDATE SET
                        match_status = EXCLUDED.match_status, match_confidence = EXCLUDED.match_confidence,
                        installed_version = EXCLUDED.installed_version, fixed_version = EXCLUDED.fixed_version,
                        last_matched_at = EXCLUDED.last_matched_at, evaluated_at = EXCLUDED.evaluated_at,
                        resolved_at = EXCLUDED.resolved_at, reason_codes_json = EXCLUDED.reason_codes_json,
                        last_run_id = EXCLUDED.last_run_id, updated_at = EXCLUDED.evaluated_at
                """), {"m": match["match_id"], "asset": asset_id, "site": site_id, "c": component_id,
                       "a": self.FIXTURE_ADVISORY_ID, "f": self.FIXTURE_AFFECTED_ID, "status": match["match_status"],
                       "confidence": match["match_confidence"], "installed": match["installed_version"],
                       "range": f"< {match['fixed_version']}", "fixed": match["fixed_version"], "t": at,
                       "resolved": at if match["match_status"] == "fixed" else None,
                       "reasons": json.dumps(match["reason_codes"]), "r": run_id})
                connection.execute(text("""
                    INSERT INTO vulnerability_match_history (
                        match_id, site_id, asset_id, component_id, advisory_id, previous_status, current_status,
                        previous_version, current_version, previous_advisory_checksum, current_advisory_checksum,
                        current_advisory_activation, snapshot_json, evaluated_at, evaluation_run_id
                    ) VALUES (:m, :site, :asset, :c, :a, :previous_status, :status, :previous_version, :version,
                              :previous_checksum, :checksum, :activation, CAST(:snapshot AS JSONB), :t, :r)
                """), {"m": match["match_id"], "site": site_id, "asset": asset_id, "c": component_id,
                       "a": self.FIXTURE_ADVISORY_ID, "status": match["match_status"],
                       "previous_status": None if previous is None else previous["current_status"],
                       "previous_version": None if previous is None else previous["current_version"],
                       "previous_checksum": None if previous is None else previous["current_advisory_checksum"],
                       "version": match["installed_version"], "checksum": advisory["checksum"],
                       "activation": advisory["activation"],
                       "snapshot": json.dumps({"component_identity": identity_basis(dict(component))}), "t": at,
                       "r": run_id})

    def _evaluate(self, at: datetime, **asset_kwargs):
        asset = vulnerable_asset(at, **asset_kwargs)
        self._publish([asset])
        return evaluate_findings(
            trigger_type="test",
            requested_by="unit-test",
            now=at,
            store=self.findings,
            decision_store=self.decisions,
            sites=self.sites,
            sensors=self.sensors,
            assets=[asset],
            site_id="site-a",
            rule_ids=["vulnerable-component"],
        )

    def _finding_id(self) -> str:
        items = self.findings.list_findings(site_id="site-a", rule_id="vulnerable-component")["items"]
        self.assertEqual(len(items), 1)
        return items[0]["finding_id"]

    def _rows(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        with self.database_engine.connect() as connection:
            return [dict(row) for row in connection.execute(text(sql), params).mappings()]

    def _history(self, finding_id: str) -> list[dict[str, Any]]:
        history = self.decisions.list_history(finding_id, limit=200)
        assert history is not None
        return history["items"]

    def _authoritative_snapshot(self) -> dict[str, list[dict[str, Any]]]:
        return {
            table: self._rows(f"SELECT * FROM {table} ORDER BY 1")
            for table in (
                "findings",
                "finding_evidence",
                "asset_risk_scores",
                "risk_factors",
                "finding_work_items",
                "finding_work_events",
            )
        }

    # -------------------------------------------------------------------- tests

    def test_advisory_admission_denies_unpublished_pairs_and_admits_only_published_ones(self) -> None:
        """Decisions are driven only through the real advisory admission gate, never around it."""

        from app import advisory_projection as admission

        def candidate(site_id: str, asset_id: str, match_id: str) -> SimpleNamespace:
            return SimpleNamespace(rule_id="vulnerable-component", site_id=site_id, asset_id=asset_id,
                                   evidence=[SimpleNamespace(evidence_type="vulnerability-match",
                                                             evidence_ref=match_id)])

        with self.database_engine.connect() as connection:
            declared = connection.execute(text(
                "SELECT current_database() AS name, current_setting('openassetwatch.isolation', true) AS isolation"
            )).mappings().one()
            # Before the vulnerability store publishes the pair, the production gate admits nothing ...
            self.assertEqual(admission.allowed_candidates(connection, [candidate("site-a", "asset-a", MATCH_ID)]),
                             set())
        self.assertRegex(declared["name"], DATABASE_NAME)
        self.assertEqual(declared["isolation"], "isolated-laboratory")
        # ... and the same production evaluation of the in-memory asset alone opens no finding or decision.
        unpublished = evaluate_findings(
            trigger_type="test", requested_by="unit-test", now=NOW, store=self.findings,
            decision_store=self.decisions, sites=self.sites, sensors=self.sensors, assets=[vulnerable_asset(NOW)],
            site_id="site-a", rule_ids=["vulnerable-component"],
        )
        self.assertEqual(unpublished.decision_transition_count, 0)
        self.assertEqual(self._rows("SELECT finding_id FROM findings"), [])
        self.assertEqual(self._rows("SELECT finding_id FROM finding_decisions"), [])

        # Once the exact pair is published, exactly that (site, asset, match) triple is admitted.
        self._evaluate(NOW + timedelta(minutes=1))
        other_match = "vmt_" + "e" * 32
        candidates = [candidate("site-a", "asset-a", MATCH_ID), candidate("site-a", "asset-a", other_match),
                      candidate("site-a", "asset-b", MATCH_ID), candidate("site-b", "asset-a", MATCH_ID)]
        with self.database_engine.connect() as connection:
            self.assertEqual(admission.allowed_candidates(connection, candidates), {("site-a", "asset-a", MATCH_ID)})
        finding_id = self._finding_id()
        self.assertIn({"evidence_type": "vulnerability-match", "evidence_ref": MATCH_ID},
                      self._rows("SELECT evidence_type, evidence_ref FROM finding_evidence WHERE finding_id = :f",
                                 f=finding_id))
        self.assertEqual(self.decisions.get_decision(finding_id)["action_band"], "prioritize")

        # Each asset gets its own component: stable across evaluations, distinct between assets, and each
        # published (match, advisory, component) pair distinct.
        self._evaluate_assets(NOW + timedelta(minutes=2), 2)
        self._evaluate_assets(NOW + timedelta(minutes=3), 2)
        published = self._rows("SELECT match_id, asset_id, component_id, advisory_id FROM vulnerability_matches")
        self.assertEqual(
            sorted((row["asset_id"], row["component_id"]) for row in published),
            sorted((asset_id, self._component_id("site-a", asset_id))
                   for asset_id in ("asset-a", "asset-1", "asset-2")),
        )
        self.assertEqual(len({(row["match_id"], row["advisory_id"], row["component_id"]) for row in published}), 3)
        self.assertEqual(len({row["component_id"] for row in published}), 3)
        owners = self._rows("SELECT component_id, site_id, asset_id FROM asset_components ORDER BY component_id")
        self.assertEqual(sorted((row["asset_id"], row["component_id"]) for row in owners),
                         sorted((row["asset_id"], row["component_id"]) for row in published))
        # Pairs the vulnerability store never published still open nothing, through the same production evaluation.
        for label, asset in (("unpublished match", vulnerable_asset(NOW + timedelta(minutes=4), match_id=other_match)),
                             ("other asset", vulnerable_asset(NOW + timedelta(minutes=4), asset_id="asset-b"))):
            with self.subTest(label):
                evaluate_findings(trigger_type="test", requested_by="unit-test", now=NOW + timedelta(minutes=4),
                                  store=self.findings, decision_store=self.decisions, sites=self.sites,
                                  sensors=self.sensors, assets=[asset], site_id="site-a",
                                  rule_ids=["vulnerable-component"], asset_id=asset["asset_id"])
                self.assertEqual(
                    self._rows("SELECT finding_id FROM findings WHERE asset_id = :a AND finding_id <> :f",
                               a=asset["asset_id"], f=finding_id), [])

    def test_initial_decision_is_persisted_explained_and_reproducible(self) -> None:
        result = self._evaluate(NOW)
        finding_id = self._finding_id()
        decision = self.decisions.get_decision(finding_id)
        assert decision is not None

        self.assertEqual(result.decision_transition_count, 1)
        self.assertEqual(decision["action_band"], "prioritize")
        self.assertEqual(decision["decision_rule_id"], "vulnerability-known-exploited")
        self.assertEqual(decision["exploitation_status"], "known-exploited")
        self.assertEqual(decision["exposure_state"], "unknown")
        self.assertIn("EXPLOITATION_KNOWN", decision["reason_codes"])
        self.assertTrue(all(reason["explanation"] for reason in decision["reasons"]))
        self.assertEqual(decision["projection_state"], "current")
        self.assertEqual(decision["evaluation_run_id"], result.run_id)
        self.assertIsNotNone(decision["attention"]["asset_score"])
        self.assertGreater(decision["attention"]["finding_contribution"], 0)
        history = self._history(finding_id)
        self.assertEqual([(item["revision"], item["transition_cause"]) for item in history], [(1, "initial")])
        self.assertIsNone(history[0]["previous_action_band"])

    def test_unchanged_inputs_write_nothing(self) -> None:
        self._evaluate(NOW)
        finding_id = self._finding_id()
        before = self._rows("SELECT * FROM finding_decisions")
        result = self._evaluate(NOW + timedelta(minutes=1))

        self.assertEqual(result.decision_transition_count, 0)
        self.assertEqual(self._rows("SELECT * FROM finding_decisions"), before)
        self.assertEqual(len(self._history(finding_id)), 1)

    def test_input_change_recomputes_and_records_what_changed(self) -> None:
        self._evaluate(NOW)
        finding_id = self._finding_id()
        self._evaluate(NOW + timedelta(minutes=1), kev=False)
        decision = self.decisions.get_decision(finding_id)
        assert decision is not None
        history = self._history(finding_id)

        self.assertEqual(decision["action_band"], "plan")
        self.assertEqual(decision["revision"], 2)
        self.assertEqual(history[-1]["transition_cause"], "inputs-changed")
        self.assertEqual((history[-1]["previous_action_band"], history[-1]["action_band"]), ("prioritize", "plan"))
        self.assertIn("EXPLOITATION_KNOWN", history[-1]["previous_reason_codes"])
        self.assertNotIn("EXPLOITATION_KNOWN", history[-1]["reason_codes"])

    def test_resolution_and_reopen_are_recorded_transitions(self) -> None:
        self._evaluate(NOW)
        finding_id = self._finding_id()
        self._evaluate(NOW + timedelta(minutes=1), status="fixed")
        resolved = self.decisions.get_decision(finding_id)
        assert resolved is not None
        self.assertEqual((resolved["decision_state"], resolved["action_band"]), ("not-current", None))
        self._evaluate(NOW + timedelta(minutes=2))
        causes = [item["transition_cause"] for item in self._history(finding_id)]

        self.assertEqual(causes, ["initial", "finding-resolved", "finding-reopened"])
        self.assertEqual(self.decisions.get_decision(finding_id)["action_band"], "prioritize")

    def test_work_tracking_changes_never_change_a_decision(self) -> None:
        self._evaluate(NOW)
        finding_id = self._finding_id()
        work = SqlFindingWorkStore()
        item = work.create_work_item(
            finding_id, actor="alex", owner_kind="team", owner_label="Ops", note=None,
            at=NOW + timedelta(seconds=1),
        )
        work.change_status(
            finding_id, actor="alex", status="done", expected_revision=item["revision"],
            note="patched", at=NOW + timedelta(seconds=2),
        )
        before = self._rows("SELECT * FROM finding_decisions")
        self._evaluate(NOW + timedelta(minutes=1))

        self.assertEqual(self._rows("SELECT * FROM finding_decisions"), before)
        self.assertEqual(len(self._history(finding_id)), 1)
        self.assertEqual(self.decisions.get_decision(finding_id)["action_band"], "prioritize")

    def test_reads_never_mutate_authoritative_or_work_state(self) -> None:
        self._evaluate(NOW)
        finding_id = self._finding_id()
        SqlFindingWorkStore().create_work_item(
            finding_id, actor="alex", owner_kind=None, owner_label=None, note=None, at=NOW,
        )
        before = self._authoritative_snapshot()
        decisions_before = self._rows("SELECT * FROM finding_decisions")
        self.decisions.get_decision(finding_id)
        self.decisions.list_decisions(site_id="site-a")
        self.decisions.list_history(finding_id)

        self.assertEqual(self._authoritative_snapshot(), before)
        self.assertEqual(self._rows("SELECT * FROM finding_decisions"), decisions_before)

    def test_decision_evaluation_does_not_alter_findings_evidence_or_risk(self) -> None:
        self._evaluate(NOW)
        before = self._authoritative_snapshot()
        self.decisions.reconcile_decisions(
            run_id=self._rows("SELECT run_id FROM finding_evaluation_runs")[0]["run_id"],
            evaluated_at=NOW + timedelta(minutes=5),
            site_id="site-a",
        )
        self.assertEqual(self._authoritative_snapshot(), before)

    def test_older_evaluation_cannot_overwrite_a_newer_decision(self) -> None:
        self._evaluate(NOW + timedelta(minutes=10))
        finding_id = self._finding_id()
        run_id = self._rows("SELECT run_id FROM finding_evaluation_runs")[0]["run_id"]
        with self.database_engine.begin() as connection:
            connection.execute(
                text("UPDATE finding_evidence SET freshness = 'stale' WHERE finding_id = :f"),
                {"f": finding_id},
            )
        result = self.decisions.reconcile_decisions(run_id=run_id, evaluated_at=NOW, site_id="site-a")

        self.assertEqual(result.changed, 0)
        self.assertEqual(len(self._history(finding_id)), 1)

    def test_concurrent_reconciles_record_one_transition(self) -> None:
        self._evaluate(NOW)
        finding_id = self._finding_id()
        run_id = self._rows("SELECT run_id FROM finding_evaluation_runs")[0]["run_id"]
        with self.database_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM finding_evidence WHERE finding_id = :f AND evidence_type LIKE 'kev-%'"),
                {"f": finding_id},
            )
        barrier = threading.Barrier(4)
        errors: list[BaseException] = []

        def worker() -> None:
            barrier.wait()
            try:
                SqlDecisionStore().reconcile_decisions(
                    run_id=run_id, evaluated_at=NOW + timedelta(minutes=1), site_id="site-a"
                )
            except BaseException as exc:  # noqa: BLE001 - surfaced below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertEqual([item["revision"] for item in self._history(finding_id)], [1, 2])

    def test_stale_and_tampered_projections_are_detected(self) -> None:
        self._evaluate(NOW)
        finding_id = self._finding_id()
        with self.database_engine.begin() as connection:
            connection.execute(
                text("UPDATE finding_decisions SET action_band = 'monitor', urgency = 'monitor' WHERE finding_id = :f"),
                {"f": finding_id},
            )
        self.assertEqual(self.decisions.get_decision(finding_id)["projection_state"], "inconsistent")
        with self.database_engine.begin() as connection:
            connection.execute(
                text("UPDATE findings SET severity = 'critical' WHERE finding_id = :f"), {"f": finding_id}
            )
        self.assertEqual(self.decisions.get_decision(finding_id)["projection_state"], "stale")

    def test_ruleset_version_change_is_a_recorded_transition(self) -> None:
        # Decisions recorded under v1 keep their v1 identity in history; the
        # first evaluation under the active v2 ruleset is a recorded transition.
        with patch("app.decisions.DECISION_RULESET_VERSION", "oaw.decision.rules.v1"):
            self._evaluate(NOW)
            finding_id = self._finding_id()
            self.assertEqual(self.decisions.get_decision(finding_id)["projection_state"], "current")
        self.assertEqual(self.decisions.get_decision(finding_id)["projection_state"], "stale")
        self._evaluate(NOW + timedelta(minutes=1))
        history = self._history(finding_id)
        self.assertEqual(
            [(item["transition_cause"], item["ruleset_version"]) for item in history],
            [("initial", "oaw.decision.rules.v1"), ("ruleset-changed", "oaw.decision.rules.v2")],
        )
        self.assertEqual(self.decisions.get_decision(finding_id)["projection_state"], "current")

    def test_suppression_is_an_overlay_transition(self) -> None:
        self._evaluate(NOW)
        finding_id = self._finding_id()
        self.findings.suppress(finding_id, actor="alex", reason="maintenance window", until=None, at=NOW)
        self._evaluate(NOW + timedelta(minutes=1))
        decision = self.decisions.get_decision(finding_id)

        self.assertEqual(decision["action_band"], "prioritize")
        self.assertTrue(decision["prioritization_excluded"])
        self.assertIn("SUPPRESSION_ACTIVE", decision["reason_codes"])
        self.assertEqual(self._history(finding_id)[-1]["transition_cause"], "inputs-changed")

    def test_history_is_append_only_except_for_finding_cascade(self) -> None:
        self._evaluate(NOW)
        finding_id = self._finding_id()
        for statement in (
            "UPDATE finding_decision_history SET action_band = 'monitor'",
            "DELETE FROM finding_decision_history",
            "TRUNCATE finding_decision_history",
        ):
            with self.subTest(statement=statement):
                with self.assertRaises(DBAPIError) as raised:
                    with self.database_engine.begin() as connection:
                        connection.execute(text(statement))
                self.assertIn("append-only", str(raised.exception.orig))
        # Fixture cleanup only: control_tower_assets.site_id does not cascade, so the site-a inventory rows this
        # fixture published (and, through their cascades, its components and matches) are removed first. The
        # decision layer is proven untouched by that cleanup before the site itself is deleted.
        decision_tables = ("findings", "finding_evidence", "finding_decisions", "finding_decision_history")
        before_cleanup = {table: self._rows(f"SELECT * FROM {table} ORDER BY 1") for table in decision_tables}
        self.assertEqual(len(before_cleanup["finding_decision_history"]), 1)
        site_a_inventory = "SELECT asset_key FROM control_tower_assets WHERE site_id = 'site-a'"
        self.assertEqual({row["asset_key"] for row in self._rows(site_a_inventory)}, self.inventory_keys)
        with self.database_engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM control_tower_assets"
                    " WHERE site_id = 'site-a' AND asset_key = ANY(CAST(:keys AS text[]))"
                ),
                {"keys": sorted(self.inventory_keys)},
            )
        self.assertEqual(self._rows(site_a_inventory), [])
        self.assertEqual({table: self._rows(f"SELECT * FROM {table} ORDER BY 1") for table in decision_tables},
                         before_cleanup)
        with self.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM sites WHERE site_id = 'site-a'"))
        for table in ("findings", "finding_decisions", "finding_decision_history"):
            self.assertEqual(self._rows(f"SELECT COUNT(*) AS n FROM {table}")[0]["n"], 0, table)
        self.assertIsNone(self.decisions.get_decision(finding_id))
        self.assertEqual(self._rows("SELECT site_id FROM sites ORDER BY site_id"), [{"site_id": "site-b"}])

    def test_database_rejects_invalid_or_cross_site_decisions(self) -> None:
        self._evaluate(NOW)
        finding_id = self._finding_id()
        for statement in (
            "UPDATE finding_decisions SET action_band = 'urgent'",
            "UPDATE finding_decisions SET decision_state = 'not-current'",
            "UPDATE finding_decisions SET urgency = NULL",
            "UPDATE finding_decisions SET schema_version = 'oaw.decision.v9'",
            "UPDATE finding_decisions SET reason_codes = '[]'::jsonb",
            "UPDATE finding_decisions SET site_id = 'site-b'",
            "UPDATE finding_decisions SET input_digest = 'not-a-digest'",
        ):
            with self.subTest(statement=statement):
                with self.assertRaises(IntegrityError):
                    with self.database_engine.begin() as connection:
                        connection.execute(text(statement))
        self.assertEqual(self.decisions.get_decision(finding_id)["projection_state"], "current")

    def _evaluate_assets(self, at: datetime, count: int, *, kev: bool = True):
        assets = [
            vulnerable_asset(at, kev=kev, asset_id=f"asset-{index}", match_id="vmt_" + f"{index:x}" * 32)
            for index in range(1, count + 1)
        ]
        self._publish(assets)
        return evaluate_findings(
            trigger_type="test",
            requested_by="unit-test",
            now=at,
            store=self.findings,
            decision_store=self.decisions,
            sites=self.sites,
            sensors=self.sensors,
            assets=assets,
            site_id="site-a",
            rule_ids=["vulnerable-component"],
        )

    def _count_statements(self, operation) -> int:
        from sqlalchemy import event

        statements: list[str] = []

        def record(_conn, _cursor, statement, *_args) -> None:
            statements.append(statement)

        event.listen(self.database_engine, "before_cursor_execute", record)
        try:
            operation()
        finally:
            event.remove(self.database_engine, "before_cursor_execute", record)
        return len(statements)

    def test_list_read_uses_a_constant_number_of_queries(self) -> None:
        self._evaluate_assets(NOW, 1)
        one = self._count_statements(lambda: self.decisions.list_decisions(site_id="site-a"))
        self._evaluate_assets(NOW + timedelta(minutes=1), 4)
        listed: dict[str, Any] = {}
        four = self._count_statements(
            lambda: listed.update(self.decisions.list_decisions(site_id="site-a"))
        )

        self.assertEqual(listed["total"], 4)
        self.assertEqual(one, four)
        direct = {
            row["asset_id"]: row["score"]
            for row in self._rows("SELECT asset_id, score FROM asset_risk_scores WHERE site_id = 'site-a'")
        }
        for item in listed["items"]:
            self.assertEqual(item["attention"]["asset_score"], direct[item["asset_id"]])
            self.assertEqual(item["projection_state"], "current")

    def test_record_cap_fails_the_run_without_partial_decisions(self) -> None:
        self._evaluate_assets(NOW, 2)
        before_decisions = self._rows("SELECT * FROM finding_decisions ORDER BY finding_id")
        before_history = self._rows("SELECT * FROM finding_decision_history ORDER BY history_id")
        self.assertEqual(len(before_decisions), 2)

        with patch("app.decision_store.MAX_DECISION_RECORDS", 1):
            with self.assertRaises(ValueError) as raised:
                self._evaluate_assets(NOW + timedelta(minutes=1), 2, kev=False)
        self.assertIn("record limit exceeded", str(raised.exception))

        runs = self._rows("SELECT status, error_code FROM finding_evaluation_runs ORDER BY started_at")
        self.assertEqual(runs[-1], {"status": "failed", "error_code": "EvaluationLimitExceeded"})
        self.assertEqual(self._rows("SELECT * FROM finding_decisions ORDER BY finding_id"), before_decisions)
        self.assertEqual(self._rows("SELECT * FROM finding_decision_history ORDER BY history_id"), before_history)
        # The findings themselves changed, so reads report the decisions as
        # stale instead of serving an outdated band as current.
        states = {item["projection_state"] for item in self.decisions.list_decisions(site_id="site-a")["items"]}
        self.assertEqual(states, {"stale"})


if __name__ == "__main__":
    unittest.main()
