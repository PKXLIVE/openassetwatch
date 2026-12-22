"""Gated PostgreSQL proof of the operational eligibility gate and vendor history.

Runs only with ``OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1`` and
``OPENASSETWATCH_VENDOR_HISTORY_POSTGRES_TEST=1`` against a disposable server:
it reuses the operator access harness, which creates and drops its own
randomly named database. Every advisory, package and key is locally authored
test data with an ephemeral key; nothing here is a real vulnerability.
"""

from __future__ import annotations

import base64
import json
import os
import re
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text

from tests.test_operator_access_postgres import ENABLED as OPERATOR_ENABLED, OperatorAccessPostgresTests
from tests.test_vendor_activation import (
    CATALOG_SOURCE,
    KEY_ID,
    LICENSE,
    bound_source,
    git_like_mappings,
    neutral_catalog,
    operational_source,
    registry_for,
    sign_catalog,
    vendor_document,
    vendor_profile,
)

ENABLED = OPERATOR_ENABLED and os.getenv("OPENASSETWATCH_VENDOR_HISTORY_POSTGRES_TEST") == "1"
ADMIN_TOKEN = "vendor-history-admin-token-value"
OPERATIONAL_TABLES = (
    "advisory_catalog_imports", "advisories", "advisory_revisions", "affected_components",
    "vulnerability_matches", "vulnerability_match_history", "findings", "finding_evidence",
    "advisory_catalog_activations",
)


@unittest.skipUnless(ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class VendorHistoryPostgresTests(OperatorAccessPostgresTests):
    """Only the tests defined here run in this module (see ``load_tests``)."""

    def setUp(self) -> None:
        super().setUp()
        self.key = Ed25519PrivateKey.generate()
        self.clock = [datetime.now(timezone.utc).replace(microsecond=0)]
        self.directory = tempfile.TemporaryDirectory(prefix="oaw-vendor-history-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        # These tests declare laboratory isolation themselves; a declaration inherited
        # from DATABASE_URL would silently turn every undeclared case into a laboratory.
        self.assertIsNone(self.isolation_setting(),
                          "run this module without an openassetwatch.isolation declaration in DATABASE_URL")

    # ----- helpers -----------------------------------------------------------

    def isolation_setting(self) -> str | None:
        with self.database_engine.connect() as connection:
            return connection.execute(text("SELECT current_setting('openassetwatch.isolation', true)")).scalar()

    def declare_laboratory(self, value: str | None = "isolated-laboratory") -> None:
        """The administrator's explicit isolation declaration for this test database; None removes it."""

        with self.admin_engine.connect() as connection:
            if value is None:
                connection.exec_driver_sql(f'ALTER DATABASE "{self.database_name}" RESET openassetwatch.isolation')
            else:
                literal = value.replace("'", "''")
                connection.exec_driver_sql(
                    f"ALTER DATABASE \"{self.database_name}\" SET openassetwatch.isolation = '{literal}'")
        self.assertEqual(self.isolation_setting(), value if value else (None if value is None else ""))

    def evaluation_scope(self):
        from app.advisory_store import advisory_evaluation_scope

        with self.database_engine.connect() as connection:
            return advisory_evaluation_scope(connection)

    def tick(self, seconds: int = 5) -> None:
        self.clock[0] += timedelta(seconds=seconds)

    def source(self, **updates: Any):
        limits = operational_source().model_dump(mode="json")["limits"]
        limits.update(minimum_sync_interval_seconds=0, control_action_cooldown_seconds=0)
        return operational_source(limits=limits, **updates)

    def service(self, source, *, mappings=None, also=(), production_clock: bool = False):
        """The sync service on the injected test clock, or with ``production_clock`` on its own default."""

        from app.advisory_store import SqlAdvisoryStore
        from app.advisory_sync_service import AdvisorySyncService
        from app.advisory_sync_store import SqlAdvisorySyncStore
        from app.advisory_transport import PrivateStagingArea

        return AdvisorySyncService(
            registry=registry_for(self.key, source, *also),
            store=SqlAdvisorySyncStore(),
            advisory_store=SqlAdvisoryStore(),
            staging=PrivateStagingArea((self.root / "staging").absolute()),
            fixture_root=(self.root / "fixtures").absolute(),
            **({} if production_clock else {"now": lambda: self.clock[0]}),
            **({"mappings": mappings} if mappings is not None else {}),
        )

    def start_service_clock_behind_evaluation(self) -> None:
        """Start the injected service clock behind the wall clock.

        Activation stamps the admitted import with the service clock; the re-evaluation it runs
        stamps match history with the evaluator's own wall clock. ``tick`` advances only the
        service clock, so a clock started at wall time drifts ahead of evaluation and, once
        laboratory history is retained, the admission ordering (history evaluated at or after the
        admitted import) correctly hides the operational match. Production runs both on one
        clock; see the two skew regressions below."""

        self.clock[0] = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)

    def write_bundle(self, source, manifest: bytes, signature: bytes, payload: bytes) -> None:
        directory = self.root / "fixtures" / source.source_id
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "manifest.json").write_bytes(manifest)
        (directory / "manifest.ed25519").write_bytes(signature)
        (directory / source.expected_payload_name).write_bytes(payload)

    def signed_catalog(self, source, document, *, sequence: int):
        manifest, signature, payload = sign_catalog(document, self.key, source, sequence=sequence)
        created = (self.clock[0] - timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
        expires = (self.clock[0] + timedelta(days=20)).isoformat().replace("+00:00", "Z")
        value = json.loads(manifest)
        value.update(created_at=created, expires_at=expires)
        value["upstream_provenance"]["retrieved_at"] = created
        from app.advisory_mirror import canonical_json_bytes

        manifest = canonical_json_bytes(value)
        return manifest, base64.b64encode(self.key.sign(manifest)) + b"\n", payload

    def signed_vendor(self, source, profile, mappings, data: bytes, *, sequence: int):
        from app.vendor_advisory_import import build_bundle_manifest, import_vendor_advisories

        result = import_vendor_advisories(data, profile=profile, mappings=mappings, now=self.clock[0])
        manifest = build_bundle_manifest(
            result, source=source, publisher_key_id=KEY_ID, catalog_sequence=sequence,
            created_at=self.clock[0] - timedelta(minutes=30), expires_at=self.clock[0] + timedelta(days=20),
        )
        return manifest, base64.b64encode(self.key.sign(manifest)) + b"\n", result.catalog_bytes

    def verified_run(self, service, source, bundle) -> dict[str, Any]:
        self.write_bundle(source, *bundle)
        run = service.request_local_bundle(source_id=source.source_id, requested_by="postgres-test")
        self.tick()
        return service.execute_local_run(run["run_id"])

    def approved_run(self, service, source, bundle) -> dict[str, Any]:
        verified = self.verified_run(service, source, bundle)
        self.assertEqual(verified["state"], "pending_approval", verified)
        service.approve(verified["run_id"], actor="postgres-reviewer")
        self.tick()
        return verified

    def operational_state(self) -> dict[str, Any]:
        """Every operational table, row for row, plus the active catalogs."""

        state: dict[str, Any] = {}
        with self.database_engine.begin() as connection:
            for table in OPERATIONAL_TABLES:
                exists = connection.execute(text("SELECT to_regclass(:t)"), {"t": table}).scalar_one()
                if exists is None:
                    continue
                rows = connection.execute(text(f"SELECT md5(t::text) AS digest FROM {table} t ORDER BY 1")).scalars().all()
                state[table] = rows
            state["active"] = connection.execute(text(
                "SELECT source_id, catalog_id FROM advisory_feed_catalogs WHERE active ORDER BY source_id"
            )).all()
        return state

    def run_state(self, run_id: str) -> tuple[str, str | None]:
        row = self.rows("SELECT state, error_code FROM advisory_feed_runs WHERE run_id = :r", r=run_id)[0]
        return row["state"], row["error_code"]

    def assert_refused_without_effect(self, service, source, bundle, code: str) -> str:
        from app.advisory_sync_service import OperationalEligibilityError

        before = self.operational_state()
        run = self.approved_run(service, source, bundle)
        self.assertEqual(run["preview"]["operational_eligibility"]["status"], "refused")
        with self.assertRaises(OperationalEligibilityError) as caught:
            service.activate(run["run_id"], actor="postgres-reviewer")
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(self.run_state(run["run_id"]), ("failed", code))
        # Quarantine keeps the signed evidence and changes nothing operational.
        self.assertEqual(len(self.rows("SELECT 1 FROM advisory_feed_catalogs WHERE run_id = :r", r=run["run_id"])), 1)
        self.assertEqual(self.operational_state(), before)
        self.tick()
        return run["run_id"]

    def assert_activation_refused_without_effect(self, service, run_id: str, code: str) -> None:
        from app.advisory_sync_service import OperationalEligibilityError

        before = self.operational_state()
        with self.assertRaises(OperationalEligibilityError) as caught:
            service.activate(run_id, actor="postgres-reviewer")
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(self.run_state(run_id), ("failed", code))
        self.assertEqual(self.operational_state(), before)
        self.tick()

    def package_advisory(self, record_id: str, fixed: str, *, modified: str = "2026-12-01T00:00:00Z") -> dict[str, Any]:
        advisory = self.lifecycle_advisory(record_id, fixed=fixed, modified_at=modified)
        advisory["title"] = f"Package boundary {record_id}"
        advisory["summary"] = "Parser accepts an oversized header."
        advisory.pop("references", None)
        return advisory

    def package_catalog_document(self, version: str, *advisories: dict[str, Any]) -> dict[str, Any]:
        return neutral_catalog(catalog_version=version, source={"version": version}, advisories=list(advisories))

    def match_id(self, site: str, record_id: str) -> str:
        (row,) = self.rows(
            "SELECT vm.match_id FROM vulnerability_matches vm JOIN advisories a USING (advisory_id) "
            "WHERE vm.site_id = :s AND a.source_record_id = :r", s=site, r=record_id)
        return row["match_id"]

    def match(self, site: str, record_id: str) -> dict[str, Any]:
        rows = self.rows(
            "SELECT vm.match_status, vm.fixed_version FROM vulnerability_matches vm JOIN advisories a USING (advisory_id) "
            "WHERE vm.site_id = :s AND a.source_record_id = :r", s=site, r=record_id)
        return rows[0] if rows else {}

    # ----- tests -------------------------------------------------------------

    def test_reviewed_source_lifecycle_refusals_failure_replay_rollback_and_api(self) -> None:
        from app import main
        from app.advisory_sync_service import AdvisorySyncError

        observed = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        for site in ("site-a", "site-b"):
            self.ingest_linux_packages(site, observed, {self.FIXTURE_PACKAGE: "1.4.2"}, f"lin-{site}-v1")
        source = self.source()
        service = self.service(source)

        # Signed authorised positive control.
        first = self.approved_run(service, source, self.signed_catalog(
            source, self.package_catalog_document("2026.12.1", self.package_advisory("EVN-2026-1001", "3.0.0")), sequence=1))
        self.assertEqual(first["preview"]["operational_eligibility"]["input_class"], "reviewed-catalog")
        activated = service.activate(first["run_id"], actor="postgres-reviewer")
        self.assertEqual(activated["reevaluation"]["status"], "completed", activated["reevaluation"])
        self.assertEqual(activated["operational_eligibility"]["source_class"], "operational")
        for site in ("site-a", "site-b"):
            self.assertEqual(self.match(site, "EVN-2026-1001"), {"match_status": "affected", "fixed_version": "3.0.0"})
        findings_before = self.rows("SELECT finding_id, status, site_id FROM findings WHERE rule_id = 'vulnerable-component' ORDER BY finding_id")
        self.assertEqual({row["site_id"] for row in findings_before if row["status"] == "active"}, {"site-a", "site-b"})
        self.tick()

        # Restart after commit: fresh instances read the committed state.
        restarted = self.service(source)
        self.assertEqual(restarted.source_status(source.source_id)["active_catalog"]["catalog_id"], activated["catalog_id"])

        # Signed negative controls: labelled, relabelled and unmarked fixture input.
        self.assert_refused_without_effect(service, source, self.signed_catalog(
            source, self.package_catalog_document("synthetic-demo-2026.2", self.package_advisory("EVN-2026-1001", "3.0.1")),
            sequence=2), "eligibility-synthetic-input")
        fixture = json.loads((Path(__file__).resolve().parents[1] / "catalogs" / "synthetic-advisory-catalog.json").read_text())
        self.assert_refused_without_effect(service, source, self.signed_catalog(
            source, self.package_catalog_document("2026.12.3", *fixture["advisories"]), sequence=3),
            "eligibility-synthetic-input")

        # Failure before commit: the whole transition rolls back, then a retry succeeds.
        second = self.approved_run(service, source, self.signed_catalog(
            source, self.package_catalog_document("2026.12.4", self.package_advisory("EVN-2026-1001", "3.0.1",
                                                                                    modified="2026-12-02T00:00:00Z")),
            sequence=4))
        before = self.operational_state()
        from app import advisory_sync_service as module

        real_import = module.import_catalog

        def crash_after_writing(connection, **values):
            real_import(connection, **values)
            raise RuntimeError("simulated process failure before commit")

        with patch.object(module, "import_catalog", crash_after_writing):
            with self.assertRaises(RuntimeError):
                service.activate(second["run_id"], actor="postgres-reviewer")
        self.assertEqual(self.operational_state(), before)
        self.assertEqual(self.run_state(second["run_id"]), ("approved", None))
        self.tick()

        # The retry goes through the protected API: anonymous, denied and session-only callers are refused.
        path = f"/advisory-feed-runs/{second['run_id']}/activate"
        with patch.dict(os.environ, {main.ADMIN_TOKEN_ENV: ADMIN_TOKEN}), \
                patch("app.main._advisory_sync_service", return_value=service):
            anonymous = self.browser().call("POST", "/admin" + path, {})
            wrong = self.browser().call("POST", "/admin" + path, {}, headers={"X-OpenAssetWatch-Admin-Token": "wrong"})
            session_only = self.admin().call("POST", "/admin" + path, {})
            for reply in (anonymous, wrong, session_only):
                self.assertIn(reply.status, {401, 403}, reply.body)
            self.assertEqual(self.run_state(second["run_id"]), ("approved", None))
            accepted = self.browser().call("POST", "/admin" + path, {}, headers={"X-OpenAssetWatch-Admin-Token": ADMIN_TOKEN})
            self.assertEqual(accepted.status, 202, accepted.body)
            deadline = time.monotonic() + 30
            def settled() -> bool:
                # The run is activated before its background re-evaluation finishes.
                statuses = [row["reevaluation_status"] for row in self.rows(
                    "SELECT reevaluation_status FROM advisory_catalog_activations WHERE catalog_id = "
                    "(SELECT catalog_id FROM advisory_feed_catalogs WHERE run_id = :r)", r=second["run_id"])]
                return statuses == ["completed"]

            while not settled() and time.monotonic() < deadline:
                time.sleep(0.2)
        self.assertEqual(self.run_state(second["run_id"]), ("activated", None))
        for site in ("site-a", "site-b"):
            self.assertEqual(self.match(site, "EVN-2026-1001")["fixed_version"], "3.0.1")
        findings_after = self.rows("SELECT finding_id, status, site_id FROM findings WHERE rule_id = 'vulnerable-component' ORDER BY finding_id")
        # Same findings, no duplicates and no closure across the revision.
        self.assertEqual(findings_after, findings_before)
        self.tick()

        # Repeated delivery of signed bytes already retained is refused before anything is written.
        before = self.operational_state()
        replay = self.signed_catalog(source, self.package_catalog_document(
            "2026.12.4", self.package_advisory("EVN-2026-1001", "3.0.1", modified="2026-12-02T00:00:00Z")), sequence=4)
        self.write_bundle(source, *replay)
        run = service.request_local_bundle(source_id=source.source_id, requested_by="postgres-test")
        with self.assertRaises(AdvisorySyncError):
            service.execute_local_run(run["run_id"])
        self.assertEqual(self.run_state(run["run_id"])[0], "failed")
        self.assertEqual(self.operational_state(), before)
        self.tick()

        # Rollback re-proves the retained bytes and restores the earlier advice.
        rolled = service.rollback(activated["catalog_id"], actor="postgres-reviewer")
        self.assertEqual(rolled["reevaluation"]["status"], "completed", rolled["reevaluation"])
        self.assertEqual(self.match("site-a", "EVN-2026-1001")["fixed_version"], "3.0.0")
        self.tick()

        # A retained legacy row whose bytes no longer prove themselves is never re-imported.
        later = self.rows("SELECT catalog_id FROM advisory_feed_catalogs WHERE run_id = :r", r=second["run_id"])[0]["catalog_id"]
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE advisory_feed_catalogs SET payload_bytes = :p WHERE catalog_id = :c"),
                               {"p": b"{}", "c": later})
        before = self.operational_state()
        with self.assertRaises(AdvisorySyncError) as caught:
            service.rollback(later, actor="postgres-reviewer")
        self.assertEqual(caught.exception.code, "eligibility-unsigned-or-altered")
        self.assertEqual(self.operational_state(), before)

        # The Advisor sees the refusals as refusals and cites no quarantined content.
        tools = main.build_read_only_hub_tools(include_advisory_feed_evidence=True)
        projected = tools.run("advisory_feed_status")["items"]
        refused = [item for item in projected if item["operational_eligibility"] == "refused"]
        self.assertGreaterEqual(len(refused), 2)
        self.assertTrue(all(item["catalog_id"] is None and item["preview"]["changed_advisory_ids"] == [] for item in refused))
        offered = {item["run_id"] for item in tools.run("advisory_feed_preview")["items"]}
        self.assertFalse(offered & {item["run_id"] for item in refused})

    def test_vendor_history_is_authoritative_under_the_lock(self) -> None:
        from app.advisory_store import SqlAdvisoryStore
        from app.advisory_catalog import parse_catalog_bytes

        profile, mappings = vendor_profile(), git_like_mappings()
        source = bound_source(profile, mappings)
        limits = source.model_dump(mode="json")["limits"]
        limits.update(minimum_sync_interval_seconds=0, control_action_cooldown_seconds=0)
        from app.advisory_feed_registry import FeedSource

        source = FeedSource.model_validate({**source.model_dump(mode="json"), "limits": limits})
        service = self.service(source, mappings=lambda: mappings)
        base = json.loads(vendor_document())["advisories"][0]

        def doc(revision: str, *records: dict[str, Any]) -> bytes:
            value = json.loads(vendor_document(revision=revision))
            value["advisories"] = list(records)
            value["source"]["retrieved_at"] = (self.clock[0] - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
            return json.dumps(value).encode("utf-8")

        def revised(**changes: Any) -> dict[str, Any]:
            return {**base, **changes}

        sequence = iter(range(1, 100))

        def bundle(data: bytes):
            return self.signed_vendor(source, profile, mappings, data, sequence=next(sequence))

        # A cross-source identifier collision is refused before any write.
        def foreign(record_id: str) -> None:
            # Direct writes accept only content labelled as laboratory data.
            other, checksum = parse_catalog_bytes(json.dumps(neutral_catalog(
                catalog_version=f"synthetic-demo-collision-{record_id.lower()}",
                source={"name": "OpenAssetWatch Collision Laboratory", "provenance": "Fictional collision record."},
                advisories=[{**neutral_catalog()["advisories"][0], "id": record_id, "aliases": []}])).encode("utf-8"))
            SqlAdvisoryStore().import_catalog(catalog=other, checksum=checksum, imported_at=self.clock[0])

        # Set up as laboratory content in a declared isolated database, before this
        # source's first activation makes it operational.
        self.declare_laboratory()
        foreign("EVN-2026-0999")
        colliding = self.approved_run(service, source, bundle(doc("r0", revised(id="EVN-2026-0999", aliases=[]))))
        self.assert_activation_refused_without_effect(service, colliding["run_id"], "eligibility-advisory-id-collision")

        first = self.approved_run(service, source, bundle(doc("r1", base)))
        self.assertEqual(first["preview"]["operational_eligibility"]["input_class"], "licensed-vendor")
        one = service.activate(first["run_id"], actor="postgres-reviewer")
        self.assertEqual(one["import"]["vendor_lineage"]["new_records"], 1)
        self.tick()
        corrected = revised(revision=2, modified_at="2026-12-02T00:00:00Z", products=[{
            **base["products"][0], "ranges": [{"introduced": "2.0.0", "fixed": "2.4.2"}, {"introduced": "1.0.0", "fixed": "1.9.7"}]}])
        second = self.approved_run(service, source, bundle(doc("r2", corrected)))
        two = service.activate(second["run_id"], actor="postgres-reviewer")
        self.assertEqual(two["import"]["vendor_lineage"]["accepted_catalogs"], 1)
        self.tick()

        # Stale concurrent approval: the active catalog changed after this preview.
        pending = self.approved_run(service, source, bundle(doc("r3", revised(revision=3, modified_at="2026-12-03T00:00:00Z"))))
        service.rollback(one["catalog_id"], actor="postgres-reviewer")
        self.tick()
        from app.advisory_sync_store import AdvisorySyncStoreError

        before = self.operational_state()
        with self.assertRaises(AdvisorySyncStoreError) as caught:
            service.activate(pending["run_id"], actor="postgres-reviewer")
        self.assertEqual(caught.exception.code, "activation-preview-stale")
        self.assertEqual(self.operational_state(), before)
        service.store.fail_run(pending["run_id"], code="activation-preview-stale", summary="stale", now=self.clock[0])
        self.tick()

        # High water survives rollback: r1 content again regresses below the accepted r2.
        regression = self.approved_run(service, source, bundle(doc("r4", base)))
        self.assert_activation_refused_without_effect(service, regression["run_id"], "eligibility-revision-regression")
        # Silent removal of an activated advisory.
        removal = self.approved_run(service, source, bundle(doc("r5", revised(id="EVN-2026-0202", aliases=["CVE-2026-90202"]))))
        self.assert_activation_refused_without_effect(service, removal["run_id"], "eligibility-advisory-removed-without-withdrawal")
        # Equivocation: the accepted r2 revision time with different content.
        equivocal = self.approved_run(service, source, bundle(doc("r6", revised(
            revision=2, modified_at="2026-12-02T00:00:00Z", title="Different title for the same revision"))))
        self.assert_activation_refused_without_effect(service, equivocal["run_id"], "eligibility-revision-equivocation")
        # An alias moving to another advisory.
        moved = self.approved_run(service, source, bundle(doc(
            "r7", revised(revision=3, modified_at="2026-12-04T00:00:00Z", aliases=[]),
            revised(id="EVN-2026-0203", aliases=["CVE-2026-90201"]))))
        self.assert_activation_refused_without_effect(service, moved["run_id"], "eligibility-alias-conflict")

        # Withdrawal moves forward, and is never reversed.
        withdrawn = self.approved_run(service, source, bundle(doc("r8", revised(
            revision=4, modified_at="2026-12-05T00:00:00Z", withdrawn_at="2026-12-05T00:00:00Z"))))
        service.activate(withdrawn["run_id"], actor="postgres-reviewer")
        self.tick()
        # Source-revision equivocation: r2 republished with different content. The catalog
        # version is pinned to profile and source revision, and each source retains one
        # catalog per version, so it is refused at retention, before any operational write.
        from app.advisory_sync_service import AdvisorySyncError

        before = self.operational_state()
        self.write_bundle(source, *bundle(doc("r2", revised(
            revision=4, modified_at="2026-12-05T00:00:00Z", withdrawn_at="2026-12-05T00:00:00Z"))))
        run = service.request_local_bundle(source_id=source.source_id, requested_by="postgres-test")
        with self.assertRaises(AdvisorySyncError) as caught:
            service.execute_local_run(run["run_id"])
        self.assertEqual(caught.exception.code, "catalog-replay")
        self.assertEqual(self.operational_state(), before)
        self.tick()
        reinstated = self.approved_run(service, source, bundle(doc("r9", revised(revision=5, modified_at="2026-12-06T00:00:00Z"))))
        self.assert_activation_refused_without_effect(service, reinstated["run_id"], "eligibility-withdrawal-reversed")

        # A mapping revision changed after the preview is refused at commit.
        later = self.approved_run(service, source, bundle(doc("r10", revised(
            revision=6, modified_at="2026-12-07T00:00:00Z", withdrawn_at="2026-12-05T00:00:00Z"))))
        changed = self.service(source, mappings=lambda: git_like_mappings(version="mapping-test-2"))
        self.assert_activation_refused_without_effect(changed, later["run_id"], "eligibility-mapping-revision-mismatch")
        self.assertEqual(
            self.rows("SELECT COUNT(*) AS n FROM advisory_catalog_activations WHERE source_id = :s", s=source.source_id)[0]["n"], 4)

        # The history re-read under the lock reads the configuration a second time; a revision
        # that drifts after the locked re-assessment is refused before any write, both ways.
        from app.advisory_sync_service import OperationalEligibilityError
        from tests.test_vendor_activation import SecondReadMappings

        def forward(revision: str):
            return bundle(doc(revision, revised(revision=6, modified_at="2026-12-07T00:00:00Z", withdrawn_at="2026-12-05T00:00:00Z")))

        drifts = (("version", git_like_mappings(version="mapping-test-2")), ("digest", git_like_mappings(revision=3)), ("absent", None))
        for index, (name, second) in enumerate(drifts, start=11):
            with self.subTest(activation_drift=name):
                drifted = self.approved_run(service, source, forward(f"r{index}"))
                self.assert_activation_refused_without_effect(
                    self.service(source, mappings=SecondReadMappings(mappings, second)), drifted["run_id"],
                    "eligibility-mapping-revision-mismatch")
        # Positive control: the same revision, re-read as a distinct catalog, activates.
        same = self.approved_run(service, source, forward("r14"))
        reread = SecondReadMappings(mappings, git_like_mappings())
        accepted = self.service(source, mappings=reread).activate(same["run_id"], actor="postgres-reviewer")
        self.assertGreaterEqual(reread.calls, 3)
        self.assertIn("vendor_lineage", accepted["import"])
        self.tick()
        for name, second in drifts:
            with self.subTest(rollback_drift=name):
                before = self.operational_state()
                with self.assertRaises(OperationalEligibilityError) as caught:
                    self.service(source, mappings=SecondReadMappings(mappings, second)).rollback(
                        two["catalog_id"], actor="postgres-reviewer")
                self.assertEqual(caught.exception.code, "eligibility-mapping-revision-mismatch")
                self.assertEqual(self.operational_state(), before)
                self.tick()
        self.assertEqual(
            self.rows("SELECT COUNT(*) AS n FROM advisory_catalog_activations WHERE source_id = :s", s=source.source_id)[0]["n"], 5)

        # A laboratory direct write is refused once the database holds operational content.
        from app.advisory_store import DirectImportRefused

        before = self.operational_state()
        with self.assertRaises(DirectImportRefused) as refused:
            foreign("EVN-2026-0201")
        self.assertEqual(refused.exception.code, "eligibility-laboratory-isolated")
        self.assertEqual(self.operational_state(), before)
        # A collision created after activation, by another operational source, is re-checked on rollback.
        other = self.source(source_id="vendor-notices-collision", expected_catalog_source="Other Example Notices")
        publisher = self.service(other, also=(source,))
        collision = neutral_catalog(catalog_version="2026.12.9", source={"name": "Other Example Notices", "version": "2026.12.9"},
                                    advisories=[{**neutral_catalog()["advisories"][0], "id": "EVN-2026-0201", "aliases": []}])
        published = self.approved_run(publisher, other, self.signed_catalog(other, collision, sequence=1))
        self.assertEqual(publisher.activate(published["run_id"], actor="postgres-reviewer")["operational_eligibility"]["source_class"],
                         "operational")
        self.tick()
        from app.advisory_sync_service import OperationalEligibilityError

        before = self.operational_state()
        with self.assertRaises(OperationalEligibilityError) as caught:
            service.rollback(two["catalog_id"], actor="postgres-reviewer")
        self.assertEqual(caught.exception.code, "eligibility-advisory-id-collision")
        self.assertEqual(self.operational_state(), before)


    # ----- laboratory isolation ------------------------------------------------

    LAB_RECORD = "OAW-LAB-2099-0101"

    def laboratory_source(self):
        from app.advisory_feed_registry import FeedSource, LABORATORY_SOURCES, load_reviewed_feed_registry

        base = load_reviewed_feed_registry().source("openassetwatch-synthetic-signed").model_dump(mode="json")
        limits = dict(base["limits"], minimum_sync_interval_seconds=0, control_action_cooldown_seconds=0)
        base.update(retrieval_mode="local-only", endpoint=None, trusted_publisher_key_ids=[KEY_ID], limits=limits)
        source = FeedSource.model_validate(base)
        self.assertEqual(source.expected_catalog_source, LABORATORY_SOURCES[source.source_id])
        return source

    def laboratory_document(self, lab, version: str, *, fixed: str = "3.0.0", modified: str = "2026-12-01T00:00:00Z"):
        """A labelled laboratory record matching the operational package and versions exactly."""

        advisory = self.package_advisory(self.LAB_RECORD, fixed, modified=modified)
        return neutral_catalog(
            catalog_version=f"synthetic-lab:{version}",
            source={"name": lab.expected_catalog_source, "version": version, "license": lab.accepted_licenses[0],
                    "provenance": "Synthetic laboratory record for isolation tests; fictional."},
            advisories=[advisory],
        )

    _INSTANT = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")
    # A coverage evidence reference names the evaluation run that decided the pair.
    _RUN_REFERENCE = re.compile(r"^run:[a-z]+_[0-9a-f]{32}$")

    @classmethod
    def _stable(cls, value: Any) -> Any:
        """Drop clocks and run identifiers, which reading or re-evaluating legitimately renews."""

        if isinstance(value, dict):
            return {key: cls._stable(item) for key, item in sorted(value.items())
                    if not (key.endswith("_at") or key.endswith("run_id") or key in {"data_as_of", "run_ids"})}
        if isinstance(value, list):
            return [cls._stable(item) for item in value]
        if isinstance(value, datetime) or (isinstance(value, str) and cls._INSTANT.match(value)):
            return "<instant>"
        if isinstance(value, str) and cls._RUN_REFERENCE.match(value):
            return "run:<run>"
        return value

    def observed(self, reader) -> dict[str, Any]:
        """Operational source totals, assessment decisions, findings, priority, work and Advisor answers."""

        from app.advisory_store import SqlAdvisoryStore
        from app.source_attempts import active_sources

        with self.database_engine.connect() as connection:
            sources = sorted((key, value["import_id"]) for key, value in active_sources(connection).items())
        status = SqlAdvisoryStore().catalog_status()
        with self.no_provider_transport():
            advisor = {site: self.stable(self.ask(reader, {"question": self.ADVISOR_QUESTION, "site_id": site}))
                       for site in ("site-a", "site-b")}
        return self._stable({
            "sources": sources,
            "catalog": {"import_id": (status["catalog"] or {}).get("import_id"),
                        "current": status["current_advisory_count"]},
            "coverage": {site: self.body(reader, f"/vulnerabilities/coverage?site_id={site}") for site in ("site-a", "site-b")},
            "decisions": self.rows(
                "SELECT vm.match_id, vm.site_id, vm.match_status, vm.fixed_version, a.source_record_id "
                "FROM vulnerability_matches vm JOIN advisories a USING (advisory_id) ORDER BY 1"),
            "findings": self.rows("SELECT finding_id, site_id, rule_id, status, severity, title FROM findings ORDER BY 1"),
            "priority": {
                "assets": self.rows("SELECT site_id, asset_id, score, band, finding_count FROM asset_risk_scores ORDER BY 1, 2"),
                "exposures": {site: self.body(reader, f"/critical-exposures?site_id={site}") for site in ("site-a", "site-b")},
            },
            "work": self.rows("SELECT work_item_id, finding_id, site_id, work_status, revision FROM finding_work_items ORDER BY 1"),
            "advisor": advisor,
        })

    def test_operational_scope_rests_on_the_recorded_admission(self) -> None:
        """A fixture fingerprint that appears after activation cannot demote an admitted operational import."""

        from app import advisory_store, advisory_sync_service
        from app.advisory_store import advisory_evaluation_scope

        operational = self.source()
        service = self.service(operational)
        run = self.approved_run(service, operational, self.signed_catalog(
            operational, self.package_catalog_document("2026.12.1", self.package_advisory("EVN-2026-1001", "3.0.0")),
            sequence=1))
        service.activate(run["run_id"], actor="postgres-reviewer")
        checksum = self.rows("SELECT catalog_checksum FROM advisory_feed_catalogs WHERE run_id = :r",
                             r=run["run_id"])[0]["catalog_checksum"]
        import_id = self.rows("SELECT import_id FROM advisory_catalog_imports WHERE checksum = :c",
                              c=checksum)[0]["import_id"]

        def scope():
            with self.database_engine.connect() as connection:
                return advisory_evaluation_scope(connection)

        self.assertIn(import_id, scope().operational_import_ids)
        # A fixture file holding these exact bytes appears in a run-time fixture directory,
        # in this process or after a restart.
        planted = {"catalog_checksums": frozenset({checksum}), "record_identifiers": frozenset(),
                   "record_digests": frozenset(), "affected_digests": frozenset()}
        advisory_store._CONTENT_MARKS.clear()
        self.addCleanup(advisory_store._CONTENT_MARKS.clear)
        with patch.object(advisory_sync_service, "compute_fixture_fingerprints", return_value=planted):
            advisory_sync_service._fixture_fingerprints.cache_clear()
            try:
                current = scope()
            finally:
                advisory_sync_service._fixture_fingerprints.cache_clear()
        self.assertEqual(current.mode, "operational")
        self.assertIn(import_id, current.operational_import_ids)
        # Nor can a later change to the embedded reviewed fingerprints: the admission
        # recorded at activation is what keeps the import, and the database, operational.
        advisory_store._CONTENT_MARKS.clear()
        reviewed = dict(advisory_sync_service.REVIEWED_FIXTURE_FINGERPRINTS)
        reviewed["catalog_checksums"] = (*reviewed["catalog_checksums"], checksum)
        with patch.object(advisory_sync_service, "REVIEWED_FIXTURE_FINGERPRINTS", reviewed):
            current = scope()
        self.assertEqual(current.mode, "operational")
        self.assertIn(import_id, current.operational_import_ids)

    def test_a_laboratory_pair_through_a_reviewed_mapping_is_quarantined(self) -> None:
        """Reviewed-mapping laboratory pairs must not linger as identity-uncertain operational Findings."""

        self.check_laboratory_mapping_pair_quarantined(lose_mapping=False)

    def test_a_laboratory_pair_whose_mapping_was_lost_is_quarantined(self) -> None:
        """Even when no laboratory entry still matches the component, its original pair remains historical."""

        self.check_laboratory_mapping_pair_quarantined(lose_mapping=True)

    def check_laboratory_mapping_pair_quarantined(self, *, lose_mapping: bool) -> None:
        directory = tempfile.mkdtemp(prefix="oaw-lab-mapping-")
        self.addCleanup(lambda: [os.remove(os.path.join(directory, name)) for name in os.listdir(directory)]
                        and os.rmdir(directory))
        environment = patch.dict(os.environ, {"OPENASSETWATCH_PRODUCT_MAPPINGS_PATH": self.write_product_mappings(directory)})
        environment.start()
        self.addCleanup(environment.stop)
        observed_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        self.ingest_windows_software("site-a", observed_at, {"host-git": (self.GIT_PUBLISHER, "2.45.0")})
        operational, lab = self.source(), self.laboratory_source()
        service = self.service(operational, also=(lab,))
        self.declare_laboratory()
        record = json.loads(self.synthetic_git_catalog()[0].model_dump_json())["advisories"][0]
        record["id"] = self.LAB_RECORD
        document = neutral_catalog(
            catalog_version="synthetic-lab:2026.git",
            source={"name": lab.expected_catalog_source, "version": "2026.git", "license": lab.accepted_licenses[0],
                    "provenance": "Synthetic laboratory record for isolation tests; fictional."},
            advisories=[record])
        run = self.approved_run(service, lab, self.signed_catalog(lab, document, sequence=1))
        service.activate(run["run_id"], actor="postgres-reviewer")
        self.tick()
        pair = "SELECT vm.match_status, vm.matched_identifier, vm.reason_codes_json FROM vulnerability_matches vm "                "JOIN advisories a USING (advisory_id) WHERE a.source_record_id = :r"
        (before,) = self.rows(pair, r=self.LAB_RECORD)
        self.assertEqual(before["match_status"], "affected")
        self.assertTrue(str(before["matched_identifier"]).startswith("reviewed-product:"))

        if lose_mapping:
            # The reviewed mapping no longer covers the install, so no lab entry matches it at all.
            with open(os.environ["OPENASSETWATCH_PRODUCT_MAPPINGS_PATH"], "w", encoding="utf-8") as handle:
                json.dump({"schema_version": "oaw.product-mappings.v1", "catalog_version": "controlled-r2", "mappings": [{
                    "mapping_id": "pmap-other-tool", "revision": 1, "status": "reviewed",
                    "observed": {"ecosystem": "generic", "publisher": "Example Vendor", "name": "Other Tool",
                                 "platforms": ["windows"], "architectures": []},
                    "canonical": {"vendor": "example-vendor", "product": "other-tool"},
                    "source": "Controlled fixture.", "reviewer_basis": "Controlled fixture.",
                    "reviewed_at": "2026-12-08T00:00:00Z"}]}, handle)
        first = self.approved_run(service, operational, self.signed_catalog(
            operational, self.package_catalog_document("2026.12.1", self.package_advisory("EVN-2026-1001", "3.0.0")),
            sequence=1))
        activated = service.activate(first["run_id"], actor="postgres-reviewer")
        self.assertEqual(activated["reevaluation"]["status"], "completed", activated["reevaluation"])
        (after,) = self.rows(pair, r=self.LAB_RECORD)
        self.assertEqual(after, before)
        admin = self.admin()
        for site in ("site-a", "site-b"):
            self.assert_lab_hidden(admin, site)

    def assert_lab_hidden(self, admin, site):
        ids = {r["match_id"] for r in self.rows(
            "SELECT vm.match_id FROM vulnerability_matches vm JOIN advisories a USING (advisory_id) "
            "WHERE vm.site_id=:s AND a.source_record_id=:r", s=site, r=self.LAB_RECORD)}
        from app.findings import _dedupe_key
        keys = {_dedupe_key("vulnerable-component", "asset", site, value) for value in ids}
        matches = self.body(admin, f"/vulnerabilities?site_id={site}")
        self.assertTrue(ids.isdisjoint(row["match_id"] for row in matches["items"]))
        if keys:
            hidden = {r["finding_id"] for r in self.rows(
                "SELECT finding_id FROM findings WHERE dedupe_key IN :keys", keys=tuple(keys))}
            findings = self.body(admin, f"/findings?site_id={site}")
            self.assertTrue(hidden.isdisjoint(row["finding_id"] for row in findings["items"]))

    def test_a_laboratory_evaluation_that_straddles_the_first_operational_activation_heals(self) -> None:
        """A run that read laboratory content before the database turned operational cannot leave it driving."""

        from app.vulnerability_store import SqlVulnerabilityStore

        self.start_service_clock_behind_evaluation()
        observed_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        self.ingest_linux_packages("site-a", observed_at, {self.FIXTURE_PACKAGE: "1.4.2"}, "lin-site-a-v1")
        operational, lab = self.source(), self.laboratory_source()
        service = self.service(operational, also=(lab,))
        self.declare_laboratory()
        lab_run = self.approved_run(service, lab, self.signed_catalog(
            lab, self.laboratory_document(lab, "2026.1"), sequence=1))
        first = self.approved_run(service, operational, self.signed_catalog(
            operational, self.package_catalog_document("2026.12.1", self.package_advisory("EVN-2026-1001", "3.0.0")),
            sequence=1))
        original = SqlVulnerabilityStore.reconcile
        interleaved: list[dict[str, Any]] = []

        def reconcile(store, **kwargs):
            # The laboratory activation's evaluation has read its rows; before it writes, the
            # first operational catalog is activated and fully re-evaluated.
            if not interleaved:
                interleaved.append(None)
                interleaved[0] = service.activate(first["run_id"], actor="postgres-reviewer")
            return original(store, **kwargs)

        with patch.object(SqlVulnerabilityStore, "reconcile", reconcile):
            service.activate(lab_run["run_id"], actor="postgres-reviewer")
        self.assertEqual(interleaved[0]["reevaluation"]["status"], "completed", interleaved[0]["reevaluation"])
        # A straddling first write cannot create a new laboratory decision.
        self.assertEqual(self.lab_match("site-a"), {})
        self.assertEqual(self.match("site-a", "EVN-2026-1001")["match_status"], "affected")
        self.assert_lab_hidden(self.admin(), "site-a")

    def activate_first_operational_beside_laboratory_history(self, service, operational, lab) -> dict[str, Any]:
        """Retained laboratory history, then the first operational catalog; returns its activation."""

        observed_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        for site in ("site-a", "site-b"):
            self.ingest_linux_packages(site, observed_at, {self.FIXTURE_PACKAGE: "1.4.2"}, f"lin-{site}-v1")
        self.declare_laboratory()
        lab_run = self.approved_run(service, lab, self.signed_catalog(
            lab, self.laboratory_document(lab, "2026.1"), sequence=1))
        self.assertEqual(service.activate(lab_run["run_id"], actor="postgres-reviewer")["reevaluation"]["status"],
                         "completed")
        self.assertEqual(self.lab_match("site-a")["match_status"], "affected")
        first = self.approved_run(service, operational, self.signed_catalog(
            operational, self.package_catalog_document("2026.12.1", self.package_advisory("EVN-2026-1001", "3.0.0")),
            sequence=1))
        activated = service.activate(first["run_id"], actor="postgres-reviewer")
        # Laboratory history is retained beside the operational import: the admission ordering applies.
        scope = self.evaluation_scope()
        self.assertEqual(scope.mode, "operational")
        self.assertTrue(scope.excluded_import_ids)
        self.assertTrue(scope.operational_import_ids)
        return activated

    def test_an_operational_activation_on_the_production_clock_completes_beside_laboratory_history(self) -> None:
        """Skew regression: on its own default clock the service's activation and re-evaluation agree."""

        operational, lab = self.source(), self.laboratory_source()
        service = self.service(operational, also=(lab,), production_clock=True)
        activated = self.activate_first_operational_beside_laboratory_history(service, operational, lab)
        self.assertEqual(activated["reevaluation"]["status"], "completed", activated["reevaluation"])
        admin = self.admin()
        for site in ("site-a", "site-b"):
            self.assertEqual(self.match(site, "EVN-2026-1001")["match_status"], "affected")
            visible = self.body(admin, f"/vulnerabilities?site_id={site}")
            self.assertIn(self.match_id(site, "EVN-2026-1001"),
                          {row["match_id"] for row in visible["items"]})
            findings = self.body(admin, f"/findings?site_id={site}&rule_id=vulnerable-component")
            self.assertEqual(findings["total"], 1, findings)
            # Laboratory isolation holds: retained, never driving.
            self.assertEqual(self.lab_match(site)["match_status"], "affected")
            self.assert_lab_hidden(admin, site)

    def test_a_service_clock_ahead_of_evaluation_fails_closed(self) -> None:
        """Skew regression, deliberate negative: an admitted import stamped after the evaluation that
        followed it cannot be proven, so the operational match stays hidden and the re-evaluation
        fails safely; nothing laboratory is exposed instead."""

        self.clock[0] = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=10)
        operational, lab = self.source(), self.laboratory_source()
        service = self.service(operational, also=(lab,))
        activated = self.activate_first_operational_beside_laboratory_history(service, operational, lab)
        self.assertEqual((activated["reevaluation"]["status"], activated["reevaluation"].get("error_code")),
                         ("failed", "InputsChanged"), activated["reevaluation"])
        admin = self.admin()
        for site in ("site-a", "site-b"):
            # The match row exists but is not admitted for reads; neither it nor laboratory content shows.
            self.assertEqual(self.match(site, "EVN-2026-1001")["match_status"], "affected")
            visible = self.body(admin, f"/vulnerabilities?site_id={site}")
            self.assertNotIn(self.match_id(site, "EVN-2026-1001"),
                             {row["match_id"] for row in visible["items"]})
            findings = self.body(admin, f"/findings?site_id={site}&rule_id=vulnerable-component")
            self.assertEqual(findings["total"], 0, findings)
            self.assert_lab_hidden(admin, site)

    def lab_attempts_refused(self, service, lab, *, sequence: int, label: str, unchanged) -> None:
        """Direct write, signed sync and replay of the same signed bytes: each refused with no effect."""

        from app.advisory_catalog import parse_catalog_bytes
        from app.advisory_store import DirectImportRefused, SqlAdvisoryStore

        state = self.operational_state()
        catalog, checksum = parse_catalog_bytes(json.dumps(self.laboratory_document(lab, f"2026.{sequence}")).encode("utf-8"))
        with self.assertRaises(DirectImportRefused) as caught:
            SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=self.clock[0])
        self.assertEqual(caught.exception.code, "eligibility-laboratory-isolated")
        self.assertEqual(self.operational_state(), state)
        unchanged(f"{label}: direct write")
        from app.advisory_sync_service import AdvisorySyncError
        from app.advisory_sync_store import AdvisorySyncStoreError

        bundle = self.signed_catalog(lab, self.laboratory_document(lab, f"2026.{sequence}"), sequence=sequence)
        refused = self.assert_refused_without_effect(service, lab, bundle, "eligibility-preview-refused")
        (preview,) = self.rows("SELECT preview_json FROM advisory_feed_catalogs WHERE run_id = :r", r=refused)
        self.assertEqual(preview["preview_json"]["operational_eligibility"]["code"], "eligibility-laboratory-isolated")
        self.tick()
        unchanged(f"{label}: sync")
        # Replay of the same signed bytes is refused at retention, before any preview.
        state = self.operational_state()
        with self.assertRaises((AdvisorySyncError, AdvisorySyncStoreError)):
            self.verified_run(service, lab, bundle)
        self.assertEqual(self.operational_state(), state)
        self.tick()
        unchanged(f"{label}: replay")

    def test_a_fresh_undeclared_database_admits_no_laboratory_content(self) -> None:
        """No declaration means operational: synthetic content is refused before the first legitimate feed."""

        from app.finding_service import VULNERABILITY_RULE_IDS, evaluate_findings
        from app.vulnerability_service import evaluate_vulnerabilities

        observed_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        for site in ("site-a", "site-b"):
            self.ingest_linux_packages(site, observed_at, {self.FIXTURE_PACKAGE: "1.4.2"}, f"lin-{site}-v1")
        operational, lab = self.source(), self.laboratory_source()
        service = self.service(operational, also=(lab,))
        admin = self.admin()
        scope = self.evaluation_scope()
        self.assertEqual((scope.mode, scope.operational_import_ids), ("operational", frozenset()))
        empty = self.observed(admin)
        self.assertEqual(empty["sources"], [])
        self.assertEqual(empty["decisions"], [])

        def unchanged(label: str) -> None:
            current = self.observed(admin)
            for section in sorted(empty):
                with self.subTest(step=label, section=section):
                    self.assertEqual(current[section], empty[section])

        self.lab_attempts_refused(service, lab, sequence=1, label="empty", unchanged=unchanged)
        evaluate_vulnerabilities(trigger_type="lab-isolation-check", requested_by="postgres-test")
        for site in ("site-a", "site-b"):
            evaluate_findings(trigger_type="lab-isolation-check", requested_by="postgres-test", site_id=site,
                              rule_ids=VULNERABILITY_RULE_IDS)
        unchanged("empty: full evaluation")
        self.assertEqual(self.rows("SELECT 1 FROM advisories WHERE source_record_id = :r", r=self.LAB_RECORD), [])

        # The first legitimate feed is evaluated; laboratory content still is not.
        first = self.approved_run(service, operational, self.signed_catalog(
            operational, self.package_catalog_document("2026.12.1", self.package_advisory("EVN-2026-1001", "3.0.0")),
            sequence=1))
        self.assertEqual(service.activate(first["run_id"], actor="postgres-reviewer")["reevaluation"]["status"], "completed")
        populated = self.observed(admin)
        self.assertEqual([item[0] for item in populated["sources"]], [operational.source_id])
        self.assertEqual({self.match(site, "EVN-2026-1001")["match_status"] for site in ("site-a", "site-b")}, {"affected"})
        empty = populated
        self.lab_attempts_refused(service, lab, sequence=5, label="populated", unchanged=unchanged)

    def test_laboratory_history_stops_driving_when_the_declaration_is_removed(self) -> None:
        """Retained laboratory history is preserved but drives nothing without an explicit declaration."""

        from app.advisory_sync_service import OperationalEligibilityError
        from app.finding_service import VULNERABILITY_RULE_IDS, evaluate_findings
        from app.vulnerability_service import evaluate_vulnerabilities

        observed_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        for site in ("site-a", "site-b"):
            self.ingest_linux_packages(site, observed_at, {self.FIXTURE_PACKAGE: "1.4.2"}, f"lin-{site}-v1")
        operational, lab = self.source(), self.laboratory_source()
        service = self.service(operational, also=(lab,))
        self.declare_laboratory()
        catalogs = []
        for sequence in (1, 2):
            run = self.approved_run(service, lab, self.signed_catalog(
                lab, self.laboratory_document(lab, f"2026.{sequence}", modified=f"2026-12-0{sequence}T00:00:00Z"),
                sequence=sequence))
            catalogs.append(service.activate(run["run_id"], actor="postgres-reviewer")["catalog_id"])
            self.tick()
        self.assertEqual(self.lab_match("site-a")["match_status"], "affected")
        lab_findings = [row["finding_id"] for row in self.rows(
            "SELECT finding_id FROM findings WHERE rule_id = 'vulnerable-component' AND status = 'active'")]
        self.assertEqual(len(lab_findings), 2)
        retained = {table: self.rows(f"SELECT count(*) AS n FROM {table}")[0]["n"]
                    for table in ("advisory_catalog_imports", "advisories", "advisory_feed_catalogs", "vulnerability_matches")}

        # The same database reached without the declaration (production configuration).
        self.declare_laboratory(None)
        self.assertEqual(self.evaluation_scope().mode, "operational")
        admin = self.admin()
        for site in ("site-a", "site-b"):
            self.assert_lab_hidden(admin, site)
        immediate = self.observed(admin)
        self.assertEqual(immediate["sources"], [])
        for section in ("coverage", "advisor", "priority"):
            self.assertNotIn(self.LAB_RECORD, json.dumps(immediate[section], default=str))
        evaluate_vulnerabilities(trigger_type="declaration-removed", requested_by="postgres-test")
        for site in ("site-a", "site-b"):
            evaluate_findings(trigger_type="declaration-removed", requested_by="postgres-test", site_id=site,
                              rule_ids=VULNERABILITY_RULE_IDS)
        for site in ("site-a", "site-b"):
            self.assertEqual(self.lab_match(site)["match_status"], "affected")
            self.assert_lab_hidden(admin, site)
        self.assertEqual({row["status"] for row in self.rows(
            "SELECT status FROM findings WHERE finding_id IN :ids", ids=tuple(lab_findings))}, {"active"})
        # History is preserved, never deleted.
        self.assertEqual({table: self.rows(f"SELECT count(*) AS n FROM {table}")[0]["n"] for table in retained}, retained)
        admin = self.admin()
        baseline = self.observed(admin)
        self.assertEqual(baseline["sources"], [])
        self.assertTrue(set(lab_findings).issubset({row["finding_id"] for row in baseline["findings"]}))

        def unchanged(label: str) -> None:
            current = self.observed(admin)
            for section in sorted(baseline):
                with self.subTest(step=label, section=section):
                    self.assertEqual(current[section], baseline[section])

        state = self.operational_state()
        with self.assertRaises(OperationalEligibilityError) as caught:
            service.rollback(catalogs[0], actor="postgres-reviewer")
        self.assertEqual(caught.exception.code, "eligibility-laboratory-isolated")
        self.assertEqual(self.operational_state(), state)
        unchanged("rollback")
        self.lab_attempts_refused(service, lab, sequence=3, label="undeclared", unchanged=unchanged)
        # Restart: a fresh service and a full evaluation read the same state.
        self.service(operational, also=(lab,))
        evaluate_vulnerabilities(trigger_type="declaration-restart", requested_by="postgres-test")
        unchanged("restart")

    def test_only_the_exact_declaration_isolates_a_database(self) -> None:
        from app.advisory_catalog import parse_catalog_bytes
        from app.advisory_store import DirectImportRefused, SqlAdvisoryStore

        lab = self.laboratory_source()
        catalog, checksum = parse_catalog_bytes(json.dumps(self.laboratory_document(lab, "2026.1")).encode("utf-8"))
        for value in ("", " isolated-laboratory", "isolated-laboratory ", "ISOLATED-LABORATORY", "laboratory",
                      "isolated-laboratory,isolated-laboratory", "true", "1", "demo"):
            with self.subTest(value=value):
                self.declare_laboratory(value)
                self.assertEqual(self.evaluation_scope().mode, "operational")
                with self.assertRaises(DirectImportRefused):
                    SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=self.clock[0])
        self.declare_laboratory(None)
        self.assertEqual(self.evaluation_scope().mode, "operational")
        self.declare_laboratory()
        self.assertEqual(self.evaluation_scope().mode, "laboratory-database")
        SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=self.clock[0])

    def lab_match(self, site: str) -> dict[str, Any]:
        return self.match(site, self.LAB_RECORD)

    def test_laboratory_catalogs_never_reach_operational_evaluation(self) -> None:
        from app.advisory_store import DirectImportRefused, SqlAdvisoryStore, advisory_evaluation_scope
        from app.advisory_catalog import parse_catalog_bytes
        from app.advisory_sync_service import AdvisorySyncError, OperationalEligibilityError
        from app.finding_service import VULNERABILITY_RULE_IDS, evaluate_findings
        from app.vulnerability_service import evaluate_vulnerabilities

        self.start_service_clock_behind_evaluation()
        observed_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        for site in ("site-a", "site-b"):
            self.ingest_linux_packages(site, observed_at, {self.FIXTURE_PACKAGE: "1.4.2"}, f"lin-{site}-v1")
        operational, lab = self.source(), self.laboratory_source()
        service = self.service(operational, also=(lab,))

        def scope():
            with self.database_engine.connect() as connection:
                return advisory_evaluation_scope(connection)

        # 1. An explicitly declared isolated laboratory evaluates laboratory content: demos keep working.
        self.declare_laboratory()
        lab_runs = []
        for sequence, version in ((1, "2026.1"), (2, "2026.2")):
            run = self.approved_run(service, lab, self.signed_catalog(
                lab, self.laboratory_document(lab, version, modified=f"2026-12-0{sequence}T00:00:00Z"), sequence=sequence))
            self.assertEqual(run["preview"]["operational_eligibility"]["source_class"], "laboratory")
            activation = service.activate(run["run_id"], actor="postgres-reviewer")
            self.assertEqual(activation["reevaluation"]["status"], "completed", activation["reevaluation"])
            lab_runs.append(activation)
            self.tick()
        # Previewed (eligible) while the database is still a laboratory, activated later.
        late = self.approved_run(service, lab, self.signed_catalog(
            lab, self.laboratory_document(lab, "2026.6", modified="2026-12-06T00:00:00Z"), sequence=6))
        self.assertEqual(late["preview"]["operational_eligibility"]["status"], "eligible")
        self.assertEqual(scope().mode, "laboratory-database")
        self.assertEqual(self.lab_match("site-a")["match_status"], "affected")
        lab_findings = self.rows("SELECT finding_id FROM findings WHERE rule_id = 'vulnerable-component' AND status = 'active'")
        self.assertEqual(len(lab_findings), 2)

        # 2. The first operational catalog makes the database operational. Existing active
        # laboratory records stay retained (no deletion) but no longer drive anything.
        first = self.approved_run(service, operational, self.signed_catalog(
            operational, self.package_catalog_document("2026.12.1", self.package_advisory("EVN-2026-1001", "3.0.0")),
            sequence=1))
        activated = service.activate(first["run_id"], actor="postgres-reviewer")
        self.assertEqual(activated["reevaluation"]["status"], "completed", activated["reevaluation"])
        self.tick()
        current = scope()
        self.assertEqual(current.mode, "operational")
        lab_imports = {row["import_id"] for row in self.rows(
            "SELECT import_id FROM advisory_catalog_imports WHERE source = :s", s=lab.expected_catalog_source)}
        self.assertTrue(lab_imports)
        self.assertFalse(lab_imports & current.operational_import_ids)
        for site in ("site-a", "site-b"):
            self.assertEqual(self.match(site, "EVN-2026-1001")["match_status"], "affected")
            self.assertEqual(self.lab_match(site)["match_status"], "affected")
        self.assertEqual(
            {row["status"] for row in self.rows(
                "SELECT status FROM findings WHERE finding_id IN :ids", ids=tuple(row["finding_id"] for row in lab_findings))},
            {"active"},
        )
        self.assertEqual(len(self.rows("SELECT 1 FROM advisories WHERE source_record_id = :r", r=self.LAB_RECORD)), 1)
        self.assertEqual(len(self.rows("SELECT 1 FROM advisory_feed_catalogs WHERE source_id = :s", s=lab.source_id)), 3)
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        for site in ("site-a", "site-b"):
            self.assert_lab_hidden(admin, site)
        current_findings = self.body(admin, "/findings?site_id=site-a&rule_id=vulnerable-component")
        self.assertEqual(current_findings["total"], 1)
        finding = current_findings["items"][0]["finding_id"]
        self.assertEqual(rita.call("POST", f"/sites/site-a/findings/{finding}/work-item", {}).status, 201)
        baseline = self.observed(admin)
        self.assertEqual([item[0] for item in baseline["sources"]], [operational.source_id])
        self.assertTrue(baseline["decisions"])
        self.assertTrue(baseline["work"])

        def unchanged(label: str) -> None:
            current = self.observed(admin)
            for section in sorted(baseline):
                with self.subTest(step=label, section=section):
                    self.assertEqual(current[section], baseline[section])

        # 3a. A direct write of the matching labelled record is refused without effect.
        state = self.operational_state()
        catalog, checksum = parse_catalog_bytes(json.dumps(self.laboratory_document(lab, "2026.9")).encode("utf-8"))
        with self.assertRaises(DirectImportRefused) as caught:
            SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=self.clock[0])
        self.assertEqual(caught.exception.code, "eligibility-laboratory-isolated")
        self.assertEqual(self.operational_state(), state)
        unchanged("direct write")

        # A run previewed while the database was a laboratory is refused under the activation lock.
        self.assert_activation_refused_without_effect(service, late["run_id"], "eligibility-laboratory-isolated")
        unchanged("late activation")

        # 3b. Laboratory sync: the preview records the refusal and activation is refused.
        refused_run = self.assert_refused_without_effect(service, lab, self.signed_catalog(
            lab, self.laboratory_document(lab, "2026.3", modified="2026-12-03T00:00:00Z"), sequence=3),
            "eligibility-preview-refused")
        preview = self.rows("SELECT preview_json FROM advisory_feed_catalogs WHERE run_id = :r", r=refused_run)[0]
        self.assertEqual(preview["preview_json"]["operational_eligibility"]["code"], "eligibility-laboratory-isolated")
        unchanged("sync")

        # 3c. Rollback to an earlier laboratory catalog is refused under the lock.
        state = self.operational_state()
        with self.assertRaises(OperationalEligibilityError) as caught:
            service.rollback(lab_runs[0]["catalog_id"], actor="postgres-reviewer")
        self.assertEqual(caught.exception.code, "eligibility-laboratory-isolated")
        self.assertEqual(self.operational_state(), state)
        unchanged("rollback")

        # 3d. An operational source relabelling laboratory content is refused too.
        relabelled = self.laboratory_document(lab, "2026.4")
        relabelled["source"].update(name=operational.expected_catalog_source, license=LICENSE)
        self.assert_refused_without_effect(service, operational, self.signed_catalog(
            operational, relabelled, sequence=2), "eligibility-synthetic-input")
        unmarked_version = dict(relabelled, catalog_version="2026.12.5")
        self.assert_refused_without_effect(service, operational, self.signed_catalog(
            operational, unmarked_version, sequence=3), "eligibility-synthetic-input")
        before = self.operational_state()
        self.write_bundle(operational, *self.signed_catalog(operational, self.laboratory_document(lab, "2026.5"), sequence=4))
        run = service.request_local_bundle(source_id=operational.source_id, requested_by="postgres-test")
        with self.assertRaises(AdvisorySyncError):
            service.execute_local_run(run["run_id"])
        self.assertEqual(self.operational_state(), before)
        self.tick()
        unchanged("relabelling")

        # 3e. Full re-evaluation and a restart read the same operational state.
        evaluate_vulnerabilities(trigger_type="lab-isolation-check", requested_by="postgres-test")
        for site in ("site-a", "site-b"):
            # The vulnerability rules only: other rules judge unrelated asset and sensor evidence.
            evaluate_findings(trigger_type="lab-isolation-check", requested_by="postgres-test", site_id=site,
                              rule_ids=VULNERABILITY_RULE_IDS)
        unchanged("full re-evaluation")
        restarted = self.service(operational, also=(lab,))
        self.assertEqual(restarted.source_status(operational.source_id)["active_catalog"]["catalog_id"],
                         activated["catalog_id"])
        evaluate_vulnerabilities(trigger_type="lab-isolation-restart", requested_by="postgres-test", site_id="site-a")
        unchanged("restart")

    def test_alias_ownership_spans_every_accepted_snapshot_across_restart(self) -> None:
        from app.advisory_feed_registry import FeedSource
        from app.advisory_sync_service import OperationalEligibilityError

        profile, mappings = vendor_profile(), git_like_mappings()
        source = bound_source(profile, mappings)
        limits = dict(source.model_dump(mode="json")["limits"], minimum_sync_interval_seconds=0,
                      control_action_cooldown_seconds=0)
        source = FeedSource.model_validate({**source.model_dump(mode="json"), "limits": limits})
        base = json.loads(vendor_document())["advisories"][0]
        alias = base["aliases"][0]
        sequence = iter(range(1, 100))

        def doc(revision: str, *records: dict[str, Any]) -> bytes:
            value = json.loads(vendor_document(revision=revision))
            value["advisories"] = list(records)
            value["source"]["retrieved_at"] = (self.clock[0] - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
            return json.dumps(value).encode("utf-8")

        def bundle(data: bytes):
            return self.signed_vendor(source, profile, mappings, data, sequence=next(sequence))

        service = self.service(source, mappings=lambda: mappings)
        claims = self.approved_run(service, source, bundle(doc("r1", base)))
        service.activate(claims["run_id"], actor="postgres-reviewer")
        self.tick()
        dropped = {**base, "revision": 2, "modified_at": "2026-12-02T00:00:00Z", "aliases": []}
        drops = self.approved_run(service, source, bundle(doc("r2", dropped)))
        service.activate(drops["run_id"], actor="postgres-reviewer")
        self.tick()
        other = {**base, "id": "EVN-2026-0204", "aliases": [alias]}
        # The dropped alias captured as another advisory's primary ID, in another case.
        captured = {**base, "id": alias.lower(), "aliases": []}
        for attempt, intruder in enumerate((other, other, captured, captured)):
            # A fresh process each time: the refusal comes from persisted history alone.
            restarted = self.service(source, mappings=lambda: mappings)
            moved = self.approved_run(restarted, source, bundle(doc(f"r{3 + attempt}", dropped, intruder)))
            before = self.operational_state()
            with self.assertRaises(OperationalEligibilityError) as caught:
                restarted.activate(moved["run_id"], actor="postgres-reviewer")
            self.assertEqual(caught.exception.code, "eligibility-alias-conflict")
            self.assertEqual(self.operational_state(), before)
            self.assertEqual(self.run_state(moved["run_id"]), ("failed", "eligibility-alias-conflict"))
            self.tick()
        self.assertEqual(self.rows("SELECT source_record_id FROM advisories WHERE lower(source_record_id) IN :ids",
                                   ids=("evn-2026-0204", alias.lower())), [])
        # The original owner keeps valid revisions, including reclaiming its alias.
        reclaim = {**base, "revision": 3, "modified_at": "2026-12-03T00:00:00Z", "aliases": [alias.lower()]}
        restarted = self.service(source, mappings=lambda: mappings)
        kept = self.approved_run(restarted, source, bundle(doc("r9", reclaim)))
        restarted.activate(kept["run_id"], actor="postgres-reviewer")
        self.assertEqual(self.run_state(kept["run_id"]), ("activated", None))


    # ----- signed vendor synchronization end to end ------------------------------

    E2E_PUBLISHER = "The Example Toolkit Project"
    E2E_RECORD = "EVN-2026-0301"

    def e2e_mappings_file(self, directory: str):
        from app.product_identity import load_product_mappings

        path = os.path.join(directory, "product-mappings.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"schema_version": "oaw.product-mappings.v1", "catalog_version": "e2e-r1", "mappings": [{
                "mapping_id": "pmap-example-desktop", "revision": 1, "status": "reviewed",
                "observed": {"ecosystem": "generic", "publisher": self.E2E_PUBLISHER, "name": "Example Desktop",
                             "platforms": ["darwin"], "architectures": ["arm64"]},
                "canonical": {"vendor": "example-project", "product": "example-desktop"},
                "source": "Locally authored test mapping; not a real product.",
                "reviewer_basis": "Exact publisher, display name, platform and architecture.",
                "reviewed_at": "2026-12-08T00:00:00Z"}]}, handle)
        return path, load_product_mappings(path)

    def ingest_e2e_software(self, site: str, now: datetime, version: str, batch: str) -> None:
        """A complete macOS inventory with one arm64 application, through the production write path.

        Windows uninstall-registry records carry no architecture, so an architecture-scoped
        binding cannot be exercised through them; the package receipt source can.
        """

        from app import main
        from app.canonical_ingestion import endpoint_envelope, ingest
        from app.endpoint_agent_contracts import EndpointInventoryRequest
        from app.endpoint_agent_identity import authenticate_agent_request

        context = authenticate_agent_request(provided_token=self.issue_agent_credential(site, platform="darwin"))
        payload = EndpointInventoryRequest.model_validate({
            "schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": batch,
            "observed_at": now.isoformat(), "inventory_mode": "complete", "agent_version": "0.1.0",
            "platform": "darwin", "architecture": "arm64",
            "software_sources": [{"source_id": "macos-pkgutil", "platform": "darwin", "status": "complete",
                                  "observed_at": now.isoformat(), "record_count": 1, "truncated": False,
                                  "limitations": ["machine-scope-only"]}],
            "assets": [{"asset_id": f"host-{site}", "hostname": f"host-{site}.example.test", "os": "Fictional macOS 1",
                        "platform": "darwin", "architecture": "arm64",
                        "components": [{"component_type": "application", "ecosystem": "generic", "name": "Example Desktop",
                                        "version": version, "vendor": self.E2E_PUBLISHER, "architecture": "arm64",
                                        "package_manager": "pkgutil", "install_scope": "system",
                                        "collection_source_id": "macos-pkgutil",
                                        "source_record_id": "org.example.desktop",
                                        "evidence_method": "pkgutil-native-query",
                                        "observed_at": now.isoformat(), "confidence": 0.9}]}]})
        acknowledgement = ingest(endpoint_envelope(payload=payload, context=context, received_at=now))
        main._run_canonical_inventory_evaluation(canonical_collection_id=acknowledgement.canonical_collection_id)

    def test_signed_vendor_remote_sync_through_protected_apis(self) -> None:
        self.maxDiff = None
        # The service clock advances per step; start it behind the wall clock so that coverage,
        # which reads the wall clock, never sees a retained catalog from the future.
        self.clock[0] = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
        import hashlib as digests

        from app import main
        from app.advisory_feed_registry import FeedSource
        from app.advisory_transport import DownloadedArtifact
        from app.vendor_advisory_import import parse_import_profile

        directory = tempfile.mkdtemp(prefix="oaw-vendor-e2e-mappings-")
        self.addCleanup(lambda: [os.remove(os.path.join(directory, name)) for name in os.listdir(directory)]
                        and os.rmdir(directory))
        path, mappings = self.e2e_mappings_file(directory)
        environment = patch.dict(os.environ, {"OPENASSETWATCH_PRODUCT_MAPPINGS_PATH": path,
                                              main.ADMIN_TOKEN_ENV: ADMIN_TOKEN})
        environment.start()
        self.addCleanup(environment.stop)
        profile = parse_import_profile(json.dumps({
            "schema_version": "oaw.vendor-import-profile.v1", "profile_id": "example-desktop-reviewed",
            "input_class": "licensed-vendor", "source_name": CATALOG_SOURCE, "publisher": self.E2E_PUBLISHER,
            "accepted_licenses": [LICENSE], "license_review": "approved", "maximum_source_age_hours": 720,
            "bindings": [{"product_id": "example-desktop", "release_channel": "stable",
                          "mapping_ref": "pmap-example-desktop@r1"}]}).encode("utf-8"))
        bound = bound_source(profile, mappings).model_dump(mode="json")
        bound.update(retrieval_mode="direct-bundle", endpoint={
            "host": "notices.example.org", "manifest_path": "/feed/manifest.json",
            "signature_path": "/feed/manifest.ed25519", "payload_path": "/feed/catalog.json"})
        bound["limits"].update(minimum_sync_interval_seconds=0, control_action_cooldown_seconds=0)
        source = FeedSource.model_validate(bound)

        served: dict[str, bytes] = {}
        fetched: list[str] = []

        class Downloader:
            """The reviewed endpoint, served in process: no network is used."""

            def fetch(self, feed, kind, *, total_timeout_seconds=None):
                fetched.append(kind)
                body = served[kind]
                return DownloadedArtifact(kind=kind, body=body, sha256=digests.sha256(body).hexdigest(),
                                          content_type="application/octet-stream", peer_ip="192.0.2.10")

        def build(**changes):
            from app.advisory_store import SqlAdvisoryStore
            from app.advisory_sync_service import AdvisorySyncService
            from app.advisory_sync_store import SqlAdvisorySyncStore
            from app.advisory_transport import PrivateStagingArea

            return AdvisorySyncService(
                registry=registry_for(self.key, source), store=SqlAdvisorySyncStore(),
                advisory_store=SqlAdvisoryStore(), downloader=Downloader(),
                staging=PrivateStagingArea((self.root / "staging").absolute()),
                fixture_root=(self.root / "fixtures").absolute(), now=lambda: self.clock[0], **changes)

        service = build()
        serving = [service]
        served_service = patch("app.main._advisory_sync_service", side_effect=lambda: serving[0])
        served_service.start()
        self.addCleanup(served_service.stop)
        record = {"id": self.E2E_RECORD, "revision": 1, "aliases": ["CVE-2026-90301"],
                  "title": "Desktop archive boundary", "summary": "Archive reader trusts an entry length.",
                  "severity": "important", "published_at": "2026-12-01T00:00:00Z",
                  "modified_at": "2026-12-01T00:00:00Z", "withdrawn_at": None,
                  "products": [{"product_id": "example-desktop", "publisher": self.E2E_PUBLISHER,
                                "name": "Example Desktop", "release_channel": "stable", "platforms": ["darwin"],
                                "architectures": ["arm64"], "ranges": [{"introduced": "2.0.0", "fixed": "2.49.1"}]}]}
        sequence = iter(range(1, 100))

        def publish(revision: str, item: dict[str, Any]) -> tuple[bytes, bytes, bytes]:
            value = json.loads(vendor_document(revision=revision))
            value["advisories"] = [item]
            value["source"]["retrieved_at"] = (self.clock[0] - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
            bundle = self.signed_vendor(source, profile, mappings, json.dumps(value).encode("utf-8"),
                                        sequence=next(sequence))
            served.update(manifest=bundle[0], signature=bundle[1], payload=bundle[2])
            return bundle

        observed_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
        self.ingest_e2e_software("site-a", observed_at, "2.49.0", "win-e2e-a")
        self.ingest_e2e_software("site-b", observed_at, "2.50.0", "win-e2e-b")
        admin = self.admin()
        _, rita = self.ready_operator(admin, "rita", site="site-a", role="responder")
        _, carol = self.ready_operator(admin, "carol")
        token = {"X-OpenAssetWatch-Admin-Token": ADMIN_TOKEN}

        def refused_for_all(method: str, route: str, body: dict[str, Any] | None = None) -> None:
            for principal, headers in ((self.browser(), {}), (self.browser(), {"X-OpenAssetWatch-Admin-Token": "wrong"}),
                                       (admin, {}), (rita, {})):
                reply = principal.call(method, route, body if body is not None else {}, headers=headers)
                self.assertIn(reply.status, {401, 403}, (route, reply.status, reply.body))

        def settle(predicate, label: str) -> None:
            deadline = time.monotonic() + 60
            while not predicate() and time.monotonic() < deadline:
                time.sleep(0.2)
            self.assertTrue(predicate(), label)

        def latest_run() -> dict[str, Any]:
            return self.rows("SELECT run_id, state, error_code FROM advisory_feed_runs WHERE source_id = :s "
                             "ORDER BY created_at DESC, run_id DESC LIMIT 1", s=source.source_id)[0]

        def sync() -> dict[str, Any]:
            route = f"/admin/advisory-feeds/{source.source_id}/sync"
            refused_for_all("POST", route)
            reply = self.browser().call("POST", route, {}, headers=token)
            self.assertEqual(reply.status, 202, reply.body)
            run_id = reply.body["run_id"]
            settle(lambda: self.run_state(run_id)[0] in {"pending_approval", "failed"}, "sync settles")
            self.tick()
            return {"run_id": run_id, "state": self.run_state(run_id)}

        def approve_and_activate(run_id: str) -> None:
            # Held reads: every session, administrators included, is refused; the token grants nothing.
            route = f"/admin/advisory-feed-runs/{run_id}/preview"
            self.assertEqual(admin.call("GET", route).status, 403)
            # Mixing a session with the token is itself refused (one principal per request).
            self.assertIn(admin.call("GET", route, headers=token).status, {400, 403})
            self.assertIn(self.browser().call("GET", route, headers=token).status, {401, 403})
            preview = self.rows("SELECT preview_json FROM advisory_feed_catalogs WHERE run_id = :r", r=run_id)[0]
            self.assertEqual(preview["preview_json"]["operational_eligibility"]["status"], "eligible")
            for action in ("approve", "activate"):
                route = f"/admin/advisory-feed-runs/{run_id}/{action}"
                refused_for_all("POST", route)
                reply = self.browser().call("POST", route, {}, headers=token)
                self.assertIn(reply.status, {200, 202}, (action, reply.body))
                self.tick()
            settle(lambda: [row["reevaluation_status"] for row in self.rows(
                "SELECT reevaluation_status FROM advisory_catalog_activations WHERE catalog_id = "
                "(SELECT catalog_id FROM advisory_feed_catalogs WHERE run_id = :r)", r=run_id)] == ["completed"],
                "activation re-evaluated")
            self.assertEqual(self.run_state(run_id), ("activated", None))

        def state() -> dict[str, Any]:
            self.assertEqual(admin.call("GET", f"/admin/advisory-feeds/{source.source_id}").status, 403)
            active = serving[0].source_status(source.source_id)["active_catalog"] or {}
            with self.no_provider_transport():
                answer = self.ask(rita, {"question": self.ADVISOR_QUESTION, "site_id": "site-a"})
            self.assertEqual(answer.status, 200, answer.body)
            return {
                "freshness": {key: active.get(key) for key in (
                    "catalog_version", "catalog_sequence", "manifest_created_at", "manifest_expires_at")},
                "observed": self.observed(admin),
                "citations": sorted(item["evidence_id"] for item in answer.body["evidence"]),
                "matches": {site: self.match(site, self.E2E_RECORD) for site in ("site-a", "site-b")},
            }

        # Source management reads are held: anonymous, operator and administrator sessions are refused.
        for principal in (self.browser(), carol, admin):
            self.assertIn(principal.call("GET", f"/admin/advisory-feeds/{source.source_id}").status, {401, 403})

        # Signed positive control over the remote path.
        first_bundle = publish("r1", record)
        first = sync()
        self.assertEqual(first["state"], ("pending_approval", None))
        self.assertEqual(fetched[:3], ["manifest", "signature", "payload"])
        approve_and_activate(first["run_id"])
        one = state()
        self.assertEqual(one["matches"]["site-a"], {"match_status": "affected", "fixed_version": "2.49.1"})
        self.assertNotEqual(one["matches"]["site-b"].get("match_status"), "affected")
        finding = self.rows("SELECT finding_id FROM findings WHERE rule_id = 'vulnerable-component' "
                            "AND status = 'active' AND site_id = 'site-a'")[0]["finding_id"]
        cited = self.rows("SELECT vm.match_id, vm.advisory_id FROM vulnerability_matches vm JOIN advisories a "
                          "USING (advisory_id) WHERE vm.site_id = 'site-a' AND a.source_record_id = :r", r=self.E2E_RECORD)[0]
        self.assertLessEqual({cited["match_id"], cited["advisory_id"]}, set(one["citations"]))
        self.assertEqual([item[0] for item in one["observed"]["sources"]], [source.source_id])
        self.assertEqual(one["observed"]["coverage"]["site-a"]["staleness"]["unknown_freshness_sources"], [])
        created = rita.call("POST", f"/sites/site-a/findings/{finding}/work-item", {})
        self.assertEqual(created.status, 201, created.body)
        work = self.rows("SELECT work_item_id, finding_id FROM finding_work_items")
        one = state()

        def references_intact() -> None:
            self.assertEqual(self.rows("SELECT work_item_id, finding_id FROM finding_work_items"), work)
            self.assertEqual(self.rows("SELECT status FROM findings WHERE finding_id = :f", f=finding), [{"status": "active"}])

        # Rollover to a corrected revision: same finding, same work, new advice and freshness.
        publish("r2", {**record, "revision": 2, "modified_at": "2026-12-02T00:00:00Z",
                       "products": [{**record["products"][0], "ranges": [{"introduced": "2.0.0", "fixed": "2.49.2"}]}]})
        second = sync()
        approve_and_activate(second["run_id"])
        two = state()
        references_intact()
        self.assertEqual(two["matches"]["site-a"]["fixed_version"], "2.49.2")
        self.assertNotEqual(two["freshness"]["catalog_sequence"], one["freshness"]["catalog_sequence"])
        self.assertEqual(two["observed"]["priority"]["assets"], one["observed"]["priority"]["assets"])
        self.assertEqual(two["citations"], one["citations"])

        # Repeated delivery, a tampered payload and an unknown signer: refused, nothing changes.
        # Re-delivery of the active bytes: the sequence rule refuses it before retention.
        self.assertEqual(sync()["state"], ("failed", "catalog-downgrade"))
        publish("r3", {**record, "revision": 3, "modified_at": "2026-12-03T00:00:00Z"})
        served["payload"] = served["payload"].replace(b"2.49.1", b"2.49.9")
        self.assertEqual(sync()["state"][0], "failed")
        publish("r3", {**record, "revision": 3, "modified_at": "2026-12-03T00:00:00Z"})
        served["signature"] = base64.b64encode(Ed25519PrivateKey.generate().sign(served["manifest"])) + b"\n"
        self.assertEqual(sync()["state"][0], "failed")
        self.assertEqual(state(), two)
        references_intact()

        # Rollback through the protected API restores the earlier advice, keeping references.
        catalog_one = self.rows("SELECT catalog_id FROM advisory_feed_catalogs WHERE run_id = :r", r=first["run_id"])[0]["catalog_id"]
        refused_for_all("POST", "/admin/advisory-catalog/rollback", {"catalog_id": catalog_one})
        reply = self.browser().call("POST", "/admin/advisory-catalog/rollback", {"catalog_id": catalog_one}, headers=token)
        self.assertEqual(reply.status, 202, reply.body)
        settle(lambda: self.rows("SELECT active FROM advisory_feed_catalogs WHERE catalog_id = :c", c=catalog_one)
               == [{"active": True}], "rollback applied")
        settle(lambda: self.match("site-a", self.E2E_RECORD).get("fixed_version") == "2.49.1", "rollback re-evaluated")
        rolled = state()
        references_intact()
        self.assertEqual(rolled["matches"], one["matches"])
        self.assertEqual(rolled["citations"], one["citations"])
        self.assertEqual(rolled["observed"]["work"], one["observed"]["work"])
        self.tick()

        # Restart: a fresh process refuses the exact first bytes again and reads the same state.
        serving[0] = build()
        served.update(manifest=first_bundle[0], signature=first_bundle[1], payload=first_bundle[2])
        self.assertEqual(sync()["state"], ("failed", "catalog-downgrade"))
        self.assertEqual(state(), rolled)
        references_intact()


def load_tests(loader: unittest.TestLoader, standard_tests: unittest.TestSuite, pattern: str | None) -> unittest.TestSuite:
    """Run only this module's own tests, not the inherited operator access suite."""

    suite = unittest.TestSuite()
    for name in sorted(name for name in VendorHistoryPostgresTests.__dict__ if name.startswith("test_")):
        suite.addTest(VendorHistoryPostgresTests(name))
    return suite
