"""Gated PostgreSQL tests for service exposure evidence (CTEM-GAP-03).

Each test creates and drops its own randomly named database and drives the
production store: evidence is written through ``record`` and ``withdraw`` and
read back through ``service_exposure``.
"""

from __future__ import annotations

import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.pool import NullPool

from app.exposure_evidence import ExposureValueError
from app.exposure_evidence_contracts import (
    ExposureEvidenceEventResponse,
    ExposureEvidenceResponse,
    ServiceExposureResponse,
)
from app.exposure_evidence_store import ExposureEvidenceError, SqlExposureEvidenceStore
from app.external_scope_store import SqlExternalScopeStore
from app.schema_migrations import discover_migrations, migrate_database_schema

ENABLED = os.getenv("OPENASSETWATCH_EXPOSURE_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_exposure_test_[0-9a-f]{16}$")
T = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
US = timedelta(microseconds=1)


@unittest.skipUnless(ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class ExposureEvidencePostgresTests(unittest.TestCase):
    admin_engine: Engine
    database_engine: Engine
    database_name: str

    def setUp(self) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_exposure_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(parsed.set(database="postgres"), isolation_level="AUTOCOMMIT",
                                          poolclass=NullPool)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
        self.database_engine = create_engine(parsed.set(database=self.database_name), poolclass=NullPool)
        self.patchers = [
            patch("app.database.get_engine", return_value=self.database_engine),
            patch("app.database.ensure_database_schema"),
        ]
        for patcher in self.patchers:
            patcher.start()
        self.store = SqlExposureEvidenceStore()

    def tearDown(self) -> None:
        for patcher in reversed(self.patchers):
            patcher.stop()
        self.database_engine.dispose()
        if not DATABASE_NAME.fullmatch(self.database_name):
            self.fail("refusing to drop a database outside the disposable prefix")
        with self.admin_engine.connect() as connection:
            connection.execute(
                text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                     " WHERE datname = :name AND pid <> pg_backend_pid()"),
                {"name": self.database_name},
            )
            connection.exec_driver_sql(f'DROP DATABASE "{self.database_name}"')
        self.admin_engine.dispose()

    # ----------------------------------------------------------------- helpers

    def _migrate(self) -> None:
        self.assertEqual(migrate_database_schema(self.database_engine).current_version, 10)
        self._exec("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A'), ('site-b', 'Site B')")
        self._asset("site-a", "asset-1")
        self._asset("site-b", "asset-1")

    def _asset(self, site: str, asset: str, *, hostname: str | None = None, ip: str | None = None) -> None:
        self._exec(
            "INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, primary_ip,"
            " first_seen_at, last_seen_at) VALUES (:key, :asset, :site, :hostname, :ip, :at, :at)",
            key=f"{site}:{asset}", asset=asset, site=site, hostname=hostname, ip=ip, at=T - timedelta(days=30),
        )

    def _exec(self, sql: str, **params: Any) -> None:
        with self.database_engine.begin() as connection:
            connection.execute(text(sql), params)

    def _rows(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        with self.database_engine.begin() as connection:
            return [dict(row) for row in connection.execute(text(sql), params).mappings()]

    def _record(self, boundary: str = "internet", assertion: str = "reachable", *, site: str = "site-a",
                asset: str = "asset-1", port: int = 443, protocol: str = "tcp", observed: datetime = T,
                days: int = 30, valid_until: datetime | None = None, at: datetime | None = None,
                supersedes: str | None = None, revision: int | None = -1) -> dict[str, Any]:
        if revision == -1:
            revision = self._revision(site, asset, protocol, port)
        evidence, event = self.store.record(
            site, asset_id=asset, protocol=protocol, port=port, boundary=boundary, assertion=assertion,
            evidence_kind="configuration-review", evidence_reference="CFG-2026-11",
            observed_at=observed, valid_until=valid_until or observed + timedelta(days=days),
            reason="firewall and listener configuration reviewed", actor="sam",
            supersedes_evidence_id=supersedes, expected_revision=revision,
            at=at or observed + timedelta(minutes=5),
        )
        ExposureEvidenceResponse.model_validate(evidence)
        ExposureEvidenceEventResponse.model_validate(event)
        return evidence

    def _revision(self, site: str, asset: str, protocol: str, port: int) -> int | None:
        rows = self._rows("SELECT revision FROM exposure_evidence_subjects WHERE site_id = :site"
                          " AND asset_id = :asset AND service_key = :key",
                          site=site, asset=asset, key=f"{protocol}/{port}")
        return int(rows[0]["revision"]) if rows else None

    def _exposure(self, *, site: str = "site-a", asset: str = "asset-1", port: int = 443, protocol: str = "tcp",
                  as_of: datetime = T + timedelta(days=1)) -> dict[str, Any]:
        result = self.store.service_exposure(site, asset_id=asset, protocol=protocol, port=port, as_of=as_of)
        assert result is not None
        ServiceExposureResponse.model_validate(result)
        return result

    def _state(self, **kwargs: Any) -> str:
        return self._exposure(**kwargs)["exposure_state"]

    @staticmethod
    def _replayable(result: dict[str, Any]) -> dict[str, Any]:
        # The current revision describes the store now; everything else is as of the cutoff.
        return {key: value for key, value in result.items() if key != "current_revision"}

    # ------------------------------------------------------------------- tests

    def test_version_nine_database_upgrades_without_changing_existing_rows(self) -> None:
        migrations = discover_migrations()
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations[:9]).current_version, 9)
        self._exec("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A')")
        self._asset("site-a", "asset-1")
        before = self._rows("SELECT * FROM control_tower_assets ORDER BY asset_key")
        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)
        self.assertEqual(upgraded.current_version, 10)
        self.assertEqual(self._rows("SELECT * FROM control_tower_assets ORDER BY asset_key"), before)
        for table in ("exposure_evidence_subjects", "exposure_evidence", "exposure_evidence_events"):
            self.assertEqual(self._rows(f"SELECT COUNT(*) AS n FROM {table}")[0]["n"], 0)
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations), upgraded)

    def test_two_sites_with_the_same_service_identifier_stay_separate(self) -> None:
        self._migrate()
        record = self._record()
        self.assertEqual(self._state(site="site-a"), "internet-reachable")
        site_b = self._exposure(site="site-b")
        self.assertEqual((site_b["exposure_state"], site_b["reason_codes"]),
                         ("unknown", ["EXPOSURE_EVIDENCE_MISSING"]))
        self.assertEqual(site_b["evidence"], [])
        # Another site cannot supersede or withdraw the record.
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record(site="site-b", assertion="not-reachable", supersedes=record["evidence_id"])
        self.assertEqual(raised.exception.kind, "not_found")
        with self.assertRaises(ExposureEvidenceError) as raised:
            self.store.withdraw("site-b", record["evidence_id"], actor="sam", reason="x", expected_revision=1,
                                at=T + timedelta(hours=1))
        self.assertEqual(raised.exception.kind, "not_found")
        self.assertEqual(self._state(site="site-a"), "internet-reachable")

    def test_two_services_on_the_same_asset_stay_separate(self) -> None:
        self._migrate()
        https = self._record(port=443)
        self.assertEqual(self._state(port=443), "internet-reachable")
        self.assertEqual(self._state(port=22), "unknown")
        self.assertEqual(self._state(protocol="udp", port=443), "unknown")
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record(port=22, assertion="not-reachable", supersedes=https["evidence_id"])
        self.assertEqual(raised.exception.kind, "not_found")
        ssh = self._record("internal", port=22)
        self.assertEqual(self._state(port=22), "internally-reachable")
        self.assertEqual([item["evidence_id"] for item in self._exposure(port=22)["evidence"]],
                         [ssh["evidence_id"]])

    def test_internal_reachability_is_distinct_from_internet_reachability(self) -> None:
        self._migrate()
        internal = self._record("internal")
        result = self._exposure()
        self.assertEqual(result["exposure_state"], "internally-reachable")
        self.assertIn("INTERNET_BOUNDARY_NOT_ESTABLISHED", result["limitations"])
        internet = self._record("internet")
        result = self._exposure()
        self.assertEqual(result["exposure_state"], "internet-reachable")
        by_boundary = {item["boundary"]: item for item in result["boundaries"]}
        self.assertEqual(by_boundary["internet"]["evidence_ids"], [internet["evidence_id"]])
        self.assertEqual(by_boundary["internal"]["evidence_ids"], [internal["evidence_id"]])

    def test_not_reachable_requires_fresh_evidence_for_every_boundary(self) -> None:
        self._migrate()
        self._record("internet", "not-reachable", days=10)
        self._record("external", "not-reachable", days=10)
        self.assertEqual(self._state(), "unknown")
        self._record("internal", "not-reachable", days=10)
        self.assertEqual(self._state(), "not-reachable")
        self.assertEqual(self._state(as_of=T + timedelta(days=10)), "unknown")

    def test_exact_expiry_boundary_through_the_read_path(self) -> None:
        self._migrate()
        record = self._record(valid_until=T + timedelta(days=7))
        before = self._exposure(as_of=T + timedelta(days=7) - US)
        self.assertEqual(before["exposure_state"], "internet-reachable")
        at = self._exposure(as_of=T + timedelta(days=7))
        self.assertEqual((at["exposure_state"], at["reason_codes"]),
                         ("unknown", ["EXPOSURE_EVIDENCE_EXPIRED", "EXPOSURE_EVIDENCE_MISSING"]))
        self.assertEqual([(item["evidence_id"], item["state_at_cutoff"]) for item in at["evidence"]],
                         [(record["evidence_id"], "expired")])

    def test_conflicting_evidence_is_unknown_and_traceable(self) -> None:
        self._migrate()
        first = self._record("internet", "reachable")
        second = self._record("internet", "not-reachable", at=T + timedelta(minutes=10))
        result = self._exposure()
        self.assertEqual((result["exposure_state"], result["reason_codes"]),
                         ("unknown", ["EXPOSURE_EVIDENCE_CONFLICT"]))
        internet = next(item for item in result["boundaries"] if item["boundary"] == "internet")
        self.assertEqual(internet["status"], "conflicting")
        self.assertEqual(sorted(internet["evidence_ids"]), sorted([first["evidence_id"], second["evidence_id"]]))

    def test_a_later_review_leaves_an_earlier_cutoff_reproducible(self) -> None:
        self._migrate()
        first = self._record("internet", "reachable")
        cutoff = T + timedelta(days=1)
        earlier = self._replayable(self._exposure(as_of=cutoff))
        self.assertEqual(earlier["exposure_state"], "internet-reachable")
        second = self._record("internet", "not-reachable", observed=T + timedelta(days=2),
                              supersedes=first["evidence_id"])
        self._record("external", "not-reachable", observed=T + timedelta(days=2))
        self._record("internal", "not-reachable", observed=T + timedelta(days=2))
        self.assertEqual(self._replayable(self._exposure(as_of=cutoff)), earlier)
        later = self._exposure(as_of=T + timedelta(days=3))
        self.assertEqual(later["exposure_state"], "not-reachable")
        superseded = next(item for item in later["evidence"] if item["evidence_id"] == first["evidence_id"])
        self.assertEqual((superseded["state_at_cutoff"], superseded["superseded_by"]),
                         ("superseded", second["evidence_id"]))
        # A withdrawal after the cutoff does not change it either.
        self.store.withdraw("site-a", second["evidence_id"], actor="sam", reason="wrong change ticket",
                            expected_revision=self._revision("site-a", "asset-1", "tcp", 443),
                            at=T + timedelta(days=4))
        self.assertEqual(self._replayable(self._exposure(as_of=cutoff)), earlier)
        self.assertEqual(self._state(as_of=T + timedelta(days=3)), "not-reachable")
        self.assertEqual(self._state(as_of=T + timedelta(days=5)), "unknown")

    def test_revision_checks_refuse_stale_writes(self) -> None:
        self._migrate()
        self._record(revision=None)
        for stale in (None, 2):
            with self.subTest(expected_revision=stale), self.assertRaises(ExposureEvidenceError) as raised:
                self._record("internal", revision=stale)
            self.assertEqual(raised.exception.kind, "conflict")
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record(port=8443, revision=1)
        self.assertEqual(raised.exception.kind, "conflict")
        self.assertEqual(self._exposure()["current_revision"], 1)

    def test_each_record_is_retired_at_most_once(self) -> None:
        self._migrate()
        first = self._record()
        self._record(supersedes=first["evidence_id"], at=T + timedelta(minutes=10))
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record(supersedes=first["evidence_id"], at=T + timedelta(minutes=20))
        self.assertEqual(raised.exception.kind, "conflict")
        with self.assertRaises(ExposureEvidenceError) as raised:
            self.store.withdraw("site-a", first["evidence_id"], actor="sam", reason="x", expected_revision=2,
                                at=T + timedelta(minutes=30))
        self.assertEqual(raised.exception.kind, "conflict")
        other = self._record("internal", at=T + timedelta(minutes=40))
        self.store.withdraw("site-a", other["evidence_id"], actor="sam", reason="x", expected_revision=3,
                            at=T + timedelta(minutes=50))
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record("internal", supersedes=other["evidence_id"], at=T + timedelta(hours=1))
        self.assertEqual(raised.exception.kind, "conflict")
        with self.assertRaises(ExposureEvidenceError):
            self.store.withdraw("site-a", other["evidence_id"], actor="sam", reason="x", expected_revision=4,
                                at=T + timedelta(hours=2))
        # A review can only supersede a record of the same boundary.
        current = self._record("external", at=T + timedelta(hours=3))
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record("internal", supersedes=current["evidence_id"], at=T + timedelta(hours=4))
        self.assertEqual(raised.exception.kind, "conflict")

    def test_unknown_site_asset_and_invalid_input_are_refused(self) -> None:
        self._migrate()
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record(site="site-z", revision=None)
        self.assertEqual(raised.exception.kind, "site_not_found")
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record(asset="asset-9", revision=None)
        self.assertEqual(raised.exception.kind, "asset_not_found")
        self.assertIsNone(self.store.service_exposure("site-a", asset_id="asset-9", protocol="tcp", port=443,
                                                      as_of=T))
        for kwargs in ({"boundary": "dmz"}, {"assertion": "open"}, {"port": 0},
                       {"valid_until": T + timedelta(days=400)}, {"observed": T, "at": T - timedelta(hours=1)}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self._record(**kwargs)
        with self.assertRaises(ValueError):
            self.store.record("site-a", asset_id="asset-1", protocol="tcp", port=443, boundary="internet",
                              assertion="reachable", evidence_kind="listener-observation",
                              evidence_reference="x", observed_at=T, valid_until=T + timedelta(days=1),
                              reason="x", actor="sam", supersedes_evidence_id=None, expected_revision=None,
                              at=T + timedelta(minutes=1))
        with self.assertRaises(ExposureValueError):
            self.store.service_exposure("site-a", asset_id="asset-1", protocol="tcp", port=443,
                                        as_of=T.replace(tzinfo=None))
        self.assertEqual(self._rows("SELECT COUNT(*) AS n FROM exposure_evidence")[0]["n"], 0)

    def test_a_public_listener_hostname_or_verified_scope_alone_is_not_internet_reachability(self) -> None:
        self._migrate()
        self._asset("site-a", "web-1", hostname="portal.example.com", ip="93.184.216.34")
        scope = SqlExternalScopeStore()
        proposed, _ = scope.propose("site-a", scope_type="fqdn", scope_value="portal.example.com",
                                    allowed_capabilities=["certificate-transparency-lookup"], blocked_providers=[],
                                    retention_days=90, raw_payload_retention="discard", actor="alex",
                                    reason="portal", expected_revision=None, at=T - timedelta(days=1))
        scope.verify("site-a", proposed["scope_id"], actor="sam", verification_method="owner-attestation",
                     evidence_reference="DOC-1", evidence_covers=["portal.example.com"],
                     expires_at=T + timedelta(days=30), reason="attested", expected_revision=1,
                     at=T - timedelta(hours=1))
        result = self._exposure(asset="web-1")
        self.assertEqual((result["exposure_state"], result["reason_codes"]),
                         ("unknown", ["EXPOSURE_EVIDENCE_MISSING"]))

    def test_evidence_and_events_are_append_only_and_removed_only_with_the_asset(self) -> None:
        self._migrate()
        record = self._record()
        for sql in (
            "UPDATE exposure_evidence SET assertion = 'not-reachable'",
            "DELETE FROM exposure_evidence",
            "TRUNCATE exposure_evidence CASCADE",
            "UPDATE exposure_evidence_events SET actor_label = 'eve'",
            "DELETE FROM exposure_evidence_events",
            "TRUNCATE exposure_evidence_events",
            "DELETE FROM exposure_evidence_subjects",
        ):
            with self.subTest(sql=sql), self.assertRaises(DBAPIError):
                self._exec(sql)
        self.assertEqual(self._state(), "internet-reachable")
        later = self._record(supersedes=record["evidence_id"], at=T + timedelta(hours=1))
        self.store.withdraw("site-a", later["evidence_id"], actor="sam", reason="x", expected_revision=2,
                            at=T + timedelta(hours=2))
        self._record(port=22, at=T + timedelta(hours=3))
        self._exec("DELETE FROM control_tower_assets WHERE site_id = 'site-a' AND asset_id = 'asset-1'")
        for table in ("exposure_evidence_subjects", "exposure_evidence", "exposure_evidence_events"):
            self.assertEqual(self._rows(f"SELECT COUNT(*) AS n FROM {table} WHERE site_id = 'site-a'")[0]["n"],
                             0, table)

    def test_database_constraints_refuse_invalid_rows(self) -> None:
        self._migrate()
        record = self._record()
        base = ("INSERT INTO exposure_evidence (evidence_id, site_id, asset_id, service_key, boundary, assertion,"
                " evidence_kind, evidence_reference, reviewer_label, observed_at, valid_until, recorded_at, reason,"
                " supersedes_evidence_id, principal) VALUES (:id, 'site-a', 'asset-1', :key, :boundary, :assertion,"
                " :kind, 'ref', 'sam', :observed, :until, :recorded, 'r', :supersedes, 'api-admin-token')")
        good = dict(id="exv_" + "b" * 32, key="tcp/443", boundary="internet", assertion="reachable",
                    kind="configuration-review", observed=T, until=T + timedelta(days=1),
                    recorded=T + timedelta(minutes=1), supersedes=None)
        for change in ({"id": "bad"}, {"key": "tcp/0"}, {"key": "tcp/65536"}, {"key": "icmp/1"},
                       {"boundary": "dmz"}, {"assertion": "open"}, {"kind": "listener-observation"},
                       {"until": T}, {"recorded": T - US}, {"supersedes": record["evidence_id"], "boundary": "internal"},
                       {"key": "tcp/22"}):
            with self.subTest(change=change), self.assertRaises(IntegrityError):
                self._exec(base, **{**good, **change})
        # Positive control: the unchanged row is valid, so each refusal above is the change's.
        self._exec(base, **{**good, "supersedes": record["evidence_id"]})
        # A row written outside the store has no audit event and is reported, not trusted.
        self.assertEqual(self._exposure()["reason_codes"], ["EXPOSURE_EVIDENCE_INCONSISTENT"])

    def _tamper(self, evidence_id: str, assignment: str) -> None:
        with self.database_engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE exposure_evidence DISABLE TRIGGER USER")
            connection.execute(text(f"UPDATE exposure_evidence SET {assignment} WHERE evidence_id = :id"),
                               {"id": evidence_id})
            connection.exec_driver_sql("ALTER TABLE exposure_evidence ENABLE TRIGGER USER")

    def test_tampering_with_any_field_that_decides_exposure_is_detected(self) -> None:
        self._migrate()
        changes = (
            "assertion = 'not-reachable'",
            "valid_until = valid_until + interval '30 days'",
            "observed_at = observed_at - interval '1 day'",
            "boundary = 'internal'",
            "evidence_reference = 'OTHER'",
        )
        for index, change in enumerate(changes):
            port = 1000 + index
            record = self._record(port=port)
            self.assertEqual(self._state(port=port), "internet-reachable")
            self._tamper(record["evidence_id"], change)
            with self.subTest(change=change):
                result = self._exposure(port=port)
                self.assertEqual((result["exposure_state"], result["reason_codes"]),
                                 ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"]))

    def test_a_write_committed_during_a_read_does_not_make_the_read_inconsistent(self) -> None:
        self._migrate()
        self._record()
        original = SqlExposureEvidenceStore._load
        fired = False
        test = self

        class InterleavingConnection:
            """Commits a concurrent write right after the read's first query of the service."""

            def __init__(self, inner: Any) -> None:
                self.inner = inner

            def execute(self, *args: Any, **kwargs: Any) -> Any:
                nonlocal fired
                result = self.inner.execute(*args, **kwargs)
                if not fired:
                    fired = True
                    test._record("internal", at=T + timedelta(hours=1), revision=1)
                return result

        def interleaved(connection: Any, *args: Any, **kwargs: Any):
            return original(InterleavingConnection(connection), *args, **kwargs)

        with patch.object(SqlExposureEvidenceStore, "_load", staticmethod(interleaved)):
            result = self._exposure()
        self.assertTrue(fired)
        # The read sees one snapshot: the state before the concurrent write, consistently.
        self.assertEqual((result["exposure_state"], result["current_revision"]), ("internet-reachable", 1))
        self.assertEqual([item["integrity_state"] for item in result["evidence"]], ["consistent"])
        self.assertEqual(self._exposure()["current_revision"], 2)

    def test_validity_cap_is_measured_in_elapsed_time_in_any_session_time_zone(self) -> None:
        self._migrate()
        self._record(port=8443)
        observed = datetime(2026, 1, 10, 12, 0, tzinfo=timezone.utc)
        sql = ("INSERT INTO exposure_evidence (evidence_id, site_id, asset_id, service_key, boundary, assertion,"
               " evidence_kind, evidence_reference, reviewer_label, observed_at, valid_until, recorded_at, reason,"
               " principal) VALUES (:id, 'site-a', 'asset-1', 'tcp/8443', 'internet', 'reachable',"
               " 'configuration-review', 'ref', 'sam', :observed, :until, :recorded, 'r', 'api-admin-token')")
        with self.database_engine.begin() as connection:
            # The 180 days span a daylight-saving change in this zone.
            connection.exec_driver_sql("SET TIME ZONE 'America/New_York'")
            connection.execute(text(sql), {"id": "exv_" + "c" * 32, "observed": observed,
                                           "until": observed + timedelta(days=180),
                                           "recorded": observed + timedelta(minutes=1)})
        with self.assertRaises(IntegrityError), self.database_engine.begin() as connection:
            connection.exec_driver_sql("SET TIME ZONE 'America/New_York'")
            connection.execute(text(sql), {"id": "exv_" + "d" * 32, "observed": observed,
                                           "until": observed + timedelta(days=180, microseconds=1),
                                           "recorded": observed + timedelta(minutes=1)})

    def test_a_tampered_record_is_reported_inconsistent_and_blocks_writes(self) -> None:
        self._migrate()
        record = self._record()
        with self.database_engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE exposure_evidence DISABLE TRIGGER USER")
            connection.execute(text("UPDATE exposure_evidence SET reviewer_label = 'eve' WHERE evidence_id = :id"),
                               {"id": record["evidence_id"]})
            connection.exec_driver_sql("ALTER TABLE exposure_evidence ENABLE TRIGGER USER")
        result = self._exposure()
        self.assertEqual((result["exposure_state"], result["reason_codes"]),
                         ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"]))
        self.assertEqual(result["evidence"][0]["integrity_state"], "inconsistent")
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record("internal", at=T + timedelta(hours=1))
        self.assertEqual(raised.exception.kind, "conflict")


if __name__ == "__main__":
    unittest.main()
