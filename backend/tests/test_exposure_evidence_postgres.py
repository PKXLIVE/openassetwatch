"""Gated PostgreSQL tests for service exposure evidence (CTEM-GAP-03).

Each test creates and drops its own randomly named database and drives the
production store: evidence is written through ``record`` and ``withdraw`` and
read back through ``service_exposure``.
"""

from __future__ import annotations

import os
import re
import threading
import time
import tracemalloc
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch
from urllib.parse import quote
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
from app.exposure_evidence_store import ExposureEvidenceError, SqlExposureEvidenceStore, database_clock
from app.external_scope_store import SqlExternalScopeStore
from app.schema_migrations import discover_migrations, migrate_database_schema
from tests.memory_limit import guard_for
from tests.operator_reads import operator_request, operator_session

ENABLED = os.getenv("OPENASSETWATCH_EXPOSURE_POSTGRES_TEST") == "1"


def setUpModule() -> None:
    # The service exposure read takes the operator session (checkpoint 2). Sessions,
    # grants and their PostgreSQL storage are covered by test_operator_access_postgres.
    unittest.enterModuleContext(operator_session())


DATABASE_NAME = re.compile(r"^openassetwatch_exposure_test_[0-9a-f]{16}$")
T = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
US = timedelta(microseconds=1)
# A read with no query string, carrying a fixture operator session.
NO_QUERY = operator_request()
# The store must not depend on the server's default isolation level.
ISOLATION_DEFAULTS = ("read committed", "repeatable read", "serializable")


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
        # Most tests fix the store's clock to name exact recording times; the
        # concurrency tests use the production database clock.
        self.now: datetime | None = None
        self.store = SqlExposureEvidenceStore(clock=self._clock)
        self.live = SqlExposureEvidenceStore()

    def _clock(self, connection: Any) -> datetime:
        return self.now if self.now is not None else database_clock(connection)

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
        self.assertEqual(migrate_database_schema(self.database_engine).current_version, 31)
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
        self.now = at or observed + timedelta(minutes=5)
        evidence, event = self.store.record(
            site, asset_id=asset, protocol=protocol, port=port, boundary=boundary, assertion=assertion,
            evidence_kind="configuration-review", evidence_reference="CFG-2026-11",
            observed_at=observed, valid_until=valid_until or observed + timedelta(days=days),
            reason="firewall and listener configuration reviewed", actor="sam",
            supersedes_evidence_id=supersedes, expected_revision=revision,
        )
        ExposureEvidenceResponse.model_validate(evidence)
        ExposureEvidenceEventResponse.model_validate(event)
        return evidence

    def _revision(self, site: str, asset: str, protocol: str, port: int) -> int | None:
        rows = self._rows("SELECT revision FROM exposure_evidence_subjects WHERE site_id = :site"
                          " AND asset_id = :asset AND service_key = :key",
                          site=site, asset=asset, key=f"{protocol}/{port}")
        return int(rows[0]["revision"]) if rows else None

    def _withdraw(self, site: str, evidence_id: str, *, at: datetime, **kwargs: Any) -> Any:
        self.now = at
        return self.store.withdraw(site, evidence_id, **kwargs)

    def _exposure(self, *, site: str = "site-a", asset: str = "asset-1", port: int = 443, protocol: str = "tcp",
                  as_of: datetime = T + timedelta(days=1), live: bool = False) -> dict[str, Any]:
        store = self.live if live else self.store
        if not live and (self.now is None or as_of > self.now):
            self.now = as_of
        result = store.service_exposure(site, asset_id=asset, protocol=protocol, port=port, as_of=as_of)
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
        self.assertEqual(upgraded.current_version, 31)
        after = self._rows("SELECT * FROM control_tower_assets ORDER BY asset_key")
        # Every predecessor field is unchanged; of 0030 and 0031, only 0031 adds a column here, the asset GUID.
        self.assertEqual([{key: value for key, value in row.items() if key != "asset_guid"} for row in after], before)
        guids = [row["asset_guid"] for row in after]
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", guid)
                            for guid in guids), guids)
        self.assertEqual(len(set(guids)), len(before))
        for table in ("exposure_evidence_subjects", "exposure_evidence", "exposure_evidence_events"):
            self.assertEqual(self._rows(f"SELECT COUNT(*) AS n FROM {table}")[0]["n"], 0)
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations), upgraded)
        # A replay neither reissues nor changes a GUID.
        self.assertEqual(self._rows("SELECT * FROM control_tower_assets ORDER BY asset_key"), after)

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
            self._withdraw("site-b", record["evidence_id"], actor="sam", reason="x", expected_revision=1,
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
        self._withdraw("site-a", second["evidence_id"], actor="sam", reason="wrong change ticket",
                       expected_revision=self._revision("site-a", "asset-1", "tcp", 443), at=T + timedelta(days=4))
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
            self._withdraw("site-a", first["evidence_id"], actor="sam", reason="x", expected_revision=2,
                           at=T + timedelta(minutes=30))
        self.assertEqual(raised.exception.kind, "conflict")
        other = self._record("internal", at=T + timedelta(minutes=40))
        self._withdraw("site-a", other["evidence_id"], actor="sam", reason="x", expected_revision=3,
                       at=T + timedelta(minutes=50))
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record("internal", supersedes=other["evidence_id"], at=T + timedelta(hours=1))
        self.assertEqual(raised.exception.kind, "conflict")
        with self.assertRaises(ExposureEvidenceError):
            self._withdraw("site-a", other["evidence_id"], actor="sam", reason="x", expected_revision=4,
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
        self.now = T + timedelta(minutes=1)
        with self.assertRaises(ValueError):
            self.store.record("site-a", asset_id="asset-1", protocol="tcp", port=443, boundary="internet",
                              assertion="reachable", evidence_kind="listener-observation",
                              evidence_reference="x", observed_at=T, valid_until=T + timedelta(days=1),
                              reason="x", actor="sam", supersedes_evidence_id=None, expected_revision=None)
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
        self._withdraw("site-a", later["evidence_id"], actor="sam", reason="x", expected_revision=2,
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

    def test_a_write_arriving_during_a_read_waits_and_does_not_make_the_read_inconsistent(self) -> None:
        self._migrate()
        self._record()
        original = SqlExposureEvidenceStore._load
        fired = False
        test = self

        class InterleavingConnection:
            """Starts a concurrent write on another connection right after the read's first query."""

            def __init__(self, inner: Any) -> None:
                self.inner = inner

            def execute(self, *args: Any, **kwargs: Any) -> Any:
                nonlocal fired, writer
                result = self.inner.execute(*args, **kwargs)
                if not fired:
                    fired = True
                    waiting = test._lock_waiters()
                    writer = test._in_thread(lambda: test.store.record(
                        "site-a", asset_id="asset-1", protocol="tcp", port=443, boundary="internal",
                        assertion="reachable", evidence_kind="configuration-review", evidence_reference="CFG-3",
                        observed_at=T, valid_until=T + timedelta(days=30), reason="reviewed", actor="sam",
                        supersedes_evidence_id=None, expected_revision=1))
                    # The write waits for the read to end.
                    test._until(lambda: test._lock_waiters() > waiting, "the write to wait for the read")
                return result

        def interleaved(connection: Any, *args: Any, **kwargs: Any):
            return original(InterleavingConnection(connection), *args, **kwargs)

        writer: Any = None
        with patch.object(SqlExposureEvidenceStore, "_load", staticmethod(interleaved)):
            result = self._exposure()
        self.assertTrue(fired)
        writer[0].join(20)
        self.assertFalse(writer[0].is_alive())
        self.assertNotIn("error", writer[1])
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

    def _default_isolation(self, level: str) -> None:
        """Set the default isolation level of this test's own disposable database.

        The engine opens a new connection for each use, so every later
        transaction, the store's included, starts with this default.
        """

        self.assertIn(level, ISOLATION_DEFAULTS)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(
                f'ALTER DATABASE "{self.database_name}" SET default_transaction_isolation TO \'{level}\'')
        self.assertEqual(self._rows("SELECT current_setting('default_transaction_isolation') AS level")[0]
                         ["level"], level)

    def _db_now(self) -> datetime:
        return self._rows("SELECT clock_timestamp() AS now")[0]["now"]

    def _lock_waiters(self) -> int:
        return self._rows("SELECT COUNT(*) AS n FROM pg_stat_activity WHERE datname = :name"
                          " AND wait_event_type = 'Lock'", name=self.database_name)[0]["n"]

    def _until(self, condition: Any, what: str) -> None:
        deadline = time.monotonic() + 20
        while not condition():
            if time.monotonic() > deadline:
                self.fail(f"timed out waiting for {what}")
            time.sleep(0.02)

    def _in_thread(self, work: Any) -> tuple[threading.Thread, dict[str, Any]]:
        outcome: dict[str, Any] = {}

        def run() -> None:
            try:
                outcome["value"] = work()
            except BaseException as exc:  # reported by the test thread
                outcome["error"] = exc

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, outcome

    def test_a_write_in_flight_at_a_cutoff_does_not_change_that_cutoff_after_it_commits(self) -> None:
        """Two connections: the write starts before the cutoff and commits after a read of it.

        Run with each default isolation level the server might be configured with.
        """

        self._migrate()
        # Pause the write before it takes the service's lock, or while it holds it.
        pauses = {
            "before-service-lock": "SELECT 1 FROM sites WHERE site_id = 'site-a' FOR UPDATE",
            "holding-service-lock": ("SELECT 1 FROM exposure_evidence_subjects WHERE site_id = 'site-a'"
                                     " AND asset_id = 'asset-1' AND service_key = :key FOR SHARE"),
        }
        port = 2000
        for isolation in ISOLATION_DEFAULTS:
            self._default_isolation(isolation)
            for change in ("record", "withdraw"):
                for pause, blocking_sql in pauses.items():
                    port += 1
                    with self.subTest(isolation=isolation, change=change, pause=pause):
                        observed = self._db_now() - timedelta(hours=1)
                        first = self.live.record(
                            "site-a", asset_id="asset-1", protocol="tcp", port=port, boundary="internet",
                            assertion="reachable", evidence_kind="configuration-review", evidence_reference="CFG-1",
                            observed_at=observed, valid_until=observed + timedelta(days=30), reason="reviewed",
                            actor="sam", supersedes_evidence_id=None, expected_revision=None,
                        )[0]
                        if change == "record":
                            def write() -> Any:
                                return self.live.record(
                                    "site-a", asset_id="asset-1", protocol="tcp", port=port, boundary="internet",
                                    assertion="not-reachable", evidence_kind="configuration-review",
                                    evidence_reference="CFG-2", observed_at=observed,
                                    valid_until=observed + timedelta(days=30), reason="re-reviewed", actor="sam",
                                    supersedes_evidence_id=first["evidence_id"], expected_revision=1)
                        else:
                            def write() -> Any:
                                return self.live.withdraw("site-a", first["evidence_id"], actor="sam",
                                                          reason="wrong service", expected_revision=1)

                        blocker = self.database_engine.connect()
                        transaction = blocker.begin()
                        blocker.execute(text(blocking_sql), {"key": f"tcp/{port}"})
                        waiting = self._lock_waiters()
                        started = self._db_now()
                        writer, written = self._in_thread(write)
                        self._until(lambda: self._lock_waiters() > waiting, "the write to wait")
                        cutoff = self._db_now()
                        self.assertGreater(cutoff, started)
                        reader, read = self._in_thread(
                            lambda: self._replayable(self._exposure(port=port, as_of=cutoff, live=True)))
                        self._until(lambda: not reader.is_alive() or self._lock_waiters() > waiting + 1,
                                    "the read to finish or wait")
                        transaction.rollback()
                        blocker.close()
                        writer.join(20)
                        reader.join(20)
                        self.assertFalse(writer.is_alive() or reader.is_alive())
                        self.assertNotIn("error", written)
                        self.assertNotIn("error", read)
                        # The same cutoff, asked again after the write committed, has the same answer.
                        self.assertEqual(self._replayable(self._exposure(port=port, as_of=cutoff, live=True)),
                                         read["value"])
                        # The write took its time after the read, or the read waited for the write.
                        change_time = (written["value"][0]["recorded_at"] if change == "record"
                                       else written["value"][1]["occurred_at"])
                        if change == "record":
                            in_read = written["value"][0]["evidence_id"] in {
                                item["evidence_id"] for item in read["value"]["evidence"]}
                        else:
                            in_read = read["value"]["evidence"][0]["state_at_cutoff"] == "withdrawn"
                        self.assertEqual(in_read, change_time < cutoff, pause)
                        self.assertEqual(in_read, pause == "holding-service-lock")

    def test_a_change_waiting_for_another_sees_it_and_is_refused_as_a_revision_conflict(self) -> None:
        """Two writers with the same expected revision: the second waits, then sees the first's commit."""

        self._migrate()
        port = 3000
        for isolation in ISOLATION_DEFAULTS:
            self._default_isolation(isolation)
            for second in ("record", "withdraw"):
                port += 1
                with self.subTest(isolation=isolation, second=second):
                    observed = self._db_now() - timedelta(hours=1)

                    def record(assertion: str, *, supersedes: str | None, revision: int | None) -> Any:
                        return self.live.record(
                            "site-a", asset_id="asset-1", protocol="tcp", port=port, boundary="internet",
                            assertion=assertion, evidence_kind="configuration-review", evidence_reference="CFG",
                            observed_at=observed, valid_until=observed + timedelta(days=30), reason="reviewed",
                            actor="sam", supersedes_evidence_id=supersedes, expected_revision=revision)

                    first = record("reachable", supersedes=None, revision=None)[0]
                    # Hold the first writer while it holds the service's lock.
                    blocker = self.database_engine.connect()
                    transaction = blocker.begin()
                    blocker.execute(text("SELECT 1 FROM exposure_evidence_subjects WHERE site_id = 'site-a'"
                                         " AND asset_id = 'asset-1' AND service_key = :key FOR SHARE"),
                                    {"key": f"tcp/{port}"})
                    waiting = self._lock_waiters()
                    one, one_out = self._in_thread(
                        lambda: record("not-reachable", supersedes=first["evidence_id"], revision=1))
                    try:
                        self._until(lambda: self._lock_waiters() > waiting, "the first write to wait")
                    except AssertionError:
                        transaction.rollback()
                        blocker.close()
                        raise
                    if second == "record":
                        two, two_out = self._in_thread(
                            lambda: record("reachable", supersedes=first["evidence_id"], revision=1))
                    else:
                        two, two_out = self._in_thread(
                            lambda: self.live.withdraw("site-a", first["evidence_id"], actor="sam",
                                                       reason="wrong service", expected_revision=1))
                    try:
                        self._until(lambda: not two.is_alive() or self._lock_waiters() > waiting + 1,
                                    "the second write to finish or wait")
                    finally:
                        transaction.rollback()
                        blocker.close()
                        one.join(20)
                        two.join(20)
                    self.assertFalse(one.is_alive() or two.is_alive())
                    self.assertNotIn("error", one_out)
                    self.assertIsInstance(two_out.get("error"), ExposureEvidenceError, two_out)
                    self.assertEqual(two_out["error"].kind, "conflict")
                    self.assertEqual(self._revision("site-a", "asset-1", "tcp", port), 2)

    def test_the_route_replays_its_default_cutoff_and_refuses_one_beyond_database_time(self) -> None:
        """PostgreSQL alone decides whether a cutoff is in the future, whatever the application clock says."""

        from fastapi import HTTPException

        from app.main import admin_service_exposure

        self._migrate()
        observed = self._db_now() - timedelta(hours=1)
        self.live.record(
            "site-a", asset_id="asset-1", protocol="tcp", port=443, boundary="internet", assertion="reachable",
            evidence_kind="configuration-review", evidence_reference="CFG-1", observed_at=observed,
            valid_until=observed + timedelta(days=30), reason="reviewed", actor="sam",
            supersedes_evidence_id=None, expected_revision=None)

        def application_clock(offset: timedelta) -> type[datetime]:
            class Clock(datetime):
                @classmethod
                def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
                    return datetime.now(tz) + offset

            return Clock

        def route(as_of: datetime | None) -> dict[str, Any]:
            return admin_service_exposure(NO_QUERY, "site-a", asset_id="asset-1", protocol="tcp", port=443, as_of=as_of)

        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": "test-admin-token"}):
            # The application clock runs an hour behind PostgreSQL.
            with patch("app.main.datetime", application_clock(-timedelta(hours=1))):
                default = route(None)
                self.assertEqual(default["exposure_state"], "internet-reachable")
                replayed = route(default["as_of"])
            self.assertEqual(self._replayable(replayed), self._replayable(default))
            # The application clock runs a day ahead; database time still refuses a later cutoff.
            with patch("app.main.datetime", application_clock(timedelta(days=1))), \
                    self.assertRaises(HTTPException) as raised:
                route(self._db_now() + timedelta(minutes=5))
            self.assertEqual(raised.exception.status_code, 400)
            self.assertEqual(raised.exception.detail, "as_of cannot be in the future")

    def test_the_database_clock_sets_recording_times_the_default_cutoff_and_the_latest_cutoff(self) -> None:
        self._migrate()
        before = self._db_now()
        observed = before - timedelta(hours=1)
        evidence, event = self.live.record(
            "site-a", asset_id="asset-1", protocol="tcp", port=443, boundary="internet", assertion="reachable",
            evidence_kind="configuration-review", evidence_reference="CFG-1", observed_at=observed,
            valid_until=observed + timedelta(days=30), reason="reviewed", actor="sam",
            supersedes_evidence_id=None, expected_revision=None)
        after = self._db_now()
        self.assertTrue(before < evidence["recorded_at"] < after)
        self.assertEqual(event["occurred_at"], evidence["recorded_at"])
        result = self.live.service_exposure("site-a", asset_id="asset-1", protocol="tcp", port=443)
        assert result is not None
        self.assertGreater(result["as_of"], after)
        self.assertEqual(result["exposure_state"], "internet-reachable")
        with self.assertRaises(ExposureValueError):
            self.live.service_exposure("site-a", asset_id="asset-1", protocol="tcp", port=443,
                                       as_of=self._db_now() + timedelta(minutes=5))

    def test_a_later_record_without_its_audit_event_makes_an_earlier_cutoff_unknown(self) -> None:
        self._migrate()
        earlier = [self._record(name, "not-reachable") for name in ("internet", "external", "internal")]
        cutoff = T + timedelta(days=1)
        self.assertEqual(self._state(as_of=cutoff), "not-reachable")
        later_id = "exv_" + "e" * 32
        self._exec(
            "INSERT INTO exposure_evidence (evidence_id, site_id, asset_id, service_key, boundary, assertion,"
            " evidence_kind, evidence_reference, reviewer_label, observed_at, valid_until, recorded_at, reason,"
            " principal) VALUES (:id, 'site-a', 'asset-1', 'tcp/443', 'internet', 'reachable',"
            " 'configuration-review', 'LATER-REF', 'mallory', :observed, :until, :recorded, 'later reason',"
            " 'api-admin-token')",
            id=later_id, observed=T + timedelta(days=2), until=T + timedelta(days=20),
            recorded=T + timedelta(days=2, minutes=1),
        )
        result = self._exposure(as_of=cutoff)
        self.assertEqual((result["exposure_state"], result["reason_codes"], result["limitations"]),
                         ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"],
                          ["INTERNET_BOUNDARY_NOT_ESTABLISHED", "EXTERNAL_BOUNDARY_NOT_ESTABLISHED",
                           "INTERNAL_BOUNDARY_NOT_ESTABLISHED"]))
        self.assertEqual({(item["status"], tuple(item["evidence_ids"])) for item in result["boundaries"]},
                         {("unknown", ())})
        # The historical response still describes only what was known at the cutoff.
        self.assertEqual(sorted(item["evidence_id"] for item in result["evidence"]),
                         sorted(item["evidence_id"] for item in earlier))
        self.assertEqual({item["integrity_state"] for item in result["evidence"]}, {"inconsistent"})
        for leaked in (later_id, "LATER-REF", "mallory", "later reason"):
            self.assertNotIn(leaked, repr(result))

    def test_a_withdrawal_dated_before_its_record_cannot_resolve_a_conflict(self) -> None:
        """A withdrawal event moved before the record it withdraws makes the service inconsistent."""

        self._migrate()
        reachable = self._record("internet", "reachable", at=T + timedelta(minutes=10))
        self._record("internet", "not-reachable", at=T + timedelta(minutes=20))
        self._record("internal", "not-reachable", at=T + timedelta(minutes=30))
        self._record("external", "not-reachable", at=T + timedelta(minutes=40))
        cutoff = T + timedelta(hours=1)
        self.assertEqual(self._state(as_of=cutoff), "unknown")
        self._withdraw("site-a", reachable["evidence_id"], at=T + timedelta(hours=2), actor="sam",
                       reason="wrong service", expected_revision=4)
        self.assertEqual(self._state(as_of=cutoff), "unknown")
        self.assertEqual(self._state(as_of=T + timedelta(hours=3)), "not-reachable")
        with self.database_engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE exposure_evidence_events DISABLE TRIGGER USER")
            connection.execute(text("UPDATE exposure_evidence_events SET occurred_at = :at"
                                    " WHERE evidence_id = :id AND event_type = 'withdrawn'"),
                               {"id": reachable["evidence_id"], "at": T + timedelta(minutes=5)})
            connection.exec_driver_sql("ALTER TABLE exposure_evidence_events ENABLE TRIGGER USER")
        for as_of in (cutoff, T + timedelta(hours=3)):
            with self.subTest(as_of=as_of):
                result = self._exposure(as_of=as_of)
                self.assertEqual((result["exposure_state"], result["reason_codes"]),
                                 ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"]))
                self.assertEqual({item["integrity_state"] for item in result["evidence"]}, {"inconsistent"})
        with self.assertRaises(ExposureEvidenceError) as raised:
            self._record("internal", at=T + timedelta(hours=4), revision=5)
        self.assertEqual(raised.exception.kind, "conflict")

    def test_a_change_dated_before_the_latest_event_is_refused_and_the_service_stays_usable(self) -> None:
        """A database clock that steps backwards cannot write a history the integrity check rejects."""

        self._migrate()
        first = self._record("internet", "reachable", at=T + timedelta(minutes=10))
        self._record("internal", "reachable", at=T + timedelta(minutes=20))
        attempts = {
            "record": lambda: self._record("external", "reachable", at=T + timedelta(minutes=15), revision=2),
            "withdraw": lambda: self._withdraw("site-a", first["evidence_id"], at=T + timedelta(minutes=15),
                                               actor="sam", reason="wrong service", expected_revision=2),
        }
        for change, attempt in attempts.items():
            with self.subTest(change=change):
                with self.assertRaises(ExposureEvidenceError) as raised:
                    attempt()
                self.assertEqual(raised.exception.kind, "conflict")
                self.assertEqual(self._revision("site-a", "asset-1", "tcp", 443), 2)
                result = self._exposure(as_of=T + timedelta(hours=1))
                self.assertEqual((result["exposure_state"], {item["integrity_state"] for item in result["evidence"]}),
                                 ("internet-reachable", {"consistent"}))
        # Once the clock has caught up, changes succeed again; an equal time is accepted.
        self._withdraw("site-a", first["evidence_id"], at=T + timedelta(minutes=20), actor="sam",
                       reason="wrong service", expected_revision=2)
        self.assertEqual(self._state(as_of=T + timedelta(hours=1)), "internally-reachable")

    def test_http_requests_through_the_real_store(self) -> None:
        """Real HTTP requests: valid use, cutoffs against database time, site isolation, and fail-closed results."""

        from app.main import app
        from tests.http_server import LiveServer

        self._migrate()
        token = "test-admin-token"
        read = "/api/v1/admin/sites/{site}/service-exposure?asset_id=asset-1&protocol=tcp&port={port}"
        observed = (self._db_now() - timedelta(hours=1)).isoformat()
        valid_until = (self._db_now() + timedelta(days=30)).isoformat()

        def body(boundary: str, assertion: str, port: int = 443, **extra: Any) -> dict[str, Any]:
            return {"actor": "sam", "asset_id": "asset-1", "protocol": "tcp", "port": port, "boundary": boundary,
                    "assertion": assertion, "evidence_reference": "CFG-1", "observed_at": observed,
                    "valid_until": valid_until, "reason": "edge firewall rule reviewed", **extra}

        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": token}), LiveServer(app) as server:
            def get(site: str = "site-a", port: int = 443, query: str = "") -> tuple[int, Any]:
                return server.request("GET", read.format(site=site, port=port) + query, session=True)

            # Valid record, read, and withdrawal.
            status, created = server.request("POST", "/api/v1/admin/sites/site-a/exposure-evidence", token=token,
                                             body=body("internet", "reachable"))
            self.assertEqual(status, 200, created)
            evidence_id = created["evidence"]["evidence_id"]
            status, result = get()
            self.assertEqual((status, result["exposure_state"], result["current_revision"]),
                             (200, "internet-reachable", 1))
            ServiceExposureResponse.model_validate(result)
            # The default cutoff replays exactly; a cutoff beyond database time is refused.
            replay = get(query="&as_of=" + quote(result["as_of"]))
            self.assertEqual(replay, (200, result))
            future = (self._db_now() + timedelta(hours=1)).isoformat()
            self.assertEqual(get(query="&as_of=" + quote(future)),
                             (400, {"detail": "as_of cannot be in the future"}))
            self.assertEqual(get(query="&as_of=" + quote(future.replace("+00:00", "")))[0], 400)
            self.assertEqual(get(query="&asof=" + quote(future))[0], 400)

            # Site isolation: the same asset and evidence are not reachable through another site.
            now = self._db_now()
            self._record("internet", "not-reachable", site="site-b", observed=now - timedelta(hours=1), at=now)
            self.assertEqual(get("site-b")[1]["exposure_state"], "unknown")
            self.assertNotIn(evidence_id, {item["evidence_id"] for item in get("site-b")[1]["evidence"]})
            withdraw = {"actor": "sam", "reason": "wrong service", "expected_revision": 1}
            status, refused = server.request("POST", f"/api/v1/admin/sites/site-b/exposure-evidence/{evidence_id}"
                                             "/withdraw", token=token, body=withdraw)
            self.assertEqual(status, 404)
            self.assertEqual(server.request("POST", "/api/v1/admin/sites/site-c/exposure-evidence", token=token,
                                            body=body("internet", "reachable"))[0], 404)
            self._asset("site-b", "asset-2")
            self.assertEqual(server.request("GET", "/api/v1/admin/sites/site-a/service-exposure?asset_id=asset-2"
                                            "&protocol=tcp&port=443", session=True)[0], 404)
            status, withdrawn = server.request("POST", f"/api/v1/admin/sites/site-a/exposure-evidence/{evidence_id}"
                                               "/withdraw", token=token, body=withdraw)
            self.assertEqual(status, 200, withdrawn)
            self.assertEqual(get()[1]["exposure_state"], "unknown")

            # Fail closed: a tampered history concludes nothing at any boundary.
            for boundary in ("internet", "external", "internal"):
                status, _ = server.request("POST", "/api/v1/admin/sites/site-a/exposure-evidence", token=token,
                                           body=body(boundary, "not-reachable", port=8443,
                                                     **({"expected_revision": self._revision(
                                                         "site-a", "asset-1", "tcp", 8443)}
                                                        if boundary != "internet" else {})))
                self.assertEqual(status, 200)
            self.assertEqual(get(port=8443)[1]["exposure_state"], "not-reachable")
            tampered = self._rows("SELECT evidence_id FROM exposure_evidence WHERE service_key = 'tcp/8443'"
                                  " AND boundary = 'internal'")[0]["evidence_id"]
            self._tamper(tampered, "reason = 'edited later'")
            status, result = get(port=8443)
            self.assertEqual(status, 200)
            ServiceExposureResponse.model_validate(result)
            self.assertEqual((result["exposure_state"], result["reason_codes"], result["limitations"]),
                             ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"],
                              ["INTERNET_BOUNDARY_NOT_ESTABLISHED", "EXTERNAL_BOUNDARY_NOT_ESTABLISHED",
                               "INTERNAL_BOUNDARY_NOT_ESTABLISHED"]))
            self.assertEqual(result["boundaries"],
                             [{"boundary": name, "status": "unknown", "evidence_ids": []}
                              for name in ("internet", "external", "internal")])
            # The rejected records remain available for audit, marked inconsistent.
            self.assertEqual(len(result["evidence"]), 3)
            self.assertEqual({item["integrity_state"] for item in result["evidence"]}, {"inconsistent"})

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

    def test_a_corrupt_revision_counter_fails_closed_with_bounded_memory(self) -> None:
        """A stored revision that disagrees with the events present is refused before it is used to allocate."""

        from app.main import app
        from tests.http_server import LiveServer

        self._migrate()
        now = self._db_now()
        observed = now - timedelta(hours=1)
        for boundary in ("internet", "external", "internal"):
            self._record(boundary, "not-reachable", observed=observed, at=now)
        ids = sorted(row["evidence_id"] for row in self._rows("SELECT evidence_id FROM exposure_evidence"))
        # Records affect only later cutoffs.
        cutoff = self._db_now()
        self.assertGreater(cutoff, now)
        self.assertEqual(self._state(as_of=cutoff, live=True), "not-reachable")
        token = "test-admin-token"
        read = "/api/v1/admin/sites/site-a/service-exposure?asset_id=asset-1&protocol=tcp&port=443"
        change = {"actor": "sam", "asset_id": "asset-1", "protocol": "tcp", "port": 443, "boundary": "internal",
                  "assertion": "reachable", "evidence_reference": "CFG-2", "observed_at": observed.isoformat(),
                  "valid_until": (now + timedelta(days=1)).isoformat(), "reason": "listener reviewed"}

        def assert_fails_closed(result: dict[str, Any], revision: int) -> None:
            ServiceExposureResponse.model_validate(result)
            self.assertEqual((result["exposure_state"], result["reason_codes"], result["limitations"],
                              result["current_revision"]),
                             ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"],
                              ["INTERNET_BOUNDARY_NOT_ESTABLISHED", "EXTERNAL_BOUNDARY_NOT_ESTABLISHED",
                               "INTERNAL_BOUNDARY_NOT_ESTABLISHED"], revision))
            self.assertEqual(result["boundaries"], [{"boundary": name, "status": "unknown", "evidence_ids": []}
                                                    for name in ("internet", "external", "internal")])
            # The records stay available for audit, each marked inconsistent.
            self.assertEqual(sorted(item["evidence_id"] for item in result["evidence"]), ids)
            self.assertEqual({item["integrity_state"] for item in result["evidence"]}, {"inconsistent"})

        with patch.dict(os.environ, {"OPENASSETWATCH_ADMIN_TOKEN": token}), LiveServer(app) as server:
            # Start the server's worker threads before any address-space limit is lowered.
            self.assertEqual(server.request("GET", read, session=True)[1]["exposure_state"], "not-reachable")
            for revision in (2**31 - 1, 1_000_003, 4, 2):
                with self.subTest(revision=revision):
                    self._exec("UPDATE exposure_evidence_subjects SET revision = :revision", revision=revision)
                    with guard_for(revision):
                        tracemalloc.start()
                        try:
                            result = self._exposure(as_of=cutoff, live=True)
                            _, peak = tracemalloc.get_traced_memory()
                        finally:
                            tracemalloc.stop()
                        status, served = server.request("GET", read, session=True)
                        refused = server.request("POST", "/api/v1/admin/sites/site-a/exposure-evidence",
                                                 token=token, body={**change, "expected_revision": revision})
                        # The store itself, given the corrupt revision, refuses the change.
                        with self.assertRaises(ExposureEvidenceError) as raised:
                            self.live.record(
                                "site-a", asset_id="asset-1", protocol="tcp", port=443, boundary="internal",
                                assertion="reachable", evidence_kind="configuration-review",
                                evidence_reference="CFG-2", observed_at=observed, valid_until=now + timedelta(days=1),
                                reason="listener reviewed", actor="sam", supersedes_evidence_id=None,
                                expected_revision=revision)
                    self.assertLess(peak, 8 * 2**20)
                    assert_fails_closed(result, revision)
                    self.assertEqual(status, 200, served)
                    assert_fails_closed(served, revision)
                    disagrees = "service evidence disagrees with its history; changes are refused"
                    self.assertEqual((raised.exception.kind, raised.exception.detail), ("conflict", disagrees))
                    if revision > 2_000_000_000:
                        # Beyond the request contract's revision bound: refused before the store.
                        self.assertEqual(refused[0], 422)
                    else:
                        self.assertEqual(refused, (409, {"detail": disagrees}))
                    self.assertEqual(self._revision("site-a", "asset-1", "tcp", 443), revision)
                    self.assertEqual(len(self._rows("SELECT event_id FROM exposure_evidence_events")), 3)
        # Restoring the counter restores the service.
        self._exec("UPDATE exposure_evidence_subjects SET revision = 3")
        self.assertEqual(self._state(as_of=cutoff, live=True), "not-reachable")


if __name__ == "__main__":
    unittest.main()
