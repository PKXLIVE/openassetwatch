"""Gated PostgreSQL tests for the combined migration chain: the applied router connector 0030, then asset GUID 0031.

Runs only with OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1 and OPENASSETWATCH_ASSET_GUID_POSTGRES_TEST=1 against a
disposable server. Every test creates and drops its own database and drives the packaged migration runner directly.

The router connector migration 0030 is applied history on deployed databases: its name and bytes never change, and a
database that applied it upgrades to 0031 with its 30 ledger rows unchanged. A database that applied the retired
lane-local ``0030_asset_guid`` is refused, never silently re-labeled.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
import unittest
from typing import Any
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from app.schema_migrations import (
    MIGRATION_DIRECTORY,
    MIGRATION_LOCK_TIMEOUT_SECONDS,
    Migration,
    SchemaMigrationError,
    discover_migrations,
    migrate_database_schema,
    verify_database_schema,
)
from tests import test_operator_access_postgres as operators

ENABLED = operators.ENABLED and os.getenv("OPENASSETWATCH_ASSET_GUID_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_guid_chain_[0-9a-f]{16}$")
GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
APPLIED_ROUTER_CONNECTORS_SHA256 = "a2b84807f0de1a7c421f2867415de483f45e30d7731da850b70413cd4c50d460"
ASSET_GUID_SHA256 = "882ae3b72112625b67e6b8c24e8211da31820533b97b4e062767c6815801e4a1"
ROUTER_TABLES = ("router_connectors", "router_connector_events", "router_connector_snapshots")
GUID_TABLES = ("asset_guid_issuances", "asset_identity_aliases")
# Lock budget: rows seeded before 0031 runs. The owner may raise it for a qualification run, never past the ceiling.
LOCK_BUDGET_ROWS = int(os.getenv("OPENASSETWATCH_ASSET_GUID_LOCK_BUDGET_ROWS", "10000"))
LOCK_BUDGET_ROW_CEILING = 1_000_000
READER_LOCK_TIMEOUT = "1s"
# Populated router fixture: one active connector holding sealed session bytes (fictional, never a real session) and
# one disconnected connector, with their events and one retained snapshot.
SEALED = bytes.fromhex("01" + "00ff7f80" * 12)
ACTIVE_CONNECTOR, DISCONNECTED_CONNECTOR = "rtc_" + "1" * 32, "rtc_" + "2" * 32
ROUTER_FIXTURE_ROWS = {"router_connectors": 2, "router_connector_events": 3, "router_connector_snapshots": 1}


def value_image(value: Any) -> str:
    """A stable text image of one column value. The driver returns bytea as a memoryview, whose repr names its
    memory address, so binary values are imaged by their bytes."""

    if isinstance(value, (memoryview, bytearray)):
        value = bytes(value)
    return repr(value)


class RowImageTests(unittest.TestCase):
    """Ungated: the row image compares binary columns by content, never by object identity."""

    def test_binary_values_image_by_their_bytes(self) -> None:
        first, second = memoryview(SEALED), memoryview(bytes(SEALED))
        self.assertIsNot(first, second)
        self.assertNotEqual(repr(first), repr(second))
        self.assertEqual(value_image(first), value_image(second))
        self.assertEqual({value_image(first), value_image(bytearray(SEALED)), value_image(SEALED)}, {repr(SEALED)})
        self.assertNotEqual(value_image(memoryview(b"x")), value_image(memoryview(b"y")))
        self.assertEqual([value_image(item) for item in (1, "1", None)], ["1", "'1'", "None"])


@unittest.skipUnless(ENABLED, "requires isolated disposable PostgreSQL and the asset GUID gate")
class AssetGuidCombinedChainPostgresTests(unittest.TestCase):
    admin_engine: Engine
    database_engine: Engine

    def setUp(self) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_guid_chain_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(parsed.set(database="postgres"), isolation_level="AUTOCOMMIT",
                                          poolclass=NullPool)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
        self.database_engine = create_engine(parsed.set(database=self.database_name), poolclass=NullPool)
        self.migrations = discover_migrations()

    def tearDown(self) -> None:
        self.database_engine.dispose()
        self.assertRegex(self.database_name, DATABASE_NAME)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'DROP DATABASE IF EXISTS "{self.database_name}" WITH (FORCE)')
        self.admin_engine.dispose()

    # ----- helpers -----------------------------------------------------

    def rows(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        with self.database_engine.connect() as connection:
            return [dict(row) for row in connection.execute(text(sql), params).mappings()]

    def sql(self, statement: str, **params: Any) -> None:
        with self.database_engine.begin() as connection:
            connection.execute(text(statement), params)

    def ledger(self, through: int | None = None) -> list[dict[str, Any]]:
        where = "" if through is None else f" WHERE version <= {int(through)}"
        return self.rows(f"SELECT * FROM oaw_schema_migrations{where} ORDER BY version")

    def tables(self) -> list[str]:
        return [row["table_name"] for row in self.rows(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' "
            "AND table_type = 'BASE TABLE' ORDER BY table_name")]

    def catalog(self, tables: tuple[str, ...] | list[str]) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT table_name, column_name, ordinal_position, data_type, is_nullable, column_default, "
            "character_maximum_length FROM information_schema.columns WHERE table_schema = 'public' "
            "AND table_name = ANY(:tables) ORDER BY table_name, ordinal_position", tables=list(tables))

    def table_rows(self, table: str, *, without: tuple[str, ...] = ()) -> list[tuple]:
        # A deterministic, order-independent image of every row, every column but the named ones.
        return sorted(tuple(sorted((key, value_image(value)) for key, value in row.items() if key not in without))
                      for row in self.rows(f'SELECT * FROM "{table}"'))

    def image(self, tables: list[str], *, without_guid: bool) -> dict[str, list[tuple]]:
        return {table: self.table_rows(table, without=("asset_guid",) if without_guid else ()) for table in tables
                if table != "oaw_schema_migrations"}

    def migrate_to_router_head(self) -> None:
        through_router = self.migrations[:30]
        self.assertEqual([item.identifier for item in through_router[28:]],
                         ["0029_license_policy", "0030_router_connectors"])
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=through_router).current_version, 30)

    def populate_router_backed_30(self) -> None:
        """Two sites; assets with the same asset ID in both sites, a finding, an SBOM declaration and router
        connectors with sealed session bytes, events and a retained snapshot."""

        self.sql("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A'), ('site-b', 'Site B')")
        for site, asset, hostname in (("site-a", "laptop-7", "laptop-7"), ("site-a", "router-node", "node-1"),
                                      ("site-b", "laptop-7", "laptop-7")):
            self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, first_seen_at, "
                     "last_seen_at) VALUES (:key, :asset, :site, :host, now(), now())",
                     key=f"{site}:{asset}", asset=asset, site=site, host=hostname)
        self.sql("INSERT INTO finding_evaluation_runs (run_id, trigger_type, ruleset_version, status, started_at) "
                 "VALUES ('run-1', 'test', 'v1', 'completed', now())")
        self.sql("INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category, "
                 "subject_type, site_id, asset_id, title, description, recommendation, severity, confidence, status, "
                 "evidence_freshness, first_seen_at, last_seen_at, evaluated_at, last_evaluation_run_id) VALUES "
                 "('fnd_chain', 'fdk_chain', 'oaw.rule.patch-age', 1, 'oaw.findings.v1', 'hygiene', 'asset', "
                 "'site-a', 'laptop-7', 'T', 'D', 'R', 'medium', 0.9, 'active', 'fresh', now(), now(), now(), 'run-1')")
        self.sql("INSERT INTO sbom_declarations (site_id, asset_key, artifact, digest, format, document_key, revision, "
                 "payload) VALUES ('site-a', 'site-a:laptop-7', repeat('a',64), repeat('b',64), 'CycloneDX', "
                 "repeat('c',64), 1, '{}')")
        self.sql("INSERT INTO router_connectors (connector_id, site_id, provider, status, account_hint, network_ref, "
                 "network_name, session_sealed, session_generation, sync_interval_seconds, next_sync_at, "
                 "last_attempt_at, last_success_at, device_count, node_count, created_by) VALUES "
                 "(:active, 'site-a', 'synthetic-mesh', 'active', 'l***@example.invalid', 'net-1001', "
                 "'Synthetic Home', :sealed, :generation, 900, now(), now(), now(), 2, 1, 'fixture-administrator'), "
                 "(:disconnected, 'site-b', 'synthetic-mesh', 'disconnected', NULL, NULL, NULL, NULL, NULL, 900, NULL, "
                 "NULL, NULL, NULL, NULL, 'fixture-administrator')",
                 active=ACTIVE_CONNECTOR, disconnected=DISCONNECTED_CONNECTOR, sealed=SEALED,
                 generation="rcs_" + "3" * 32)
        self.sql("INSERT INTO router_connector_events (connector_id, site_id, event, actor, detail_code) VALUES "
                 "(:active, 'site-a', 'signed_in', 'fixture-administrator', NULL), "
                 "(:active, 'site-a', 'sync_succeeded', 'router-connector-scheduler', NULL), "
                 "(:disconnected, 'site-b', 'disconnected', 'fixture-administrator', NULL)",
                 active=ACTIVE_CONNECTOR, disconnected=DISCONNECTED_CONNECTOR)
        self.sql("INSERT INTO router_connector_snapshots (snapshot_id, connector_id, site_id, collected_at, "
                 "snapshot_sha256, device_count, node_count, canonical_collection_id, snapshot) VALUES "
                 "(:snapshot, :active, 'site-a', now(), repeat('d', 64), 2, 1, :collection, "
                 "CAST(:body AS JSONB))", snapshot="rsn_" + "4" * 32, active=ACTIVE_CONNECTOR,
                 collection="col_" + "5" * 32, body='{"devices": [], "nodes": []}')

    def assert_backfilled(self, expected_assets: int) -> list[dict[str, Any]]:
        assets = self.rows("SELECT site_id, asset_id, asset_guid FROM control_tower_assets ORDER BY site_id, asset_id")
        self.assertEqual(len(assets), expected_assets)
        guids = [row["asset_guid"] for row in assets]
        self.assertTrue(all(GUID.fullmatch(guid) for guid in guids))
        self.assertEqual(len(set(guids)), len(assets))
        issuances = self.rows("SELECT asset_guid, site_id, asset_id, issuance FROM asset_guid_issuances")
        self.assertEqual(sorted((row["asset_guid"], row["site_id"], row["asset_id"], row["issuance"]) for row in issuances),
                         sorted((row["asset_guid"], row["site_id"], row["asset_id"], "backfill") for row in assets))
        return assets

    # ----- tests -------------------------------------------------------

    def test_packaged_chain_keeps_applied_router_0030_and_places_asset_guid_at_0031(self) -> None:
        self.assertEqual([item.version for item in self.migrations], list(range(1, 32)))
        router, guid = self.migrations[29], self.migrations[30]
        self.assertEqual((router.version, router.identifier, router.checksum),
                         (30, "0030_router_connectors", APPLIED_ROUTER_CONNECTORS_SHA256))
        self.assertEqual((guid.version, guid.identifier, guid.checksum), (31, "0031_asset_guid", ASSET_GUID_SHA256))
        self.assertEqual(hashlib.sha256((MIGRATION_DIRECTORY / "0031_asset_guid.sql").read_bytes()).hexdigest(),
                         ASSET_GUID_SHA256)
        self.assertFalse((MIGRATION_DIRECTORY / "0030_asset_guid.sql").exists())

    def test_fresh_install_applies_the_combined_chain_once_and_a_repeat_is_a_no_op(self) -> None:
        first = migrate_database_schema(self.database_engine)
        self.assertEqual((first.state, first.current_version, first.pending_migration_count), ("ready", 31, 0))
        ledger = self.ledger()
        self.assertEqual([(row["version"], row["name"], row["checksum"]) for row in ledger],
                         [(item.version, item.name, item.checksum) for item in self.migrations])
        self.assertEqual((ledger[29]["name"], ledger[29]["checksum"]), ("router_connectors", APPLIED_ROUTER_CONNECTORS_SHA256))
        self.assertEqual((ledger[30]["name"], ledger[30]["checksum"]), ("asset_guid", ASSET_GUID_SHA256))
        for table in ROUTER_TABLES + GUID_TABLES:
            self.assertIn(table, self.tables())
        tables = self.tables()
        image = self.image(tables, without_guid=False)
        # A repeat applies nothing: the same status, the same ledger rows byte for byte, the same data.
        self.assertEqual(migrate_database_schema(self.database_engine), first)
        self.assertEqual(self.ledger(), ledger)
        self.assertEqual(self.tables(), tables)
        self.assertEqual(self.image(tables, without_guid=False), image)
        status = verify_database_schema(self.database_engine)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (31, 0, "compatible"))

    def test_router_backed_30_upgrades_with_its_30_ledger_rows_byte_identical_and_backfills_once(self) -> None:
        self.migrate_to_router_head()
        self.populate_router_backed_30()
        applied = self.ledger()
        self.assertEqual([row["version"] for row in applied], list(range(1, 31)))
        self.assertEqual((applied[29]["name"], applied[29]["checksum"]), ("router_connectors", APPLIED_ROUTER_CONNECTORS_SHA256))
        tables_30 = self.tables()
        # The router tables are populated, so the before/after image below compares real router rows.
        self.assertEqual({table: len(self.table_rows(table)) for table in ROUTER_TABLES}, ROUTER_FIXTURE_ROWS)
        before = self.image(tables_30, without_guid=False)
        # Two reads of unchanged rows image alike: sealed bytes compare by content, not by driver object.
        self.assertEqual(self.image(tables_30, without_guid=False), before)
        router_catalog = self.catalog(ROUTER_TABLES)
        self.assertEqual({row["table_name"] for row in router_catalog}, set(ROUTER_TABLES))

        upgraded = migrate_database_schema(self.database_engine)
        self.assertEqual((upgraded.state, upgraded.current_version), ("ready", 31))
        # The 30 applied rows are byte-identical; exactly one row was appended for 0031.
        self.assertEqual(self.ledger(through=30), applied)
        self.assertEqual([(row["version"], row["name"], row["checksum"]) for row in self.ledger()[30:]],
                         [(31, "asset_guid", ASSET_GUID_SHA256)])
        # Only the two GUID tables are new; every predecessor row and the router catalog are unchanged.
        self.assertEqual(sorted(set(self.tables()) - set(tables_30)), sorted(GUID_TABLES))
        self.assertEqual(self.image(tables_30, without_guid=True), before)
        self.assertEqual(self.catalog(ROUTER_TABLES), router_catalog)
        self.assertEqual([(row["connector_id"], bytes(row["session_sealed"]) if row["session_sealed"] else None)
                          for row in self.rows("SELECT connector_id, session_sealed FROM router_connectors "
                                               "ORDER BY connector_id")],
                         [(ACTIVE_CONNECTOR, SEALED), (DISCONNECTED_CONNECTOR, None)])
        assets = self.assert_backfilled(3)
        laptops = {row["site_id"]: row["asset_guid"] for row in assets if row["asset_id"] == "laptop-7"}
        self.assertEqual(len(set(laptops.values())), 2)
        self.assertEqual(self.rows("SELECT count(*) AS n FROM asset_identity_aliases")[0]["n"], 0)

        after = self.image(self.tables(), without_guid=False)
        ledger = self.ledger()
        # A replay applies nothing and neither reissues nor changes a GUID.
        self.assertEqual(migrate_database_schema(self.database_engine), upgraded)
        self.assertEqual(self.ledger(), ledger)
        self.assertEqual(self.image(self.tables(), without_guid=False), after)
        status = verify_database_schema(self.database_engine)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (31, 0, "compatible"))

    def test_backfilled_identity_is_immutable_and_issuance_is_append_only_after_the_chain(self) -> None:
        self.migrate_to_router_head()
        self.populate_router_backed_30()
        self.assertEqual(migrate_database_schema(self.database_engine).current_version, 31)
        backfilled = self.assert_backfilled(3)
        for statement in ("UPDATE control_tower_assets SET asset_guid = gen_random_uuid()::text",
                          "UPDATE control_tower_assets SET asset_id = asset_id || '-x'",
                          "UPDATE control_tower_assets SET asset_key = asset_key || '-x'",
                          "UPDATE control_tower_assets SET site_id = 'site-b' WHERE site_id = 'site-a'",
                          "UPDATE asset_guid_issuances SET issuance = 'creation'",
                          "DELETE FROM asset_guid_issuances",
                          "TRUNCATE asset_guid_issuances"):
            with self.subTest(statement=statement), self.assertRaises(DBAPIError):
                self.sql(statement)
        self.assertEqual(self.rows("SELECT site_id, asset_id, asset_guid FROM control_tower_assets "
                                   "ORDER BY site_id, asset_id"), backfilled)
        # Observed attributes still update; a new asset is issued a fresh GUID recorded as a creation.
        self.sql("UPDATE control_tower_assets SET hostname = 'renamed' WHERE site_id = 'site-a' AND asset_id = 'laptop-7'")
        self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, first_seen_at, last_seen_at) "
                 "VALUES ('site-a:new-1', 'new-1', 'site-a', 'new-1', now(), now())")
        created = self.rows("SELECT asset_guid FROM control_tower_assets WHERE site_id = 'site-a' AND asset_id = 'new-1'")
        self.assertRegex(created[0]["asset_guid"], GUID)
        self.assertNotIn(created[0]["asset_guid"], {row["asset_guid"] for row in backfilled})
        self.assertEqual(self.rows("SELECT issuance FROM asset_guid_issuances WHERE asset_guid = :guid",
                                   guid=created[0]["asset_guid"]), [{"issuance": "creation"}])

    def test_a_database_that_applied_the_retired_lane_local_0030_is_refused_unchanged(self) -> None:
        retired = Migration(version=30, name="asset_guid", checksum=ASSET_GUID_SHA256, sql=self.migrations[30].sql)
        retired_chain = (*self.migrations[:29], retired)
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=retired_chain).current_version, 30)
        ledger = self.ledger()
        tables = self.tables()
        image = self.image(tables, without_guid=False)
        for chain in (None, self.migrations):
            with self.subTest(explicit=chain is not None), self.assertRaises(SchemaMigrationError) as refused:
                migrate_database_schema(self.database_engine, migrations=chain)
            self.assertEqual(refused.exception.code, "applied-name-mismatch")
        self.assertEqual(self.ledger(), ledger)
        self.assertEqual(self.tables(), tables)
        self.assertEqual(self.image(tables, without_guid=False), image)
        for table in ROUTER_TABLES:
            self.assertNotIn(table, tables)

    def test_a_changed_router_0030_checksum_is_refused_before_0031_applies(self) -> None:
        router = self.migrations[29]
        altered_sql = router.sql + "\n-- altered\n"
        altered = Migration(version=30, name=router.name, checksum=hashlib.sha256(altered_sql.encode()).hexdigest(),
                            sql=altered_sql)
        self.assertEqual(migrate_database_schema(self.database_engine,
                                                 migrations=(*self.migrations[:29], altered)).current_version, 30)
        ledger = self.ledger()
        with self.assertRaises(SchemaMigrationError) as refused:
            migrate_database_schema(self.database_engine)
        self.assertEqual(refused.exception.code, "migration-checksum-mismatch")
        self.assertEqual(self.ledger(), ledger)
        for table in GUID_TABLES:
            self.assertIsNone(self.rows(f"SELECT to_regclass('public.{table}') AS r")[0]["r"])

    def test_0031_lock_budget_on_a_router_backed_30_with_bounded_rows(self) -> None:
        rows = LOCK_BUDGET_ROWS
        self.assertTrue(1 <= rows <= LOCK_BUDGET_ROW_CEILING, rows)
        self.migrate_to_router_head()
        self.sql("INSERT INTO sites (site_id, name) VALUES ('lb-site', 'Lock budget')")
        self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, first_seen_at, last_seen_at) "
                 "SELECT 'lb-site:h' || g, 'h' || g, 'lb-site', 'h' || g, now(), now() FROM generate_series(1, :n) g",
                 n=rows)
        applied = self.ledger()
        monitor = create_engine(self.database_engine.url, isolation_level="AUTOCOMMIT", poolclass=NullPool)
        results: dict[str, Any] = {}

        def run(name: str, action) -> threading.Thread:
            def target() -> None:
                started = time.monotonic()
                try:
                    results[name] = ("ok", action(), time.monotonic() - started)
                except Exception as exc:  # recorded and asserted below
                    results[name] = ("error", exc, time.monotonic() - started)
            thread = threading.Thread(target=target, name=name, daemon=True)
            thread.start()
            return thread

        def reader() -> int:
            with monitor.connect() as connection:
                connection.exec_driver_sql(f"SET lock_timeout = '{READER_LOCK_TIMEOUT}'")
                return int(connection.exec_driver_sql("SELECT count(*) FROM control_tower_assets").scalar_one())

        try:
            migrator = run("migrator", lambda: migrate_database_schema(self.database_engine))
            lock_observed = False
            deadline = time.monotonic() + 60
            with monitor.connect() as connection:
                while migrator.is_alive() and time.monotonic() < deadline:
                    held = connection.exec_driver_sql(
                        "SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation "
                        "WHERE c.relname = 'control_tower_assets' AND l.mode = 'AccessExclusiveLock' AND l.granted"
                    ).scalar_one()
                    if held:
                        lock_observed = True
                        break
                    time.sleep(0.005)
            threads = [migrator]
            if lock_observed:
                # A second process starting during 0031 waits behind the advisory lock with the runner's own unchanged
                # default timeout and must still find a ready schema; a 1s-lock_timeout reader may wait or time out.
                threads.append(run("waiter", lambda: migrate_database_schema(self.database_engine)))
                threads.append(run("reader", reader))
            for thread in threads:
                thread.join(MIGRATION_LOCK_TIMEOUT_SECONDS + 120)
                self.assertFalse(thread.is_alive(), thread.name)
        finally:
            monitor.dispose()

        outcome, status, _elapsed = results["migrator"]
        self.assertEqual(outcome, "ok", status)
        self.assertEqual((status.state, status.current_version), ("ready", 31))
        # The budget claim needs the contended path: the migrator's ACCESS EXCLUSIVE lock must have been observed.
        self.assertTrue(lock_observed, "0031 finished before its ACCESS EXCLUSIVE lock was observed")
        outcome, waited, elapsed = results["waiter"]
        self.assertEqual(outcome, "ok", waited)
        self.assertEqual(waited.current_version, 31)
        self.assertLess(elapsed, MIGRATION_LOCK_TIMEOUT_SECONDS)
        outcome, read, _ = results["reader"]
        if outcome == "ok":
            self.assertEqual(read, rows)
        else:
            self.assertIsInstance(read, DBAPIError)
            self.assertEqual(getattr(read.orig, "pgcode", None) or getattr(read.orig, "sqlstate", None), "55P03")
        ledger = self.ledger()
        self.assertEqual(ledger[:30], applied)
        self.assertEqual((ledger[30]["version"], ledger[30]["name"], ledger[30]["checksum"]),
                         (31, "asset_guid", ASSET_GUID_SHA256))
        # The recorded apply time of 0031 stays inside the waiter's unchanged budget.
        self.assertLess(ledger[30]["execution_duration_ms"], int(MIGRATION_LOCK_TIMEOUT_SECONDS * 1000))
        counts = self.rows("SELECT count(*) AS n, count(DISTINCT asset_guid) AS d FROM control_tower_assets")[0]
        self.assertEqual((counts["n"], counts["d"]), (rows, rows))
        self.assertEqual(self.rows("SELECT count(*) AS n FROM asset_guid_issuances WHERE issuance = 'backfill'")[0]["n"],
                         rows)


if __name__ == "__main__":
    unittest.main()
