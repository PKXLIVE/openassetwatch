from __future__ import annotations

import hashlib
import os
import re
import threading
import unittest
from typing import Any
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.pool import NullPool

from app.schema_migrations import (
    MIGRATION_LOCK_ID,
    Migration,
    SchemaMigrationError,
    discover_migrations,
    migrate_database_schema,
    verify_database_schema,
)


ENABLED = os.getenv("OPENASSETWATCH_SCHEMA_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_schema_test_[0-9a-f]{16}$")


@unittest.skipUnless(
    ENABLED, "requires an explicitly isolated disposable PostgreSQL server"
)
class SchemaMigrationPostgresTests(unittest.TestCase):
    admin_engine: Engine
    database_engine: Engine
    database_name: str

    def setUp(self) -> None:
        source_url = os.environ["DATABASE_URL"]
        parsed = make_url(source_url)
        self.database_name = f"openassetwatch_schema_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        admin_url = parsed.set(database="postgres")
        database_url = parsed.set(database=self.database_name)
        self.admin_engine = create_engine(
            admin_url, isolation_level="AUTOCOMMIT", poolclass=NullPool
        )
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
        self.database_engine = create_engine(database_url, poolclass=NullPool)

    def tearDown(self) -> None:
        self.database_engine.dispose()
        if not DATABASE_NAME.fullmatch(self.database_name):
            self.fail("refusing to drop a database outside the disposable prefix")
        with self.admin_engine.connect() as connection:
            connection.execute(
                text(
                    """
                    SELECT pg_terminate_backend(pid)
                    FROM pg_stat_activity
                    WHERE datname = :database_name
                      AND pid <> pg_backend_pid()
                    """
                ),
                {"database_name": self.database_name},
            )
            connection.exec_driver_sql(f'DROP DATABASE "{self.database_name}"')
        self.admin_engine.dispose()

    # Columns migration 0012 adds to tables these upgrade tests snapshot, with
    # the value every upgraded row must hold: additive, no data rewrite.
    REVISION_COHERENCE_COLUMNS = {"findings": {"evidence_state": None}}

    def _preexisting(self, snapshot: Any) -> Any:
        """The snapshot without the columns 0012 added, asserting each holds its upgrade value."""

        def strip(table: str, row: dict[str, Any]) -> dict[str, Any]:
            added = self.REVISION_COHERENCE_COLUMNS.get(table, {})
            for column, value in added.items():
                self.assertIn(column, row, (table, column))
                self.assertEqual(row[column], value, (table, column))
            return {key: item for key, item in row.items() if key not in added}

        if isinstance(snapshot, dict) and all(isinstance(rows, list) for rows in snapshot.values()):
            return {table: [strip(table, row) for row in rows] for table, rows in snapshot.items()}
        return strip("findings", snapshot)

    def _without_asset_guid(self, snapshot: dict[str, list[dict[str, Any]]]) -> dict[str, list[dict[str, Any]]]:
        """The snapshot without the GUID 0031 backfilled, asserting each asset holds its own valid random GUID."""

        rows = snapshot["control_tower_assets"]
        guids = [row["asset_guid"] for row in rows]
        self.assertTrue(rows)
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", guid)
                            for guid in guids), guids)
        self.assertEqual(len(set(guids)), len(rows))
        return {**snapshot, "control_tower_assets": [{key: value for key, value in row.items() if key != "asset_guid"}
                                                     for row in rows]}

    def _ledger_through(self, version: int) -> list:
        with self.database_engine.connect() as connection:
            return connection.execute(
                text("SELECT * FROM oaw_schema_migrations WHERE version<=:v ORDER BY version"), {"v": version}).all()

    def _state_count(self) -> int:
        with self.database_engine.connect() as connection:
            exists = connection.execute(
                text("SELECT to_regclass('public.oaw_schema_migrations')")
            ).scalar_one()
            if exists is None:
                return 0
            return int(
                connection.execute(
                    text("SELECT COUNT(*) FROM public.oaw_schema_migrations")
                ).scalar_one()
            )

    def test_source_attempt_checks_round_trip_and_allow_only_reviewed_pairs(self) -> None:
        from sqlalchemy.exc import IntegrityError

        from app.schema_migrations import _actual_check_constraints, schema_contract

        migrations = discover_migrations()
        migrate_database_schema(self.database_engine, migrations=migrations[:16])
        table = "vulnerability_source_attempts"
        with self.database_engine.begin() as db:
            db.exec_driver_sql(migrations[16].sql)
            self.assertEqual(_actual_check_constraints(db)[table], schema_contract(migrations[:17]).check_constraints[table])
            # Copy the real checks without foreign keys so only the reason pair varies.
            db.exec_driver_sql("CREATE TEMP TABLE attempt_probe (LIKE vulnerability_source_attempts INCLUDING CONSTRAINTS)")
            allowed = {
                ("evaluated", "compared"), ("evaluated", "no-candidate"),
                ("inconclusive", "insufficient-evidence"), ("failed", "evaluation-failed"),
            }
            statement = text("""
                INSERT INTO attempt_probe
                    (site_id, component_id, run_id, activation_id, observation_digest,
                     observed_at, outcome, reason_code, finished_at)
                VALUES ('s','c','r','a',repeat('a',64),now(),:outcome,:reason,now())
            """)
            for outcome in ("evaluated", "failed", "inconclusive", "unknown"):
                for reason in ("compared", "no-candidate", "insufficient-evidence", "evaluation-failed", "unknown"):
                    with self.subTest(outcome=outcome, reason=reason):
                        values = {"outcome": outcome, "reason": reason}
                        if (outcome, reason) in allowed:
                            db.execute(statement, values)
                        else:
                            with self.assertRaises(IntegrityError) as refused, db.begin_nested():
                                db.execute(statement, values)
                            self.assertEqual(refused.exception.orig.pgcode, "23514")
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM attempt_probe").scalar_one(), 4)

    def test_source_attempt_upgrade_from_populated_16(self) -> None:
        original = discover_migrations()[:16]
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=original).current_version, 16)
        with self.database_engine.begin() as db:
            db.exec_driver_sql("UPDATE advisor_configuration SET revision=9")
            db.exec_driver_sql("""
                INSERT INTO vulnerability_evaluation_runs
                (run_id, trigger_type, engine_version, status, started_at, completed_at)
                VALUES ('existing-run','fixture','fixture','completed',now(),now())
            """)
            before = db.exec_driver_sql("SELECT * FROM vulnerability_evaluation_runs").all()
        from sqlalchemy import event

        def interrupt_marker(conn, cursor, statement, parameters, context, executemany):
            if "INSERT INTO public.oaw_schema_migrations" in statement:
                raise RuntimeError("controlled interruption after source attempt DDL")

        event.listen(self.database_engine, "before_cursor_execute", interrupt_marker)
        try:
            with self.assertRaises(SchemaMigrationError) as failure:
                migrate_database_schema(self.database_engine)
            self.assertEqual(failure.exception.code, "migration-application-failed")
        finally:
            event.remove(self.database_engine, "before_cursor_execute", interrupt_marker)
        self.assertEqual(self._state_count(), 16)
        with self.database_engine.connect() as db:
            self.assertIsNone(db.exec_driver_sql("SELECT to_regclass('public.vulnerability_source_attempts')").scalar())
            self.assertEqual(db.exec_driver_sql("SELECT * FROM vulnerability_evaluation_runs").all(), before)
        first = migrate_database_schema(self.database_engine)
        self.assertEqual(first.current_version, 31)
        self.assertEqual(migrate_database_schema(self.database_engine), first)
        with self.database_engine.begin() as db:
            self.assertEqual(db.exec_driver_sql("SELECT * FROM vulnerability_evaluation_runs").all(), before)
            self.assertEqual(db.exec_driver_sql("SELECT revision FROM advisor_configuration").scalar_one(), 9)
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM vulnerability_source_attempts").scalar_one(), 0)

    def test_advisor_upgrade_preserves_policy_and_rejects_invalid_pairs(self) -> None:
        from sqlalchemy.exc import IntegrityError

        migrations = discover_migrations()
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations[:13]).current_version, 13)
        migrate_database_schema(self.database_engine)
        with self.database_engine.begin() as connection:
            self.assertEqual(tuple(connection.exec_driver_sql(
                "SELECT provider, model, revision FROM advisor_configuration"
            ).one()), ("demo", None, 1))
            for invalid in ("provider='hosted'", "provider='openai-compatible'", "model='wrong'",
                            "provider='openai-compatible', model=''", "revision=0", "singleton=false"):
                with self.assertRaises(IntegrityError), connection.begin_nested():
                    connection.exec_driver_sql("UPDATE advisor_configuration SET " + invalid)
            connection.exec_driver_sql("UPDATE advisor_configuration SET revision=2")
        migrate_database_schema(self.database_engine)
        with self.database_engine.connect() as connection:
            self.assertEqual(connection.exec_driver_sql("SELECT revision FROM advisor_configuration").scalar_one(), 2)

    def test_new_workflows_upgrade_from_v1_without_rewriting_history(self):
        before = migrate_database_schema(self.database_engine, migrations=discover_migrations()[:20])
        self.assertEqual(before.current_version, 20)
        with self.database_engine.begin() as db:
            db.exec_driver_sql("INSERT INTO sites (site_id,name) VALUES ('prior-v1','Existing V1')")
            previous = db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all()
            history = db.exec_driver_sql("SELECT * FROM oaw_schema_migrations ORDER BY version").all()
        upgraded = migrate_database_schema(self.database_engine)
        self.assertEqual(upgraded.current_version, 31)
        self.assertEqual(migrate_database_schema(self.database_engine), upgraded)
        with self.database_engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all(), previous)
            self.assertEqual(db.exec_driver_sql(
                "SELECT * FROM oaw_schema_migrations WHERE version<=20 ORDER BY version").all(), history)
            for table in ("asset_duplicate_candidates", "remediation_retest_requests",
                          "remediation_notification_settings"):
                self.assertEqual(db.exec_driver_sql(f"SELECT count(*) FROM {table}").scalar_one(), 0)

    def test_my_work_upgrades_from_23_rolls_back_an_interrupted_apply_and_replays(self):
        from sqlalchemy import event

        migrations = discover_migrations()
        self.assertEqual([item.identifier for item in migrations[20:24]],
                         ["0021_asset_duplicates", "0022_remediation_retests", "0023_remediation_notifications", "0024_my_work"])
        through_my_work = migrations[:24]
        before = migrate_database_schema(self.database_engine, migrations=migrations[:23])
        self.assertEqual(before.current_version, 23)
        with self.database_engine.begin() as db:
            db.exec_driver_sql("INSERT INTO sites (site_id,name) VALUES ('prior-v23','Existing V23')")
            previous = db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all()
            history = db.exec_driver_sql("SELECT * FROM oaw_schema_migrations ORDER BY version").all()
        self.assertEqual([row.version for row in history], list(range(1, 24)))

        def interrupt_marker(conn, cursor, statement, parameters, context, executemany):
            if "INSERT INTO public.oaw_schema_migrations" in statement:
                raise RuntimeError("controlled interruption after My Work DDL")

        # An apply interrupted before its ledger row rolls back as a whole: no My Work table, no ledger change.
        event.listen(self.database_engine, "before_cursor_execute", interrupt_marker)
        try:
            with self.assertRaises(SchemaMigrationError) as failure:
                migrate_database_schema(self.database_engine, migrations=through_my_work)
            self.assertEqual(failure.exception.code, "migration-application-failed")
        finally:
            event.remove(self.database_engine, "before_cursor_execute", interrupt_marker)
        self.assertEqual(self._state_count(), 23)
        with self.database_engine.connect() as db:
            for table in ("my_work_assignments", "my_work_assignment_events"):
                self.assertIsNone(db.exec_driver_sql(f"SELECT to_regclass('public.{table}')").scalar())
            self.assertEqual(db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all(), previous)
            self.assertEqual(db.exec_driver_sql("SELECT * FROM oaw_schema_migrations ORDER BY version").all(), history)

        # The restarted upgrade applies 0024 alone, and a rerun changes nothing.
        upgraded = migrate_database_schema(self.database_engine, migrations=through_my_work)
        self.assertEqual(upgraded.current_version, 24)
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=through_my_work), upgraded)
        self.assertEqual(self._state_count(), 24)
        with self.database_engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all(), previous)
            self.assertEqual(db.exec_driver_sql(
                "SELECT * FROM oaw_schema_migrations WHERE version<=23 ORDER BY version").all(), history)
            self.assertEqual(tuple(db.exec_driver_sql(
                "SELECT version, name, checksum FROM oaw_schema_migrations WHERE version=24").one()),
                (24, "my_work", migrations[23].checksum))
            for table in ("my_work_assignments", "my_work_assignment_events"):
                self.assertEqual(db.exec_driver_sql(f"SELECT count(*) FROM {table}").scalar_one(), 0)
        status = verify_database_schema(self.database_engine, through_my_work)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (24, 0, "compatible"))

    def test_asset_ownership_upgrades_from_24_rolls_back_an_interrupted_apply_and_replays(self):
        from sqlalchemy import event

        from app.schema_migrations import _actual_check_constraints, _actual_columns, _actual_indexes, schema_contract

        migrations = discover_migrations()
        self.assertEqual([item.identifier for item in migrations[23:26]],
                         ["0024_my_work", "0025_asset_ownership", "0026_suppression_review"])
        through_ownership = migrations[:25]
        ownership_tables = ("asset_owner_sets", "asset_owner_links", "asset_owner_events")
        before = migrate_database_schema(self.database_engine, migrations=migrations[:24])
        self.assertEqual(before.current_version, 24)
        with self.database_engine.begin() as db:
            db.exec_driver_sql("INSERT INTO sites (site_id,name) VALUES ('prior-v24','Existing V24')")
            previous = db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all()
            history = db.exec_driver_sql("SELECT * FROM oaw_schema_migrations ORDER BY version").all()
        self.assertEqual([row.version for row in history], list(range(1, 25)))
        self.assertEqual(tuple(history[-1][:2]), (24, "my_work"))

        def interrupt_marker(conn, cursor, statement, parameters, context, executemany):
            if "INSERT INTO public.oaw_schema_migrations" in statement:
                raise RuntimeError("controlled interruption after asset ownership DDL")

        # An apply interrupted before its ledger row rolls back as a whole: no ownership table, no ledger change.
        event.listen(self.database_engine, "before_cursor_execute", interrupt_marker)
        try:
            with self.assertRaises(SchemaMigrationError) as failure:
                migrate_database_schema(self.database_engine, migrations=through_ownership)
            self.assertEqual(failure.exception.code, "migration-application-failed")
        finally:
            event.remove(self.database_engine, "before_cursor_execute", interrupt_marker)
        self.assertEqual(self._state_count(), 24)
        with self.database_engine.connect() as db:
            for table in ownership_tables:
                self.assertIsNone(db.exec_driver_sql(f"SELECT to_regclass('public.{table}')").scalar())
            self.assertEqual(db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all(), previous)
            self.assertEqual(db.exec_driver_sql("SELECT * FROM oaw_schema_migrations ORDER BY version").all(), history)

        # The restarted upgrade applies 0025 alone, and a rerun changes nothing.
        upgraded = migrate_database_schema(self.database_engine, migrations=through_ownership)
        self.assertEqual(upgraded.current_version, 25)
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=through_ownership), upgraded)
        self.assertEqual(self._state_count(), 25)
        contract = schema_contract(through_ownership)
        previous_contract = schema_contract(migrations[:24])
        self.assertEqual(set(contract.columns) - set(previous_contract.columns), set(ownership_tables))
        with self.database_engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all(), previous)
            self.assertEqual(db.exec_driver_sql(
                "SELECT * FROM oaw_schema_migrations WHERE version<=24 ORDER BY version").all(), history)
            self.assertEqual(tuple(db.exec_driver_sql(
                "SELECT version, name, checksum FROM oaw_schema_migrations WHERE version=25").one()),
                (25, "asset_ownership", migrations[24].checksum))
            # The applied ownership schema is exactly the declared one: columns, checks and indexes.
            columns = _actual_columns(db)
            checks = _actual_check_constraints(db)
            indexes = _actual_indexes(db)
            for table in ownership_tables:
                self.assertEqual(set(columns[table]), set(contract.columns[table]), table)
                for name, expected in contract.columns[table].items():
                    actual = columns[table][name]
                    if expected.default == "serial-sequence":
                        self.assertTrue(actual[3].startswith("nextval("), f"{table}.{name}")
                        actual = (*actual[:3], "serial-sequence")
                    self.assertEqual(actual, (expected.data_type, expected.nullable, expected.maximum_length, expected.default),
                                     f"{table}.{name}")
                self.assertEqual(checks.get(table, set()), set(contract.check_constraints.get(table, frozenset())), table)
                self.assertEqual(db.exec_driver_sql(f"SELECT count(*) FROM {table}").scalar_one(), 0)
            declared = {name: value for name, value in contract.indexes.items() if name not in previous_contract.indexes}
            self.assertTrue(declared)
            self.assertEqual({name: indexes.get(name) for name in declared}, declared)
            for table in ("my_work_assignments", "my_work_assignment_events"):
                self.assertEqual(db.exec_driver_sql(f"SELECT count(*) FROM {table}").scalar_one(), 0)
        status = verify_database_schema(self.database_engine, through_ownership)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (25, 0, "compatible"))

        # The full upgrade then applies the serially placed 0026 and later migrations and leaves 0001-0025 and their rows unchanged.
        ledger = self._ledger_through(25)
        final = migrate_database_schema(self.database_engine)
        self.assertEqual(final.current_version, 31)
        self.assertEqual(migrate_database_schema(self.database_engine), final)
        self.assertEqual(self._state_count(), 31)
        self.assertEqual(self._ledger_through(25), ledger)
        with self.database_engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all(), previous)
            for table in ownership_tables:
                self.assertEqual(db.exec_driver_sql(f"SELECT count(*) FROM {table}").scalar_one(), 0)
        status = verify_database_schema(self.database_engine)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (31, 0, "compatible"))

    def test_migration_25_to_26_preserves_populated_ownership_rows(self):
        from sqlalchemy import event
        from sqlalchemy.exc import DBAPIError, IntegrityError

        from app.operator_access import unknown_account_hash
        from app.schema_migrations import _actual_check_constraints, _actual_columns, _actual_indexes

        migrations = discover_migrations()[:26]
        self.assertEqual([item.identifier for item in migrations[24:]],
                         ["0025_asset_ownership", "0026_suppression_review"])
        ownership_tables = ("asset_owner_sets", "asset_owner_links", "asset_owner_events")
        suppression_tables = ("suppression_review_subjects", "suppression_reviews", "suppression_review_events")
        before = migrate_database_schema(self.database_engine, migrations=migrations[:25])
        self.assertEqual(before.current_version, 25)

        owner_a, owner_b, admin = (f"opr_{digit * 32}" for digit in "abc")
        link_a, link_b, link_c = (f"aol_{digit * 32}" for digit in "123")

        def digest(label: str) -> str:
            return hashlib.sha256(label.encode()).hexdigest()

        # Real version-25 rows: operators, inventory assets, owner sets, active and removed links, and the full event
        # history behind them, including a role change and history for an asset inventory no longer holds.
        with self.database_engine.begin() as db:
            db.execute(text("INSERT INTO sites (site_id,name) VALUES ('site-own','Ownership V25')"))
            for operator_id, username, administrator in ((owner_a, "owner-a", False), (owner_b, "owner-b", False),
                                                         (admin, "owner-admin", True)):
                db.execute(text("""
                    INSERT INTO operator_accounts (operator_id, username, display_name, password_hash, status,
                        administrator, must_change_password, revision, created_at, updated_at, password_changed_at)
                    VALUES (:id, :username, :username, :hash, 'active', :administrator, false, 1,
                        '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
                """), {"id": operator_id, "username": username, "hash": unknown_account_hash(),
                       "administrator": administrator})
            db.execute(text("""
                INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, first_seen_at, last_seen_at)
                VALUES ('own-key-1', 'own-asset-1', 'site-own', 'own-host-1', '2026-01-02T00:00:00Z',
                        '2026-01-02T00:00:00Z'),
                       ('own-key-2', 'own-asset-2', 'site-own', 'own-host-2', '2026-01-02T00:00:00Z',
                        '2026-01-02T00:00:00Z')
            """))
            db.execute(text("""
                INSERT INTO asset_owner_sets (site_id, asset_id, revision, base_revision, updated_at)
                VALUES ('site-own', 'own-asset-1', 4, 0, '2026-01-06T00:00:00Z'),
                       ('site-own', 'own-asset-2', 1, 0, '2026-01-07T00:00:00Z')
            """))
            db.execute(text("""
                INSERT INTO asset_owner_links (link_id, site_id, asset_id, owner_id, role, state, source, reason,
                    assigned_by, assigned_at, removed_by, removed_at)
                VALUES (:a, 'site-own', 'own-asset-1', :owner_a, 'accountable', 'active', 'operator', 'Primary owner',
                        :admin, '2026-01-03T00:00:00Z', NULL, NULL),
                       (:b, 'site-own', 'own-asset-1', :owner_b, 'responsible', 'removed', 'operator', 'Cover shift',
                        :admin, '2026-01-05T00:00:00Z', :admin, '2026-01-06T00:00:00Z'),
                       (:c, 'site-own', 'own-asset-2', :owner_b, 'stakeholder', 'active', 'operator', 'Informed lead',
                        :admin, '2026-01-07T00:00:00Z', NULL, NULL)
            """), {"a": link_a, "b": link_b, "c": link_c, "owner_a": owner_a, "owner_b": owner_b, "admin": admin})
            history = (
                ("own-asset-1", link_a, 1, "assigned", owner_a, "responsible", None, "2026-01-03T00:00:00Z"),
                ("own-asset-1", link_a, 2, "role_changed", owner_a, "accountable", "responsible",
                 "2026-01-04T00:00:00Z"),
                ("own-asset-1", link_b, 3, "assigned", owner_b, "responsible", None, "2026-01-05T00:00:00Z"),
                ("own-asset-1", link_b, 4, "removed", owner_b, "responsible", "responsible", "2026-01-06T00:00:00Z"),
                ("own-asset-2", link_c, 1, "assigned", owner_b, "stakeholder", None, "2026-01-07T00:00:00Z"),
                ("retired-asset", f"aol_{'9' * 32}", 1, "assigned", owner_a, "informed", None,
                 "2026-01-01T12:00:00Z"),
            )
            for asset_id, link_id, revision, action, owner_id, role, previous_role, occurred_at in history:
                db.execute(text("""
                    INSERT INTO asset_owner_events (site_id, asset_id, link_id, revision, action, owner_id, role,
                        previous_role, reason, actor_id, actor_role, occurred_at, idempotency_digest, payload_digest)
                    VALUES ('site-own', :asset, :link, :revision, :action, :owner, :role, :previous, 'Ownership change',
                        :actor, 'administrator', :at, :key, :payload)
                """), {"asset": asset_id, "link": link_id, "revision": revision, "action": action, "owner": owner_id,
                       "role": role, "previous": previous_role, "actor": admin, "at": occurred_at,
                       "key": digest(f"key:{asset_id}:{revision}"), "payload": digest(f"payload:{asset_id}:{revision}")})

        def snapshot() -> dict[str, Any]:
            with self.database_engine.connect() as db:
                def rows(sql: str) -> list[tuple[Any, ...]]:
                    return [tuple(row) for row in db.exec_driver_sql(sql).all()]

                columns, checks, indexes = _actual_columns(db), _actual_check_constraints(db), _actual_indexes(db)
                return {
                    "sites": rows("SELECT * FROM sites ORDER BY site_id"),
                    "operators": rows("SELECT * FROM operator_accounts ORDER BY operator_id"),
                    "assets": rows("SELECT * FROM control_tower_assets ORDER BY asset_key"),
                    "sets": rows("SELECT * FROM asset_owner_sets ORDER BY site_id, asset_id"),
                    "links": rows("SELECT * FROM asset_owner_links ORDER BY link_id"),
                    "events": rows("SELECT * FROM asset_owner_events ORDER BY event_id"),
                    "relationships": rows("""
                        SELECT l.link_id, l.state, l.role, owner.username, assigner.username, remover.username,
                               s.revision, s.base_revision, c.asset_key, c.hostname
                        FROM asset_owner_links l
                        JOIN asset_owner_sets s USING (site_id, asset_id)
                        JOIN control_tower_assets c USING (site_id, asset_id)
                        JOIN operator_accounts owner ON owner.operator_id = l.owner_id
                        JOIN operator_accounts assigner ON assigner.operator_id = l.assigned_by
                        LEFT JOIN operator_accounts remover ON remover.operator_id = l.removed_by
                        ORDER BY l.link_id
                    """),
                    "event_links": rows("""
                        SELECT e.asset_id, e.revision, e.action, e.link_id, l.state
                        FROM asset_owner_events e LEFT JOIN asset_owner_links l USING (link_id)
                        ORDER BY e.site_id, e.asset_id, e.revision
                    """),
                    "event_sequence": rows(
                        "SELECT last_value, is_called FROM asset_owner_events_event_id_seq"),
                    "columns": {table: columns[table] for table in ownership_tables},
                    "checks": {table: checks.get(table, set()) for table in ownership_tables},
                    "indexes": {name: value for name, value in indexes.items()
                                if name.startswith(("uq_asset_owner_", "idx_asset_owner_"))},
                    "constraints": rows("""
                        SELECT conrelid::regclass::text, conname, contype, pg_get_constraintdef(oid)
                        FROM pg_constraint
                        WHERE conrelid IN ('asset_owner_sets'::regclass, 'asset_owner_links'::regclass,
                                           'asset_owner_events'::regclass)
                          AND contype IN ('p', 'u', 'f')
                        ORDER BY 1, 2
                    """),
                    "triggers": rows("""
                        SELECT tgrelid::regclass::text, tgname, pg_get_triggerdef(oid), tgenabled
                        FROM pg_trigger
                        WHERE NOT tgisinternal AND tgrelid = 'asset_owner_events'::regclass
                        ORDER BY tgname
                    """),
                }

        populated = snapshot()
        self.assertEqual([len(populated[key]) for key in ("sets", "links", "events")], [2, 3, 6])
        self.assertEqual(len(populated["relationships"]), 3)
        self.assertEqual(len(populated["triggers"]), 2)
        self.assertTrue(populated["indexes"])
        ledger = self._ledger_through(25)
        self.assertEqual([row.version for row in ledger], list(range(1, 26)))

        def interrupt_marker(conn, cursor, statement, parameters, context, executemany):
            if "INSERT INTO public.oaw_schema_migrations" in statement:
                raise RuntimeError("controlled interruption after suppression review DDL")

        # An interrupted 0026 apply rolls back as a whole and leaves every populated ownership row untouched.
        event.listen(self.database_engine, "before_cursor_execute", interrupt_marker)
        try:
            with self.assertRaises(SchemaMigrationError) as failure:
                migrate_database_schema(self.database_engine, migrations=migrations)
            self.assertEqual(failure.exception.code, "migration-application-failed")
        finally:
            event.remove(self.database_engine, "before_cursor_execute", interrupt_marker)
        self.assertEqual(self._state_count(), 25)
        self.assertEqual(self._ledger_through(26), ledger)
        with self.database_engine.connect() as db:
            for table in suppression_tables:
                self.assertIsNone(db.exec_driver_sql(f"SELECT to_regclass('public.{table}')").scalar())
        self.assertEqual(snapshot(), populated)

        # The restarted upgrade applies 0026 alone; it and every replay leave rows, links, history and schema intact.
        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)
        self.assertEqual(upgraded.current_version, 26)
        self.assertEqual(snapshot(), populated)
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations), upgraded)
        self.assertEqual(self._state_count(), 26)
        self.assertEqual(self._ledger_through(25), ledger)
        self.assertEqual(snapshot(), populated)
        with self.database_engine.connect() as db:
            self.assertEqual(tuple(db.exec_driver_sql(
                "SELECT version, name, checksum FROM oaw_schema_migrations WHERE version=26").one()),
                (26, "suppression_review", migrations[25].checksum))
            for table in suppression_tables:
                self.assertEqual(db.exec_driver_sql(f"SELECT count(*) FROM {table}").scalar_one(), 0)
        status = verify_database_schema(self.database_engine, migrations=migrations)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (26, 0, "compatible"))

        # The preserved rows still carry the version-25 guarantees after the upgrade.
        with self.assertRaises(DBAPIError):
            with self.database_engine.begin() as db:
                db.execute(text("UPDATE asset_owner_events SET reason = 'Rewritten' WHERE asset_id = 'own-asset-1'"))
        with self.assertRaises(IntegrityError):
            with self.database_engine.begin() as db:
                db.execute(text("""
                    INSERT INTO asset_owner_links (link_id, site_id, asset_id, owner_id, role, state, source, reason,
                        assigned_by, assigned_at)
                    VALUES (:link, 'site-own', 'own-asset-1', :owner, 'accountable', 'active', 'operator',
                        'Second accountable', :admin, '2026-01-08T00:00:00Z')
                """), {"link": f"aol_{'4' * 32}", "owner": owner_b, "admin": admin})
        self.assertEqual(snapshot(), populated)
        # Links and the owner set follow their asset out of inventory; the event history outlives them.
        with self.database_engine.begin() as db:
            db.execute(text("DELETE FROM control_tower_assets WHERE asset_key = 'own-key-2'"))
        after_removal = snapshot()
        self.assertEqual(after_removal["sets"], [row for row in populated["sets"] if row[1] != "own-asset-2"])
        self.assertEqual(after_removal["links"], [row for row in populated["links"] if row[0] != link_c])
        self.assertEqual(after_removal["events"], populated["events"])

    def test_source_retirement_upgrades_from_27_rolls_back_an_interrupted_apply_and_replays(self):
        from sqlalchemy import event

        from app.schema_migrations import _actual_check_constraints, _actual_columns, _actual_indexes, schema_contract

        # Bounded to the chain through 0028: P's provisional 0029 has its own direct populated upgrade proof below.
        migrations = discover_migrations()[:28]
        self.assertEqual([item.identifier for item in migrations[26:]], ["0027_web_monitoring", "0028_source_retirement"])
        retirement_tables = ("source_retirement_events", "source_retirement_refusals")
        before = migrate_database_schema(self.database_engine, migrations=migrations[:27])
        self.assertEqual(before.current_version, 27)
        with self.database_engine.begin() as db:
            db.exec_driver_sql("INSERT INTO sites (site_id,name) VALUES ('prior-v27','Existing V27')")
            previous = db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all()
            history = db.exec_driver_sql("SELECT * FROM oaw_schema_migrations ORDER BY version").all()
        self.assertEqual([row.version for row in history], list(range(1, 28)))
        self.assertEqual(tuple(history[-1][:2]), (27, "web_monitoring"))

        def interrupt_marker(conn, cursor, statement, parameters, context, executemany):
            if "INSERT INTO public.oaw_schema_migrations" in statement:
                raise RuntimeError("controlled interruption after source retirement DDL")

        # An apply interrupted before its ledger row rolls back as a whole: no retirement table, no ledger change.
        event.listen(self.database_engine, "before_cursor_execute", interrupt_marker)
        try:
            with self.assertRaises(SchemaMigrationError) as failure:
                migrate_database_schema(self.database_engine, migrations=migrations)
            self.assertEqual(failure.exception.code, "migration-application-failed")
        finally:
            event.remove(self.database_engine, "before_cursor_execute", interrupt_marker)
        self.assertEqual(self._state_count(), 27)
        with self.database_engine.connect() as db:
            for table in retirement_tables:
                self.assertIsNone(db.exec_driver_sql(f"SELECT to_regclass('public.{table}')").scalar())
            self.assertEqual(db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all(), previous)
            self.assertEqual(db.exec_driver_sql("SELECT * FROM oaw_schema_migrations ORDER BY version").all(), history)

        # The restarted upgrade applies 0028 alone, and a rerun changes nothing.
        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)
        self.assertEqual(upgraded.current_version, 28)
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations), upgraded)
        self.assertEqual(self._state_count(), 28)
        contract = schema_contract(migrations)
        previous_contract = schema_contract(migrations[:27])
        self.assertEqual(set(contract.columns) - set(previous_contract.columns), set(retirement_tables))
        with self.database_engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all(), previous)
            self.assertEqual(db.exec_driver_sql(
                "SELECT * FROM oaw_schema_migrations WHERE version<=27 ORDER BY version").all(), history)
            self.assertEqual(tuple(db.exec_driver_sql(
                "SELECT version, name, checksum FROM oaw_schema_migrations WHERE version=28").one()),
                (28, "source_retirement", migrations[27].checksum))
            # The applied retirement schema is exactly the declared one: columns, checks and indexes.
            columns = _actual_columns(db)
            checks = _actual_check_constraints(db)
            indexes = _actual_indexes(db)
            for table in retirement_tables:
                self.assertEqual(set(columns[table]), set(contract.columns[table]), table)
                for name, expected in contract.columns[table].items():
                    actual = columns[table][name]
                    if expected.default == "serial-sequence":
                        self.assertTrue(actual[3].startswith("nextval("), f"{table}.{name}")
                        actual = (*actual[:3], "serial-sequence")
                    self.assertEqual(actual, (expected.data_type, expected.nullable, expected.maximum_length, expected.default),
                                     f"{table}.{name}")
                self.assertEqual(checks.get(table, set()), set(contract.check_constraints.get(table, frozenset())), table)
                self.assertEqual(db.exec_driver_sql(f"SELECT count(*) FROM {table}").scalar_one(), 0)
            declared = {name: value for name, value in contract.indexes.items() if name not in previous_contract.indexes}
            self.assertTrue(declared)
            self.assertEqual({name: indexes.get(name) for name in declared}, declared)
            for table in ("asset_owner_sets", "asset_owner_links", "asset_owner_events", "suppression_review_subjects",
                          "suppression_reviews", "suppression_review_events", "web_monitor_watches", "web_monitor_captures",
                          "web_monitor_events"):
                self.assertEqual(db.exec_driver_sql(f"SELECT count(*) FROM {table}").scalar_one(), 0)
        status = verify_database_schema(self.database_engine, migrations=migrations)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (28, 0, "compatible"))

    def test_license_policy_upgrades_from_populated_28_rolls_back_an_interrupted_apply_and_replays(self):
        from sqlalchemy import event

        from app.schema_migrations import _actual_check_constraints, _actual_columns, _actual_indexes, schema_contract

        migrations = discover_migrations()
        self.assertEqual([item.identifier for item in migrations[26:]],
                         ["0027_web_monitoring", "0028_source_retirement", "0029_license_policy", "0030_router_connectors",
                          "0031_asset_guid"])
        license_tables = ("license_policy_revisions", "license_policy_evaluations", "license_policy_findings",
                          "license_policy_finding_events")
        license_functions = ("license_policy_revision_guard", "license_policy_revision_insert_guard",
                             "license_policy_finding_guard", "license_policy_append_only")
        through_license = migrations[:29]
        before = migrate_database_schema(self.database_engine, migrations=migrations[:28])
        self.assertEqual(before.current_version, 28)
        # Populate the database at 28, including the append-only journals 0028 added, so the upgrade runs over real rows.
        source_key = "connector:prior.collector:cdn"
        with self.database_engine.begin() as db:
            db.exec_driver_sql("INSERT INTO sites (site_id,name) VALUES ('prior-v28','Existing V28')")
            db.exec_driver_sql(
                "INSERT INTO source_retirement_events (site_id,source_key,revision,action,reason,actor_id,actor_role,"
                "request_id,request_sha256,recorded_at) VALUES ('prior-v28',%(key)s,1,'retired',"
                "'retired before the upgrade','opr_prior','administrator','prior-upgrade-0001',%(digest)s,"
                "'2026-12-01T00:00:00+00:00')", {"key": source_key, "digest": "a" * 64})
            db.exec_driver_sql(
                "INSERT INTO source_retirement_refusals (site_id,source_key,retirement_revision,route_name,"
                "submission_sha256,item_count,refused_at) VALUES ('prior-v28',%(key)s,1,'canonical.ingest',%(digest)s,3,"
                "'2026-12-01T00:01:00+00:00')", {"key": source_key, "digest": "b" * 64})

        def snapshot():
            with self.database_engine.connect() as db:
                return {table: db.exec_driver_sql(f"SELECT * FROM {table} ORDER BY 1, 2, 3").all()
                        for table in ("sites", "source_retirement_events", "source_retirement_refusals")}

        previous = snapshot()
        self.assertEqual([len(rows) for rows in previous.values()], [1, 1, 1])
        with self.database_engine.connect() as db:
            history = db.exec_driver_sql("SELECT * FROM oaw_schema_migrations ORDER BY version").all()
        self.assertEqual([row.version for row in history], list(range(1, 29)))
        self.assertEqual(tuple(history[-1][:2]), (28, "source_retirement"))

        def interrupt_marker(conn, cursor, statement, parameters, context, executemany):
            if "INSERT INTO public.oaw_schema_migrations" in statement:
                raise RuntimeError("controlled interruption after license policy DDL")

        # An apply interrupted before its ledger row rolls back as a whole: no license table, function or ledger change.
        event.listen(self.database_engine, "before_cursor_execute", interrupt_marker)
        try:
            with self.assertRaises(SchemaMigrationError) as failure:
                migrate_database_schema(self.database_engine, migrations=through_license)
            self.assertEqual(failure.exception.code, "migration-application-failed")
        finally:
            event.remove(self.database_engine, "before_cursor_execute", interrupt_marker)
        self.assertEqual(self._state_count(), 28)
        with self.database_engine.connect() as db:
            for table in license_tables:
                self.assertIsNone(db.exec_driver_sql(f"SELECT to_regclass('public.{table}')").scalar())
            for function in license_functions:
                self.assertIsNone(db.exec_driver_sql(f"SELECT to_regproc('public.{function}')").scalar())
            self.assertEqual(db.exec_driver_sql("SELECT * FROM oaw_schema_migrations ORDER BY version").all(), history)
        self.assertEqual(snapshot(), previous)

        # The restarted upgrade applies 0029 alone, and a rerun changes nothing.
        upgraded = migrate_database_schema(self.database_engine, migrations=through_license)
        self.assertEqual(upgraded.current_version, 29)
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=through_license), upgraded)
        self.assertEqual(self._state_count(), 29)
        contract = schema_contract(through_license)
        previous_contract = schema_contract(migrations[:28])
        self.assertEqual(set(contract.columns) - set(previous_contract.columns), set(license_tables))
        self.assertEqual(snapshot(), previous)
        with self.database_engine.connect() as db:
            self.assertEqual(db.exec_driver_sql(
                "SELECT * FROM oaw_schema_migrations WHERE version<=28 ORDER BY version").all(), history)
            self.assertEqual(tuple(db.exec_driver_sql(
                "SELECT version, name, checksum FROM oaw_schema_migrations WHERE version=29").one()),
                (29, "license_policy", migrations[28].checksum))
            # The applied license policy schema is exactly the declared one: columns, checks and indexes.
            columns = _actual_columns(db)
            checks = _actual_check_constraints(db)
            indexes = _actual_indexes(db)
            for table in license_tables:
                self.assertEqual(set(columns[table]), set(contract.columns[table]), table)
                for name, expected in contract.columns[table].items():
                    actual = columns[table][name]
                    if expected.default == "serial-sequence":
                        self.assertTrue(actual[3].startswith("nextval("), f"{table}.{name}")
                        actual = (*actual[:3], "serial-sequence")
                    self.assertEqual(actual, (expected.data_type, expected.nullable, expected.maximum_length, expected.default),
                                     f"{table}.{name}")
                self.assertEqual(checks.get(table, set()), set(contract.check_constraints.get(table, frozenset())), table)
                self.assertEqual(db.exec_driver_sql(f"SELECT count(*) FROM {table}").scalar_one(), 0)
            declared = {name: value for name, value in contract.indexes.items() if name not in previous_contract.indexes}
            self.assertTrue(declared)
            self.assertEqual({name: indexes.get(name) for name in declared}, declared)
            for function in license_functions:
                self.assertIsNotNone(db.exec_driver_sql(f"SELECT to_regproc('public.{function}')").scalar())
        # The prior journals stay append-only after the upgrade.
        with self.assertRaises(Exception):
            with self.database_engine.begin() as db:
                db.exec_driver_sql("DELETE FROM source_retirement_events WHERE site_id='prior-v28'")
        self.assertEqual(snapshot(), previous)
        status = verify_database_schema(self.database_engine, through_license)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (29, 0, "compatible"))
        # The current head then applies on top, leaving the license policy ledger row and prior rows unchanged.
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations).current_version, 31)
        self.assertEqual(snapshot(), previous)
        with self.database_engine.connect() as db:
            self.assertEqual(tuple(db.exec_driver_sql(
                "SELECT version, name, checksum FROM oaw_schema_migrations WHERE version=29").one()),
                (29, "license_policy", migrations[28].checksum))
        status = verify_database_schema(self.database_engine)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (31, 0, "compatible"))

    def test_exclusion_events_preserve_prior_ledger(self):
        before = migrate_database_schema(self.database_engine, migrations=discover_migrations()[:19])
        self.assertEqual(before.current_version, 19)
        with self.database_engine.begin() as db:
            db.exec_driver_sql("INSERT INTO sites (site_id,name) VALUES ('prior','Earlier')")
            db.exec_driver_sql("""
                INSERT INTO nvd_supplemental_history
                (site_id,match_id,asset_id,component_id,source_sequence,source_digest,
                 source_as_of,assessed_at,evidence_digest,configuration,evidence_json)
                VALUES ('prior','m','a','c','1',repeat('a',64),now(),now(),repeat('b',64),'unknown','{}')
            """)
            previous = db.exec_driver_sql("SELECT * FROM nvd_supplemental_history").all()
            history = db.exec_driver_sql("SELECT * FROM oaw_schema_migrations ORDER BY version").all()
        for _ in range(2):
            self.assertEqual(migrate_database_schema(self.database_engine).current_version, 31)
            with self.database_engine.connect() as db:
                self.assertEqual(db.exec_driver_sql("SELECT * FROM nvd_supplemental_history").all(), previous)
                self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM exclusion_events").scalar_one(), 0)
                self.assertEqual(db.exec_driver_sql(
                    "SELECT * FROM oaw_schema_migrations WHERE version<=19 ORDER BY version").all(), history)

    def test_nvd_history_preserves_schema_18_and_replays(self) -> None:
        before = migrate_database_schema(self.database_engine, migrations=discover_migrations()[:18])
        self.assertEqual(before.current_version, 18)

        def prior_rows(db):
            return (
                db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all(),
                db.exec_driver_sql("SELECT * FROM sbom_declarations ORDER BY site_id, asset_key, artifact, digest").all(),
                db.exec_driver_sql("SELECT * FROM sbom_events ORDER BY site_id, asset_key, artifact, generation").all(),
                db.exec_driver_sql("SELECT * FROM oaw_schema_migrations WHERE version <= 18 ORDER BY version").all(),
            )

        with self.database_engine.begin() as db:
            db.exec_driver_sql("INSERT INTO sites (site_id, name) VALUES ('nvd-old', 'Existing site')")
            db.exec_driver_sql("""
                INSERT INTO sbom_declarations
                    (site_id, asset_key, artifact, digest, format, document_key, revision, payload)
                VALUES ('nvd-old', 'asset', repeat('a',64), repeat('b',64), 'CycloneDX', repeat('c',64), 1, '{}')
            """)
            db.exec_driver_sql("""
                INSERT INTO sbom_events (site_id, asset_key, artifact, generation, digest, action, operator_id)
                VALUES ('nvd-old', 'asset', repeat('a',64), 1, repeat('b',64), 'import', 'operator')
            """)
            original = prior_rows(db)
            self.assertIsNone(db.exec_driver_sql("SELECT to_regclass('public.nvd_supplemental_history')").scalar_one())

        after = migrate_database_schema(self.database_engine)
        self.assertEqual(after.current_version, 31)
        self.assertEqual(after.state, "ready")
        with self.database_engine.connect() as db:
            self.assertEqual(prior_rows(db), original)
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM nvd_supplemental_history").scalar_one(), 0)
            self.assertIsNotNone(db.exec_driver_sql("SELECT to_regclass('public.idx_nvd_history_match')").scalar_one())
            marker = db.exec_driver_sql("SELECT * FROM oaw_schema_migrations WHERE version=19").one()
        self.assertEqual(migrate_database_schema(self.database_engine), after)
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as db:
            self.assertEqual(prior_rows(db), original)
            self.assertEqual(db.exec_driver_sql("SELECT * FROM oaw_schema_migrations WHERE version=19").one(), marker)
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM nvd_supplemental_history").scalar_one(), 0)

    def test_sbom_upgrade_preserves_schema_17_and_replays(self) -> None:
        before = migrate_database_schema(self.database_engine, migrations=discover_migrations()[:17])
        self.assertEqual(before.current_version, 17)
        with self.database_engine.begin() as db:
            db.exec_driver_sql("INSERT INTO sites (site_id, name) VALUES ('sbom-old', 'Existing site')")
            original = db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all()
        after = migrate_database_schema(self.database_engine)
        self.assertEqual(after.current_version, 31)
        self.assertEqual(migrate_database_schema(self.database_engine), after)
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("SELECT * FROM sites ORDER BY site_id").all(), original)
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM sbom_declarations").scalar_one(), 0)
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM sbom_events").scalar_one(), 0)

    def test_fresh_database_and_repeated_migration_are_idempotent(self) -> None:
        first = migrate_database_schema(self.database_engine)
        second = migrate_database_schema(self.database_engine)

        self.assertEqual(first.state, "ready")
        self.assertEqual(first.current_version, 31)
        self.assertEqual(second, first)
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as connection:
            table_count = int(
                connection.execute(
                    text(
                        """
                        SELECT COUNT(*)
                        FROM information_schema.tables
                        WHERE table_schema = 'public'
                        """
                    )
                ).scalar_one()
            )
        self.assertGreaterEqual(table_count, 50)

    def test_existing_compatible_schema_is_adopted_without_data_loss(self) -> None:
        migration = discover_migrations()[0]
        with self.database_engine.begin() as connection:
            connection.exec_driver_sql(migration.sql)
            connection.execute(
                text(
                    "INSERT INTO sites (site_id, name) "
                    "VALUES ('schema-adoption-site', 'Schema Adoption Site')"
                )
            )
            connection.exec_driver_sql("DROP TABLE public.oaw_schema_migrations")
            historical_additions = {
                "collector_inventory_submissions": ("collector_guid",),
                "collectors": (
                    "collector_guid",
                    "deployment_id",
                    "deployment_json",
                    "labels_json",
                    "supported_capabilities_json",
                    "enabled_capabilities_json",
                    "last_submission_id",
                ),
                "agent_enrollments": ("identity_status",),
                "local_inventory_collections": (
                    "observation_batch_id",
                    "observation_source",
                    "observed_at",
                    "delivery_state",
                    "confidence",
                ),
                "control_tower_assets": (
                    "observation_batch_id",
                    "observation_source",
                    "observed_at",
                    "delivery_state",
                    "confidence",
                ),
                "finding_evaluation_runs": ("scope_sensor_id",),
                "findings": (
                    "previous_rule_version",
                    "rule_version_changed_at",
                    "engine_version",
                    "evaluated_at",
                ),
                "risk_factors": ("evidence_ref", "match_id"),
                "advisory_version_ranges": ("introduced_unbounded",),
            }
            for table_name, column_names in historical_additions.items():
                for column_name in column_names:
                    connection.exec_driver_sql(
                        f"ALTER TABLE public.{table_name} "
                        f"DROP COLUMN {column_name} CASCADE"
                    )

        status = migrate_database_schema(self.database_engine)

        self.assertEqual(status.state, "ready")
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as connection:
            preserved = connection.execute(
                text(
                    "SELECT name FROM sites "
                    "WHERE site_id = 'schema-adoption-site'"
                )
            ).scalar_one()
        self.assertEqual(preserved, "Schema Adoption Site")
        with self.database_engine.connect() as connection:
            restored_count = int(
                connection.execute(
                    text(
                        """
                        SELECT COUNT(*)
                        FROM information_schema.columns
                        WHERE table_schema = 'public'
                          AND (
                              (table_name = 'collectors'
                               AND column_name = 'deployment_json')
                              OR (table_name = 'risk_factors'
                                  AND column_name = 'match_id')
                              OR (table_name = 'advisory_version_ranges'
                                  AND column_name = 'introduced_unbounded')
                          )
                        """
                    )
                ).scalar_one()
            )
        self.assertEqual(restored_count, 3)

    def test_incompatible_existing_schema_is_rejected_without_baselining(self) -> None:
        with self.database_engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE TABLE public.sites "
                "(site_id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
            )

        with self.assertRaises(SchemaMigrationError) as raised:
            migrate_database_schema(self.database_engine)

        self.assertEqual(raised.exception.code, "schema-column-incompatible")
        self.assertEqual(self._state_count(), 0)

    def test_conflicting_index_keys_and_predicates_are_rejected(self) -> None:
        migrate_database_schema(self.database_engine)
        with self.database_engine.begin() as connection:
            connection.exec_driver_sql("DROP INDEX public.idx_assets_primary_ip")
            connection.exec_driver_sql(
                "CREATE INDEX idx_assets_primary_ip ON assets (mac_address)"
            )

        with self.assertRaises(SchemaMigrationError) as wrong_keys:
            verify_database_schema(self.database_engine)
        self.assertEqual(wrong_keys.exception.code, "schema-index-incompatible")

        with self.database_engine.begin() as connection:
            connection.exec_driver_sql("DROP INDEX public.idx_assets_primary_ip")
            connection.exec_driver_sql(
                "CREATE INDEX idx_assets_primary_ip ON assets (primary_ip)"
            )
            connection.exec_driver_sql(
                "DROP INDEX public.idx_advisories_known_exploited"
            )
            connection.exec_driver_sql(
                "CREATE INDEX idx_advisories_known_exploited "
                "ON advisories (known_exploited, current)"
            )

        with self.assertRaises(SchemaMigrationError) as missing_predicate:
            verify_database_schema(self.database_engine)
        self.assertEqual(
            missing_predicate.exception.code, "schema-index-incompatible"
        )

    def test_defaults_validated_checks_and_public_foreign_keys_are_required(
        self,
    ) -> None:
        migrate_database_schema(self.database_engine)
        with self.database_engine.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE collector_inventory_submissions "
                "ALTER COLUMN id DROP DEFAULT"
            )
        with self.assertRaises(SchemaMigrationError) as missing_default:
            verify_database_schema(self.database_engine)
        self.assertEqual(
            missing_default.exception.code, "schema-column-incompatible"
        )

        with self.database_engine.begin() as connection:
            connection.exec_driver_sql("CREATE SCHEMA attacker_defaults")
            connection.exec_driver_sql(
                "CREATE SEQUENCE attacker_defaults.untrusted_id_seq"
            )
            connection.exec_driver_sql(
                "ALTER TABLE collector_inventory_submissions "
                "ALTER COLUMN id SET DEFAULT "
                "nextval('attacker_defaults.untrusted_id_seq'::regclass)"
            )
        with self.assertRaises(SchemaMigrationError) as wrong_sequence:
            verify_database_schema(self.database_engine)
        self.assertEqual(
            wrong_sequence.exception.code, "schema-column-incompatible"
        )

        with self.database_engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE SEQUENCE public.unowned_inventory_submission_id_seq"
            )
            connection.exec_driver_sql(
                "ALTER TABLE collector_inventory_submissions "
                "ALTER COLUMN id SET DEFAULT "
                "nextval('public.unowned_inventory_submission_id_seq'::regclass)"
            )
        with self.assertRaises(SchemaMigrationError) as unowned_sequence:
            verify_database_schema(self.database_engine)
        self.assertEqual(
            unowned_sequence.exception.code, "schema-column-incompatible"
        )

        with self.database_engine.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE collector_inventory_submissions "
                "ALTER COLUMN id SET DEFAULT "
                "nextval('collector_inventory_submissions_id_seq'::regclass) + 1"
            )
        with self.assertRaises(SchemaMigrationError) as altered_expression:
            verify_database_schema(self.database_engine)
        self.assertEqual(
            altered_expression.exception.code, "schema-column-incompatible"
        )

        with self.database_engine.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE collector_inventory_submissions "
                "ALTER COLUMN id SET DEFAULT "
                "nextval('collector_inventory_submissions_id_seq'::regclass)"
            )
            connection.exec_driver_sql(
                "ALTER TABLE agent_enrollments "
                "DROP CONSTRAINT agent_enrollments_agent_type_check"
            )
            connection.exec_driver_sql(
                "ALTER TABLE agent_enrollments ADD CONSTRAINT "
                "agent_enrollments_agent_type_check CHECK "
                "(agent_type IN ('endpoint-agent', 'network-sensor')) NOT VALID"
            )
        with self.assertRaises(SchemaMigrationError) as unvalidated_check:
            verify_database_schema(self.database_engine)
        self.assertEqual(
            unvalidated_check.exception.code, "schema-check-incompatible"
        )

        with self.database_engine.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE agent_enrollments VALIDATE CONSTRAINT "
                "agent_enrollments_agent_type_check"
            )
            connection.exec_driver_sql(
                "ALTER TABLE agent_enrollments "
                "DROP CONSTRAINT agent_enrollments_site_id_fkey"
            )
            connection.exec_driver_sql("CREATE SCHEMA attacker_schema")
            connection.exec_driver_sql(
                "CREATE TABLE attacker_schema.sites "
                "(site_id TEXT PRIMARY KEY)"
            )
            connection.exec_driver_sql(
                "ALTER TABLE agent_enrollments ADD CONSTRAINT "
                "agent_enrollments_site_id_fkey FOREIGN KEY (site_id) "
                "REFERENCES attacker_schema.sites(site_id)"
            )
        with self.assertRaises(SchemaMigrationError) as wrong_schema:
            verify_database_schema(self.database_engine)
        self.assertEqual(
            wrong_schema.exception.code, "schema-foreign-key-incompatible"
        )

    def test_failed_migration_rolls_back_and_is_not_marked_applied(self) -> None:
        sql = (
            "CREATE TABLE migration_rollback_probe "
            "(probe_id INTEGER PRIMARY KEY);\n"
            "SELECT 1 / 0;\n"
        )
        migration = Migration(
            version=1,
            name="rollback_probe",
            checksum=hashlib.sha256(sql.encode("utf-8")).hexdigest(),
            sql=sql,
        )

        with self.assertRaises(SchemaMigrationError) as raised:
            migrate_database_schema(self.database_engine, migrations=(migration,))

        self.assertEqual(raised.exception.code, "migration-application-failed")
        self.assertEqual(self._state_count(), 0)
        with self.database_engine.connect() as connection:
            exists = connection.execute(
                text("SELECT to_regclass('public.migration_rollback_probe')")
            ).scalar_one()
        self.assertIsNone(exists)

    def test_checksum_mismatch_and_unknown_applied_version_fail_closed(self) -> None:
        migrate_database_schema(self.database_engine)
        original = discover_migrations()[0]
        changed = Migration(
            version=original.version,
            name=original.name,
            checksum="f" * 64,
            sql=original.sql,
        )
        with self.assertRaises(SchemaMigrationError) as mismatch:
            verify_database_schema(self.database_engine, migrations=(changed,))
        self.assertEqual(mismatch.exception.code, "migration-checksum-mismatch")

        with self.database_engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO oaw_schema_migrations (
                        version, name, checksum, execution_duration_ms,
                        application_version, minimum_application_version
                    ) VALUES (:version, 'unknown', :checksum, 0, '0.1.0', '0.1.0')
                    """
                ),
                # A version after every known migration.
                {"checksum": "a" * 64, "version": max(m.version for m in discover_migrations()) + 1},
            )
        with self.assertRaises(SchemaMigrationError) as unknown:
            verify_database_schema(self.database_engine)
        self.assertEqual(unknown.exception.code, "unknown-applied-version")

    def test_concurrent_migrators_serialize_and_record_once(self) -> None:
        barrier = threading.Barrier(2)
        results: list[object] = []

        def migrate() -> None:
            barrier.wait(timeout=5)
            try:
                results.append(migrate_database_schema(self.database_engine))
            except BaseException as exc:  # surfaced in the parent assertion.
                results.append(exc)

        workers = [threading.Thread(target=migrate) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=30)

        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual(len(results), 2)
        self.assertTrue(all(isinstance(item, type(results[0])) for item in results))
        self.assertTrue(all(getattr(item, "state", None) == "ready" for item in results))
        self.assertEqual(self._state_count(), 31)

    def test_version_one_database_upgrades_through_canonical_ingestion(self) -> None:
        migrations = discover_migrations()
        first = migrate_database_schema(self.database_engine, migrations=(migrations[0],))

        self.assertEqual(first.current_version, 1)
        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)

        self.assertEqual(upgraded.state, "ready")
        self.assertEqual(upgraded.current_version, 31)
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as connection:
            tables = {
                connection.execute(text("SELECT to_regclass('public.endpoint_agent_enrollments')")).scalar_one(),
                connection.execute(text("SELECT to_regclass('public.endpoint_agent_credentials')")).scalar_one(),
                connection.execute(text("SELECT to_regclass('public.endpoint_agent_identity_audit_events')")).scalar_one(),
                connection.execute(text("SELECT to_regclass('public.endpoint_agent_inventory_batches')")).scalar_one(),
                connection.execute(text("SELECT to_regclass('public.canonical_inventory_collections')")).scalar_one(),
                connection.execute(text("SELECT to_regclass('public.canonical_asset_authority')")).scalar_one(),
            }
        self.assertNotIn(None, tables)

    def test_version_two_database_upgrades_to_canonical_ingestion(self) -> None:
        migrations = discover_migrations()
        version_two = migrate_database_schema(
            self.database_engine,
            migrations=migrations[:2],
        )

        self.assertEqual(version_two.current_version, 2)
        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)

        self.assertEqual(upgraded.current_version, 31)
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as connection:
            tables = {
                connection.execute(text("SELECT to_regclass('public.canonical_ingestion_sources')")).scalar_one(),
                connection.execute(text("SELECT to_regclass('public.canonical_inventory_collections')")).scalar_one(),
                connection.execute(text("SELECT to_regclass('public.canonical_asset_authority')")).scalar_one(),
                connection.execute(text("SELECT to_regclass('public.legacy_submission_mappings')")).scalar_one(),
                connection.execute(text("SELECT to_regclass('public.ingestion_compatibility_events')")).scalar_one(),
            }
        self.assertNotIn(None, tables)

    def test_version_three_database_upgrades_to_native_source_presence(self) -> None:
        migrations = discover_migrations()
        version_three = migrate_database_schema(
            self.database_engine,
            migrations=migrations[:3],
        )

        self.assertEqual(version_three.current_version, 3)
        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)

        self.assertEqual(upgraded.current_version, 31)
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as connection:
            tables = {
                connection.execute(
                    text("SELECT to_regclass('public.component_source_snapshots')")
                ).scalar_one(),
                connection.execute(
                    text("SELECT to_regclass('public.component_collection_sources')")
                ).scalar_one(),
                connection.execute(
                    text("SELECT to_regclass('public.component_source_presence')")
                ).scalar_one(),
            }
        self.assertNotIn(None, tables)

    def test_version_four_database_upgrades_to_finding_work_tracking(self) -> None:
        migrations = discover_migrations()
        version_four = migrate_database_schema(
            self.database_engine,
            migrations=migrations[:4],
        )
        self.assertEqual(version_four.current_version, 4)
        finding_id = "fnd_" + "1" * 32
        with self.database_engine.begin() as connection:
            connection.execute(
                text("INSERT INTO sites (site_id, name) VALUES ('upgrade-site', 'Upgrade Site')")
            )
            connection.execute(
                text(
                    """
                    INSERT INTO finding_evaluation_runs (
                        run_id, trigger_type, ruleset_version, status, started_at
                    ) VALUES ('frun_upgrade', 'test', 'oaw.findings.v1', 'completed', NOW())
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO findings (
                        finding_id, dedupe_key, rule_id, rule_version,
                        engine_version, category,
                        subject_type, site_id, title, description, recommendation,
                        severity, confidence, status, evidence_freshness,
                        first_seen_at, last_seen_at, evaluated_at,
                        last_evaluation_run_id
                    ) VALUES (
                        :finding_id, :dedupe_key, 'unknown-asset', 1,
                        'oaw.findings.v1', 'inventory',
                        'site', 'upgrade-site', 't', 'd', 'r', 'low', 0.5,
                        'active', 'fresh', NOW(), NOW(), NOW(), 'frun_upgrade'
                    )
                    """
                ),
                {"finding_id": finding_id, "dedupe_key": "fdk_" + "1" * 64},
            )
            before = dict(
                connection.execute(
                    text("SELECT * FROM findings WHERE finding_id = :f"),
                    {"f": finding_id},
                ).mappings().one()
            )

        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)

        self.assertEqual(upgraded.current_version, 31)
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as connection:
            after = dict(
                connection.execute(
                    text("SELECT * FROM findings WHERE finding_id = :f"),
                    {"f": finding_id},
                ).mappings().one()
            )
            for table in ("finding_work_items", "finding_work_references", "finding_work_events"):
                self.assertIsNotNone(
                    connection.execute(
                        text("SELECT to_regclass(:name)"), {"name": f"public.{table}"}
                    ).scalar_one()
                )
                self.assertEqual(
                    connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one(),
                    0,
                )
            triggers = set(
                connection.execute(
                    text(
                        """
                        SELECT tgrelid::regclass::text || ':' || tgname FROM pg_trigger
                        WHERE tgrelid IN (
                            'public.finding_work_events'::regclass,
                            'public.finding_work_items'::regclass
                        )
                          AND NOT tgisinternal
                        """
                    )
                ).scalars()
            )
        self.assertEqual(self._preexisting(after), before)
        self.assertEqual(
            triggers,
            {
                "finding_work_events:trg_finding_work_events_append_only",
                "finding_work_events:trg_finding_work_events_no_truncate",
                "finding_work_items:trg_finding_work_items_cascade_only_delete",
            },
        )
        repeated = migrate_database_schema(self.database_engine, migrations=migrations)
        self.assertEqual(repeated, upgraded)

    def test_version_five_database_upgrades_to_finding_decision_layer(self) -> None:
        migrations = discover_migrations()
        version_five = migrate_database_schema(self.database_engine, migrations=migrations[:5])
        self.assertEqual(version_five.current_version, 5)
        finding_id = "fnd_" + "5" * 32
        with self.database_engine.begin() as connection:
            connection.execute(
                text("INSERT INTO sites (site_id, name) VALUES ('upgrade-site', 'Upgrade Site')")
            )
            connection.execute(
                text(
                    """
                    INSERT INTO finding_evaluation_runs (
                        run_id, trigger_type, ruleset_version, status, started_at
                    ) VALUES ('frun_upgrade5', 'test', 'oaw.findings.v1', 'completed', NOW())
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO findings (
                        finding_id, dedupe_key, rule_id, rule_version,
                        engine_version, category, subject_type, site_id, title,
                        description, recommendation, severity, confidence, status,
                        evidence_freshness, first_seen_at, last_seen_at,
                        evaluated_at, last_evaluation_run_id
                    ) VALUES (
                        :finding_id, :dedupe_key, 'unknown-asset', 1,
                        'oaw.findings.v1', 'inventory', 'site', 'upgrade-site', 't',
                        'd', 'r', 'low', 0.5, 'active', 'fresh', NOW(), NOW(),
                        NOW(), 'frun_upgrade5'
                    )
                    """
                ),
                {"finding_id": finding_id, "dedupe_key": "fdk_" + "5" * 64},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO finding_work_items (
                        work_item_id, finding_id, site_id, work_status, revision,
                        created_principal, created_actor_label, created_at, updated_at
                    ) VALUES (
                        :work_item_id, :finding_id, 'upgrade-site', 'open', 1,
                        'api-admin-token', 'alex', NOW(), NOW()
                    )
                    """
                ),
                {"work_item_id": "fwi_" + "5" * 32, "finding_id": finding_id},
            )
            before = {
                table: [dict(row) for row in connection.execute(text(f"SELECT * FROM {table} ORDER BY 1")).mappings()]
                for table in ("findings", "finding_work_items")
            }

        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)

        self.assertEqual(upgraded.current_version, 31)
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as connection:
            after = {
                table: [dict(row) for row in connection.execute(text(f"SELECT * FROM {table} ORDER BY 1")).mappings()]
                for table in ("findings", "finding_work_items")
            }
            for table in ("finding_decisions", "finding_decision_history"):
                self.assertEqual(
                    connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one(), 0
                )
            triggers = set(
                connection.execute(
                    text(
                        "SELECT tgname FROM pg_trigger "
                        "WHERE tgrelid = 'public.finding_decision_history'::regclass AND NOT tgisinternal"
                    )
                ).scalars()
            )
        self.assertEqual(self._preexisting(after), before)
        self.assertEqual(
            triggers,
            {"trg_finding_decision_history_append_only", "trg_finding_decision_history_no_truncate"},
        )
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations), upgraded)

    def test_version_six_database_upgrades_to_asset_importance(self) -> None:
        migrations = discover_migrations()
        version_six = migrate_database_schema(self.database_engine, migrations=migrations[:6])
        self.assertEqual(version_six.current_version, 6)
        finding_id = "fnd_" + "6" * 32
        with self.database_engine.begin() as connection:
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES ('upgrade-site', 'Upgrade Site')"))
            connection.execute(
                text(
                    """
                    INSERT INTO control_tower_assets (
                        asset_key, asset_id, site_id, hostname, first_seen_at, last_seen_at
                    ) VALUES ('upgrade-site:asset-a', 'asset-a', 'upgrade-site', 'db01', NOW(), NOW())
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO finding_evaluation_runs (
                        run_id, trigger_type, ruleset_version, status, started_at
                    ) VALUES ('frun_upgrade6', 'test', 'oaw.findings.v1', 'completed', NOW())
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO findings (
                        finding_id, dedupe_key, rule_id, rule_version,
                        engine_version, category, subject_type, site_id, asset_id, title,
                        description, recommendation, severity, confidence, status,
                        evidence_freshness, first_seen_at, last_seen_at,
                        evaluated_at, last_evaluation_run_id
                    ) VALUES (
                        :finding_id, :dedupe_key, 'vulnerable-component', 1,
                        'oaw.findings.v1', 'vulnerability', 'asset', 'upgrade-site', 'asset-a',
                        't', 'd', 'r', 'high', 0.95, 'active', 'fresh', NOW(), NOW(),
                        NOW(), 'frun_upgrade6'
                    )
                    """
                ),
                {"finding_id": finding_id, "dedupe_key": "fdk_" + "6" * 64},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO finding_decisions (
                        finding_id, site_id, schema_version, ruleset_version, decision_state,
                        decision_rule_id, action_band, urgency, severity, evidence_confidence,
                        evidence_confidence_value, evidence_freshness, exploitation_status,
                        exposure_state, asset_importance, uncertainty_present,
                        verification_required, prioritization_excluded, reason_codes,
                        evidence_references, input_digest, finding_evaluated_at, evaluated_at,
                        evaluation_run_id, revision
                    ) VALUES (
                        :finding_id, 'upgrade-site', 'oaw.decision.v1', 'oaw.decision.rules.v1',
                        'current', 'vulnerability-confirmed', 'plan', 'scheduled', 'high', 'high',
                        0.95, 'fresh', 'unknown', 'unknown', 'unknown', FALSE, FALSE, FALSE,
                        '["VULNERABILITY_CONFIRMED"]'::jsonb, '[]'::jsonb, :digest, NOW(), NOW(),
                        'frun_upgrade6', 1
                    )
                    """
                ),
                {"finding_id": finding_id, "digest": "a" * 64},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO finding_work_items (
                        work_item_id, finding_id, site_id, work_status, revision,
                        created_principal, created_actor_label, created_at, updated_at
                    ) VALUES (
                        :work_item_id, :finding_id, 'upgrade-site', 'open', 1,
                        'api-admin-token', 'alex', NOW(), NOW()
                    )
                    """
                ),
                {"work_item_id": "fwi_" + "6" * 32, "finding_id": finding_id},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO finding_work_events (
                        work_item_id, finding_id, site_id, revision, event_type, to_status,
                        finding_status, principal, actor_label, occurred_at
                    ) VALUES (
                        :work_item_id, :finding_id, 'upgrade-site', 1, 'created', 'open',
                        'active', 'api-admin-token', 'alex', NOW()
                    )
                    """
                ),
                {"work_item_id": "fwi_" + "6" * 32, "finding_id": finding_id},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO finding_evidence (
                        finding_id, evidence_ref, evidence_type, source, freshness, confidence, summary
                    ) VALUES (:finding_id, 'kevr_upgrade', 'kev-prioritization', 'kev', 'fresh', 1.0, 's')
                    """
                ),
                {"finding_id": finding_id},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO asset_risk_scores (
                        site_id, asset_id, score, band, formula_version, finding_count,
                        calculated_at, evaluation_run_id
                    ) VALUES ('upgrade-site', 'asset-a', 42, 'elevated', 'oaw.risk.v1', 1, NOW(), 'frun_upgrade6')
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO risk_factors (
                        subject_type, site_id, asset_id, finding_id, factor_type, category, label,
                        severity, confidence, freshness, base_weight, adjusted_weight, ordinal,
                        evaluation_run_id
                    ) VALUES (
                        'asset', 'upgrade-site', 'asset-a', :finding_id, 'finding', 'vulnerability', 'l',
                        'high', 0.95, 'fresh', 25.0, 25.0, 1, 'frun_upgrade6'
                    )
                    """
                ),
                {"finding_id": finding_id},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO finding_decision_history (
                        finding_id, site_id, revision, transition_cause, ruleset_version,
                        decision_state, action_band, urgency, reason_codes, input_digest,
                        finding_evaluated_at, evaluated_at, evaluation_run_id
                    ) VALUES (
                        :finding_id, 'upgrade-site', 1, 'initial', 'oaw.decision.rules.v1',
                        'current', 'plan', 'scheduled', '["VULNERABILITY_CONFIRMED"]'::jsonb,
                        :digest, NOW(), NOW(), 'frun_upgrade6'
                    )
                    """
                ),
                {"finding_id": finding_id, "digest": "a" * 64},
            )
        tables = (
            "sites",
            "control_tower_assets",
            "findings",
            "finding_evidence",
            "asset_risk_scores",
            "risk_factors",
            "finding_decisions",
            "finding_decision_history",
            "finding_work_items",
            "finding_work_events",
        )
        with self.database_engine.connect() as connection:
            before = {
                table: [dict(row) for row in connection.execute(text(f"SELECT * FROM {table} ORDER BY 1")).mappings()]
                for table in tables
            }

        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)

        self.assertEqual(upgraded.current_version, 31)
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as connection:
            after = {
                table: [dict(row) for row in connection.execute(text(f"SELECT * FROM {table} ORDER BY 1")).mappings()]
                for table in tables
            }
            # Stored decisions keep their original v1 ruleset identity.
            self.assertEqual(
                connection.execute(text("SELECT ruleset_version FROM finding_decisions")).scalar_one(),
                "oaw.decision.rules.v1",
            )
            for table in ("asset_importance_assignments", "asset_importance_events"):
                self.assertEqual(connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one(), 0)
            triggers = set(
                connection.execute(
                    text(
                        "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN ("
                        "'public.asset_importance_events'::regclass, "
                        "'public.asset_importance_assignments'::regclass)"
                    )
                ).scalars()
            )
        self.assertEqual(self._preexisting(self._without_asset_guid(after)), before)
        self.assertEqual(
            triggers,
            {
                "trg_asset_importance_events_append_only",
                "trg_asset_importance_events_no_truncate",
                "trg_asset_importance_assignments_cascade_only_delete",
            },
        )
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations), upgraded)
        with self.database_engine.connect() as connection:
            # A replay neither reissues nor changes a GUID.
            self.assertEqual([dict(row) for row in connection.execute(text(
                "SELECT * FROM control_tower_assets ORDER BY 1")).mappings()], after["control_tower_assets"])

    def test_version_seven_database_upgrades_to_finding_verification(self) -> None:
        self._populated_work_upgrade(7)

    def test_work_upgrade_rejects_missing_legacy_principal_check(self) -> None:
        migrations = discover_migrations()
        migrate_database_schema(self.database_engine, migrations=migrations[:14])
        with self.database_engine.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE finding_work_events DROP CONSTRAINT finding_work_events_principal_check"
            )
        with self.assertRaises(SchemaMigrationError) as refused:
            migrate_database_schema(self.database_engine, migrations=migrations)
        self.assertEqual(refused.exception.code, "schema-check-incompatible")
        self.assertEqual(self._state_count(), 14)

    def test_populated_work_upgrade_preserves_audit_and_detects_drift(self) -> None:
        self._populated_work_upgrade(14)
        with self.database_engine.begin() as connection:
            events = connection.exec_driver_sql(
                "SELECT principal, actor_label FROM finding_work_events ORDER BY revision"
            ).all()
            self.assertEqual([tuple(row) for row in events], [("api-admin-token", "alex")] * 2)
            connection.exec_driver_sql(
                "ALTER TABLE finding_work_events DROP CONSTRAINT finding_work_events_principal_check"
            )
        with self.assertRaises(SchemaMigrationError):
            verify_database_schema(self.database_engine)

    def _populated_work_upgrade(self, start: int) -> None:
        migrations = discover_migrations()
        original = migrate_database_schema(self.database_engine, migrations=migrations[:start])
        self.assertEqual(original.current_version, start)
        finding_id = "fnd_" + "7" * 32
        work_item_id = "fwi_" + "7" * 32
        with self.database_engine.begin() as connection:
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES ('upgrade-site', 'Upgrade Site')"))
            connection.execute(
                text(
                    "INSERT INTO control_tower_assets (asset_key, asset_id, site_id, first_seen_at, last_seen_at)"
                    " VALUES ('upgrade-site:asset-a', 'asset-a', 'upgrade-site', NOW(), NOW())"
                )
            )
            connection.execute(
                text(
                    "INSERT INTO finding_evaluation_runs (run_id, trigger_type, ruleset_version, status, started_at)"
                    " VALUES ('frun_upgrade7', 'test', 'oaw.findings.v1', 'completed', NOW())"
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO findings (
                        finding_id, dedupe_key, rule_id, rule_version, engine_version, category,
                        subject_type, site_id, asset_id, title, description, recommendation,
                        severity, confidence, status, evidence_freshness, first_seen_at,
                        last_seen_at, evaluated_at, last_evaluation_run_id
                    ) VALUES (
                        :finding_id, :dedupe_key, 'vulnerable-component', 2, 'oaw.findings.v1',
                        'vulnerability', 'asset', 'upgrade-site', 'asset-a', 't', 'd', 'r', 'high',
                        0.95, 'active', 'fresh', NOW(), NOW(), NOW(), 'frun_upgrade7'
                    )
                    """
                ),
                {"finding_id": finding_id, "dedupe_key": "fdk_" + "7" * 64},
            )
            connection.execute(
                text(
                    "INSERT INTO finding_evidence (finding_id, evidence_ref, evidence_type, source, freshness,"
                    " confidence, summary) VALUES (:f, 'vmt_upgrade', 'vulnerability-match', 'm', 'fresh', 1.0, 's')"
                ),
                {"f": finding_id},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO finding_work_items (
                        work_item_id, finding_id, site_id, work_status, revision,
                        created_principal, created_actor_label, created_at, updated_at
                    ) VALUES (:w, :f, 'upgrade-site', 'done', 2, 'api-admin-token', 'alex', NOW(), NOW())
                    """
                ),
                {"w": work_item_id, "f": finding_id},
            )
            for revision, event_type, from_status, to_status in ((1, "created", None, "open"), (2, "status_changed", "open", "done")):
                connection.execute(
                    text(
                        """
                        INSERT INTO finding_work_events (
                            work_item_id, finding_id, site_id, revision, event_type, from_status,
                            to_status, finding_status, principal, actor_label, occurred_at
                        ) VALUES (:w, :f, 'upgrade-site', :r, :e, :fs, :ts, 'active', 'api-admin-token', 'alex', NOW())
                        """
                    ),
                    {"w": work_item_id, "f": finding_id, "r": revision, "e": event_type, "fs": from_status, "ts": to_status},
                )
            connection.execute(
                text(
                    """
                    INSERT INTO asset_importance_assignments (
                        site_id, asset_id, importance, assignment_state, source, reason, revision,
                        principal, actor_label, created_at, reviewed_at, updated_at
                    ) VALUES ('upgrade-site', 'asset-a', 'high', 'assigned', 'operator', 'r', 1,
                              'api-admin-token', 'alex', NOW(), NOW(), NOW())
                    """
                )
            )
        tables = (
            "sites", "control_tower_assets", "findings", "finding_evidence",
            "finding_work_items", "finding_work_events", "asset_importance_assignments",
        )
        with self.database_engine.connect() as connection:
            before = {
                table: [dict(row) for row in connection.execute(text(f"SELECT * FROM {table} ORDER BY 1")).mappings()]
                for table in tables
            }

        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)

        self.assertEqual(upgraded.current_version, 31)
        self.assertEqual(self._state_count(), 31)
        with self.database_engine.connect() as connection:
            after = {
                table: [dict(row) for row in connection.execute(text(f"SELECT * FROM {table} ORDER BY 1")).mappings()]
                for table in tables
            }
            for table in (
                "finding_resolution_evidence",
                "finding_verification_baselines",
                "finding_verification_history",
                "finding_verification_runs",
            ):
                self.assertEqual(connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one(), 0)
            triggers = set(
                connection.execute(
                    text(
                        "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN ("
                        "'public.finding_resolution_evidence'::regclass, "
                        "'public.finding_verification_baselines'::regclass, "
                        "'public.finding_verification_history'::regclass, "
                        "'public.finding_verification_runs'::regclass)"
                    )
                ).scalars()
            )
        stripped = self._without_asset_guid(after)
        self.assertEqual(self._preexisting(stripped) if start == 7 else stripped, before)
        self.assertEqual(
            triggers,
            {
                "trg_finding_resolution_evidence_append_only",
                "trg_finding_resolution_evidence_no_truncate",
                "trg_finding_verification_baselines_append_only",
                "trg_finding_verification_baselines_no_truncate",
                "trg_finding_verification_history_append_only",
                "trg_finding_verification_history_no_truncate",
                "trg_finding_verification_runs_append_only",
                "trg_finding_verification_runs_no_truncate",
            },
        )
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations), upgraded)
        with self.database_engine.connect() as connection:
            # A replay neither reissues nor changes a GUID.
            self.assertEqual([dict(row) for row in connection.execute(text(
                "SELECT * FROM control_tower_assets ORDER BY 1")).mappings()], after["control_tower_assets"])

    def test_lock_contention_times_out_without_schema_change(self) -> None:
        with self.database_engine.connect() as blocker:
            blocker.execute(
                text("SELECT pg_advisory_lock(:lock_id)"),
                {"lock_id": MIGRATION_LOCK_ID},
            )
            blocker.commit()
            try:
                with self.assertRaises(SchemaMigrationError) as raised:
                    migrate_database_schema(
                        self.database_engine, lock_timeout_seconds=0.2
                    )
                self.assertEqual(
                    raised.exception.code, "migration-lock-timeout"
                )
            finally:
                blocker.execute(
                    text("SELECT pg_advisory_unlock(:lock_id)"),
                    {"lock_id": MIGRATION_LOCK_ID},
                )
                blocker.commit()

        with self.database_engine.connect() as connection:
            state_exists = connection.execute(
                text("SELECT to_regclass('public.oaw_schema_migrations')")
            ).scalar_one()
        self.assertIsNone(state_exists)
