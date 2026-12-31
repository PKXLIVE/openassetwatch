"""Gated PostgreSQL tests for the asset GUID migration 0031 and site-scoped identity resolution.

Runs only with OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1 and OPENASSETWATCH_ASSET_GUID_POSTGRES_TEST=1 against a
disposable server. Every test creates and drops its own database. The migration tests drive the packaged runner
directly; the identity tests ingest through the canonical pipeline and read through the real application over HTTP
with real operator sessions.
"""

from __future__ import annotations

import ast
import json
import os
import re
import secrets
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from app.schema_migrations import (
    SchemaMigrationError,
    discover_migrations,
    migrate_database_schema,
    verify_database_schema,
)
from tests import test_operator_access_postgres as operators

ENABLED = operators.ENABLED and os.getenv("OPENASSETWATCH_ASSET_GUID_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_guid_test_[0-9a-f]{16}$")
GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
MAC = "00:1a:2b:3c:4d:5e"
GUID_TABLES = ("asset_guid_issuances", "asset_identity_aliases")
GUID_FUNCTIONS = ("oaw_asset_identity_immutable", "oaw_asset_guid_issue", "oaw_asset_guid_issuances_append_only")
GATED_CLASSES = ("AssetGuidMigrationPostgresTests", "AssetIdentityPostgresTests")

# Fixture clock. The endpoint inventory contract accepts observed_at only inside [now - 30 days, now + 5 minutes] of
# the wall clock at validation time, so a fixed date ages out of the window. NOW follows the wall clock instead:
# three hours back, truncated to the hour. Every fixture time is NOW plus at most FIXTURE_SPAN (checked statically
# by FixtureClockTests), so each one stays at least an hour in the past and well inside the window.
FIXTURE_LAG = timedelta(hours=3)
FIXTURE_SPAN = timedelta(hours=2)


def fixture_now(current: datetime | None = None) -> datetime:
    current = (current or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return current.replace(minute=0, second=0, microsecond=0) - FIXTURE_LAG


def fixture_offsets(source: str) -> dict[str, timedelta]:
    """An upper bound of the time each gated test adds to NOW: the sum of every timedelta it builds.

    Each amount must be a literal or ``min(<expression>, <literal>)``; any other amount is refused, so a new offset
    cannot escape the bound unnoticed.
    """

    def amount(node: ast.expr) -> float:
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "min"
                and len(node.args) == 2 and isinstance(node.args[1], ast.Constant)):
            return node.args[1].value
        raise ValueError(f"unbounded fixture offset: {ast.unparse(node)}")

    offsets: dict[str, timedelta] = {}
    for cls in ast.parse(source).body:
        if not (isinstance(cls, ast.ClassDef) and cls.name in GATED_CLASSES):
            continue
        for test in cls.body:
            if not (isinstance(test, ast.FunctionDef) and test.name.startswith("test_")):
                continue
            total = timedelta()
            for call in ast.walk(test):
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "timedelta":
                    if call.args:
                        raise ValueError(f"positional timedelta in {test.name}")
                    total += timedelta(**{keyword.arg: amount(keyword.value) for keyword in call.keywords})
            offsets[f"{cls.name}.{test.name}"] = total
    return offsets


def endpoint_payload(batch: str, *, asset: str, hostname: str, ip: str, at: datetime) -> dict[str, Any]:
    return {
        "schema_version": "oaw.endpoint-inventory.v1", "inventory_batch_id": batch,
        "observed_at": at.isoformat(), "inventory_mode": "complete", "agent_version": "0.1.0",
        "platform": "linux", "architecture": "amd64",
        "assets": [{"asset_id": asset, "hostname": hostname, "os": "FictionalOS 1", "platform": "linux",
                    "interfaces": [{"name": "eth0", "mac_address": MAC.upper(),
                                    "ip_addresses": [{"address": ip, "family": "ipv4"}]}],
                    "evidence": [{"kind": "operating-system", "value": "FictionalOS 1"}],
                    "components": [{"component_type": "application", "ecosystem": "pypi",
                                    "name": "fictional-package", "version": "1.0.0",
                                    "purl": "pkg:pypi/fictional-package@1.0.0"}]}],
    }


IMPORTED_AT = datetime.now(timezone.utc)
NOW = fixture_now(IMPORTED_AT)


class FixtureClockTests(unittest.TestCase):
    """Ungated: the fixture clock follows the wall clock and every fixture time is one the contracts accept."""

    def test_now_follows_the_wall_clock_three_hours_back_on_the_hour(self) -> None:
        self.assertEqual(NOW, fixture_now(IMPORTED_AT))
        self.assertEqual((NOW.utcoffset(), NOW.minute, NOW.second, NOW.microsecond), (timedelta(0), 0, 0, 0))
        self.assertEqual(fixture_now(datetime(2026, 12, 31, 16, 59, 59, 999999, tzinfo=timezone.utc)),
                         datetime(2026, 12, 31, 13, tzinfo=timezone.utc))
        self.assertEqual(fixture_now(datetime(2027, 1, 1, 1, 30, tzinfo=timezone(timedelta(hours=5)))),
                         datetime(2026, 12, 31, 17, tzinfo=timezone.utc))

    def test_every_fixture_time_lies_inside_the_accepted_observation_window(self) -> None:
        from app.endpoint_agent_contracts import MAX_FUTURE_SKEW, MAX_INVENTORY_AGE, EndpointInventoryRequest

        offsets = fixture_offsets(Path(__file__).read_text(encoding="utf-8"))
        self.assertIn("AssetIdentityPostgresTests.test_late_collection_provenance_saturating_count_and_source_key_"
                      "survive_the_alias_cap", offsets)
        self.assertLessEqual(max(offsets.values()), FIXTURE_SPAN, offsets)
        # The span leaves every fixture time an hour in the past, and the lag a month of margin for a long suite.
        self.assertLessEqual(FIXTURE_SPAN + timedelta(hours=1), FIXTURE_LAG)
        self.assertLess(FIXTURE_LAG + timedelta(days=1), MAX_INVENTORY_AGE)
        current = datetime.now(timezone.utc)
        for offset in (timedelta(0), FIXTURE_SPAN):
            with self.subTest(offset=offset):
                at = NOW + offset
                self.assertTrue(current - MAX_INVENTORY_AGE <= at <= current + MAX_FUTURE_SKEW, at)
                parsed = EndpointInventoryRequest.model_validate(endpoint_payload(
                    "guid-endpoint-0901", asset="host-1", hostname="host-1", ip="192.0.2.10", at=at))
                self.assertEqual(parsed.observed_at, at)
        # A widened offset or an unbounded one is refused, never silently allowed. Every occurrence is replaced: the
        # first one is the text in this guard, which is not a gated test.
        source = Path(__file__).read_text(encoding="utf-8")
        widened = source.replace("later + timedelta(hours=1)", "later + timedelta(hours=9)")
        self.assertNotEqual(widened, source)
        self.assertGreater(max(fixture_offsets(widened).values()), FIXTURE_SPAN)
        with self.assertRaises(ValueError):
            fixture_offsets(source.replace("timedelta(minutes=min(offset, 2))", "timedelta(minutes=offset)"))


@unittest.skipUnless(ENABLED, "requires isolated disposable PostgreSQL and the asset GUID gate")
class AssetGuidMigrationPostgresTests(unittest.TestCase):
    admin_engine: Engine
    database_engine: Engine

    def setUp(self) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_guid_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(parsed.set(database="postgres"), isolation_level="AUTOCOMMIT",
                                          poolclass=NullPool)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
        self.database_engine = create_engine(parsed.set(database=self.database_name), poolclass=NullPool)

    def tearDown(self) -> None:
        self.database_engine.dispose()
        self.assertRegex(self.database_name, DATABASE_NAME)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'DROP DATABASE IF EXISTS "{self.database_name}" WITH (FORCE)')
        self.admin_engine.dispose()

    def rows(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        with self.database_engine.connect() as connection:
            return [dict(row) for row in connection.execute(text(sql), params).mappings()]

    def sql(self, statement: str, **params: Any) -> None:
        with self.database_engine.begin() as connection:
            connection.execute(text(statement), params)

    def populate_30(self) -> None:
        """A populated version-30 database (through the applied router connector 0030): two sites, assets with findings,
        an SBOM declaration and a merge."""

        self.sql("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A'), ('site-b', 'Site B')")
        for site, asset, hostname in (("site-a", "laptop-7", "laptop-7"), ("site-a", "mac-001a2b3c4d5e", None),
                                      ("site-a", "printer", "printer"), ("site-b", "laptop-7", "laptop-7")):
            self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, mac, first_seen_at, "
                     "last_seen_at) VALUES (:key, :asset, :site, :host, :mac, :now, :now)",
                     key=f"{site}:{asset}", asset=asset, site=site, host=hostname, mac=MAC, now=NOW)
        self.sql("INSERT INTO finding_evaluation_runs (run_id, trigger_type, ruleset_version, status, started_at) "
                 "VALUES ('run-1', 'test', 'v1', 'completed', :now)", now=NOW)
        self.sql("INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category, "
                 "subject_type, site_id, asset_id, title, description, recommendation, severity, confidence, status, "
                 "evidence_freshness, first_seen_at, last_seen_at, evaluated_at, last_evaluation_run_id) VALUES "
                 "('fnd_legacy', 'fdk_legacy', 'oaw.rule.patch-age', 1, 'oaw.findings.v1', 'hygiene', 'asset', "
                 "'site-a', 'laptop-7', 'T', 'D', 'R', 'medium', 0.9, 'active', 'fresh', :now, :now, :now, 'run-1')",
                 now=NOW)
        self.sql("INSERT INTO sbom_declarations (site_id, asset_key, artifact, digest, format, document_key, revision, "
                 "payload) VALUES ('site-a', 'site-a:laptop-7', repeat('a',64), repeat('b',64), 'CycloneDX', "
                 "repeat('c',64), 1, '{}')")

    def snapshot(self) -> dict[str, list[dict[str, Any]]]:
        return {table: self.rows(f"SELECT * FROM {table} ORDER BY 1, 2")
                for table in ("sites", "control_tower_assets", "findings", "sbom_declarations")}

    def test_populated_upgrade_rolls_back_an_interrupted_apply_then_backfills_once_and_replays(self) -> None:
        migrations = discover_migrations()
        self.assertEqual([item.identifier for item in migrations[28:]],
                         ["0029_license_policy", "0030_router_connectors", "0031_asset_guid"])
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations[:30]).current_version, 30)
        self.populate_30()
        before = self.snapshot()
        history = self.rows("SELECT * FROM oaw_schema_migrations ORDER BY version")
        self.assertEqual([row["version"] for row in history], list(range(1, 31)))

        def interrupt(conn, cursor, statement, parameters, context, executemany):
            if "INSERT INTO public.oaw_schema_migrations" in statement:
                raise RuntimeError("controlled interruption after the asset GUID DDL and backfill")

        event.listen(self.database_engine, "before_cursor_execute", interrupt)
        try:
            with self.assertRaises(SchemaMigrationError) as failure:
                migrate_database_schema(self.database_engine, migrations=migrations)
            self.assertEqual(failure.exception.code, "migration-application-failed")
        finally:
            event.remove(self.database_engine, "before_cursor_execute", interrupt)
        # The interrupted apply left nothing: no column, table, function, ledger row or changed asset.
        self.assertEqual(self.rows("SELECT column_name FROM information_schema.columns WHERE "
                                   "table_name = 'control_tower_assets' AND column_name = 'asset_guid'"), [])
        for table in GUID_TABLES:
            self.assertIsNone(self.rows(f"SELECT to_regclass('public.{table}') AS r")[0]["r"])
        for function in GUID_FUNCTIONS:
            self.assertIsNone(self.rows(f"SELECT to_regproc('public.{function}') AS r")[0]["r"])
        self.assertEqual(self.rows("SELECT * FROM oaw_schema_migrations ORDER BY version"), history)
        self.assertEqual(self.snapshot(), before)

        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)
        self.assertEqual(upgraded.current_version, 31)
        after = self.snapshot()
        assets = after["control_tower_assets"]
        # Every predecessor field of every row is identical; each asset gained one valid, unique GUID.
        self.assertEqual({**after, "control_tower_assets": [{k: v for k, v in row.items() if k != "asset_guid"}
                                                            for row in assets]}, before)
        guids = [row["asset_guid"] for row in assets]
        self.assertTrue(all(GUID.fullmatch(guid) for guid in guids), guids)
        self.assertEqual(len(set(guids)), len(assets))
        # The same asset ID in two sites is two assets with two GUIDs.
        laptops = {row["site_id"]: row["asset_guid"] for row in assets if row["asset_id"] == "laptop-7"}
        self.assertEqual(len(set(laptops.values())), 2)
        ledger = self.rows("SELECT asset_guid, site_id, asset_id, issuance FROM asset_guid_issuances ORDER BY 1")
        self.assertEqual(ledger, sorted(({"asset_guid": row["asset_guid"], "site_id": row["site_id"],
                                          "asset_id": row["asset_id"], "issuance": "backfill"} for row in assets),
                                        key=lambda row: row["asset_guid"]))
        self.assertEqual(self.rows("SELECT count(*) AS n FROM asset_identity_aliases")[0]["n"], 0)
        self.assertEqual(self.rows("SELECT * FROM oaw_schema_migrations WHERE version <= 30 ORDER BY version"),
                         history)
        self.assertEqual(self.rows("SELECT version, name, checksum FROM oaw_schema_migrations WHERE version = 31"),
                         [{"version": 31, "name": "asset_guid", "checksum": migrations[30].checksum}])

        # A replay applies nothing, and no GUID is reissued or changed.
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations), upgraded)
        self.assertEqual(self.snapshot(), after)
        self.assertEqual(len(self.rows("SELECT * FROM asset_guid_issuances")), len(assets))
        status = verify_database_schema(self.database_engine)
        self.assertEqual((status.current_version, status.pending_migration_count, status.compatibility_state),
                         (31, 0, "compatible"))

    def test_identity_is_immutable_issuance_is_append_only_and_a_guid_is_never_reissued(self) -> None:
        self.assertEqual(migrate_database_schema(self.database_engine).current_version, 31)
        self.sql("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A')")
        self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, first_seen_at, "
                 "last_seen_at) VALUES ('site-a:host-1', 'host-1', 'site-a', 'host-1', :now, :now)", now=NOW)
        first = self.rows("SELECT * FROM control_tower_assets")[0]
        self.assertRegex(first["asset_guid"], GUID)
        self.assertEqual(self.rows("SELECT asset_guid, asset_id, issuance FROM asset_guid_issuances"),
                         [{"asset_guid": first["asset_guid"], "asset_id": "host-1", "issuance": "creation"}])
        # A client-chosen GUID must still be a canonical random GUID, and never one already issued.
        for guid in ("not-a-guid", "00000000-0000-1000-8000-000000000000", first["asset_guid"]):
            with self.assertRaises(DBAPIError, msg=guid):
                self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, asset_guid, first_seen_at, "
                         "last_seen_at) VALUES ('site-a:host-x', 'host-x', 'site-a', :guid, :now, :now)",
                         guid=guid, now=NOW)
        for statement in ("UPDATE control_tower_assets SET asset_guid = gen_random_uuid()::text",
                          "UPDATE control_tower_assets SET asset_id = 'host-2'",
                          "UPDATE control_tower_assets SET asset_key = 'site-a:host-2'",
                          "UPDATE asset_guid_issuances SET issuance = 'backfill'",
                          "DELETE FROM asset_guid_issuances",
                          "TRUNCATE asset_guid_issuances"):
            with self.assertRaises(DBAPIError, msg=statement) as refused:
                self.sql(statement)
            self.assertEqual(refused.exception.orig.pgcode, "23514", statement)
        # Observed attributes still change; the GUID does not.
        self.sql("UPDATE control_tower_assets SET hostname = 'renamed', primary_ip = '192.0.2.99'")
        self.assertEqual(self.rows("SELECT asset_guid FROM control_tower_assets")[0]["asset_guid"], first["asset_guid"])
        # Removing the asset keeps its issuance; a later asset with the same key gets a new GUID.
        self.sql("DELETE FROM control_tower_assets")
        self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, first_seen_at, last_seen_at) "
                 "VALUES ('site-a:host-1', 'host-1', 'site-a', :now, :now)", now=NOW)
        second = self.rows("SELECT asset_guid FROM control_tower_assets")[0]["asset_guid"]
        self.assertNotEqual(second, first["asset_guid"])
        self.assertEqual({row["asset_guid"] for row in self.rows("SELECT asset_guid FROM asset_guid_issuances")},
                         {first["asset_guid"], second})


@unittest.skipUnless(ENABLED, "requires isolated disposable PostgreSQL and the asset GUID gate")
class AssetIdentityPostgresTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(self.pg.doCleanups)
        self.pg.setUp()
        self.addCleanup(self.pg.tearDown)
        self.admin = self.pg.admin()
        self.endpoint, self.sensor = self.provision()

    # ----- fixtures ------------------------------------------------------------

    def sql(self, statement: str, **params: Any) -> None:
        with self.pg.database_engine.begin() as connection:
            connection.execute(text(statement), params)

    def provision(self) -> tuple[SimpleNamespace, SimpleNamespace]:
        endpoint = SimpleNamespace(site_id="site-a", agent_id="agent_" + "1" * 32,
                                   deployment_id="deployment-fictional-a", credential_id="acred_" + "2" * 32)
        sensor = SimpleNamespace(mode="bound-sensor", site_id="site-a", sensor_id="sensor-fictional-a",
                                 credential_id="scred_" + "3" * 32)
        self.sql("INSERT INTO agent_enrollments (agent_id, site_id, display_name, agent_type, updated_at, "
                 "identity_status) VALUES (:agent, 'site-a', 'Fictional Endpoint', 'endpoint-agent', :now, 'active'), "
                 "(:sensor, 'site-a', 'Fictional Sensor', 'network-sensor', :now, 'active')",
                 agent=endpoint.agent_id, sensor=sensor.sensor_id, now=NOW)
        self.sql("INSERT INTO endpoint_agent_credentials (credential_id, token_lookup_id, credential_digest, agent_id, "
                 "site_id, deployment_id, agent_type, status) VALUES (:cred, :lookup, :digest, :agent, 'site-a', "
                 ":deployment, 'endpoint-agent', 'active')", cred=endpoint.credential_id, lookup="4" * 32,
                 digest="5" * 64, agent=endpoint.agent_id, deployment=endpoint.deployment_id)
        self.sql("INSERT INTO sensor_credentials (credential_id, sensor_id, site_id, sensor_type, token_lookup_id, "
                 "credential_digest, status) VALUES (:cred, :sensor, 'site-a', 'passive-network-sensor', :lookup, "
                 ":digest, 'active')", cred=sensor.credential_id, sensor=sensor.sensor_id, lookup="6" * 32,
                 digest="7" * 64)
        return endpoint, sensor

    def endpoint_batch(self, batch: str, *, asset: str, hostname: str, ip: str, at: datetime) -> Any:
        from app.canonical_ingestion import endpoint_envelope
        from app.endpoint_agent_contracts import EndpointInventoryRequest

        payload = EndpointInventoryRequest.model_validate(
            endpoint_payload(batch, asset=asset, hostname=hostname, ip=ip, at=at))
        return endpoint_envelope(payload=payload, context=self.endpoint, received_at=at)

    def sensor_batch(self, batch: str, assets: list[dict[str, Any]], *, at: datetime) -> Any:
        from app.canonical_ingestion import sensor_envelope
        from app.hub_contracts import ObservationBatchRequest

        payload = ObservationBatchRequest.model_validate({
            "schema_version": "oaw.observation-batch.v1", "observation_batch_id": batch, "site_id": "site-a",
            "sensor_id": self.sensor.sensor_id, "sensor_name": "Fictional Sensor",
            "sensor_type": "passive-network-sensor", "observed_at": at.isoformat(),
            "observation_source": "passive-network", "assets": assets,
        })
        return sensor_envelope(payload=payload, context=self.sensor, received_at=at)

    def ingest(self, envelope: Any) -> Any:
        from app.canonical_ingestion import ingest

        return ingest(envelope)

    def identity(self, client, site: str, *, asset_id: str | None = None, guid: str | None = None):
        path = f"/sites/{site}/asset-identities" + (f"/{guid}" if guid is not None else f"?asset_id={asset_id}")
        return client.call("GET", path)

    def no_store(self, reply) -> None:
        values = [value for key, value in reply.headers if key.lower() == "cache-control"]
        self.assertTrue(values, reply.headers)
        self.assertTrue(all("no-store" in value for value in values), values)

    def ok(self, reply) -> dict[str, Any]:
        self.assertEqual(reply.status, 200, reply.body)
        self.no_store(reply)
        return reply.body

    def aliases(self, body: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
        return {(alias["namespace"].split(":", 1)[0], alias["kind"], alias["value"]): alias
                for alias in body["aliases"]}

    def guid_of(self, site: str, asset: str) -> str:
        return self.pg.rows("SELECT asset_guid FROM control_tower_assets WHERE site_id = :s AND asset_id = :a",
                            s=site, a=asset)[0]["asset_guid"]

    # ----- ingestion -----------------------------------------------------------

    def test_ingestion_issues_one_stable_guid_and_records_namespaced_aliases_without_merging(self) -> None:
        first = self.endpoint_batch("guid-endpoint-0001", asset="host-1", hostname="Host-1.example.test",
                                    ip="192.0.2.10", at=NOW)
        acknowledgement = self.ingest(first)
        self.assertEqual(acknowledgement.status, "accepted")
        guid = self.guid_of("site-a", "host-1")
        self.assertRegex(guid, GUID)
        self.assertEqual(self.pg.rows("SELECT issuance FROM asset_guid_issuances WHERE asset_guid = :g", g=guid),
                         [{"issuance": "creation"}])
        body = self.ok(self.identity(self.admin, "site-a", asset_id="host-1"))
        self.assertEqual((body["asset_guid"], body["identity_state"], body["resolved"]),
                         (guid, "active", {"asset_id": "host-1", "asset_guid": guid}))
        self.assertEqual(body["issuance"]["kind"], "creation")
        aliases = self.aliases(body)
        self.assertEqual(set(aliases), {("endpoint-agent", "source-asset-id", "host-1"),
                                        ("endpoint-agent", "hostname", "host-1.example.test"),
                                        ("endpoint-agent", "ip-address", "192.0.2.10"),
                                        ("endpoint-agent", "mac-address", MAC)})
        namespace = aliases[("endpoint-agent", "source-asset-id", "host-1")]["namespace"]
        self.assertEqual(namespace, f"endpoint-agent:{first.source_id}")
        self.assertTrue(all(alias["source_authority"] == "authenticated-endpoint" for alias in aliases.values()))
        self.assertTrue(all(alias["observation_count"] == 1 for alias in aliases.values()))

        # An identical replay is acknowledged as a duplicate and counts nothing twice.
        self.assertEqual(self.ingest(first).status, "duplicate")
        self.assertEqual(self.aliases(self.ok(self.identity(self.admin, "site-a", asset_id="host-1"))), aliases)

        # The address and the name change; the GUID does not, and the earlier observations stay as provenance.
        later = NOW + timedelta(hours=1)
        moved = self.endpoint_batch("guid-endpoint-0002", asset="host-1", hostname="host-1-renamed.example.test",
                                    ip="192.0.2.20", at=later)
        self.assertEqual(self.ingest(moved).status, "accepted")
        self.assertEqual(self.guid_of("site-a", "host-1"), guid)
        body = self.ok(self.identity(self.admin, "site-a", guid=guid))
        aliases = self.aliases(body)
        self.assertIn(("endpoint-agent", "hostname", "host-1.example.test"), aliases)
        self.assertIn(("endpoint-agent", "hostname", "host-1-renamed.example.test"), aliases)
        self.assertIn(("endpoint-agent", "ip-address", "192.0.2.20"), aliases)
        key = aliases[("endpoint-agent", "source-asset-id", "host-1")]
        self.assertEqual(key["observation_count"], 2)
        self.assertEqual(key["last_observed_at"], later.isoformat())

        # A second source enriches the same asset under its own namespace and authority.
        sensor = self.sensor_batch("guid-sensor-0001", [{"asset_id": "host-1", "hostname": "host-1-renamed.example.test",
                                                         "primary_ip": "192.0.2.20"}], at=later)
        self.assertEqual(self.ingest(sensor).status, "accepted")
        aliases = self.aliases(self.ok(self.identity(self.admin, "site-a", guid=guid)))
        passive = aliases[("passive-sensor", "source-asset-id", "host-1")]
        self.assertEqual((passive["namespace"], passive["source_authority"]),
                         (f"passive-sensor:{sensor.source_id}", "authenticated-passive-sensor"))
        self.assertEqual(self.guid_of("site-a", "host-1"), guid)

        # Another asset reporting the same name and address is a conflict to review, never a merge.
        conflict = self.sensor_batch("guid-sensor-0002", [{"asset_id": "host-2",
                                                           "hostname": "host-1-renamed.example.test",
                                                           "primary_ip": "192.0.2.20"}], at=later)
        self.assertEqual(self.ingest(conflict).status, "accepted")
        other = self.guid_of("site-a", "host-2")
        self.assertNotEqual(other, guid)
        aliases = self.aliases(self.ok(self.identity(self.admin, "site-a", guid=guid)))
        self.assertEqual(aliases[("passive-sensor", "hostname", "host-1-renamed.example.test")]["other_asset_count"], 1)
        self.assertEqual(aliases[("endpoint-agent", "source-asset-id", "host-1")]["other_asset_count"], 0)
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM asset_identity_merges")[0]["n"], 0)
        self.assertEqual(self.ok(self.identity(self.admin, "site-a", guid=other))["resolved"]["asset_guid"], other)
        # Legacy keys and the evidence keyed by them still resolve: the queued evaluation writes components under
        # the unchanged asset ID, and an SBOM declaration keyed by the unchanged asset key joins to the same GUID.
        from app import main

        main._run_canonical_inventory_evaluation(canonical_collection_id=acknowledgement.canonical_collection_id)
        self.assertEqual(self.pg.rows("SELECT asset_key FROM control_tower_assets WHERE asset_guid = :g", g=guid),
                         [{"asset_key": "site-a:host-1"}])
        self.assertEqual(self.pg.rows(
            "SELECT DISTINCT a.asset_guid FROM asset_components c JOIN control_tower_assets a "
            "ON a.site_id = c.site_id AND a.asset_id = c.asset_id WHERE c.name = 'fictional-package'"),
            [{"asset_guid": guid}])
        self.sql("INSERT INTO sbom_declarations (site_id, asset_key, artifact, digest, format, document_key, revision, "
                 "payload) VALUES ('site-a', 'site-a:host-1', repeat('a',64), repeat('b',64), 'CycloneDX', "
                 "repeat('c',64), 1, '{}')")
        self.assertEqual(self.pg.rows(
            "SELECT a.asset_guid FROM sbom_declarations s JOIN control_tower_assets a ON a.asset_key = s.asset_key"),
            [{"asset_guid": guid}])
        self.assertEqual(self.guid_of("site-a", "host-1"), guid)

    def test_late_collection_provenance_saturating_count_and_source_key_survive_the_alias_cap(self) -> None:
        def source_key() -> dict[str, Any]:
            rows = self.pg.rows(
                "SELECT first_observed_at, first_collection_id, last_observed_at, last_collection_id, observation_count "
                "FROM asset_identity_aliases WHERE site_id = 'site-a' AND asset_id = 'host-1' "
                "AND alias_kind = 'source-asset-id'")
            self.assertEqual(len(rows), 1, rows)
            return rows[0]

        later = NOW + timedelta(hours=1)
        newer = self.endpoint_batch("guid-endpoint-0101", asset="host-1", hostname="host-1", ip="192.0.2.10", at=later)
        self.assertEqual(self.ingest(newer).status, "accepted")
        # An older collection of the same source recorded late (the endpoint route itself refuses an older complete
        # inventory, so it is recorded through the same store call ingestion makes) becomes the first observation,
        # and its own collection is the provenance.
        from app import asset_identity_store

        older = SimpleNamespace(site_id="site-a", adapter_type=newer.adapter_type, source_id=newer.source_id,
                                source_authority=newer.source_authority, observed_at=NOW,
                                canonical_collection_id="ccol_late_older_collection")
        with self.pg.database_engine.begin() as connection:
            asset_identity_store.record_observation_aliases(connection, envelope=older, assets=[{"asset_id": "host-1"}])
        self.assertEqual(source_key(), {"first_observed_at": NOW, "first_collection_id": older.canonical_collection_id,
                                        "last_observed_at": later, "last_collection_id": newer.canonical_collection_id,
                                        "observation_count": 2})

        # A saturated count stays saturated: it never overflows and never rolls back an accepted collection.
        self.sql("UPDATE asset_identity_aliases SET observation_count = 2147483647 WHERE asset_id = 'host-1'")
        newest = self.endpoint_batch("guid-endpoint-0102", asset="host-1", hostname="host-1", ip="192.0.2.10",
                                     at=later + timedelta(hours=1))
        self.assertEqual(self.ingest(newest).status, "accepted")
        self.assertEqual((source_key()["observation_count"], source_key()["last_collection_id"]),
                         (2147483647, newest.canonical_collection_id))

        # Past the read cap, many observed names are truncated, never the source's own key for the asset.
        self.sql("INSERT INTO asset_identity_aliases (site_id, asset_id, alias_namespace, alias_kind, alias_value, "
                 "source_id, adapter_type, source_authority, first_observed_at, last_observed_at, first_collection_id, "
                 "last_collection_id, observation_count) SELECT site_id, asset_id, alias_namespace, 'hostname', "
                 "'name-' || lpad(g::text, 4, '0'), source_id, adapter_type, source_authority, first_observed_at, "
                 "last_observed_at, first_collection_id, last_collection_id, 1 FROM asset_identity_aliases, "
                 "generate_series(1, 600) AS g WHERE site_id = 'site-a' AND asset_id = 'host-1' "
                 "AND alias_kind = 'source-asset-id'")
        body = self.ok(self.identity(self.admin, "site-a", asset_id="host-1"))
        self.assertTrue(body["aliases_truncated"])
        self.assertEqual(len(body["aliases"]), 500)
        self.assertEqual(body["aliases"][0]["kind"], "source-asset-id")
        self.assertIn(("endpoint-agent", "source-asset-id", "host-1"), self.aliases(body))

    def test_a_case_folded_alias_past_its_column_bound_is_skipped_and_never_rolls_back_the_collection(self) -> None:
        # Lowercasing U+0130 yields two code points, so a contract-valid 255-code-point hostname can fold past the
        # 255-character alias column. The collection is still accepted; that one alias is skipped, never truncated.
        dotted = "\N{LATIN CAPITAL LETTER I WITH DOT ABOVE}"
        self.assertEqual(len(dotted.lower()), 2)
        cases = (("host-over", dotted + "a" * 254, None),
                 ("host-exact", dotted + "a" * 253, (dotted + "a" * 253).lower()),
                 ("host-ascii", "H" * 255, "h" * 255))
        for offset, (asset, hostname, expected) in enumerate(cases):
            with self.subTest(asset=asset):
                self.assertEqual(len(hostname), 255 if asset != "host-exact" else 254)
                batch = self.endpoint_batch(f"guid-endpoint-03{offset:02d}", asset=asset, hostname=hostname,
                                            ip=f"192.0.2.{30 + offset}", at=NOW + timedelta(minutes=min(offset, 2)))
                self.assertEqual(self.ingest(batch).status, "accepted")
                guid = self.guid_of("site-a", asset)
                self.assertRegex(guid, GUID)
                # The asset keeps the hostname exactly as observed; only the alias is bounded.
                self.assertEqual(self.pg.rows("SELECT hostname FROM control_tower_assets WHERE site_id = 'site-a' "
                                              "AND asset_id = :a", a=asset), [{"hostname": hostname}])
                body = self.ok(self.identity(self.admin, "site-a", guid=guid))
                aliases = self.aliases(body)
                self.assertEqual([value for (_, kind, value) in aliases if kind == "hostname"],
                                 [expected] if expected else [])
                self.assertIn(("endpoint-agent", "source-asset-id", asset), aliases)
                self.assertIn(("endpoint-agent", "ip-address", f"192.0.2.{30 + offset}"), aliases)
                self.assertIn(("endpoint-agent", "mac-address", MAC), aliases)
                self.assertTrue(all(len(value) <= 255 for (_, _, value) in aliases))
                # An identical replay is a duplicate and changes nothing.
                self.assertEqual(self.ingest(batch).status, "duplicate")
                self.assertEqual(self.aliases(self.ok(self.identity(self.admin, "site-a", guid=guid))), aliases)
        # No truncated spelling of the skipped name exists under any asset, so it cannot collide with a real alias.
        self.assertEqual(self.pg.rows(
            "SELECT count(*) AS n FROM asset_identity_aliases WHERE alias_kind = 'hostname' "
            "AND starts_with(alias_value, :prefix) AND char_length(alias_value) = 255",
            prefix=dotted.lower() + "a" * 200), [{"n": 1}])
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM asset_identity_aliases WHERE asset_id = 'host-over' "
                                      "AND alias_kind = 'hostname'"), [{"n": 0}])

    def test_lower_trust_aliases_never_crowd_authenticated_provenance_out_of_the_capped_read(self) -> None:
        from app import asset_identity_store
        from app.canonical_ingestion import transitional_envelope

        self.assertEqual(self.ingest(self.endpoint_batch("guid-endpoint-0401", asset="host-1",
                                                         hostname="host-1.example.test", ip="192.0.2.10",
                                                         at=NOW)).status, "accepted")
        self.assertEqual(self.ingest(self.sensor_batch("guid-sensor-0401", [{
            "asset_id": "host-1", "hostname": "sensor-name.example.test", "primary_ip": "192.0.2.11"}],
            at=NOW)).status, "accepted")
        guid = self.guid_of("site-a", "host-1")
        self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, first_seen_at, last_seen_at) "
                 "VALUES ('site-b:host-1', 'host-1', 'site-b', :now, :now)", now=NOW)

        def flood(site: str, prefix: str, count: int) -> Any:
            # Unauthenticated input naming the same asset, with names that sort before the authenticated ones and
            # client claims of a higher authority, which the server never reads.
            return transitional_envelope(payload={
                "site_id": site, "observation_batch_id": f"guid-transitional-{site}", "observed_at": NOW.isoformat(),
                "source_authority": "authenticated-endpoint", "trust_rank": 100,
                "assets": [{"asset_id": "host-1", "hostname": f"{prefix}-{index:04d}.example.test",
                            "primary_ip": "192.0.2.10", "mac": MAC, "source_authority": "authenticated-endpoint"}
                           for index in range(count)]}, received_at=NOW + timedelta(minutes=1))

        self.assertEqual(self.ingest(flood("site-a", "aaa", 520)).status, "accepted")
        self.assertEqual(self.ingest(flood("site-b", "aab", 3)).status, "accepted")
        read = self.ok(self.identity(self.admin, "site-a", guid=guid))
        self.assertTrue(read["aliases_truncated"])
        self.assertEqual(len(read["aliases"]), asset_identity_store.MAX_ALIASES)
        by_authority: dict[str, list[tuple[str, str]]] = {}
        for alias in read["aliases"]:
            by_authority.setdefault(alias["source_authority"], []).append((alias["kind"], alias["value"]))
        # Every authenticated alias is listed, endpoint before sensor before untrusted input, and each source's own
        # key comes first within its authority.
        self.assertEqual(list(by_authority), ["authenticated-endpoint", "authenticated-passive-sensor",
                                              "untrusted-transitional"])
        self.assertEqual(by_authority["authenticated-endpoint"], [
            ("source-asset-id", "host-1"), ("hostname", "host-1.example.test"), ("ip-address", "192.0.2.10"),
            ("mac-address", MAC)])
        self.assertEqual(by_authority["authenticated-passive-sensor"], [
            ("source-asset-id", "host-1"), ("hostname", "sensor-name.example.test"), ("ip-address", "192.0.2.11")])
        untrusted = by_authority["untrusted-transitional"]
        self.assertEqual(untrusted[0], ("source-asset-id", "host-1"))
        self.assertEqual(untrusted[1:], [("hostname", f"aaa-{index:04d}.example.test") for index in range(492)])
        self.assertTrue(all(alias["namespace"].startswith("transitional-local:") for alias in read["aliases"]
                            if alias["source_authority"] == "untrusted-transitional"))
        # The order is deterministic, and the lower-trust observations are retained, not dropped.
        self.assertEqual(self.ok(self.identity(self.admin, "site-a", asset_id="host-1"))["aliases"], read["aliases"])
        self.assertEqual(self.pg.rows(
            "SELECT count(*) AS n FROM asset_identity_aliases WHERE site_id = 'site-a' AND asset_id = 'host-1' "
            "AND source_authority = 'untrusted-transitional'"), [{"n": 523}])
        self.assertEqual(self.pg.rows(
            "SELECT DISTINCT source_authority FROM asset_identity_aliases WHERE adapter_type = 'transitional-local'"),
            [{"source_authority": "untrusted-transitional"}])
        # Nothing merged, no GUID changed, and each site sees only its own aliases.
        self.assertEqual(self.guid_of("site-a", "host-1"), guid)
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM asset_identity_merges")[0]["n"], 0)
        other = self.ok(self.identity(self.admin, "site-b", asset_id="host-1"))
        self.assertFalse(other["aliases_truncated"])
        self.assertEqual([(alias["kind"], alias["value"]) for alias in other["aliases"]],
                         [("source-asset-id", "host-1"),
                          *(("hostname", f"aab-{index:04d}.example.test") for index in range(3)),
                          ("ip-address", "192.0.2.10"), ("mac-address", MAC)])
        self.assertTrue(all(alias["other_asset_count"] == 0 for alias in other["aliases"]))
        self.assertFalse(any(value.startswith("aab-") for (_, value) in by_authority["untrusted-transitional"]))

        # Many unauthenticated sources, each with its own key for the asset (as unbound sensor identities would
        # give), still list after every authenticated alias: a source key outranks only aliases of its own authority.
        self.sql("INSERT INTO asset_identity_aliases (site_id, asset_id, alias_namespace, alias_kind, alias_value, "
                 "source_id, adapter_type, source_authority, first_observed_at, last_observed_at, first_collection_id, "
                 "last_collection_id, observation_count) SELECT 'site-a', 'host-1', 'passive-sensor:src_' || "
                 "md5(g::text), 'source-asset-id', 'host-1', 'src_' || md5(g::text), 'passive-sensor', "
                 "'untrusted-transitional', :now, :now, 'col_' || md5(g::text), 'col_' || md5(g::text), 1 "
                 "FROM generate_series(1, 600) AS g", now=NOW)
        keyed = self.ok(self.identity(self.admin, "site-a", guid=guid))
        self.assertTrue(keyed["aliases_truncated"])
        self.assertEqual([(alias["source_authority"], alias["kind"], alias["value"]) for alias in keyed["aliases"][:7]],
                         [("authenticated-endpoint", kind, value)
                          for kind, value in by_authority["authenticated-endpoint"]]
                         + [("authenticated-passive-sensor", kind, value)
                            for kind, value in by_authority["authenticated-passive-sensor"]])
        self.assertTrue(all((alias["source_authority"], alias["kind"]) == ("untrusted-transitional", "source-asset-id")
                            for alias in keyed["aliases"][7:]))

    def test_router_connector_aliases_rank_between_passive_and_legacy_and_never_take_sensor_authority(self) -> None:
        from app import asset_identity_store
        from app import router_connectors as framework
        from app.canonical_ingestion import CanonicalAuthorizationRejected, transitional_envelope
        from app.router_connectors_store import router_envelope

        # Independent of the order under test: the trust ranks the canonical envelope binds (90, 75, 70, 25, 10).
        authorities = ["authenticated-endpoint", "authenticated-passive-sensor", "authenticated-router-connector",
                       "legacy-collector", "untrusted-transitional"]
        asset = "mac-" + MAC.replace(":", "")
        # Direct passive observation first: the sensor holds the asset's field authority.
        self.assertEqual(self.ingest(self.sensor_batch("guid-sensor-0501", [{
            "asset_id": asset, "hostname": "sensor-view.example.test", "primary_ip": "192.0.2.11"}],
            at=NOW)).status, "accepted")
        guid = self.guid_of("site-a", asset)
        connector = {"connector_id": "rtc_" + "8" * 32, "site_id": "site-a", "provider": "synthetic-mesh",
                     "network_ref": "net-guid-1", "session_generation": "rcs_" + "9" * 32}
        self.sql("INSERT INTO router_connectors (connector_id, site_id, provider, status, network_ref, session_sealed, "
                 "session_generation, created_by) VALUES (:c, 'site-a', :p, 'active', :n, :sealed, :g, 'fixture')",
                 c=connector["connector_id"], p=connector["provider"], n=connector["network_ref"],
                 sealed=b"fictional-sealed-session", g=connector["session_generation"])
        snapshot = framework.validate_snapshot({"devices": [{
            "mac": MAC, "ip": "192.0.2.12", "hostname": "router-view.example.test", "online": True,
            "connection_type": "wireless"}]}, network_ref=connector["network_ref"])

        def collection(row: dict[str, Any], snapshot_id: str, at: datetime) -> Any:
            return router_envelope(row=row, snapshot=snapshot, snapshot_id=snapshot_id, collected_at=at)

        # A later router report of the same interface is provenance. It never replaces the sensor's authority, its
        # descriptive fields or the GUID: provider-reported data ranks below direct observation.
        later = NOW + timedelta(minutes=5)
        routed = collection(connector, "rsn_" + "a" * 32, later)
        self.assertEqual(self.ingest(routed).status, "accepted")
        self.assertEqual(self.pg.rows(
            "SELECT source_authority, trust_rank FROM canonical_asset_authority WHERE site_id = 'site-a' "
            "AND asset_id = :a", a=asset), [{"source_authority": "authenticated-passive-sensor", "trust_rank": 75}])
        self.assertEqual(self.pg.rows("SELECT hostname, primary_ip FROM control_tower_assets WHERE site_id = 'site-a' "
                                      "AND asset_id = :a", a=asset),
                         [{"hostname": "sensor-view.example.test", "primary_ip": "192.0.2.11"}])
        self.assertEqual(self.guid_of("site-a", asset), guid)
        aliases = self.aliases(self.ok(self.identity(self.admin, "site-a", guid=guid)))
        router = {key: alias for key, alias in aliases.items() if key[0] == "router-connector"}
        self.assertIn(("router-connector", "source-asset-id", asset), router)
        self.assertIn(("router-connector", "hostname", "router-view.example.test"), router)
        self.assertTrue(all(alias["namespace"] == f"router-connector:{routed.source_id}"
                            and alias["source_authority"] == "authenticated-router-connector"
                            and alias["observation_count"] == 1 for alias in router.values()), router)
        # A replayed collection is a duplicate and counts nothing twice.
        self.assertEqual(self.ingest(routed).status, "duplicate")
        self.assertEqual(self.aliases(self.ok(self.identity(self.admin, "site-a", guid=guid))), aliases)

        # The connector admits inventory only for its own site, its current session and its selected network.
        # A refused collection rolls back whole: no asset, no alias and no authority change in any site.
        before = (self.pg.rows("SELECT count(*) AS n FROM asset_identity_aliases"),
                  self.pg.rows("SELECT count(*) AS n FROM control_tower_assets"))
        for name, row in (("another site", {**connector, "site_id": "site-b"}),
                          ("a previous session", {**connector, "session_generation": "rcs_" + "7" * 32}),
                          ("a previous network", {**connector, "network_ref": "net-guid-0"})):
            with self.subTest(refused=name):
                with self.assertRaises(CanonicalAuthorizationRejected):
                    self.ingest(collection(row, "rsn_" + "b" * 32, later + timedelta(minutes=1)))
        self.assertEqual((self.pg.rows("SELECT count(*) AS n FROM asset_identity_aliases"),
                          self.pg.rows("SELECT count(*) AS n FROM control_tower_assets")), before)
        self.assertEqual(self.identity(self.admin, "site-b", guid=guid).status, 404)
        self.assertEqual(self.identity(self.admin, "site-b", asset_id=asset).status, 404)

        # Every authority in one capped read. Endpoint and legacy provenance rows are recorded directly (each route
        # keys the asset its own way); the sensor and router rows came through canonical ingestion above. An
        # unauthenticated flood with names that sort first must not push any of them past the cap.
        self.sql("INSERT INTO asset_identity_aliases (site_id, asset_id, alias_namespace, alias_kind, alias_value, "
                 "source_id, adapter_type, source_authority, first_observed_at, last_observed_at, first_collection_id, "
                 "last_collection_id, observation_count) VALUES "
                 "('site-a', :a, :endpoint, 'source-asset-id', :a, :endpoint_source, 'endpoint-agent', "
                 "'authenticated-endpoint', :now, :now, 'col_endpoint', 'col_endpoint', 1), "
                 "('site-a', :a, :legacy, 'source-asset-id', :a, :legacy_source, 'python-collector', "
                 "'legacy-collector', :now, :now, 'col_legacy', 'col_legacy', 1), "
                 "('site-a', :a, :legacy, 'hostname', 'legacy-view.example.test', :legacy_source, 'python-collector', "
                 "'legacy-collector', :now, :now, 'col_legacy', 'col_legacy', 1)",
                 a=asset, endpoint="endpoint-agent:src_" + "e" * 32, endpoint_source="src_" + "e" * 32,
                 legacy="python-collector:src_" + "f" * 32, legacy_source="src_" + "f" * 32, now=NOW)
        self.assertEqual(self.ingest(transitional_envelope(payload={
            "site_id": "site-a", "observation_batch_id": "guid-transitional-router", "observed_at": later.isoformat(),
            "source_authority": "authenticated-router-connector", "trust_rank": 100,
            "assets": [{"asset_id": asset, "hostname": f"aaa-{index:04d}.example.test", "primary_ip": "192.0.2.13",
                        "source_authority": "authenticated-endpoint"} for index in range(520)]},
            received_at=later + timedelta(minutes=2))).status, "accepted")
        read = self.ok(self.identity(self.admin, "site-a", guid=guid))
        self.assertTrue(read["aliases_truncated"])
        self.assertEqual(len(read["aliases"]), asset_identity_store.MAX_ALIASES)
        ranks = [authorities.index(alias["source_authority"]) for alias in read["aliases"]]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(sorted(set(ranks)), [0, 1, 2, 3, 4])
        # Every authority before the least trusted one is listed in full, the router's right after the sensor's.
        for authority in authorities[:4]:
            with self.subTest(authority=authority):
                listed = [alias for alias in read["aliases"] if alias["source_authority"] == authority]
                self.assertEqual(len(listed), self.pg.rows(
                    "SELECT count(*) AS n FROM asset_identity_aliases WHERE site_id = 'site-a' AND asset_id = :a "
                    "AND source_authority = :s", a=asset, s=authority)[0]["n"])
                self.assertEqual(listed[0]["kind"], "source-asset-id")
        self.assertEqual({alias["source_authority"] for alias in read["aliases"]
                          if alias["namespace"].startswith("transitional-local:")}, {"untrusted-transitional"})
        # The flood changed neither the field authority nor the GUID, and nothing merged.
        self.assertEqual(self.pg.rows(
            "SELECT source_authority FROM canonical_asset_authority WHERE site_id = 'site-a' AND asset_id = :a",
            a=asset), [{"source_authority": "authenticated-passive-sensor"}])
        self.assertEqual(self.guid_of("site-a", asset), guid)
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM asset_identity_merges")[0]["n"], 0)

    def test_a_real_router_sync_through_the_connector_store_issues_guids_and_records_aliases(self) -> None:
        # The whole product path: sign-in, network selection and "synchronize now" through the connector store,
        # which collects from the offline synthetic provider, seals the session with a real key and admits the
        # snapshot through canonical ingestion, alias recording included. Nothing here builds an envelope.
        from app import router_connectors as framework
        from app.router_connectors_secrets import SessionSealer
        from app.router_connectors_store import MIN_ATTEMPT_SPACING, RouterConnectorError, RouterConnectorStore

        registry = framework.ProviderRegistry()
        registry.register(framework.SyntheticProvider())
        sealer = SessionSealer(secrets.token_bytes(32))
        moment = [datetime.now(timezone.utc)]
        store = RouterConnectorStore(engine_factory=lambda: self.pg.database_engine, sealer_factory=lambda: sealer,
                                     registry_factory=lambda: registry, clock=lambda: moment[0])
        actor = "fixture-administrator"
        connector_id = store.start(site_id="site-a", provider_id="synthetic-mesh",
                                   login=framework.SyntheticProvider.LOGIN, actor=actor)["connector_id"]
        store.verify(site_id="site-a", connector_id=connector_id, code=framework.SyntheticProvider.CODE, actor=actor)
        store.select_network(site_id="site-a", connector_id=connector_id, network_ref="net-1001", actor=actor)

        synced = store.sync_now(site_id="site-a", connector_id=connector_id, actor=actor)
        self.assertEqual((synced["status"], synced["device_count"], synced["node_count"], synced["last_error_code"]),
                         ("active", 2, 1, None))
        first = store.latest_snapshot("site-a", connector_id)["canonical_collection_id"]
        self.assertRegex(first, r"^col_[0-9a-f]{32}$")
        expected = {"mac-02005e100001", "mac-02005e100010", "mac-02005e100011"}
        guids = {row["asset_id"]: row["asset_guid"] for row in self.pg.rows(
            "SELECT asset_id, asset_guid FROM control_tower_assets WHERE site_id = 'site-a'")}
        self.assertEqual(set(guids), expected)
        self.assertTrue(all(GUID.fullmatch(guid) for guid in guids.values()), guids)
        self.assertEqual(sorted((row["asset_guid"], row["issuance"]) for row in self.pg.rows(
            "SELECT asset_guid, issuance FROM asset_guid_issuances")),
            sorted((guid, "creation") for guid in guids.values()))
        self.assertEqual(self.pg.rows(
            "SELECT DISTINCT source_authority, trust_rank FROM canonical_asset_authority WHERE site_id = 'site-a'"),
            [{"source_authority": "authenticated-router-connector", "trust_rank": 70}])

        def recorded() -> list[dict[str, Any]]:
            return self.pg.rows(
                "SELECT asset_id, alias_namespace, alias_kind, alias_value, source_id, adapter_type, source_authority, "
                "first_collection_id, last_collection_id, observation_count FROM asset_identity_aliases "
                "WHERE site_id = 'site-a' ORDER BY asset_id, alias_kind, alias_value")

        rows = recorded()
        self.assertEqual({row["asset_id"] for row in rows}, expected)
        self.assertEqual(len({row["source_id"] for row in rows}), 1, rows)
        for row in rows:
            self.assertEqual((row["alias_namespace"], row["adapter_type"], row["source_authority"],
                              row["first_collection_id"], row["last_collection_id"], row["observation_count"]),
                             (f"router-connector:{row['source_id']}", "router-connector",
                              "authenticated-router-connector", first, first, 1), row)
        observed = {(row["asset_id"], row["alias_kind"], row["alias_value"]) for row in rows}
        self.assertLessEqual({(asset, "source-asset-id", asset) for asset in expected} | {
            ("mac-02005e100001", "mac-address", "02:00:5e:10:00:01"),
            ("mac-02005e100010", "mac-address", "02:00:5e:10:00:10"),
            ("mac-02005e100011", "mac-address", "02:00:5e:10:00:11"),
            ("mac-02005e100010", "hostname", "synthetic-laptop"),
            ("mac-02005e100010", "ip-address", "192.0.2.10")}, observed)
        read = self.aliases(self.ok(self.identity(self.admin, "site-a", guid=guids["mac-02005e100010"])))
        self.assertIn(("router-connector", "hostname", "synthetic-laptop"), read)
        self.assertTrue(all(alias["source_authority"] == "authenticated-router-connector" for alias in read.values()))

        # A synchronization inside the spacing is refused before collecting and records nothing.
        with self.assertRaises(RouterConnectorError) as refused:
            store.sync_now(site_id="site-a", connector_id=connector_id, actor=actor)
        self.assertEqual(refused.exception.code, "sync_too_soon")
        self.assertEqual(recorded(), rows)

        # The next scheduled-spacing synchronization is a new collection: each alias counts it once, keeps its
        # first collection as provenance, and no GUID changes or is reissued.
        moment[0] += MIN_ATTEMPT_SPACING + timedelta(seconds=1)
        store.sync_now(site_id="site-a", connector_id=connector_id, actor=actor)
        second = store.latest_snapshot("site-a", connector_id)["canonical_collection_id"]
        self.assertNotEqual(second, first)
        again = recorded()
        self.assertEqual([(row["asset_id"], row["alias_kind"], row["alias_value"]) for row in again],
                         [(row["asset_id"], row["alias_kind"], row["alias_value"]) for row in rows])
        self.assertTrue(all((row["first_collection_id"], row["last_collection_id"], row["observation_count"])
                            == (first, second, 2) for row in again), again)
        self.assertEqual({row["asset_id"]: row["asset_guid"] for row in self.pg.rows(
            "SELECT asset_id, asset_guid FROM control_tower_assets WHERE site_id = 'site-a'")}, guids)
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM asset_guid_issuances")[0]["n"], len(expected))
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM asset_identity_merges")[0]["n"], 0)
        self.assertEqual([row["event"] for row in self.pg.rows(
            "SELECT event FROM router_connector_events WHERE connector_id = :c ORDER BY event_id", c=connector_id)],
            ["sign_in_started", "signed_in", "network_selected", "sync_requested", "sync_succeeded",
             "sync_requested", "sync_succeeded"])

    # ----- access --------------------------------------------------------------

    def test_identity_reads_are_authenticated_no_store_and_site_bound(self) -> None:
        self.assertEqual(self.ingest(self.endpoint_batch("guid-endpoint-0001", asset="host-1", hostname="host-1",
                                                         ip="192.0.2.10", at=NOW)).status, "accepted")
        self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, first_seen_at, last_seen_at) "
                 "VALUES ('site-b:host-1', 'host-1', 'site-b', :now, :now)", now=NOW)
        guid_a, guid_b = self.guid_of("site-a", "host-1"), self.guid_of("site-b", "host-1")
        self.assertNotEqual(guid_a, guid_b)
        _, viewer_a = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        _, viewer_b = self.pg.ready_operator(self.admin, "bobview", site="site-b")
        anonymous = self.pg.browser()
        for reply in (self.identity(anonymous, "site-a", guid=guid_a),
                      self.identity(anonymous, "site-a", asset_id="host-1")):
            self.assertEqual(reply.status, 401, reply.body)
            self.no_store(reply)
            self.assertNotIn(guid_a, json.dumps(reply.body))
        self.assertEqual(self.ok(self.identity(viewer_a, "site-a", guid=guid_a))["asset_guid"], guid_a)
        self.assertEqual(self.ok(self.identity(viewer_a, "site-a", asset_id="host-1"))["asset_guid"], guid_a)
        self.assertEqual(self.ok(self.identity(viewer_b, "site-b", asset_id="host-1"))["asset_guid"], guid_b)
        # Another site's GUID, an unknown GUID, a malformed GUID and an unknown site are all not found.
        refusals = {
            "foreign-guid": self.identity(viewer_a, "site-a", guid=guid_b),
            "unknown-guid": self.identity(viewer_a, "site-a", guid=str(uuid4())),
            "malformed": self.identity(viewer_a, "site-a", guid="HOST-1"),
            "foreign-site": self.identity(viewer_a, "site-b", guid=guid_b),
            "unknown-site": self.identity(viewer_a, "site-z", asset_id="host-1"),
            "unknown-asset": self.identity(viewer_a, "site-a", asset_id="host-9"),
            # An empty, oversized or missing asset ID is the same fixed not-found reply, never an echo of the input.
            "empty-asset": self.identity(viewer_a, "site-a", asset_id=""),
            "oversized-asset": self.identity(viewer_a, "site-a", asset_id="z" * 161),
            "missing-asset": viewer_a.call("GET", "/sites/site-a/asset-identities"),
        }
        for name, reply in refusals.items():
            self.assertEqual(reply.status, 404, (name, reply.body))
            self.no_store(reply)
            self.assertNotIn(guid_b, json.dumps(reply.body), name)
            self.assertNotIn("z" * 161, json.dumps(reply.body), name)
        for name in ("empty-asset", "oversized-asset", "missing-asset"):
            self.assertEqual(refusals[name].body, refusals["unknown-asset"].body, name)
        self.assertEqual(refusals["foreign-guid"].body, refusals["unknown-guid"].body)
        self.assertEqual(refusals["foreign-site"].body, refusals["unknown-site"].body)
        # Reads only: no write method is routed.
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            self.assertIn(self.admin.call(method, f"/sites/site-a/asset-identities/{guid_a}").status, (403, 405),
                          method)

    # ----- merge lineage -------------------------------------------------------

    def test_reviewed_merge_and_revert_resolve_through_lineage_and_never_change_a_guid(self) -> None:
        for asset, hostname, ip, agent in (("laptop-7", "laptop-7", "10.0.0.5", "agt-1"),
                                           ("mac-001a2b3c4d5e", None, "10.0.0.5", None)):
            self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, primary_ip, mac, "
                     "source_agent_id, first_seen_at, last_seen_at) VALUES (:key, :id, 'site-a', :h, :ip, :mac, "
                     ":agent, :now, :now)", key=f"site-a:{asset}", id=asset, h=hostname, ip=ip, mac=MAC, agent=agent,
                     now=NOW)
        survivor, retired = self.guid_of("site-a", "laptop-7"), self.guid_of("site-a", "mac-001a2b3c4d5e")
        before = self.pg.rows("SELECT * FROM control_tower_assets ORDER BY asset_key")
        self.assertEqual(self.admin.call("POST", "/sites/site-a/asset-duplicates/refresh").status, 200)
        candidate = next(item for item in self.admin.call("GET", "/sites/site-a/asset-duplicates?state=all").body["items"]
                         if {a["asset_id"] for a in item["assets"]} == {"laptop-7", "mac-001a2b3c4d5e"})
        plan = self.admin.call("GET", f"/sites/site-a/asset-duplicates/{candidate['candidate_id']}/preview"
                                      "?survivor_asset_id=laptop-7").body
        merged = self.admin.call("POST", f"/sites/site-a/asset-duplicates/{candidate['candidate_id']}/merge", {
            "expected_revision": candidate["revision"], "survivor_asset_id": "laptop-7",
            "preview_digest": plan["preview_digest"], "idempotency_key": "merge-key-0000000001",
            "reason": "Agent and passive sensor report the same adapter"})
        self.assertEqual(merged.status, 200, merged.body)
        merge_id = merged.body["merge_id"]

        old = self.ok(self.identity(self.admin, "site-a", guid=retired))
        self.assertEqual((old["asset_guid"], old["identity_state"]), (retired, "retired"))
        self.assertEqual(old["resolved"], {"asset_id": "laptop-7", "asset_guid": survivor})
        self.assertEqual((old["survivor"]["asset_guid"], old["survivor"]["merge_id"]), (survivor, merge_id))
        kept = self.ok(self.identity(self.admin, "site-a", guid=survivor))
        self.assertEqual((kept["identity_state"], kept["resolved"]["asset_guid"]), ("active", survivor))
        self.assertEqual([item["asset_guid"] for item in kept["retired_identities"]], [retired])
        # A merge is record-only: both assets and their GUIDs are unchanged.
        self.assertEqual(self.pg.rows("SELECT * FROM control_tower_assets ORDER BY asset_key"), before)

        reverted = self.admin.call("POST", f"/sites/site-a/asset-duplicates/merges/{merge_id}/revert",
                                   {"expected_revision": 1, "reason": "Wrong pairing"})
        self.assertEqual(reverted.status, 200, reverted.body)
        restored = self.ok(self.identity(self.admin, "site-a", guid=retired))
        self.assertEqual((restored["identity_state"], restored["resolved"]),
                         ("active", {"asset_id": "mac-001a2b3c4d5e", "asset_guid": retired}))
        self.assertIsNone(restored["survivor"])
        self.assertEqual([(item["merge_id"], item["role"], item["state"], item["counterpart_asset_guid"])
                          for item in restored["merge_history"]], [(merge_id, "retired", "reverted", survivor)])
        self.assertEqual(self.ok(self.identity(self.admin, "site-a", guid=survivor))["retired_identities"], [])
        self.assertEqual(self.pg.rows("SELECT * FROM control_tower_assets ORDER BY asset_key"), before)


if __name__ == "__main__":
    unittest.main()
