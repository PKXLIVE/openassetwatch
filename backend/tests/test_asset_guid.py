"""OpenAssetWatch asset GUID (G1): migration contract, identifier rules, aliases, lineage and read routes.

Ungated: no database is reached. Real PostgreSQL behavior is in ``test_asset_guid_postgres``.
"""

from __future__ import annotations

import hashlib
import inspect
import re
import unittest
import uuid
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.routing import APIRoute

from app import asset_identity, asset_identity_contracts as contracts, asset_identity_store as store, main
from app.operator_access_api import mark_protected_request
from app.schema_migrations import MIGRATION_DIRECTORY, discover_migrations, schema_contract

GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
AT = datetime(2026, 12, 1, tzinfo=timezone.utc)
# The applied router connector migration 0030 (main df1a2f22, Halo ledger row 30): immutable history.
APPLIED_ROUTER_CONNECTORS_SHA256 = "a2b84807f0de1a7c421f2867415de483f45e30d7731da850b70413cd4c50d460"


class MigrationContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.migrations = discover_migrations()
        cls.contract = schema_contract(cls.migrations)

    def test_asset_guid_is_migration_0031_after_the_unchanged_0029_and_the_applied_0030(self) -> None:
        self.assertEqual([m.version for m in self.migrations], list(range(1, 32)))
        latest = self.migrations[30]
        self.assertEqual((latest.version, latest.name, latest.identifier), (31, "asset_guid", "0031_asset_guid"))
        self.assertEqual(latest.checksum,
                         hashlib.sha256((MIGRATION_DIRECTORY / "0031_asset_guid.sql").read_bytes()).hexdigest())
        # The license policy migration keeps its own identity and bytes at version 29.
        self.assertEqual(self.migrations[28].identifier, "0029_license_policy")
        self.assertEqual(self.migrations[28].checksum,
                         hashlib.sha256((MIGRATION_DIRECTORY / "0029_license_policy.sql").read_bytes()).hexdigest())
        # The router connector migration 0030 is applied history: its name and bytes never change.
        self.assertEqual(self.migrations[29].identifier, "0030_router_connectors")
        self.assertEqual(self.migrations[29].checksum, APPLIED_ROUTER_CONNECTORS_SHA256)
        for prefix, names in (("0030_", ["0030_router_connectors.sql"]), ("0031_", ["0031_asset_guid.sql"])):
            self.assertEqual(sorted(path.name for path in MIGRATION_DIRECTORY.iterdir() if path.name.startswith(prefix)),
                             names)

    def test_the_guid_column_is_additive_server_issued_and_never_derived_from_observed_attributes(self) -> None:
        column = self.contract.columns["control_tower_assets"]["asset_guid"]
        self.assertEqual((column.data_type, column.nullable, column.default), ("text", False, "gen_random_uuid()"))
        self.assertIn(("control_tower_assets", "asset_guid"), self.contract.safely_addable_columns)
        self.assertEqual(self.contract.indexes["uq_control_tower_assets_asset_guid"],
                         ("control_tower_assets", True, ("asset_guid",), None))
        sql = self.migrations[30].sql
        self.assertRegex(sql, r"ADD COLUMN IF NOT EXISTS asset_guid TEXT NOT NULL DEFAULT gen_random_uuid\(\)::text;")
        # No address, name, hardware, source or location input reaches the identifier.
        for statement in re.findall(r"(?is)asset_guid[^;]*?(?:DEFAULT|=)\s*([^;,]+)", sql):
            for attribute in ("hostname", "primary_ip", "mac", "source_agent_id", "asset_key", "md5", "sha"):
                self.assertNotIn(attribute, statement.lower())
        # Every earlier asset column keeps its reviewed definition.
        before = schema_contract(self.migrations[:30]).columns["control_tower_assets"]
        self.assertEqual({k: v for k, v in self.contract.columns["control_tower_assets"].items() if k != "asset_guid"},
                         before)

    def test_issuance_ledger_and_alias_tables_have_reviewed_contracts(self) -> None:
        self.assertEqual(set(self.contract.columns["asset_guid_issuances"]),
                         {"asset_guid", "site_id", "asset_id", "issuance", "issued_at"})
        self.assertEqual(self.contract.primary_keys["asset_guid_issuances"], ("asset_guid",))
        self.assertEqual(set(self.contract.columns["asset_identity_aliases"]), {
            "site_id", "asset_id", "alias_namespace", "alias_kind", "alias_value", "source_id", "adapter_type",
            "source_authority", "first_observed_at", "last_observed_at", "first_collection_id", "last_collection_id",
            "observation_count"})
        self.assertEqual(self.contract.primary_keys["asset_identity_aliases"],
                         ("site_id", "alias_namespace", "alias_kind", "alias_value", "asset_id"))
        self.assertIn((("site_id", "asset_id"), "control_tower_assets", ("site_id", "asset_id"), "cascade"),
                      self.contract.foreign_keys["asset_identity_aliases"])
        table, unique, keys, predicate = self.contract.indexes["uq_asset_identity_aliases_source_key"]
        self.assertEqual((table, unique, keys), ("asset_identity_aliases", True,
                                                 ("site_id", "alias_namespace", "alias_value")))
        self.assertEqual(predicate, "alias_kind='source-asset-id'")

    def test_backfill_immutability_and_append_only_guards_are_in_the_one_migration(self) -> None:
        sql = self.migrations[30].sql
        self.assertIn("'backfill'", sql)
        self.assertIn("FROM control_tower_assets", sql)
        self.assertIn("canonical asset identity is immutable", sql)
        self.assertIn("BEFORE UPDATE ON control_tower_assets", sql)
        self.assertIn("AFTER INSERT ON control_tower_assets", sql)
        self.assertIn("BEFORE TRUNCATE ON asset_guid_issuances", sql)
        self.assertNotRegex(sql.upper(), r"\bDROP\s+(TABLE|COLUMN|INDEX)\b")
        self.assertNotRegex(sql.upper(), r"\bUPDATE\s+CONTROL_TOWER_ASSETS\b")
        self.assertNotRegex(sql.upper(), r"\bDELETE\s+FROM\b")


class GuidRuleTests(unittest.TestCase):
    def test_only_canonical_random_guids_are_accepted(self) -> None:
        issued = str(uuid.uuid4())
        self.assertTrue(contracts.is_asset_guid(issued))
        for value in (issued.upper(), "{" + issued + "}", issued.replace("-", ""), str(uuid.uuid1()),
                      issued[:-1], issued + "0", "", None, 7, uuid.uuid4(), " " + issued,
                      "00000000-0000-4000-8000-00000000000g"):
            with self.subTest(value=value):
                self.assertFalse(contracts.is_asset_guid(value))

    def test_source_namespace_is_typed_by_adapter_and_bound_to_the_source(self) -> None:
        source = "src_" + "a" * 32
        self.assertEqual(contracts.source_namespace("passive-sensor", source), "passive-sensor:" + source)
        self.assertEqual(contracts.source_namespace("endpoint-agent", source), "endpoint-agent:" + source)
        for adapter, source_id in (("Passive", source), ("passive-sensor", ""), ("passive-sensor", "a b"),
                                   ("", source), ("passive-sensor", "x" * 128), (None, source)):
            with self.subTest(adapter=adapter, source_id=source_id):
                with self.assertRaises(ValueError):
                    contracts.source_namespace(adapter, source_id)

    def test_observations_become_typed_aliases_never_identity(self) -> None:
        asset = {"asset_id": "mac-02005e100001-vlan-10", "hostname": "Host-A.Example.Test",
                 "primary_ip": "192.0.2.10", "mac": "02:00:5E:10:00:01"}
        self.assertEqual(contracts.observation_aliases(asset), (
            ("source-asset-id", "mac-02005e100001-vlan-10"),
            ("hostname", "host-a.example.test"),
            ("ip-address", "192.0.2.10"),
            ("mac-address", "02:00:5e:10:00:01"),
        ))
        sparse = {"asset_id": "asset-1", "hostname": None, "primary_ip": " ", "mac": "x" * 256}
        self.assertEqual(contracts.observation_aliases(sparse), (("source-asset-id", "asset-1"),))
        self.assertEqual(contracts.observation_aliases({"asset_id": "bad\x00id", "hostname": "h\x07"}), ())
        self.assertEqual(contracts.ALIAS_KINDS, ("source-asset-id", "hostname", "ip-address", "mac-address"))


def merge_row(merge_id: str, survivor_id: str, retired_id: str, state: str, **guids: str) -> dict:
    return {"merge_id": merge_id, "survivor_asset_id": survivor_id, "retired_asset_id": retired_id, "state": state,
            "merged_at": AT, "reverted_at": AT if state == "reverted" else None,
            "survivor_asset_guid": guids.get("survivor"), "retired_asset_guid": guids.get("retired")}


class LineageTests(unittest.TestCase):
    A, B, C = (str(uuid.UUID(int=n, version=4)) for n in (1, 2, 3))

    def test_an_unmerged_asset_resolves_to_itself(self) -> None:
        view = contracts.lineage_view("asset-a", self.A, [])
        self.assertEqual(view["identity_state"], "active")
        self.assertEqual(view["resolved"], {"asset_id": "asset-a", "asset_guid": self.A})
        self.assertIsNone(view["survivor"])
        self.assertEqual((view["retired_identities"], view["merge_history"]), ([], []))

    def test_a_retired_asset_keeps_its_guid_and_resolves_to_its_survivor(self) -> None:
        merges = [merge_row("adm_1", "asset-s", "asset-r", "merged", survivor=self.B, retired=self.A)]
        view = contracts.lineage_view("asset-r", self.A, merges)
        self.assertEqual(view["identity_state"], "retired")
        self.assertEqual(view["asset_guid"], self.A)
        self.assertEqual(view["resolved"], {"asset_id": "asset-s", "asset_guid": self.B})
        self.assertEqual(view["survivor"]["merge_id"], "adm_1")
        survivor = contracts.lineage_view("asset-s", self.B, merges)
        self.assertEqual(survivor["identity_state"], "active")
        self.assertEqual(survivor["resolved"], {"asset_id": "asset-s", "asset_guid": self.B})
        self.assertEqual([item["asset_guid"] for item in survivor["retired_identities"]], [self.A])

    def test_a_reverted_merge_restores_independent_resolution_and_keeps_history(self) -> None:
        merges = [merge_row("adm_1", "asset-s", "asset-r", "reverted", survivor=self.B, retired=self.A)]
        view = contracts.lineage_view("asset-r", self.A, merges)
        self.assertEqual(view["identity_state"], "active")
        self.assertEqual(view["resolved"], {"asset_id": "asset-r", "asset_guid": self.A})
        self.assertEqual(view["merge_history"][0]["state"], "reverted")
        self.assertEqual(view["merge_history"][0]["role"], "retired")
        self.assertEqual(view["merge_history"][0]["counterpart_asset_guid"], self.B)
        self.assertEqual(contracts.lineage_view("asset-s", self.B, merges)["retired_identities"], [])


class RouteTests(unittest.TestCase):
    def test_identity_reads_are_get_only_site_scoped_and_protected(self) -> None:
        expected = {"/api/v1/sites/{site_id}/asset-identities", "/api/v1/sites/{site_id}/asset-identities/{asset_guid}"}
        mounted = {route.path: route for route in main.app.routes
                   if isinstance(route, APIRoute) and route.path in expected}
        self.assertEqual(set(mounted), expected)
        for route in mounted.values():
            with self.subTest(path=route.path):
                self.assertEqual(route.methods, {"GET"})
                self.assertIn(mark_protected_request, [dependency.dependency for dependency in route.dependencies])
                source = inspect.getsource(route.endpoint)
                self.assertIn("_read(request, site_id, (READ_PERMISSION,)", source)
        self.assertEqual(asset_identity.READ_PERMISSION, "inventory.read")

    def test_a_malformed_guid_is_not_found_before_any_query(self) -> None:
        class Refuse:
            def execute(self, *_args, **_kwargs):
                raise AssertionError("no query for a malformed GUID")

        for value in ("not-a-guid", str(uuid.uuid4()).upper(), "x" * 36):
            with self.subTest(value=value):
                with self.assertRaises(contracts.AssetIdentityError) as refused:
                    store.identity_by_guid(Refuse(), "site-a", value)
                self.assertEqual((refused.exception.status, refused.exception.code),
                                 (404, "asset_identity_not_found"))

    def test_an_invalid_asset_query_is_refused_before_any_query(self) -> None:
        class Refuse:
            def execute(self, *_args, **_kwargs):
                raise AssertionError("no query for an invalid asset ID")

        for value in ("", "x" * 161, "bad\x00"):
            with self.subTest(value=value):
                with self.assertRaises(contracts.AssetIdentityError) as refused:
                    store.identity_by_asset(Refuse(), "site-a", value)
                self.assertEqual(refused.exception.status, 404)

    # Ingestion order inside persist_canonical_inventory: asset projection, alias recording, the authoritative-only
    # evaluation queue decision, then the compatibility mappings. Each marker is exact and occurs once in the function,
    # so an earlier, unrelated "queued" assignment elsewhere in the module can never satisfy the order.
    INGESTION_ORDER = (
        "if _persist_asset(connection, envelope=envelope, asset=asset)",
        "asset_identity_store.record_observation_aliases(",
        'evaluation_state = "queued" if authoritative_assets else "not-required"',
        "_finalize_mappings(",
    )

    def assert_ingestion_order(self, source: str) -> None:
        for marker in self.INGESTION_ORDER:
            self.assertEqual(source.count(marker), 1, marker)
        positions = [source.index(marker) for marker in self.INGESTION_ORDER]
        self.assertEqual(positions, sorted(positions), self.INGESTION_ORDER)

    def test_canonical_ingestion_records_aliases_inside_its_transaction(self) -> None:
        from app import canonical_ingestion_store

        source = inspect.getsource(canonical_ingestion_store.persist_canonical_inventory)
        self.assert_ingestion_order(source)

    def test_the_ingestion_order_check_refuses_a_reordered_or_unscoped_source(self) -> None:
        from app import canonical_ingestion_store

        source = inspect.getsource(canonical_ingestion_store.persist_canonical_inventory)
        persist, record, queue, finalize = self.INGESTION_ORDER
        record_call = source[source.index(record):source.index(")", source.index(record)) + 1]
        queue_line = queue + "\n"
        moved_record = source.replace(record_call, "", 1).replace(persist, record_call + "\n" + persist, 1)
        moved_queue = source.replace(queue_line, "", 1).replace(record_call, queue_line + record_call, 1)
        whole_module = inspect.getsource(canonical_ingestion_store)
        for name, mutant in (("aliases before the projection", moved_record),
                             ("queue decision before the aliases", moved_queue),
                             ("queue decision removed", source.replace(queue, 'evaluation_state = "queued"', 1)),
                             ("module instead of the function", whole_module + source)):
            with self.subTest(mutant=name):
                self.assertNotEqual(mutant, source)
                with self.assertRaises(AssertionError):
                    self.assert_ingestion_order(mutant)

    def test_alias_recording_uses_the_typed_namespace_and_envelope_provenance(self) -> None:
        captured = []

        class Capture:
            def execute(self, statement, params=None):
                captured.append((" ".join(str(statement).split()), params))

        class Envelope:
            site_id = "site-a"
            adapter_type = "passive-sensor"
            source_id = "src_" + "b" * 32
            source_authority = "authenticated-passive-sensor"
            canonical_collection_id = "col-1"
            observed_at = AT

        store.record_observation_aliases(Capture(), envelope=Envelope(), assets=[
            {"asset_id": "asset-1", "hostname": "Host", "primary_ip": None, "mac": None},
            {"asset_id": "asset-1", "hostname": "Host", "primary_ip": None, "mac": None},
        ])
        self.assertEqual(len(captured), 1)
        statement, params = captured[0]
        self.assertIn("ON CONFLICT (site_id, alias_namespace, alias_kind, alias_value, asset_id) DO UPDATE", statement)
        self.assertIn("FROM control_tower_assets", statement)
        self.assertEqual([(p["kind"], p["value"]) for p in params], [("source-asset-id", "asset-1"),
                                                                    ("hostname", "host")])
        self.assertTrue(all(p["namespace"] == "passive-sensor:src_" + "b" * 32 and p["site"] == "site-a"
                            and p["collection"] == "col-1" and p["observed_at"] == AT for p in params))
        captured.clear()
        store.record_observation_aliases(Capture(), envelope=Envelope(), assets=[])
        self.assertEqual(captured, [])

    def test_an_alias_past_its_column_bound_after_case_folding_is_skipped_never_truncated(self) -> None:
        captured = []

        class Capture:
            def execute(self, statement, params=None):
                captured.append(params)

        class Envelope:
            site_id = "site-a"
            adapter_type = "endpoint-agent"
            source_id = "src_" + "c" * 32
            source_authority = "authenticated-endpoint"
            canonical_collection_id = "col-2"
            observed_at = AT

        dotted = "\N{LATIN CAPITAL LETTER I WITH DOT ABOVE}"
        self.assertEqual(len(dotted.lower()), 2)
        store.record_observation_aliases(Capture(), envelope=Envelope(), assets=[
            {"asset_id": "over", "hostname": dotted + "a" * 254, "primary_ip": "192.0.2.1", "mac": None},
            {"asset_id": "exact", "hostname": dotted + "a" * 253, "primary_ip": None, "mac": None},
            {"asset_id": "ascii", "hostname": "H" * 255, "primary_ip": None, "mac": None},
        ])
        self.assertEqual([(p["asset"], p["kind"], p["value"]) for p in captured[0]], [
            ("over", "source-asset-id", "over"), ("over", "ip-address", "192.0.2.1"),
            ("exact", "source-asset-id", "exact"), ("exact", "hostname", (dotted + "a" * 253).lower()),
            ("ascii", "source-asset-id", "ascii"), ("ascii", "hostname", "h" * 255),
        ])
        self.assertTrue(all(len(p["value"]) <= contracts.MAX_ALIAS_VALUE for p in captured[0]))

    def test_alias_reads_rank_by_server_verified_source_authority_before_kind_and_value(self) -> None:
        from typing import get_args

        from app.canonical_ingestion import CanonicalInventoryEnvelope

        # Most trusted first, exactly the authorities the canonical envelope can carry. The trust ranks are the ones
        # the envelope's authority contract binds; they are stated here independently of the order under test. The
        # router connector reports provider data, so it ranks below direct passive observation and above legacy input.
        trust_ranks = {"authenticated-endpoint": 90, "authenticated-passive-sensor": 75,
                       "authenticated-router-connector": 70, "legacy-collector": 25, "untrusted-transitional": 10}
        self.assertEqual(set(get_args(CanonicalInventoryEnvelope.model_fields["source_authority"].annotation)),
                         set(trust_ranks))
        self.assertEqual(store.ALIAS_AUTHORITY_ORDER, tuple(sorted(trust_ranks, key=trust_ranks.get, reverse=True)))
        self.assertEqual(store.ALIAS_AUTHORITY_ORDER, (
            "authenticated-endpoint", "authenticated-passive-sensor", "authenticated-router-connector",
            "legacy-collector", "untrusted-transitional"))
        captured = []

        class Rows:
            def mappings(self):
                return self

            def all(self):
                return []

        class Capture:
            def execute(self, statement, params=None):
                captured.append((" ".join(str(statement).split()), params))
                return Rows()

        self.assertEqual(store._aliases(Capture(), "site-a", "asset-1"), ([], False))
        statement, params = captured[0]
        self.assertEqual(params, {"site": "site-a", "asset": "asset-1"})
        order = statement[statement.index("ORDER BY"):]
        ranks = [order.index(f"WHEN '{authority}' THEN {rank}")
                 for rank, authority in enumerate(store.ALIAS_AUTHORITY_ORDER)]
        self.assertEqual(ranks, sorted(ranks))
        for rank, authority in enumerate(("authenticated-endpoint", "authenticated-passive-sensor",
                                          "authenticated-router-connector", "legacy-collector",
                                          "untrusted-transitional")):
            with self.subTest(authority=authority):
                self.assertEqual(order.count(f"WHEN '{authority}' THEN {rank}"), 1)
        # An unknown authority ranks after every known one; it can never be read as more trusted.
        self.assertIn("ELSE 5 END", order)
        self.assertIn(f"ELSE {len(store.ALIAS_AUTHORITY_ORDER)} END", order)
        self.assertLess(order.index("END"), order.index("(a.alias_kind <> 'source-asset-id')"))
        self.assertTrue(order.endswith(f"a.alias_kind, a.alias_value, a.alias_namespace LIMIT {store.MAX_ALIASES + 1}"))


if __name__ == "__main__":
    unittest.main()
