from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from app.main import app, application_lifespan, readiness
from app.schema_migrations import (
    MIGRATION_DIRECTORY,
    Migration,
    SchemaMigrationError,
    SchemaStatus,
    _validate_applied_history,
    _unsafe_posix_write_permissions,
    _set_search_path,
    _normalize_sql_fragment,
    database_schema_status,
    discover_migrations,
    ensure_schema_ready,
    operator_main,
    reset_schema_runtime_for_tests,
    schema_contract,
    set_runtime_migration_failure,
)


ROOT = Path(__file__).resolve().parents[2]
SAMPLE_SQL = b"CREATE TABLE IF NOT EXISTS sample (id INTEGER PRIMARY KEY);\n"
DDL_PATTERN = re.compile(
    r"(?i)\b(?:CREATE\s+(?:TABLE|INDEX|UNIQUE\s+INDEX)|ALTER\s+TABLE)\b"
)


def _legacy_ddl_inventory() -> dict[str, dict[str, object]]:
    inventory: dict[str, dict[str, object]] = {}
    manifest_path = ROOT / "database" / "legacy-ddl-compatibility.json"
    declared = json.loads(manifest_path.read_text(encoding="utf-8"))["files"]
    for relative_path in declared:
        tree = ast.parse((ROOT / relative_path).read_text(encoding="utf-8"))
        string_nodes = sorted(
            (
                node
                for node in ast.walk(tree)
                if isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and DDL_PATTERN.search(node.value)
            ),
            key=lambda node: (node.lineno, node.col_offset),
        )
        statements = [" ".join(str(node.value).split()) for node in string_nodes]
        payload = ("\n".join(statements) + "\n").encode("utf-8")
        inventory[relative_path] = {
            "statement_count": len(statements),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
    return inventory


class MigrationDiscoveryTests(unittest.TestCase):
    def _write(self, root: Path, name: str, payload: bytes = SAMPLE_SQL) -> Path:
        target = root / name
        target.write_bytes(payload)
        return target

    def test_packaged_baseline_is_ordered_checksummed_and_complete(self) -> None:
        migrations = discover_migrations()

        self.assertEqual([item.version for item in migrations], list(range(1, 32)))
        # Router connectors 0030 is applied history on deployed databases; its name and bytes never change.
        self.assertEqual(migrations[29].name, "router_connectors")
        self.assertEqual(migrations[29].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0030_router_connectors.sql").read_bytes()).hexdigest())
        # 0031 is the asset GUID migration (G1), allocated after the applied router connector 0030.
        self.assertEqual(migrations[30].name, "asset_guid")
        self.assertEqual(migrations[30].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0031_asset_guid.sql").read_bytes()).hexdigest())
        # Provisional serial placement after 0027; the final number is fixed when this lane is released.
        self.assertEqual(migrations[27].name, "source_retirement")
        self.assertEqual(migrations[27].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0028_source_retirement.sql").read_bytes()).hexdigest())
        # Provisional serial placement after 0026; the final number is fixed when this lane is released.
        self.assertEqual(migrations[26].name, "web_monitoring")
        self.assertEqual(migrations[26].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0027_web_monitoring.sql").read_bytes()).hexdigest())
        self.assertEqual(migrations[25].name, "suppression_review")
        self.assertEqual(migrations[25].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0026_suppression_review.sql").read_bytes()).hexdigest())
        # 0029 is P's local provisional placement after 0028 only; serial integration may renumber it.
        self.assertEqual(migrations[28].name, "license_policy")
        self.assertEqual(migrations[28].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0029_license_policy.sql").read_bytes()).hexdigest())
        self.assertEqual(migrations[24].name, "asset_ownership")
        self.assertEqual(migrations[24].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0025_asset_ownership.sql").read_bytes()).hexdigest())
        for migration, name in zip(migrations[20:23], ("asset_duplicates", "remediation_retests", "remediation_notifications"), strict=True):
            self.assertEqual(migration.name, name)
            self.assertEqual(migration.checksum, hashlib.sha256(
                (MIGRATION_DIRECTORY / f"{migration.version:04d}_{name}.sql").read_bytes()).hexdigest())
        self.assertEqual(migrations[23].name, "my_work")
        self.assertEqual(migrations[23].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0024_my_work.sql").read_bytes()).hexdigest())
        self.assertEqual(migrations[19].name, "exclusion_events")
        self.assertEqual(migrations[19].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0020_exclusion_events.sql").read_bytes()).hexdigest())
        self.assertEqual(migrations[18].name, "nvd_supplemental_history")
        self.assertEqual(
            migrations[18].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0019_nvd_supplemental_history.sql").read_bytes()).hexdigest(),
        )
        self.assertEqual(migrations[17].name, "sbom_declarations")
        self.assertEqual(
            migrations[17].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0018_sbom_declarations.sql").read_bytes()).hexdigest(),
        )
        self.assertEqual(migrations[16].name, "vulnerability_source_attempts")
        self.assertEqual(migrations[11].name, "revision_coherence")
        self.assertEqual(
            migrations[11].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0012_revision_coherence.sql").read_bytes()).hexdigest(),
        )
        self.assertEqual(migrations[10].name, "operator_access")
        self.assertEqual(
            migrations[10].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0011_operator_access.sql").read_bytes()).hexdigest(),
        )
        self.assertEqual(migrations[9].name, "exposure_evidence")
        self.assertEqual(
            migrations[9].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0010_exposure_evidence.sql").read_bytes()).hexdigest(),
        )
        self.assertEqual(migrations[8].name, "external_scope_registry")
        self.assertEqual(
            migrations[8].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0009_external_scope_registry.sql").read_bytes()).hexdigest(),
        )
        self.assertEqual(migrations[7].name, "finding_verification")
        self.assertEqual(
            migrations[7].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0008_finding_verification.sql").read_bytes()).hexdigest(),
        )
        self.assertEqual(migrations[6].name, "asset_importance")
        self.assertEqual(
            migrations[6].checksum,
            hashlib.sha256((MIGRATION_DIRECTORY / "0007_asset_importance.sql").read_bytes()).hexdigest(),
        )
        self.assertEqual(migrations[0].name, "current_schema_baseline")
        self.assertEqual(migrations[1].name, "endpoint_agent_identity")
        self.assertEqual(migrations[2].name, "canonical_ingestion_compatibility")
        self.assertEqual(migrations[3].name, "native_software_source_presence")
        self.assertEqual(migrations[4].name, "finding_work_tracking")
        self.assertEqual(migrations[5].name, "finding_decision_layer")
        self.assertEqual(
            migrations[0].checksum,
            hashlib.sha256(
                (MIGRATION_DIRECTORY / "0001_current_schema_baseline.sql").read_bytes()
            ).hexdigest(),
        )
        self.assertEqual(
            migrations[1].checksum,
            hashlib.sha256(
                (MIGRATION_DIRECTORY / "0002_endpoint_agent_identity.sql").read_bytes()
            ).hexdigest(),
        )
        self.assertEqual(
            migrations[2].checksum,
            hashlib.sha256(
                (
                    MIGRATION_DIRECTORY
                    / "0003_canonical_ingestion_compatibility.sql"
                ).read_bytes()
            ).hexdigest(),
        )
        self.assertEqual(
            migrations[3].checksum,
            hashlib.sha256(
                (
                    MIGRATION_DIRECTORY
                    / "0004_native_software_source_presence.sql"
                ).read_bytes()
            ).hexdigest(),
        )
        self.assertEqual(
            migrations[4].checksum,
            hashlib.sha256(
                (MIGRATION_DIRECTORY / "0005_finding_work_tracking.sql").read_bytes()
            ).hexdigest(),
        )
        self.assertEqual(
            migrations[5].checksum,
            hashlib.sha256(
                (MIGRATION_DIRECTORY / "0006_finding_decision_layer.sql").read_bytes()
            ).hexdigest(),
        )
        contract = schema_contract(migrations)
        schema17 = schema_contract(migrations[:17])
        schema18 = schema_contract(migrations[:18])
        self.assertEqual(set(schema18.columns) - set(schema17.columns), {"sbom_declarations", "sbom_events"})
        schema19 = schema_contract(migrations[:19])
        schema20 = schema_contract(migrations[:20])
        schema21 = schema_contract(migrations[:21])
        schema22 = schema_contract(migrations[:22])
        schema23 = schema_contract(migrations[:23])
        schema24 = schema_contract(migrations[:24])
        schema25 = schema_contract(migrations[:25])
        schema26 = schema_contract(migrations[:26])
        schema27 = schema_contract(migrations[:27])
        schema28 = schema_contract(migrations[:28])
        schema29 = schema_contract(migrations[:29])
        schema30 = schema_contract(migrations[:30])
        self.assertEqual(set(schema20.columns) - set(schema19.columns), {"exclusion_events"})
        self.assertEqual(set(schema21.columns) - set(schema20.columns), {
            "asset_duplicate_candidates", "asset_identity_merges",
            "asset_identity_merge_references", "asset_duplicate_events",
        })
        self.assertEqual(set(schema22.columns) - set(schema21.columns), {
            "remediation_retest_requests", "remediation_retest_events",
        })
        self.assertEqual(set(schema23.columns) - set(schema22.columns), {
            "remediation_notification_settings", "remediation_notification_recipients",
            "remediation_notification_events", "remediation_notification_deliveries",
            "remediation_notification_attempts", "remediation_notification_audit",
        })
        self.assertEqual(set(schema24.columns) - set(schema23.columns), {"my_work_assignments", "my_work_assignment_events"})
        self.assertEqual(set(schema25.columns) - set(schema24.columns), {"asset_owner_sets", "asset_owner_links", "asset_owner_events"})
        self.assertEqual(set(schema26.columns) - set(schema25.columns),
                         {"suppression_review_subjects", "suppression_reviews", "suppression_review_events"})
        self.assertEqual(set(schema27.columns) - set(schema26.columns),
                         {"web_monitor_watches", "web_monitor_captures", "web_monitor_events"})
        self.assertEqual(set(schema28.columns) - set(schema27.columns), {"source_retirement_events", "source_retirement_refusals"})
        self.assertEqual(set(schema29.columns) - set(schema28.columns), {
            "license_policy_revisions", "license_policy_evaluations", "license_policy_findings",
            "license_policy_finding_events"})
        self.assertEqual(set(schema30.columns) - set(schema29.columns),
                         {"router_connectors", "router_connector_events", "router_connector_snapshots"})
        self.assertEqual(set(contract.columns) - set(schema30.columns), {"asset_guid_issuances", "asset_identity_aliases"})
        self.assertEqual(set(schema19.columns) - set(schema18.columns), {"nvd_supplemental_history"})
        for before, after in ((schema17, schema18), (schema18, schema19), (schema19, schema20), (schema20, schema21),
                              (schema21, schema22), (schema22, schema23), (schema23, schema24), (schema24, schema25),
                              (schema25, schema26), (schema26, schema27), (schema27, schema28), (schema28, schema29),
                              (schema29, schema30)):
            for table, columns in before.columns.items():
                self.assertEqual(after.columns[table], columns, table)
        # 0031 adds exactly one column to an existing table, the backfilled asset GUID; every other column is unchanged.
        for table, columns in schema30.columns.items():
            added = {name: column for name, column in contract.columns[table].items() if name not in columns}
            self.assertEqual({name: contract.columns[table][name] for name in columns}, columns, table)
            self.assertEqual(set(added), {"asset_guid"} if table == "control_tower_assets" else set(), table)
        self.assertIn("oaw_schema_migrations", contract.columns)
        self.assertIn("classification_evidence", contract.columns)
        self.assertIn("vulnerability_priority_factors", contract.columns)
        self.assertIn("endpoint_agent_enrollments", contract.columns)
        self.assertIn("endpoint_agent_credentials", contract.columns)
        self.assertIn("endpoint_agent_identity_audit_events", contract.columns)
        self.assertIn("endpoint_agent_inventory_batches", contract.columns)
        self.assertIn("canonical_ingestion_sources", contract.columns)
        self.assertIn("canonical_inventory_collections", contract.columns)
        self.assertIn("canonical_asset_authority", contract.columns)
        self.assertIn("legacy_submission_mappings", contract.columns)
        self.assertIn("ingestion_compatibility_events", contract.columns)
        self.assertIn("component_source_snapshots", contract.columns)
        self.assertIn("component_collection_sources", contract.columns)
        self.assertIn("component_source_presence", contract.columns)
        self.assertIn("finding_work_items", contract.columns)
        self.assertIn("finding_work_references", contract.columns)
        self.assertIn("finding_work_events", contract.columns)
        self.assertIn("finding_decisions", contract.columns)
        self.assertIn("finding_decision_history", contract.columns)
        self.assertIn("asset_importance_assignments", contract.columns)
        self.assertIn("asset_importance_events", contract.columns)
        self.assertIn("finding_verification_baselines", contract.columns)
        self.assertIn("finding_verification_history", contract.columns)
        self.assertGreaterEqual(len(contract.columns), 50)

    def test_asset_importance_migration_is_additive_site_bound_and_append_only(self) -> None:
        migrations = discover_migrations()
        importance = migrations[6]
        self.assertEqual(importance.identifier, "0007_asset_importance")
        self.assertNotRegex(importance.sql, r"(?i)\bALTER\s+TABLE\b")
        self.assertNotRegex(importance.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN)\b")
        # No existing row is written: no data statement targets any table.
        self.assertNotRegex(importance.sql, r"(?i)\bINSERT\s+INTO\b")
        self.assertNotRegex(importance.sql, r"(?i)\bDELETE\s+FROM\b")
        self.assertNotRegex(importance.sql, r"(?i)\bUPDATE\s+(?!OR\b)[a-z_]+\s+SET\b")
        for table in ("finding_decisions", "finding_work", "risk_factors", "finding_evidence"):
            self.assertNotIn(table, importance.sql)
        previous = schema_contract(migrations[:6])
        contract = schema_contract(migrations[:7])
        for table, columns in previous.columns.items():
            self.assertEqual(contract.columns[table], columns, table)
        self.assertEqual(previous.indexes, {key: contract.indexes[key] for key in previous.indexes})
        self.assertIn(
            (("site_id", "asset_id"), "control_tower_assets", ("site_id", "asset_id"), "cascade"),
            contract.foreign_keys["asset_importance_assignments"],
        )
        self.assertIn(
            (("site_id", "asset_id"), "asset_importance_assignments", ("site_id", "asset_id"), "cascade"),
            contract.foreign_keys["asset_importance_events"],
        )
        self.assertEqual(contract.primary_keys["asset_importance_assignments"], ("site_id", "asset_id"))
        self.assertIn(
            ("site_id", "asset_id", "revision"), contract.unique_constraints["asset_importance_events"]
        )
        checks = contract.check_constraints["asset_importance_assignments"]
        self.assertIn("importance in('critical','high','standard','low','unknown')", checks)
        self.assertIn("(importance='unknown')=(assignment_state='withdrawn')", checks)
        event_checks = contract.check_constraints["asset_importance_events"]
        self.assertIn("event_type in('assigned','changed','reviewed','withdrawn')", event_checks)
        self.assertIn("BEFORE UPDATE OR DELETE ON asset_importance_events", importance.sql)
        self.assertIn("BEFORE TRUNCATE ON asset_importance_events", importance.sql)
        self.assertIn("BEFORE DELETE ON asset_importance_assignments", importance.sql)

    def test_license_policy_migration_is_additive_site_bound_and_append_only(self) -> None:
        migrations = discover_migrations()
        lane = migrations[28]
        self.assertEqual(lane.identifier, "0029_license_policy")
        self.assertIn("PROVISIONAL", lane.sql.splitlines()[0])
        self.assertNotRegex(lane.sql, r"(?i)\bALTER\s+TABLE\b")
        self.assertNotRegex(lane.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN|FUNCTION)\b")
        self.assertNotRegex(lane.sql, r"(?i)\bINSERT\s+INTO\b")
        self.assertNotRegex(lane.sql, r"(?i)\bDELETE\s+FROM\b")
        self.assertNotRegex(lane.sql, r"(?i)\bUPDATE\s+(?!OR\b)[a-z_]+\s+SET\b")
        # Every table, function and trigger it creates is its own.
        created = re.findall(r"(?i)CREATE\s+(?:TABLE\s+IF\s+NOT\s+EXISTS|OR\s+REPLACE\s+FUNCTION|TRIGGER|"
                             r"(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS)\s+([a-z_]+)", lane.sql)
        self.assertTrue(created)
        self.assertTrue(all(name.startswith("license_policy_") for name in created), created)
        for target in re.findall(r"(?i)\bON\s+([a-z_]+)", lane.sql):
            self.assertTrue(target.startswith("license_policy_"), target)
        previous = schema_contract(migrations[:28])
        contract = schema_contract(migrations[:29])
        for table, columns in previous.columns.items():
            self.assertEqual(contract.columns[table], columns, table)
        self.assertEqual(previous.indexes, {key: contract.indexes[key] for key in previous.indexes})
        for table in ("license_policy_revisions", "license_policy_findings"):
            self.assertIn((("site_id",), "sites", ("site_id",), "no action"), contract.foreign_keys[table])
        self.assertEqual(contract.primary_keys["license_policy_revisions"], ("site_id", "revision"))
        self.assertEqual(contract.primary_keys["license_policy_findings"], ("site_id", "finding_key"))
        self.assertIn((("site_id", "policy_revision"), "license_policy_revisions", ("site_id", "revision"), "no action"),
                      contract.foreign_keys["license_policy_evaluations"])
        self.assertIn((("site_id", "finding_key"), "license_policy_findings", ("site_id", "finding_key"), "no action"),
                      contract.foreign_keys["license_policy_finding_events"])
        revisions = contract.check_constraints["license_policy_revisions"]
        self.assertIn("state in('proposed','approved','rejected','superseded')", revisions)
        self.assertIn("(state='proposed')=(decided_at is null)", revisions)
        self.assertTrue({"octet_length(rules)>=2", "octet_length(rules)<=65536"} <= revisions)
        findings = contract.check_constraints["license_policy_findings"]
        self.assertIn("(status='closed')=(closed_at is not null)", findings)
        self.assertIn("status='open' or evidence_state='not_current'", findings)
        self.assertIn("close_reason is null or char_length(close_reason)>=1 and char_length(close_reason)<=500",
                      findings)
        # Range checks are written so the contract matches how PostgreSQL stores them.
        self.assertNotRegex(lane.sql, r"(?i)\)\s+BETWEEN\b")
        for name in ("license_policy_one_approved", "license_policy_one_proposed"):
            self.assertEqual(contract.indexes[name][:3], ("license_policy_revisions", True, ("site_id",)))
        self.assertEqual(contract.indexes["license_policy_one_approved"][3], "state='approved'")
        self.assertIn("BEFORE INSERT ON license_policy_revisions", lane.sql)
        self.assertIn("BEFORE UPDATE OR DELETE ON license_policy_revisions", lane.sql)
        self.assertIn("BEFORE INSERT OR UPDATE OR DELETE ON license_policy_findings", lane.sql)
        self.assertIn("BEFORE UPDATE OR DELETE ON license_policy_finding_events", lane.sql)
        self.assertIn("BEFORE UPDATE OR DELETE ON license_policy_evaluations", lane.sql)

    def test_exposure_evidence_migration_is_additive_asset_bound_and_append_only(self) -> None:
        migrations = discover_migrations()
        exposure = migrations[9]
        self.assertEqual(exposure.identifier, "0010_exposure_evidence")
        self.assertNotRegex(exposure.sql, r"(?i)\bALTER\s+TABLE\b")
        self.assertNotRegex(exposure.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN)\b")
        self.assertNotRegex(exposure.sql, r"(?i)\bINSERT\s+INTO\b")
        self.assertNotRegex(exposure.sql, r"(?i)\bDELETE\s+FROM\b")
        self.assertNotRegex(exposure.sql, r"(?i)\bUPDATE\s+(?!OR\b)[a-z_]+\s+SET\b")
        previous = schema_contract(migrations[:9])
        contract = schema_contract(migrations[:10])
        for table, columns in previous.columns.items():
            self.assertEqual(contract.columns[table], columns, table)
        self.assertEqual(previous.indexes, {key: contract.indexes[key] for key in previous.indexes})
        self.assertEqual(set(contract.columns) - set(previous.columns),
                         {"exposure_evidence_subjects", "exposure_evidence", "exposure_evidence_events"})
        self.assertIn("REFERENCES control_tower_assets(site_id, asset_id) ON DELETE CASCADE", exposure.sql)
        self.assertIn("BEFORE UPDATE OR DELETE ON exposure_evidence\n", exposure.sql)
        self.assertIn("BEFORE TRUNCATE ON exposure_evidence\n", exposure.sql)
        self.assertIn("BEFORE UPDATE OR DELETE ON exposure_evidence_events", exposure.sql)
        self.assertIn("BEFORE TRUNCATE ON exposure_evidence_events", exposure.sql)
        self.assertIn("BEFORE DELETE ON exposure_evidence_subjects", exposure.sql)

    def test_advisor_configuration_is_additive_and_has_no_secrets(self):
        migrations = discover_migrations()
        previous = schema_contract(migrations[:13])
        current = schema_contract(migrations[:14])
        self.assertEqual(set(current.columns) - set(previous.columns), {"advisor_configuration"})
        self.assertEqual(set(current.columns["advisor_configuration"]), {"singleton", "provider", "model", "revision"})
        # Match the pretty-printed PostgreSQL expressions used by the startup check.
        definitions = [
            "singleton", "revision >= 1",
            "provider::text = ANY (ARRAY['demo'::character varying, 'openai-compatible'::character varying]::text[])",
            "provider::text <> 'demo'::text OR model IS NULL",
            "provider::text = 'demo'::text OR model IS NOT NULL",
            "model IS NULL OR model::text <> ''::text",
        ]
        self.assertEqual(current.check_constraints["advisor_configuration"],
                         {_normalize_sql_fragment(value) for value in definitions})
        for name, columns in previous.columns.items():
            self.assertEqual(current.columns[name], columns)

    def test_evaluation_recovery_migration_only_adds_its_own_tables(self) -> None:
        """0013 adds the work-unit tables; existing tables and indexes keep their exact definition.

        Its only data statements import the outstanding 0012 run obligations,
        into its own tables; no existing row is updated or deleted.
        """

        migrations = discover_migrations()
        recovery = migrations[12]
        self.assertEqual(recovery.identifier, "0013_evaluation_recovery")
        self.assertNotRegex(recovery.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN)\b")
        self.assertNotRegex(recovery.sql, r"(?i)\bALTER\s+TABLE\b")
        self.assertNotRegex(recovery.sql, r"(?i)\bDELETE\s+FROM\b")
        self.assertNotRegex(recovery.sql, r"(?i)\bUPDATE\s+[a-z_]+\s+SET\b")
        self.assertEqual(set(re.findall(r"(?i)\bINSERT\s+INTO\s+([a-z_]+)", recovery.sql)),
                         {"finding_obligations", "finding_obligation_events"})
        previous = schema_contract(migrations[:12])
        contract = schema_contract(migrations[:13])
        for table, columns in previous.columns.items():
            self.assertEqual(contract.columns[table], columns, table)
        self.assertEqual(previous.indexes, {key: contract.indexes[key] for key in previous.indexes})
        self.assertEqual(set(contract.columns) - set(previous.columns),
                         {"finding_obligations", "finding_obligation_pairs", "finding_obligation_events",
                          "finding_obligation_retry_requests"})
        # The attempt ledger and the approval receipts are append-only, like the other audit tables.
        for table in ("finding_obligation_events", "finding_obligation_retry_requests"):
            self.assertIn(f"BEFORE UPDATE OR DELETE ON {table}", recovery.sql)
            self.assertIn(f"BEFORE TRUNCATE ON {table}", recovery.sql)

    def test_revision_coherence_migration_only_adds_nullable_or_defaulted_columns(self) -> None:
        migrations = discover_migrations()
        coherence = migrations[11]
        self.assertEqual(coherence.identifier, "0012_revision_coherence")
        # Additive, with no data rewrite: no table, drop, insert, delete or update.
        self.assertNotRegex(coherence.sql, r"(?i)\bCREATE\s+TABLE\b")
        self.assertNotRegex(coherence.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN)\b")
        self.assertNotRegex(coherence.sql, r"(?i)\bINSERT\s+INTO\b")
        self.assertNotRegex(coherence.sql, r"(?i)\bDELETE\s+FROM\b")
        self.assertNotRegex(coherence.sql, r"(?i)\bUPDATE\s+[a-z_]+\s+SET\b")
        previous = schema_contract(migrations[:11])
        contract = schema_contract(migrations[:12])
        self.assertEqual(set(contract.columns), set(previous.columns))
        added = {
            (table, column): contract.columns[table][column]
            for table, columns in contract.columns.items()
            for column in set(columns) - set(previous.columns[table])
        }
        self.assertEqual(
            set(added),
            {
                ("advisories", "activation"),
                ("vulnerability_match_history", "current_advisory_activation"),
                ("vulnerability_evaluation_runs", "findings_status"),
                ("vulnerability_evaluation_runs", "findings_error_code"),
                ("vulnerability_evaluation_runs", "findings_attempts"),
                ("vulnerability_evaluation_runs", "findings_attempted_at"),
                ("findings", "evidence_state"),
            },
        )
        for table, columns in previous.columns.items():
            for column, expected in columns.items():
                self.assertEqual(contract.columns[table][column], expected, (table, column))

    def test_operator_access_migration_is_additive_and_audit_is_append_only(self) -> None:
        migrations = discover_migrations()
        access = migrations[10]
        self.assertEqual(access.identifier, "0011_operator_access")
        self.assertNotRegex(access.sql, r"(?i)\bALTER\s+TABLE\b")
        self.assertNotRegex(access.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN)\b")
        self.assertNotRegex(access.sql, r"(?i)\bINSERT\s+INTO\b")
        self.assertNotRegex(access.sql, r"(?i)\bDELETE\s+FROM\b")
        self.assertNotRegex(access.sql, r"(?i)\bUPDATE\s+(?!OR\b)[a-z_]+\s+SET\b")
        previous = schema_contract(migrations[:10])
        contract = schema_contract(migrations[:11])
        for table, columns in previous.columns.items():
            self.assertEqual(contract.columns[table], columns, table)
        self.assertEqual(previous.indexes, {key: contract.indexes[key] for key in previous.indexes})
        self.assertEqual(set(contract.columns) - set(previous.columns),
                         {"operator_accounts", "operator_site_grants", "operator_sessions", "operator_auth_events"})
        # Secrets are stored only as a password hash and a session-token digest.
        self.assertEqual(
            {name for name in contract.columns["operator_sessions"] if "token" in name or "csrf" in name},
            {"token_digest", "csrf_nonce"},
        )
        self.assertNotIn("password", " ".join(contract.columns["operator_auth_events"]))
        self.assertIn("BEFORE UPDATE OR DELETE ON operator_auth_events", access.sql)
        self.assertIn("BEFORE TRUNCATE ON operator_auth_events", access.sql)

    def test_external_scope_migration_is_additive_site_bound_and_append_only(self) -> None:
        migrations = discover_migrations()
        scope = migrations[8]
        self.assertEqual(scope.identifier, "0009_external_scope_registry")
        self.assertNotRegex(scope.sql, r"(?i)\bALTER\s+TABLE\b")
        self.assertNotRegex(scope.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN)\b")
        self.assertNotRegex(scope.sql, r"(?i)\bINSERT\s+INTO\b")
        self.assertNotRegex(scope.sql, r"(?i)\bDELETE\s+FROM\b")
        self.assertNotRegex(scope.sql, r"(?i)\bUPDATE\s+(?!OR\b)[a-z_]+\s+SET\b")
        previous = schema_contract(migrations[:8])
        contract = schema_contract(migrations[:9])
        for table, columns in previous.columns.items():
            self.assertEqual(contract.columns[table], columns, table)
        self.assertEqual(previous.indexes, {key: contract.indexes[key] for key in previous.indexes})
        self.assertEqual(set(contract.columns) - set(previous.columns), {"external_scopes", "external_scope_events"})
        self.assertIn("REFERENCES sites(site_id) ON DELETE CASCADE", scope.sql)
        self.assertIn("UNIQUE (site_id, scope_type, scope_value)", scope.sql)
        self.assertIn("BEFORE UPDATE OR DELETE ON external_scope_events", scope.sql)
        self.assertIn("BEFORE TRUNCATE ON external_scope_events", scope.sql)
        self.assertIn("BEFORE DELETE ON external_scopes", scope.sql)

    def test_finding_verification_migration_is_additive_site_bound_and_append_only(self) -> None:
        migrations = discover_migrations()
        verification = migrations[7]
        self.assertEqual(verification.identifier, "0008_finding_verification")
        self.assertNotRegex(verification.sql, r"(?i)\bALTER\s+TABLE\b")
        self.assertNotRegex(verification.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN)\b")
        self.assertNotRegex(verification.sql, r"(?i)\bINSERT\s+INTO\b")
        self.assertNotRegex(verification.sql, r"(?i)\bDELETE\s+FROM\b")
        self.assertNotRegex(verification.sql, r"(?i)\bUPDATE\s+(?!OR\b)[a-z_]+\s+SET\b")
        previous = schema_contract(migrations[:7])
        contract = schema_contract(migrations[:8])
        for table, columns in previous.columns.items():
            self.assertEqual(contract.columns[table], columns, table)
        self.assertEqual(previous.indexes, {key: contract.indexes[key] for key in previous.indexes})
        site_bound = (
            ("work_item_id", "finding_id", "site_id"),
            "finding_work_items",
            ("work_item_id", "finding_id", "site_id"),
            "cascade",
        )
        for table in ("finding_verification_baselines", "finding_verification_history"):
            self.assertIn(site_bound, contract.foreign_keys[table])
            self.assertIn(f"BEFORE UPDATE OR DELETE ON {table}", verification.sql)
            self.assertIn(f"BEFORE TRUNCATE ON {table}", verification.sql)
        self.assertIn(("work_item_id", "report_revision"), contract.unique_constraints["finding_verification_baselines"])
        self.assertIn(
            ("work_item_id", "report_revision", "sequence"),
            contract.unique_constraints["finding_verification_history"],
        )
        checks = contract.check_constraints["finding_verification_history"]
        self.assertIn("ruleset_version~'^oaw[.]verification[.]rules[.]v[0-9]+$'", checks)
        self.assertIn(
            (("finding_id", "site_id"), "findings", ("finding_id", "site_id"), "cascade"),
            contract.foreign_keys["finding_resolution_evidence"],
        )
        self.assertIn(
            ("finding_id", "resolved_at", "evidence_ref"),
            contract.unique_constraints["finding_resolution_evidence"],
        )
        self.assertIn("BEFORE UPDATE OR DELETE ON finding_resolution_evidence", verification.sql)
        self.assertIn("BEFORE TRUNCATE ON finding_resolution_evidence", verification.sql)

    def test_finding_decision_migration_is_additive_site_bound_and_append_only(self) -> None:
        migrations = discover_migrations()
        decision = migrations[5]
        self.assertEqual(decision.identifier, "0006_finding_decision_layer")
        self.assertNotRegex(decision.sql, r"(?i)\bALTER\s+TABLE\b")
        self.assertNotRegex(decision.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN)\b")
        self.assertNotRegex(
            decision.sql,
            r"(?i)\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s+"
            r"(findings|finding_evidence|asset_risk_scores|site_risk_scores|risk_factors|finding_work_[a-z]+)\b",
        )
        self.assertNotIn("finding_work", decision.sql)
        previous = schema_contract(migrations[:5])
        contract = schema_contract(migrations[:6])
        for table, columns in previous.columns.items():
            self.assertEqual(contract.columns[table], columns, table)
        self.assertEqual(previous.indexes, {key: contract.indexes[key] for key in previous.indexes})
        for table in ("finding_decisions", "finding_decision_history"):
            self.assertIn(
                (("finding_id", "site_id"), "findings", ("finding_id", "site_id"), "cascade"),
                contract.foreign_keys[table],
            )
        checks = contract.check_constraints["finding_decisions"]
        self.assertIn("schema_version='oaw.decision.v1'", checks)
        self.assertIn("action_band in('monitor','plan','prioritize','act-now')", checks)
        self.assertIn("decision_state<>'current' or action_band is not null", checks)
        self.assertIn("decision_state='current' or action_band is null", checks)
        self.assertIn(("finding_id", "revision"), contract.unique_constraints["finding_decision_history"])
        self.assertIn("BEFORE UPDATE OR DELETE ON finding_decision_history", decision.sql)
        self.assertIn("BEFORE TRUNCATE ON finding_decision_history", decision.sql)

    def test_finding_work_tracking_migration_is_additive_and_site_bound(self) -> None:
        migrations = discover_migrations()
        work = migrations[4]
        self.assertEqual(work.identifier, "0005_finding_work_tracking")
        self.assertNotRegex(work.sql, r"(?i)\bALTER\s+TABLE\b")
        self.assertNotRegex(work.sql, r"(?i)\bDROP\s+(TABLE|INDEX|COLUMN)\b")
        self.assertNotRegex(work.sql, r"(?i)\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s+findings\b")
        previous = schema_contract(migrations[:4])
        contract = schema_contract(migrations[:5])
        # Existing tables keep exactly their prior column contract.
        for table, columns in previous.columns.items():
            self.assertEqual(contract.columns[table], columns, table)
        self.assertEqual(
            contract.indexes["uq_findings_id_site"],
            ("findings", True, ("finding_id", "site_id"), None),
        )
        self.assertIn(
            (("finding_id", "site_id"), "findings", ("finding_id", "site_id"), "cascade"),
            contract.foreign_keys["finding_work_items"],
        )
        self.assertIn(
            (
                ("work_item_id", "finding_id", "site_id"),
                "finding_work_items",
                ("work_item_id", "finding_id", "site_id"),
                "cascade",
            ),
            contract.foreign_keys["finding_work_events"],
        )
        self.assertIn(
            (("work_item_id", "site_id"), "finding_work_items", ("work_item_id", "site_id"), "cascade"),
            contract.foreign_keys["finding_work_references"],
        )
        checks = contract.check_constraints["finding_work_items"]
        self.assertIn("owner_verification='unverified'", checks)
        self.assertIn("actor_verification='unverified'", checks)
        self.assertIn("created_principal='api-admin-token'", checks)
        self.assertIn(
            "principal='api-admin-token'",
            contract.check_constraints["finding_work_events"],
        )
        self.assertIn("BEFORE UPDATE OR DELETE ON finding_work_events", work.sql)
        self.assertIn("BEFORE TRUNCATE ON finding_work_events", work.sql)
        self.assertIn("BEFORE DELETE ON finding_work_items", work.sql)

    def test_duplicate_version_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oaw-migrations-") as temporary:
            root = Path(temporary)
            self._write(root, "0001_first.sql")
            self._write(root, "0001_second.sql")

            with self.assertRaisesRegex(
                SchemaMigrationError, "unique and positive"
            ) as raised:
                discover_migrations(root)

        self.assertEqual(raised.exception.code, "migration-version-duplicate")

    def test_discovery_orders_contiguous_versions_deterministically(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oaw-migrations-") as temporary:
            root = Path(temporary)
            self._write(root, "0002_second.sql")
            self._write(root, "0001_first.sql")

            discovered = discover_migrations(root)

        self.assertEqual(
            [item.identifier for item in discovered],
            ["0001_first", "0002_second"],
        )

    def test_version_gap_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oaw-migrations-") as temporary:
            root = Path(temporary)
            self._write(root, "0001_first.sql")
            self._write(root, "0003_third.sql")

            with self.assertRaises(SchemaMigrationError) as raised:
                discover_migrations(root)

        self.assertEqual(raised.exception.code, "migration-version-gap")

    def test_malformed_filename_or_metadata_is_rejected(self) -> None:
        for invalid_name in ("1_short.sql", "0001_Bad.sql", "README.md"):
            with self.subTest(invalid_name=invalid_name), tempfile.TemporaryDirectory(
                prefix="oaw-migrations-"
            ) as temporary:
                root = Path(temporary)
                self._write(root, invalid_name)
                with self.assertRaises(SchemaMigrationError) as raised:
                    discover_migrations(root)
                self.assertEqual(
                    raised.exception.code, "migration-filename-invalid"
                )

    def test_hard_linked_migration_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oaw-migrations-") as temporary:
            root = Path(temporary)
            migration = self._write(root, "0001_first.sql")
            outside = root.parent / f"{root.name}-hardlink.sql"
            try:
                os.link(migration, outside)
            except OSError as exc:
                self.skipTest(f"hard links unavailable: {type(exc).__name__}")
            try:
                with self.assertRaises(SchemaMigrationError) as raised:
                    discover_migrations(root)
                self.assertEqual(
                    raised.exception.code, "migration-file-invalid"
                )
            finally:
                outside.unlink(missing_ok=True)

    def test_symbolic_linked_migration_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oaw-migrations-") as temporary:
            root = Path(temporary)
            source = root.parent / f"{root.name}-source.sql"
            source.write_bytes(SAMPLE_SQL)
            migration = root / "0001_first.sql"
            try:
                migration.symlink_to(source)
            except OSError as exc:
                source.unlink(missing_ok=True)
                self.skipTest(f"symbolic links unavailable: {type(exc).__name__}")
            try:
                with self.assertRaises(SchemaMigrationError) as raised:
                    discover_migrations(root)
                self.assertEqual(
                    raised.exception.code, "migration-file-invalid"
                )
            finally:
                source.unlink(missing_ok=True)

    def test_client_side_include_and_unknown_entries_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oaw-migrations-") as temporary:
            root = Path(temporary)
            self._write(root, "0001_first.sql", b"\\ir unsafe.sql\n")
            with self.assertRaises(SchemaMigrationError) as raised:
                discover_migrations(root)
            self.assertEqual(raised.exception.code, "migration-content-invalid")

    def test_posix_write_bits_are_accepted_only_on_read_only_filesystems(
        self,
    ) -> None:
        writable = Mock(f_flag=0)
        read_only = Mock(f_flag=getattr(os, "ST_RDONLY", 1))
        with patch("app.schema_migrations.os.name", "posix"), patch(
            "app.schema_migrations.os.statvfs", return_value=writable, create=True
        ):
            self.assertTrue(_unsafe_posix_write_permissions(Path("migration.sql"), 0o666))
        with patch("app.schema_migrations.os.name", "posix"), patch(
            "app.schema_migrations.os.statvfs", return_value=read_only, create=True
        ):
            self.assertFalse(_unsafe_posix_write_permissions(Path("migration.sql"), 0o666))

        self.assertFalse(_unsafe_posix_write_permissions(Path("migration.sql"), 0o644))

    def test_source_attempt_reason_check_matches_flat_postgres_rendering(self) -> None:
        checks = schema_contract(discover_migrations()[:17]).check_constraints["vulnerability_source_attempts"]
        rendered = (
            "outcome = 'evaluated'::text AND reason_code = 'compared'::text OR "
            "outcome = 'evaluated'::text AND reason_code = 'no-candidate'::text OR "
            "outcome = 'inconclusive'::text AND reason_code = 'insufficient-evidence'::text OR "
            "outcome = 'failed'::text AND reason_code = 'evaluation-failed'::text"
        )
        self.assertIn(_normalize_sql_fragment(rendered), checks)
        self.assertNotIn(_normalize_sql_fragment(rendered.replace(" AND ", " OR ", 1)), checks)

    def test_check_normalization_preserves_boolean_grouping(self) -> None:
        expected = _normalize_sql_fragment("a OR (b AND c)")
        conflicting = _normalize_sql_fragment("(a OR b) AND c")

        self.assertNotEqual(expected, conflicting)

    def test_check_normalization_accepts_postgres_typed_array_deparse(self) -> None:
        expected = _normalize_sql_fragment("adapter_type IN ('one', 'two')")
        actual = _normalize_sql_fragment(
            "adapter_type = ANY (ARRAY['one'::text, 'two'::text]::text[])"
        )

        self.assertEqual(actual, expected)

    def test_static_schema_is_only_a_reference_to_the_canonical_migration(self) -> None:
        reference = (ROOT / "database" / "schema.sql").read_text(encoding="utf-8")
        migration_path = MIGRATION_DIRECTORY / "0001_current_schema_baseline.sql"
        checksum = hashlib.sha256(migration_path.read_bytes()).hexdigest()

        self.assertIn(
            "Canonical migration: ../backend/app/migration_sql/"
            "0001_current_schema_baseline.sql",
            reference,
        )
        self.assertIn(f"Canonical SHA-256: {checksum}", reference)
        self.assertIn("\\quit 3", reference)
        self.assertNotIn("\\ir ", reference)
        self.assertNotRegex(reference, r"(?i)\bCREATE\s+TABLE\b")

    def test_application_owned_ddl_is_frozen_to_the_compatibility_inventory(
        self,
    ) -> None:
        manifest = json.loads(
            (ROOT / "database" / "legacy-ddl-compatibility.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(manifest["schema_version"], "oaw.legacy-ddl-compatibility.v1")
        self.assertEqual(_legacy_ddl_inventory(), manifest["files"])

        files_with_ddl = {
            path.relative_to(ROOT).as_posix()
            for path in (ROOT / "backend" / "app").glob("*.py")
            if DDL_PATTERN.search(path.read_text(encoding="utf-8"))
        }
        self.assertEqual(
            files_with_ddl,
            set(manifest["files"]) | {"backend/app/schema_migrations.py"},
        )


class MigrationHistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.migration = discover_migrations()[0]
        self.row = {
            "version": self.migration.version,
            "name": self.migration.name,
            "checksum": self.migration.checksum,
        }

    def test_checksum_mismatch_after_application_is_rejected(self) -> None:
        changed = Migration(
            version=1,
            name=self.migration.name,
            checksum="f" * 64,
            sql=self.migration.sql,
        )

        with self.assertRaises(SchemaMigrationError) as raised:
            _validate_applied_history([self.row], [changed])

        self.assertEqual(raised.exception.code, "migration-checksum-mismatch")

    def test_unknown_applied_version_is_rejected(self) -> None:
        row = {"version": 2, "name": "unknown", "checksum": "a" * 64}

        with self.assertRaises(SchemaMigrationError) as raised:
            _validate_applied_history([row], [self.migration])

        self.assertEqual(raised.exception.code, "applied-version-gap")

    def test_unknown_contiguous_applied_version_is_rejected(self) -> None:
        unknown = {"version": 2, "name": "unknown", "checksum": "a" * 64}

        with self.assertRaises(SchemaMigrationError) as raised:
            _validate_applied_history(
                [self.row, unknown],
                [self.migration],
            )

        self.assertEqual(raised.exception.code, "unknown-applied-version")

    def test_applied_name_is_immutable(self) -> None:
        changed = dict(self.row, name="renamed")

        with self.assertRaises(SchemaMigrationError) as raised:
            _validate_applied_history([changed], [self.migration])

        self.assertEqual(raised.exception.code, "applied-name-mismatch")


class MigrationRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_schema_runtime_for_tests()

    def tearDown(self) -> None:
        reset_schema_runtime_for_tests()

    def test_ready_engine_is_cached_before_normal_service_use(self) -> None:
        engine = Mock()
        status = SchemaStatus(
            state="ready",
            current_version=1,
            latest_available_version=1,
            pending_migration_count=0,
            compatibility_state="compatible",
            checksum_integrity="verified",
        )
        with patch(
            "app.schema_migrations.migrate_database_schema", return_value=status
        ) as migrate:
            self.assertIs(ensure_schema_ready(engine), status)
            self.assertIs(ensure_schema_ready(engine), status)

        migrate.assert_called_once_with(engine)

    def test_migration_search_path_keeps_catalog_resolution_implicit(self) -> None:
        connection = Mock()

        _set_search_path(connection)

        connection.exec_driver_sql.assert_called_once_with(
            "SET LOCAL search_path TO public, pg_temp"
        )

    def test_status_redacts_driver_error_and_local_details(self) -> None:
        engine = Mock()
        engine.connect.side_effect = RuntimeError(
            "password=do-not-leak C:\\private\\database.dump"
        )

        status = database_schema_status(engine)

        rendered = json.dumps(status.as_dict(), default=str)
        self.assertEqual(status.state, "failed")
        self.assertNotIn("do-not-leak", rendered)
        self.assertNotIn("private", rendered)
        self.assertNotIn("password", rendered)

    def test_startup_migration_wraps_unexpected_driver_details(self) -> None:
        engine = Mock()
        with patch(
            "app.schema_migrations.migrate_database_schema",
            side_effect=RuntimeError(
                "password=do-not-leak C:\\private\\database.dump"
            ),
        ):
            with self.assertRaises(SchemaMigrationError) as raised:
                ensure_schema_ready(engine)

        self.assertEqual(raised.exception.code, "database-runtimeerror")
        self.assertNotIn("do-not-leak", str(raised.exception))
        self.assertNotIn("private", str(raised.exception))

    def test_readiness_returns_bounded_failure_code(self) -> None:
        set_runtime_migration_failure("migration-checksum-mismatch")

        response = readiness()
        body = json.loads(response.body)

        self.assertEqual(response.status_code, 503)
        self.assertEqual(body["status"], "unready")
        self.assertEqual(body["failure_code"], "migration-checksum-mismatch")
        self.assertNotIn("sql", json.dumps(body).lower())

    def test_operator_status_is_bounded_read_only_json(self) -> None:
        status = SchemaStatus(
            state="ready",
            current_version=1,
            latest_available_version=1,
            pending_migration_count=0,
            compatibility_state="compatible",
            checksum_integrity="verified",
        )
        output = StringIO()
        with patch("app.database.get_engine", return_value=Mock()), patch(
            "app.schema_migrations.database_schema_status", return_value=status
        ), redirect_stdout(output):
            exit_code = operator_main(["status"])

        self.assertEqual(exit_code, 0)
        self.assertEqual(json.loads(output.getvalue())["current_version"], 1)
        self.assertNotIn("sql", output.getvalue().lower())

    def test_operator_redacts_engine_construction_errors(self) -> None:
        output = StringIO()
        with patch(
            "app.database.get_engine",
            side_effect=RuntimeError(
                "password=do-not-leak C:\\private\\database.dump"
            ),
        ), redirect_stdout(output):
            exit_code = operator_main(["status"])

        rendered = output.getvalue()
        self.assertEqual(exit_code, 2)
        self.assertIn("database-runtimeerror", rendered)
        self.assertNotIn("do-not-leak", rendered)
        self.assertNotIn("private", rendered)


class StartupMigrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        reset_schema_runtime_for_tests()

    async def asyncTearDown(self) -> None:
        reset_schema_runtime_for_tests()

    async def test_startup_is_blocked_on_migration_failure(self) -> None:
        with patch(
            "app.main.ensure_schema_ready",
            side_effect=SchemaMigrationError(
                "migration-checksum-mismatch", "reviewed bytes changed"
            ),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "migration-checksum-mismatch"
            ):
                async with application_lifespan(app):
                    self.fail("startup must not reach request-serving state")

    async def test_startup_succeeds_after_valid_migration(self) -> None:
        status = SchemaStatus(
            state="ready",
            current_version=1,
            latest_available_version=1,
            pending_migration_count=0,
            compatibility_state="compatible",
            checksum_integrity="verified",
        )
        with patch("app.main.ensure_schema_ready", return_value=status):
            async with application_lifespan(app):
                self.assertTrue(True)

    async def test_engine_construction_failure_is_bounded(self) -> None:
        with patch(
            "app.main.get_engine",
            side_effect=RuntimeError(
                "password=do-not-leak C:\\private\\database.dump"
            ),
        ):
            with self.assertRaises(RuntimeError) as raised:
                async with application_lifespan(app):
                    self.fail("startup must not reach request-serving state")

        rendered = str(raised.exception)
        self.assertIn("database-runtimeerror", rendered)
        self.assertNotIn("do-not-leak", rendered)
        self.assertNotIn("private", rendered)
