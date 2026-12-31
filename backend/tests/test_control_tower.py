from __future__ import annotations

import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi import HTTPException

from app.database import ensure_database_schema, normalize_local_inventory_assets
from app.main import (
    AgentEnrollmentRequest,
    SiteRequest,
    api_agent_release_status,
    api_control_tower_summary,
    api_create_agent_enrollment,
    api_create_site,
    api_list_agents,
    api_list_sites,
    health,
)


class ControlTowerTests(unittest.TestCase):
    def test_health_reports_control_tower_version(self) -> None:
        response = health()

        self.assertEqual(response["status"], "healthy")
        self.assertEqual(response["service"], "openassetwatch-control-tower")
        self.assertTrue(response["version"])

    def test_create_and_list_sites_use_repository(self) -> None:
        saved_site = {
            "site_id": "site-local",
            "name": "Local Lab",
            "description": "Demo site",
            "created_at": datetime.now(timezone.utc),
            "updated_at": datetime.now(timezone.utc),
        }
        with patch("app.main.create_site", return_value=saved_site) as create:
            response = api_create_site(SiteRequest(site_id="site-local", name="Local Lab", description="Demo site"))

        self.assertEqual(response["site_id"], "site-local")
        self.assertEqual(create.call_args.kwargs["name"], "Local Lab")

        with patch("app.main.operator_read_sites") as scope, patch("app.main.list_sites", return_value=[saved_site]) as query:
            scope.return_value.__enter__.return_value = ("site-local",)
            response = api_list_sites(Mock())
            query.assert_called_once_with(authorized_sites=("site-local",))

        self.assertEqual(response["sites"][0]["site_id"], "site-local")

    def test_agent_enrollment_accepts_endpoint_agent_and_network_sensor(self) -> None:
        now = datetime.now(timezone.utc)
        saved_agent = {
            "agent_id": "agent-1",
            "site_id": "site-local",
            "display_name": "Windows Agent",
            "agent_type": "endpoint-agent",
            "platform": "windows",
            "architecture": "amd64",
            "version": None,
            "hostname": None,
            "mode": None,
            "created_at": now,
            "updated_at": now,
            "last_seen_at": None,
        }
        with patch("app.main.create_agent_enrollment", return_value=saved_agent) as create:
            response = api_create_agent_enrollment(
                AgentEnrollmentRequest(
                    agent_id="agent-1",
                    site_id="site-local",
                    display_name="Windows Agent",
                    agent_type="endpoint-agent",
                    platform="windows",
                    architecture="amd64",
                )
            )

        self.assertEqual(response["agent_type"], "endpoint-agent")
        self.assertEqual(create.call_args.kwargs["agent_id"], "agent-1")

        with patch("app.main.operator_read_sites") as scope, patch("app.main.list_agent_enrollments", return_value=[saved_agent]) as query:
            scope.return_value.__enter__.return_value = ("site-local",)
            response = api_list_agents(Mock())
            query.assert_called_once_with(authorized_sites=("site-local",))

        self.assertEqual(response["agents"][0]["agent_id"], "agent-1")

    def test_agent_enrollment_rejects_unknown_type(self) -> None:
        with self.assertRaises(HTTPException) as raised:
            api_create_agent_enrollment(
                AgentEnrollmentRequest(
                    agent_id="agent-1",
                    site_id="site-local",
                    agent_type="unsupported",
                )
            )

        self.assertEqual(raised.exception.status_code, 400)

    def test_local_inventory_normalization_extracts_basic_asset_record(self) -> None:
        received_at = datetime.now(timezone.utc)
        payload = {
            "site_id": "site-local",
            "agent_id": "agent-1",
            "assets": [
                {
                    "asset_id": "local-host",
                    "hostname": "workstation-01",
                    "platform_info": {"os": "windows", "platform": "windows/amd64"},
                    "primary_interfaces": [
                        {
                            "mac_address": "00-11-22-33-44-55",
                            "ip_addresses": [{"address": "192.0.2.10"}],
                        }
                    ],
                    "network_neighbors": [{"ip_address": "192.0.2.1"}],
                }
            ],
        }

        assets = normalize_local_inventory_assets(payload, site_id="site-local", received_at=received_at)

        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["asset_id"], "local-host")
        self.assertEqual(assets[0]["site_id"], "site-local")
        self.assertEqual(assets[0]["hostname"], "workstation-01")
        self.assertEqual(assets[0]["primary_ip"], "192.0.2.10")
        self.assertEqual(assets[0]["mac"], "00:11:22:33:44:55")
        self.assertEqual(assets[0]["os"], "windows")
        self.assertGreaterEqual(assets[0]["evidence_count"], 3)

    def test_local_inventory_delivery_state_is_one_of_two_closed_values(self) -> None:
        # The workbench offers delivery_state as a closed vocabulary; every stored asset passes this normalizer.
        received_at = datetime.now(timezone.utc)
        for requested, stored in (("live", "live"), ("cached-retry", "cached-retry"), (None, "live"), ("", "live"),
                                  ("LIVE", "live"), ("queued", "live"), (" cached-retry ", "cached-retry"), (7, "live")):
            payload = {"agent_id": "agent-1", "assets": [{"asset_id": "host"}]}
            if requested is not None:
                payload["delivery_state"] = requested
            with self.subTest(requested=requested):
                assets = normalize_local_inventory_assets(payload, site_id="site-local", received_at=received_at)
                self.assertEqual(assets[0]["delivery_state"], stored)

    def test_inventory_list_filters_are_fixed_columns_with_bound_exact_values(self) -> None:
        from app import database

        executed: list[tuple[str, dict]] = []
        connection = Mock()

        def execute(statement, params):
            executed.append((str(statement), dict(params)))
            result = Mock()
            result.mappings.return_value.all.return_value = []
            return result

        connection.execute.side_effect = execute
        engine = Mock()
        engine.begin.return_value.__enter__ = Mock(return_value=connection)
        engine.begin.return_value.__exit__ = Mock(return_value=False)
        hostile = "x' OR '1'='1 --%_"
        with patch.object(database, "ensure_database_schema"), patch.object(database, "get_engine", return_value=engine):
            database.list_control_tower_assets(authorized_sites=("site-a",), site_id="site-a", inventory_filters={
                "os": hostile, "platform": "linux", "observation_source": "local-inventory", "delivery_state": "live"})
            database.list_control_tower_assets(authorized_sites=None)
        (filtered_sql, filtered_params), (plain_sql, plain_params) = executed
        for column in ("os", "platform", "observation_source", "delivery_state"):
            self.assertEqual(filtered_sql.count(f"cta.{column} = :filter_{column}"), 1, column)
            self.assertNotIn(f"cta.{column} = :filter_{column}", plain_sql)
        self.assertNotIn(hostile, filtered_sql)
        self.assertNotIn("LIKE", filtered_sql.upper())
        self.assertEqual({key: filtered_params[key] for key in filtered_params if key.startswith("filter_")}, {
            "filter_os": hostile, "filter_platform": "linux", "filter_observation_source": "local-inventory",
            "filter_delivery_state": "live"})
        self.assertEqual((filtered_params["site_id"], filtered_params["sites"]), ("site-a", ["site-a"]))
        # Every filter narrows inside the verified-site scope; none is an alternative to it.
        self.assertLess(filtered_sql.index("vsrc.site_id = cta.site_id"), filtered_sql.index("cta.os = :filter_os"))
        for column in ("os", "platform", "observation_source", "delivery_state"):
            self.assertNotIn(f"OR cta.{column}", filtered_sql)
            self.assertNotIn(f":filter_{column} IS NULL", filtered_sql)
        self.assertFalse(any(key.startswith("filter_") for key in plain_params))

    def test_inventory_list_refuses_an_unknown_filter_column_before_any_sql(self) -> None:
        from app import database

        engine = Mock(side_effect=AssertionError("no statement may run"))
        with patch.object(database, "ensure_database_schema"), patch.object(database, "get_engine", engine):
            for name in ("hostname", "site_id", "cta.os", "os; DROP TABLE sites", "metadata_json"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    database.list_control_tower_assets(authorized_sites=None, inventory_filters={name: "x"})
        engine.assert_not_called()

    def test_local_inventory_cannot_supply_hub_owned_risk_metadata(self) -> None:
        received_at = datetime.now(timezone.utc)
        payload = {
            "site_id": "site-local",
            "agent_id": "agent-1",
            "assets": [
                {
                    "asset_id": "local-host",
                    "hostname": "workstation-01",
                    "risk_score": 100,
                    "management_status": "unmanaged",
                    "findings": [{"finding_id": "spoofed"}],
                    "confidence": 1.0,
                    "demo": True,
                    "sample_data": True,
                    "source": "control-tower-demo-seed",
                }
            ],
        }

        assets = normalize_local_inventory_assets(payload, site_id="site-local", received_at=received_at)

        self.assertEqual(assets[0]["hostname"], "workstation-01")
        self.assertTrue(
            {
                "risk_score",
                "management_status",
                "findings",
                "confidence",
                "demo",
                "sample_data",
                "source",
            }.isdisjoint(assets[0]["metadata"])
        )

    def test_passive_protocol_evidence_is_counted_and_preserved_as_spoke_metadata(self) -> None:
        received_at = datetime.now(timezone.utc)
        evidence = [
            {
                "protocol": "mdns",
                "kind": "address-record",
                "value": "printer.local=192.0.2.40",
                "confidence": 0.85,
            }
        ]
        payload = {
            "site_id": "site-local",
            "sensor_id": "sensor-passive",
            "observation_source": "passive-network",
            "assets": [
                {
                    "asset_id": "mac-02005e102030-vlan-100",
                    "mac": "02:00:5e:10:20:30",
                    "evidence": evidence,
                    "risk_score": 100,
                }
            ],
        }

        assets = normalize_local_inventory_assets(payload, site_id="site-local", received_at=received_at)

        self.assertEqual(assets[0]["metadata"]["evidence"], evidence)
        self.assertNotIn("risk_score", assets[0]["metadata"])
        self.assertEqual(assets[0]["evidence_count"], 2)

    def test_schema_initialization_includes_control_tower_tables(self) -> None:
        fake_engine = Mock()

        with patch("app.database.get_engine", return_value=fake_engine), patch(
            "app.schema_migrations.ensure_schema_ready"
        ) as ensure:
            ensure_database_schema()

        ensure.assert_called_once_with(fake_engine)
        migration = (
            Path(__file__).resolve().parents[1]
            / "app"
            / "migration_sql"
            / "0001_current_schema_baseline.sql"
        ).read_text(encoding="utf-8")
        for schema_object in (
            "sites",
            "agent_enrollments",
            "sensor_enrollments",
            "sensor_credentials",
            "sensor_identity_audit_events",
            "agent_checkins",
            "local_inventory_collections",
            "control_tower_assets",
            "ai_advisor_runs",
            "finding_evaluation_runs",
            "findings",
            "finding_evidence",
            "asset_risk_scores",
            "site_risk_scores",
            "risk_factors",
            "classification_evidence",
            "classification_runs",
            "asset_classifications",
            "asset_classification_history",
            "asset_classification_evidence",
            "classification_conflicts",
        ):
            self.assertIn(f"CREATE TABLE IF NOT EXISTS {schema_object}", migration)

    def test_release_status_is_metadata_only(self) -> None:
        response = api_agent_release_status()

        self.assertFalse(response["update_available"])
        self.assertEqual(response["update_execution"], "disabled")
        self.assertNotIn("download", response["update_execution"].lower())

    def test_summary_uses_repository_counts(self) -> None:
        with patch(
            "app.main.control_tower_summary",
            return_value={
                "site_count": 1,
                "agent_count": 2,
                "checkin_count": 3,
                "asset_count": 4,
                "evidence_count": 5,
            },
        ):
            with patch("app.main.operator_read_sites") as scope:
                scope.return_value.__enter__.return_value = ("site-local",)
                response = api_control_tower_summary(Mock())

        self.assertEqual(response["site_count"], 1)
        self.assertEqual(response["evidence_count"], 5)

    def test_safe_config_examples_do_not_contain_real_secrets(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        for relative_path in (".env.example", "docker-compose.yml"):
            content = (repo_root / relative_path).read_text(encoding="utf-8")
            lowered = content.lower()
            self.assertNotIn("sk-", lowered)
            self.assertNotIn("api_key=", lowered)
            self.assertNotIn("password123", lowered)
            self.assertNotIn("secret123", lowered)


if __name__ == "__main__":
    unittest.main()
