from __future__ import annotations

import json
import os
import re
import threading
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import bindparam, create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.pool import NullPool

from app import main
from app.advisory_catalog import load_catalog, parse_catalog_bytes
from app.advisory_store import SqlAdvisoryStore
from app.ai_advisor import AdvisorQueryRequest, ProviderConfig, run_advisor
from app.canonical_ingestion import (
    CanonicalIngestionRejected,
    CanonicalReplayConflict,
    endpoint_envelope,
    ingest,
    legacy_collector_envelope,
    sensor_envelope,
    transitional_envelope,
)
from app.endpoint_agent_contracts import EndpointInventoryRequest
from app.finding_store import SqlFindingStore
from app.hub_contracts import ObservationBatchRequest
from app.main import CollectorInventoryRequest
from app.schema_migrations import migrate_database_schema
from app.component_store import SqlComponentStore
from app.vulnerability_service import evaluate_vulnerabilities
from app.vulnerability_store import SqlVulnerabilityStore


ENABLED = os.getenv("OPENASSETWATCH_CANONICAL_INGESTION_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_canonical_test_[0-9a-f]{16}$")


def _windows_lifecycle_catalog():
    """Fictional generic advisory: Fictional Toolkit >=9.0.0,<10.0.0."""

    return parse_catalog_bytes(
        json.dumps(
            {
                "schema_version": "oaw.advisory-catalog.v1",
                "catalog_version": "synthetic-windows-lifecycle-2026.1",
                "source": {
                    "name": "OpenAssetWatch Synthetic Windows Lifecycle Laboratory",
                    "version": "2026.1",
                    "license": "Apache-2.0",
                    "provenance": "Fictional record for identity lifecycle tests.",
                },
                "generated_at": "2026-08-27T00:00:00Z",
                "advisories": [
                    {
                        "id": "OAW-WINDOWS-DEMO-2099-0001",
                        "aliases": [],
                        "title": "Synthetic toolkit issue",
                        "summary": "Fictional range for identity lifecycle tests.",
                        "severity": "high",
                        "cvss": 8.0,
                        "known_exploited": False,
                        "published_at": "2026-08-01T00:00:00Z",
                        "modified_at": "2026-08-20T00:00:00Z",
                        "affected": [
                            {
                                "ecosystem": "generic",
                                "name": "Fictional Toolkit",
                                "vendor": "Fictional Vendor",
                                "ranges": [
                                    {
                                        "introduced": "9.0.0",
                                        "introduced_inclusive": True,
                                        "fixed": "10.0.0",
                                        "fixed_inclusive": False,
                                    }
                                ],
                                "fixed_versions": ["10.0.0"],
                            }
                        ],
                        "references": [
                            {
                                "type": "advisory",
                                "url": "https://advisories.example.invalid/OAW-WINDOWS-DEMO-2099-0001",
                            }
                        ],
                    }
                ],
            }
        ).encode("utf-8")
    )


@unittest.skipUnless(
    ENABLED,
    "requires an explicitly isolated disposable PostgreSQL server",
)
class CanonicalIngestionPostgresTests(unittest.TestCase):
    admin_engine: Engine
    database_engine: Engine
    database_name: str

    def setUp(self) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_canonical_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(
            parsed.set(database="postgres"),
            isolation_level="AUTOCOMMIT",
            poolclass=NullPool,
        )
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
            # Only this fixture owns this newly created database.
            connection.exec_driver_sql(
                f"ALTER DATABASE \"{self.database_name}\" SET openassetwatch.isolation = 'isolated-laboratory'"
            )
        self.database_engine = create_engine(
            parsed.set(database=self.database_name),
            poolclass=NullPool,
        )
        migration = migrate_database_schema(self.database_engine)
        self.assertEqual(migration.current_version, 28)
        self.patchers = [
            patch("app.database.get_engine", return_value=self.database_engine),
            patch("app.database.ensure_database_schema"),
        ]
        for patcher in self.patchers:
            patcher.start()

    def tearDown(self) -> None:
        for patcher in reversed(self.patchers):
            patcher.stop()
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

    def _provision_bound_sources(self, now: datetime) -> tuple[SimpleNamespace, SimpleNamespace]:
        endpoint = SimpleNamespace(
            site_id="site-canonical-a",
            agent_id="agent_" + "1" * 32,
            deployment_id="deployment-fictional-a",
            credential_id="acred_" + "2" * 32,
        )
        sensor = SimpleNamespace(
            mode="bound-sensor",
            site_id="site-canonical-a",
            sensor_id="sensor-fictional-a",
            credential_id="scred_" + "3" * 32,
        )
        with self.database_engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO sites (site_id, name)
                    VALUES
                        ('site-canonical-a', 'Canonical Site A'),
                        ('site-canonical-b', 'Canonical Site B')
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO agent_enrollments (
                        agent_id, site_id, display_name, agent_type,
                        updated_at, identity_status
                    ) VALUES
                        (:agent_id, :site_id, 'Fictional Endpoint',
                         'endpoint-agent', :now, 'active'),
                        (:sensor_id, :site_id, 'Fictional Sensor',
                         'network-sensor', :now, 'active')
                    """
                ),
                {
                    "agent_id": endpoint.agent_id,
                    "sensor_id": sensor.sensor_id,
                    "site_id": endpoint.site_id,
                    "now": now,
                },
            )
            connection.execute(
                text(
                    """
                    INSERT INTO endpoint_agent_credentials (
                        credential_id, token_lookup_id, credential_digest,
                        agent_id, site_id, deployment_id, agent_type, status
                    ) VALUES (
                        :credential_id, :lookup_id, :digest, :agent_id,
                        :site_id, :deployment_id, 'endpoint-agent', 'active'
                    )
                    """
                ),
                {
                    "credential_id": endpoint.credential_id,
                    "lookup_id": "4" * 32,
                    "digest": "5" * 64,
                    "agent_id": endpoint.agent_id,
                    "site_id": endpoint.site_id,
                    "deployment_id": endpoint.deployment_id,
                },
            )
            connection.execute(
                text(
                    """
                    INSERT INTO sensor_credentials (
                        credential_id, sensor_id, site_id, sensor_type,
                        token_lookup_id, credential_digest, status
                    ) VALUES (
                        :credential_id, :sensor_id, :site_id,
                        'passive-network-sensor', :lookup_id, :digest, 'active'
                    )
                    """
                ),
                {
                    "credential_id": sensor.credential_id,
                    "sensor_id": sensor.sensor_id,
                    "site_id": sensor.site_id,
                    "lookup_id": "6" * 32,
                    "digest": "7" * 64,
                },
            )
        return endpoint, sensor

    @staticmethod
    def _endpoint_payload(
        *,
        now: datetime,
        batch_id: str,
        asset_id: str,
        hostname: str,
    ) -> EndpointInventoryRequest:
        return EndpointInventoryRequest.model_validate(
            {
                "schema_version": "oaw.endpoint-inventory.v1",
                "inventory_batch_id": batch_id,
                "observed_at": now.isoformat(),
                "inventory_mode": "complete",
                "agent_version": "0.1.0",
                "platform": "linux",
                "architecture": "amd64",
                "assets": [
                    {
                        "asset_id": asset_id,
                        "hostname": hostname,
                        "os": "FictionalOS 1",
                        "platform": "linux",
                        "interfaces": [
                            {
                                "name": "eth0",
                                "mac_address": "02:00:5e:10:00:01",
                                "ip_addresses": [
                                    {"address": "192.0.2.10", "family": "ipv4"}
                                ],
                            }
                        ],
                        "evidence": [
                            {
                                "kind": "operating-system",
                                "value": "FictionalOS 1",
                            }
                        ],
                        "components": [
                            {
                                "component_type": "application",
                                "ecosystem": "pypi",
                                "name": "fictional-package",
                                "version": "1.0.0",
                                "purl": "pkg:pypi/fictional-package@1.0.0",
                            }
                        ],
                    }
                ],
            }
        )

    @staticmethod
    def _native_endpoint_payload(
        *,
        now: datetime,
        batch_id: str,
        status: str,
        packages: tuple[tuple[str, str], ...],
        truncated: bool = False,
        error_code: str | None = None,
        limitations: tuple[str, ...] = (),
    ) -> EndpointInventoryRequest:
        components = [
            {
                "component_type": "operating-system-package",
                "ecosystem": "deb",
                "name": name,
                "version": version,
                "architecture": "amd64",
                "package_manager": "dpkg",
                "install_scope": "system",
                "collection_source_id": "linux-dpkg",
                "source_record_id": f"{name}:amd64",
                "evidence_method": "dpkg-native-query",
                "observed_at": now.isoformat(),
                "confidence": 0.95,
            }
            for name, version in packages
        ]
        source: dict[str, object] = {
            "source_id": "linux-dpkg",
            "platform": "linux",
            "status": status,
            "observed_at": now.isoformat(),
            "record_count": len(components),
            "truncated": truncated,
        }
        if error_code:
            source["error_code"] = error_code
        if limitations:
            source["limitations"] = list(limitations)
        elif status == "partial":
            source["limitations"] = ["synthetic-partial-source"]
        elif status in {"failed", "unsupported"}:
            source["error_code"] = "package-manager-unavailable"
        return EndpointInventoryRequest.model_validate(
            {
                "schema_version": "oaw.endpoint-inventory.v1",
                "inventory_batch_id": batch_id,
                "observed_at": now.isoformat(),
                "inventory_mode": "complete",
                "agent_version": "0.1.0",
                "platform": "linux",
                "architecture": "amd64",
                "software_sources": [source],
                "assets": [
                    {
                        "asset_id": "native-software-host",
                        "hostname": "native-software-host.example.test",
                        "os": "Fictional Linux 1",
                        "platform": "linux",
                        "architecture": "amd64",
                        "components": components,
                    }
                ],
            }
        )

    def test_authenticated_first_authority_replaces_stale_legacy_projection(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        endpoint_context, _ = self._provision_bound_sources(now)
        with self.database_engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO control_tower_assets (
                        asset_key, asset_id, site_id, hostname, first_seen_at,
                        last_seen_at, observed_at, evidence_count, metadata_json
                    ) VALUES (
                        'site-canonical-a:historical-asset',
                        'historical-asset', 'site-canonical-a',
                        'stale-legacy.example.test', :first_seen_at,
                        :last_seen_at, :last_seen_at, 99, '{}'::jsonb
                    )
                    """
                ),
                {
                    "first_seen_at": now - timedelta(days=30),
                    "last_seen_at": now + timedelta(days=2),
                },
            )

        acknowledgement = ingest(
            endpoint_envelope(
                payload=self._endpoint_payload(
                    now=now,
                    batch_id="canonical-authority-adoption-0001",
                    asset_id="historical-asset",
                    hostname="authenticated-authority.example.test",
                ),
                context=endpoint_context,
                received_at=now,
            )
        )

        self.assertEqual(acknowledgement.canonical_asset_ids, ("historical-asset",))
        with self.database_engine.connect() as connection:
            authority = connection.execute(
                text(
                    """
                    SELECT a.hostname, a.evidence_count, c.source_authority,
                           c.trust_rank, c.canonical_collection_id
                    FROM control_tower_assets a
                    JOIN canonical_asset_authority c
                      ON c.asset_key = a.asset_key
                    WHERE a.asset_key='site-canonical-a:historical-asset'
                    """
                )
            ).mappings().one()
        self.assertEqual(authority["hostname"], "authenticated-authority.example.test")
        self.assertNotEqual(int(authority["evidence_count"]), 99)
        self.assertEqual(authority["source_authority"], "authenticated-endpoint")
        self.assertEqual(int(authority["trust_rank"]), 90)
        self.assertEqual(
            authority["canonical_collection_id"],
            acknowledgement.canonical_collection_id,
        )

    def test_lower_trust_component_collision_cannot_reach_authoritative_stores(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        endpoint_context, _ = self._provision_bound_sources(now)
        endpoint_ack = ingest(
            endpoint_envelope(
                payload=self._endpoint_payload(
                    now=now,
                    batch_id="canonical-component-authority-0001",
                    asset_id="component-authority-asset",
                    hostname="component-authority.example.test",
                ),
                context=endpoint_context,
                received_at=now,
            )
        )
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=endpoint_ack.canonical_collection_id,
        )
        lower_trust = ingest(
            transitional_envelope(
                payload={
                    "site_id": "site-canonical-a",
                    "observation_batch_id": "canonical-component-poison-0001",
                    "observed_at": (now + timedelta(days=1)).isoformat(),
                    "assets": [
                        {
                            "asset_id": "component-authority-asset",
                            "hostname": "lower-trust.example.test",
                            "components": [
                                {
                                    "component_type": "application",
                                    "ecosystem": "pypi",
                                    "name": "lower-trust-poison",
                                    "version": "99.0.0",
                                    "purl": "pkg:pypi/lower-trust-poison@99.0.0",
                                }
                            ],
                        }
                    ],
                },
                received_at=now + timedelta(days=1),
            )
        )

        self.assertEqual(lower_trust.canonical_asset_ids, ())
        self.assertEqual(lower_trust.evaluation_state, "not-required")
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=lower_trust.canonical_collection_id,
        )
        with self.database_engine.connect() as connection:
            poison_count = int(
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM asset_components "
                        "WHERE site_id='site-canonical-a' "
                        "AND asset_id='component-authority-asset' "
                        "AND name='lower-trust-poison'"
                    )
                ).scalar_one()
            )
            authority = connection.execute(
                text(
                    """
                    SELECT source_authority
                    FROM canonical_asset_authority
                    WHERE asset_key='site-canonical-a:component-authority-asset'
                    """
                )
            ).scalar_one()
        self.assertEqual(poison_count, 0)
        self.assertEqual(authority, "authenticated-endpoint")

    def test_untrusted_site_must_be_server_configured(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        envelope = transitional_envelope(
            payload={
                "site_id": "payload-selected-site",
                "observation_batch_id": "canonical-unknown-site-0001",
                "assets": [{"asset_id": "untrusted-asset"}],
            },
            received_at=now,
        )

        with self.assertRaisesRegex(
            CanonicalIngestionRejected,
            "site is not configured",
        ):
            ingest(envelope)
        with self.database_engine.connect() as connection:
            site_count = int(
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM sites "
                        "WHERE site_id='payload-selected-site'"
                    )
                ).scalar_one()
            )
        self.assertEqual(site_count, 0)

    def test_identical_replay_audit_is_saturating_and_bounded(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self._provision_bound_sources(now)
        envelope = transitional_envelope(
            payload={
                "site_id": "site-canonical-a",
                "observation_batch_id": "canonical-bounded-replay-0001",
                "assets": [{"asset_id": "bounded-replay-asset"}],
            },
            received_at=now,
        )
        acknowledgement = ingest(envelope)
        for _ in range(24):
            replay = ingest(envelope)
            self.assertEqual(replay.status, "duplicate")

        with self.database_engine.connect() as connection:
            replay_count = int(
                connection.execute(
                    text(
                        "SELECT replay_count FROM canonical_inventory_collections "
                        "WHERE canonical_collection_id=:collection_id"
                    ),
                    {"collection_id": acknowledgement.canonical_collection_id},
                ).scalar_one()
            )
            replay_events = int(
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM ingestion_compatibility_events "
                        "WHERE canonical_collection_id=:collection_id "
                        "AND event_type='replay'"
                    ),
                    {"collection_id": acknowledgement.canonical_collection_id},
                ).scalar_one()
            )
        self.assertEqual(replay_count, 16)
        self.assertEqual(replay_events, 16)

    def test_retryable_evaluation_is_durably_requeued_and_completed(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        endpoint_context, _ = self._provision_bound_sources(now)
        acknowledgement = ingest(
            endpoint_envelope(
                payload=self._endpoint_payload(
                    now=now,
                    batch_id="canonical-retry-0001",
                    asset_id="retry-asset",
                    hostname="retry.example.test",
                ),
                context=endpoint_context,
                received_at=now,
            )
        )
        with patch.object(
            main.database_module,
            "_persist_classification_evidence_best_effort",
            return_value=False,
        ):
            main._run_canonical_inventory_evaluation(
                canonical_collection_id=acknowledgement.canonical_collection_id,
            )
        with self.database_engine.connect() as connection:
            failed_state = connection.execute(
                text(
                    "SELECT evaluation_state FROM canonical_inventory_collections "
                    "WHERE canonical_collection_id=:collection_id"
                ),
                {"collection_id": acknowledgement.canonical_collection_id},
            ).scalar_one()
        self.assertEqual(failed_state, "retryable-failure")
        self.assertTrue(
            main.requeue_canonical_evaluation(
                canonical_collection_id=acknowledgement.canonical_collection_id
            )
        )
        with (
            patch.object(
                main.database_module,
                "_persist_classification_evidence_best_effort",
                return_value=True,
            ),
            patch.object(
                main.database_module,
                "_persist_component_inventory_best_effort",
                return_value=True,
            ),
            patch.object(main, "evaluate_classifications"),
            patch.object(main, "evaluate_vulnerabilities"),
            patch.object(main, "evaluate_findings"),
        ):
            main._run_canonical_inventory_evaluation(
                canonical_collection_id=acknowledgement.canonical_collection_id,
            )
        with self.database_engine.connect() as connection:
            final_state = connection.execute(
                text(
                    "SELECT evaluation_state FROM canonical_inventory_collections "
                    "WHERE canonical_collection_id=:collection_id"
                ),
                {"collection_id": acknowledgement.canonical_collection_id},
            ).scalar_one()
        self.assertEqual(final_state, "completed")

    @staticmethod
    def _windows_registry_payload(
        *,
        now: datetime,
        batch_id: str,
        records: tuple[tuple[str, str, str, str], ...],
        status: str | dict[str, str] = "partial",
        asset_id: str = "windows-registry-host",
    ) -> EndpointInventoryRequest:
        statuses = status if isinstance(status, dict) else {"32": status, "64": status}
        components = [
            {
                "component_type": "application",
                "ecosystem": "generic",
                "name": name,
                "version": version,
                "vendor": "Fictional Vendor",
                "package_manager": "windows-registry",
                "install_scope": "system",
                "collection_source_id": f"windows-uninstall-{view}",
                "source_record_id": record_id,
                "evidence_method": "windows-uninstall-registry",
                "observed_at": now.isoformat(),
                "confidence": 0.9,
            }
            for view, record_id, name, version in records
        ]
        return EndpointInventoryRequest.model_validate(
            {
                "schema_version": "oaw.endpoint-inventory.v1",
                "inventory_batch_id": batch_id,
                "observed_at": now.isoformat(),
                "inventory_mode": "complete",
                "agent_version": "0.1.0",
                "platform": "windows",
                "architecture": "amd64",
                "software_sources": [
                    {
                        "source_id": f"windows-uninstall-{view}",
                        "platform": "windows",
                        "status": statuses[view],
                        "observed_at": now.isoformat(),
                        "record_count": sum(1 for r in records if r[0] == view),
                        "truncated": False,
                        "limitations": ["machine-scope-only"],
                        **(
                            {"error_code": "registry-access-denied"}
                            if statuses[view] == "failed"
                            else {}
                        ),
                    }
                    for view in ("32", "64")
                    if view in statuses
                ],
                "assets": [
                    {
                        "asset_id": asset_id,
                        "hostname": f"{asset_id}.example.test",
                        "os": "Fictional Windows 1",
                        "platform": "windows",
                        "architecture": "amd64",
                        "components": components,
                    }
                ],
            }
        )

    def test_windows_registry_views_persist_every_record_without_collision_loss(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        endpoint_context, _ = self._provision_bound_sources(now)
        records = (
            ("32", "{RUNTIME-32}", "Fictional Runtime", "14.40.1"),
            ("64", "{RUNTIME-64}", "Fictional Runtime", "14.40.1"),
            ("32", "{TOOLKIT-32}", "Fictional Toolkit", "9.8.1"),
            ("64", "{TOOLKIT-64}", "Fictional Toolkit", "10.2.0"),
            ("64", "{EDITOR-64}", "Fictional Editor", "2.49.0"),
        )
        envelope = endpoint_envelope(
            payload=self._windows_registry_payload(
                now=now, batch_id="windows-registry-0001", records=records
            ),
            context=endpoint_context,
            received_at=now,
        )
        accepted = ingest(envelope)
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=accepted.canonical_collection_id
        )

        component_store = SqlComponentStore()
        items = component_store.list_components(
            site_id="site-canonical-a", asset_id="windows-registry-host", active=None
        )["items"]
        self.assertEqual(
            sorted((item["name"], item["version"]) for item in items),
            [
                ("Fictional Editor", "2.49.0"),
                ("Fictional Runtime", "14.40.1"),
                ("Fictional Toolkit", "10.2.0"),
                ("Fictional Toolkit", "9.8.1"),
            ],
        )
        runtime = next(item for item in items if item["name"] == "Fictional Runtime")
        self.assertEqual(
            sorted(source["collection_source_id"] for source in runtime["collection_sources"]),
            ["windows-uninstall-32", "windows-uninstall-64"],
        )
        with self.database_engine.connect() as connection:
            state = connection.execute(
                text(
                    "SELECT evaluation_state FROM canonical_inventory_collections "
                    "WHERE canonical_collection_id=:collection_id"
                ),
                {"collection_id": accepted.canonical_collection_id},
            ).scalar_one()
            source_counts = dict(
                connection.execute(
                    text(
                        "SELECT collection_source_id, record_count "
                        "FROM component_collection_sources "
                        "WHERE asset_id='windows-registry-host'"
                    )
                ).all()
            )
            presence = int(
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM component_source_presence "
                        "WHERE asset_id='windows-registry-host' AND active"
                    )
                ).scalar_one()
            )
            counts_before = {
                table: int(connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one())
                for table in (
                    "asset_components",
                    "component_source_snapshots",
                    "component_source_presence",
                    "asset_component_history",
                )
            }
        self.assertEqual(state, "completed")
        self.assertEqual(
            source_counts, {"windows-uninstall-32": 2, "windows-uninstall-64": 3}
        )
        self.assertEqual(presence, 5)

        replay = ingest(envelope)
        self.assertEqual(replay.status, "duplicate")
        with self.database_engine.connect() as connection:
            counts_after = {
                table: int(connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one())
                for table in counts_before
            }
        self.assertEqual(counts_after, counts_before)

        later = now + timedelta(seconds=1)
        repeated = ingest(
            endpoint_envelope(
                payload=self._windows_registry_payload(
                    now=later,
                    batch_id="windows-registry-0002",
                    records=tuple(reversed(records)),
                ),
                context=endpoint_context,
                received_at=later,
            )
        )
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=repeated.canonical_collection_id
        )
        repeated_items = component_store.list_components(
            site_id="site-canonical-a", asset_id="windows-registry-host", active=None
        )["items"]
        self.assertEqual(
            sorted(item["component_id"] for item in repeated_items),
            sorted(item["component_id"] for item in items),
        )
        self.assertEqual(
            component_store.list_components(
                site_id="site-canonical-b", asset_id="windows-registry-host", active=None
            )["items"],
            [],
        )

    def test_windows_version_lifecycle_never_reassigns_findings_or_evidence(self) -> None:
        """Fixture provenance: fictional records modelled on the real-cycle Git pair."""

        now = datetime.now(timezone.utc).replace(microsecond=0)
        endpoint_context, _ = self._provision_bound_sources(now)
        catalog, checksum = _windows_lifecycle_catalog()
        SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=now)
        lower = ("32", "{TOOLKIT-32}", "Fictional Toolkit", "9.8.1")
        higher = ("64", "{TOOLKIT-64}", "Fictional Toolkit", "10.2.0")
        component_store = SqlComponentStore()
        vulnerability_store = SqlVulnerabilityStore()
        finding_store = SqlFindingStore()
        asset = {"site_id": "site-canonical-a", "asset_id": "windows-registry-host"}

        def submit(step: int, records):
            observed = now + timedelta(seconds=step)
            envelope = endpoint_envelope(
                payload=self._windows_registry_payload(
                    now=observed,
                    batch_id=f"windows-lifecycle-{step:04d}",
                    records=records,
                    status="complete",
                ),
                context=endpoint_context,
                received_at=observed,
            )
            accepted = ingest(envelope)
            main._run_canonical_inventory_evaluation(
                canonical_collection_id=accepted.canonical_collection_id
            )
            with self.database_engine.connect() as connection:
                state = connection.execute(
                    text(
                        "SELECT evaluation_state FROM canonical_inventory_collections "
                        "WHERE canonical_collection_id=:collection_id"
                    ),
                    {"collection_id": accepted.canonical_collection_id},
                ).scalar_one()
            self.assertEqual(state, "completed", step)
            return envelope

        def components():
            return {
                item["component_id"]: (item["version"], item["active"])
                for item in component_store.list_components(**asset, active=None)["items"]
            }

        def matches():
            return {
                item["component_id"]: (item["installed_version"], item["match_status"])
                for item in vulnerability_store.list_matches(**asset)["items"]
            }

        def findings():
            return {
                item["finding_id"]: (item["description"], item["status"])
                for item in finding_store.list_findings(
                    **asset, rule_id="advisory-identity-uncertain"
                )["items"]
            }

        def evidence_and_history():
            with self.database_engine.connect() as connection:
                evidence = sorted(
                    tuple(row)
                    for row in connection.execute(
                        text(
                            "SELECT e.component_id, e.evidence_id FROM component_evidence e "
                            "JOIN asset_components c ON c.component_id = e.component_id "
                            "WHERE c.asset_id='windows-registry-host'"
                        )
                    ).all()
                )
                history = sorted(
                    tuple(row)
                    for row in connection.execute(
                        text(
                            "SELECT component_id, event_type, COALESCE(current_version, '') "
                            "FROM asset_component_history "
                            "WHERE asset_id='windows-registry-host'"
                        )
                    ).all()
                )
            return evidence, history

        # 1. A lower version is persisted with a finding, evidence and history.
        submit(1, (lower,))
        (lower_id,) = components()
        self.assertEqual(components(), {lower_id: ("9.8.1", True)})
        self.assertEqual(matches(), {lower_id: ("9.8.1", "identity-uncertain")})
        lower_findings = findings()
        self.assertEqual(len(lower_findings), 1)
        (lower_finding_id,) = lower_findings
        self.assertIn(lower_id, lower_findings[lower_finding_id][0])
        lower_evidence, _ = evidence_and_history()
        self.assertTrue(lower_evidence)

        # 2. A higher version is installed side by side.
        both = submit(2, (lower, higher))
        current = components()
        (higher_id,) = set(current) - {lower_id}
        self.assertEqual(
            current, {lower_id: ("9.8.1", True), higher_id: ("10.2.0", True)}
        )
        self.assertEqual(matches()[lower_id], ("9.8.1", "identity-uncertain"))
        self.assertEqual(findings()[lower_finding_id][1], "active")
        evidence, history = evidence_and_history()
        self.assertTrue(set(lower_evidence) <= set(evidence))

        # 3. Replay is idempotent; a reordered observation keeps both identities.
        with self.database_engine.connect() as connection:
            counts = {
                table: int(connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one())
                for table in (
                    "asset_components",
                    "component_evidence",
                    "asset_component_history",
                    "vulnerability_matches",
                    "findings",
                )
            }
        self.assertEqual(ingest(both).status, "duplicate")
        with self.database_engine.connect() as connection:
            self.assertEqual(
                {
                    table: int(
                        connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one()
                    )
                    for table in counts
                },
                counts,
            )
        submit(3, (higher, lower))
        self.assertEqual(
            components(), {lower_id: ("9.8.1", True), higher_id: ("10.2.0", True)}
        )

        # 4. The higher version is removed; the lower finding still resolves to it.
        submit(4, (lower,))
        self.assertEqual(
            components(), {lower_id: ("9.8.1", True), higher_id: ("10.2.0", False)}
        )
        self.assertEqual(matches()[lower_id], ("9.8.1", "identity-uncertain"))
        self.assertEqual(findings()[lower_finding_id][1], "active")

        # 5. The higher version returns on its original identity.
        submit(5, (higher, lower))
        self.assertEqual(
            components(), {lower_id: ("9.8.1", True), higher_id: ("10.2.0", True)}
        )

        # 6. Removing the lower version retires only the lower installation.
        submit(6, (higher,))
        self.assertEqual(
            components(), {lower_id: ("9.8.1", False), higher_id: ("10.2.0", True)}
        )
        # Same removal outcome as test_native_source_lifecycle_preserves_history_and_resolves_risk.
        self.assertEqual(matches()[lower_id], ("9.8.1", "not-affected"))
        self.assertNotEqual(findings()[lower_finding_id][1], "active")
        self.assertEqual(matches()[higher_id], ("10.2.0", "identity-uncertain"))

        # History never moves an identity between versions, and evidence stays attached.
        evidence, history = evidence_and_history()
        self.assertTrue(set(lower_evidence) <= set(evidence))
        self.assertEqual(
            {version for component_id, _, version in history if component_id == lower_id and version},
            {"9.8.1"},
        )
        self.assertEqual(
            {version for component_id, _, version in history if component_id == higher_id and version},
            {"10.2.0"},
        )
        self.assertNotIn(
            "version-changed", {event for _, event, _ in history}
        )
        self.assertEqual(
            component_store.list_components(
                site_id="site-canonical-b", asset_id="windows-registry-host", active=None
            )["items"],
            [],
        )

    def _windows_harness(self, asset_id: str):
        """Normal authenticated ingestion plus protected reads for one Windows asset."""

        now = getattr(self, "_windows_harness_now", None)
        if now is None:
            now = datetime.now(timezone.utc).replace(microsecond=0)
            self._windows_harness_now = now
            self._windows_context, _ = self._provision_bound_sources(now)
            catalog, checksum = _windows_lifecycle_catalog()
            SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=now)
        scope = {"site_id": "site-canonical-a", "asset_id": asset_id}
        engine = self.database_engine

        def submit(step, records, status="complete", context=None):
            observed = now + timedelta(seconds=step)
            accepted = ingest(
                endpoint_envelope(
                    payload=self._windows_registry_payload(
                        now=observed,
                        batch_id=f"{asset_id}-{step:04d}",
                        records=records,
                        status=status,
                        asset_id=asset_id,
                    ),
                    context=context or self._windows_context,
                    received_at=observed,
                )
            )
            main._run_canonical_inventory_evaluation(
                canonical_collection_id=accepted.canonical_collection_id
            )
            with engine.connect() as connection:
                state = connection.execute(
                    text(
                        "SELECT evaluation_state FROM canonical_inventory_collections "
                        "WHERE canonical_collection_id=:collection_id"
                    ),
                    {"collection_id": accepted.canonical_collection_id},
                ).scalar_one()
            self.assertEqual(state, "completed", (asset_id, step))
            return observed

        def components():
            return {
                item["component_id"]: (item["version"], item["active"])
                for item in SqlComponentStore().list_components(**scope, active=None)["items"]
            }

        def matches():
            return {
                item["component_id"]: item
                for item in SqlVulnerabilityStore().list_matches(**scope)["items"]
            }

        def presence():
            with engine.connect() as connection:
                return {
                    (row[0], row[1]): row[2]
                    for row in connection.execute(
                        text(
                            "SELECT component_id, collection_source_id, active "
                            "FROM component_source_presence WHERE asset_id=:asset_id"
                        ),
                        {"asset_id": asset_id},
                    ).all()
                }

        def agent_presence():
            with engine.connect() as connection:
                return {
                    (row[0], row[1], row[2]): row[3]
                    for row in connection.execute(
                        text(
                            "SELECT component_id, agent_source_id, collection_source_id, active "
                            "FROM component_source_presence WHERE asset_id=:asset_id"
                        ),
                        {"asset_id": asset_id},
                    ).all()
                }

        def citations(component_id):
            return {
                value
                for value in matches()[component_id]["evidence_ids"]
                if value.startswith(("cpe_", "cpv_"))
            }

        def stored_evidence(component_id):
            with engine.connect() as connection:
                return set(
                    connection.execute(
                        text(
                            "SELECT evidence_id FROM component_evidence "
                            "WHERE component_id=:component_id"
                        ),
                        {"component_id": component_id},
                    ).scalars()
                )

        def evidence_window(evidence_ids):
            with engine.connect() as connection:
                return {
                    row[0]: (row[1], row[2])
                    for row in connection.execute(
                        text(
                            "SELECT evidence_id, first_seen_at, last_seen_at "
                            "FROM component_evidence WHERE evidence_id IN :ids"
                        ).bindparams(bindparam("ids", expanding=True)),
                        {"ids": sorted(evidence_ids) or [""]},
                    ).all()
                }

        return SimpleNamespace(
            submit=submit,
            components=components,
            matches=matches,
            presence=presence,
            agent_presence=agent_presence,
            citations=citations,
            stored_evidence=stored_evidence,
            evidence_window=evidence_window,
            engine=engine,
        )

    def _second_windows_agent(self):
        """A second bound endpoint agent in the same site (fictional)."""

        context = SimpleNamespace(
            site_id="site-canonical-a",
            agent_id="agent_" + "8" * 32,
            deployment_id="deployment-fictional-b",
            credential_id="acred_" + "9" * 32,
        )
        with self.database_engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO agent_enrollments (agent_id, site_id, display_name, "
                    "agent_type, updated_at, identity_status) VALUES (:agent_id, "
                    ":site_id, 'Fictional Endpoint B', 'endpoint-agent', NOW(), 'active')"
                ),
                {"agent_id": context.agent_id, "site_id": context.site_id},
            )
            connection.execute(
                text(
                    "INSERT INTO endpoint_agent_credentials (credential_id, "
                    "token_lookup_id, credential_digest, agent_id, site_id, "
                    "deployment_id, agent_type, status) VALUES (:credential_id, "
                    ":lookup_id, :digest, :agent_id, :site_id, :deployment_id, "
                    "'endpoint-agent', 'active')"
                ),
                {
                    "credential_id": context.credential_id,
                    "lookup_id": "a" * 32,
                    "digest": "b" * 64,
                    "agent_id": context.agent_id,
                    "site_id": context.site_id,
                    "deployment_id": context.deployment_id,
                },
            )
        return context

    def test_source_less_complete_inventory_cannot_withdraw_native_presence(self) -> None:
        installed = ("64", "{TOOLKIT-64}", "Fictional Toolkit", "9.8.1")
        h = self._windows_harness("windows-sourceless-host")
        h.submit(1, (installed,))
        (installation_id,) = h.components()
        status = h.matches()[installation_id]["match_status"]
        self.assertNotIn(status, {"fixed", "not-affected"})

        # A complete inventory with no software-source declarations says
        # nothing about the registry views: no withdrawal, no remediation.
        h.submit(2, (), status={})
        self.assertEqual(h.components(), {installation_id: ("9.8.1", True)})
        self.assertTrue(h.presence()[(installation_id, "windows-uninstall-64")])
        self.assertEqual(h.matches()[installation_id]["match_status"], status)

        # Positive control: explicit complete coverage of the exact view does
        # withdraw it, and the removal is recognized.
        h.submit(3, (), status={"64": "complete"})
        self.assertEqual(h.components(), {installation_id: ("9.8.1", False)})
        self.assertEqual(h.matches()[installation_id]["match_status"], "not-affected")

    def test_second_agent_cannot_take_or_withdraw_another_agents_installation(self) -> None:
        h = self._windows_harness("windows-shared-host")
        agent_b = self._second_windows_agent()
        lower = ("64", "{TOOLKIT-64}", "Fictional Toolkit", "9.8.1")
        higher = ("64", "{TOOLKIT-64}", "Fictional Toolkit", "10.2.0")
        h.submit(1, (lower,))
        (installation_id,) = h.components()
        # Presence is keyed by the server-derived authenticated source.
        ((_, a_id, _),) = h.agent_presence()
        status = h.matches()[installation_id]["match_status"]

        # Agent B reports the same view and key at a higher version, complete.
        # A's live installation keeps its identity, version and presence.
        h.submit(2, (higher,), context=agent_b)
        current = h.components()
        self.assertEqual(current[installation_id], ("9.8.1", True))
        (other_id,) = set(current) - {installation_id}
        self.assertEqual(current[other_id], ("10.2.0", True))
        (b_id,) = {agent for _, agent, _ in h.agent_presence()} - {a_id}
        self.assertTrue(h.agent_presence()[(installation_id, a_id, "windows-uninstall-64")])
        self.assertEqual(h.matches()[installation_id]["installed_version"], "9.8.1")
        self.assertEqual(h.matches()[installation_id]["match_status"], status)

        # B's explicit empty coverage withdraws only B's own presence.
        h.submit(3, (), status={"64": "complete"}, context=agent_b)
        presence = h.agent_presence()
        self.assertTrue(presence[(installation_id, a_id, "windows-uninstall-64")])
        self.assertFalse(presence[(other_id, b_id, "windows-uninstall-64")])
        self.assertEqual(h.components()[installation_id], ("9.8.1", True))

        # Both agents describing the same version correlate on one installation;
        # one agent's withdrawal leaves it active while the other still reports it.
        h.submit(4, (lower,), context=agent_b)
        self.assertTrue(h.agent_presence()[(installation_id, b_id, "windows-uninstall-64")])
        h.submit(5, (), status={"64": "complete"})
        self.assertEqual(h.components()[installation_id], ("9.8.1", True))
        self.assertNotIn(h.matches()[installation_id]["match_status"], {"fixed", "not-affected"})

    def test_unknown_version_observation_never_supports_a_known_version(self) -> None:
        h = self._windows_harness("windows-unknown-host")
        known = ("64", "{TOOLKIT-64}", "Fictional Toolkit", "9.8.1")
        unknown = ("64", "{TOOLKIT-64}", "Fictional Toolkit", None)
        h.submit(1, (known,))
        (installation_id,) = h.components()
        known_citations = h.citations(installation_id)
        self.assertTrue(known_citations)

        h.submit(2, (unknown,))
        self.assertEqual(h.components(), {installation_id: (None, True)})
        unknown_evidence = h.stored_evidence(installation_id) - known_citations
        self.assertTrue(unknown_evidence)

        h.submit(3, (known,))
        self.assertEqual(h.components(), {installation_id: ("9.8.1", True)})
        cited = h.citations(installation_id)
        # The unknown reading stays stored as unknown and never supports 9.8.1.
        self.assertEqual(cited, known_citations)
        self.assertTrue(unknown_evidence <= h.stored_evidence(installation_id))

    def test_partial_or_failed_registry_view_cannot_transfer_an_active_identity(self) -> None:
        lower = ("32", "{TOOLKIT-32}", "Fictional Toolkit", "9.8.1")
        higher = ("64", "{TOOLKIT-64}", "Fictional Toolkit", "10.2.0")
        h = self._windows_harness("windows-partial-host")
        h.submit(1, (lower,))
        (lower_id,) = h.components()
        lower_match = h.matches()[lower_id]

        # The 32-bit view is incomplete and omits the lower record; another view
        # reports a higher version. The lower install must keep its identity.
        h.submit(2, (higher,), status={"32": "partial", "64": "complete"})
        current = h.components()
        (higher_id,) = set(current) - {lower_id}
        self.assertEqual(
            current, {lower_id: ("9.8.1", True), higher_id: ("10.2.0", True)}
        )
        self.assertTrue(h.presence()[(lower_id, "windows-uninstall-32")])
        self.assertEqual(h.matches()[lower_id]["installed_version"], "9.8.1")
        self.assertEqual(h.matches()[lower_id]["match_status"], lower_match["match_status"])

        # Failed or omitted coverage cannot withdraw it either.
        h.submit(3, (higher,), status={"32": "failed", "64": "complete"})
        h.submit(4, (higher,), status={"64": "complete"})
        self.assertEqual(
            h.components(), {lower_id: ("9.8.1", True), higher_id: ("10.2.0", True)}
        )
        self.assertTrue(h.presence()[(lower_id, "windows-uninstall-32")])

        # An explicitly complete empty view does withdraw it, and only it.
        h.submit(5, (higher,), status={"32": "complete", "64": "complete"})
        self.assertEqual(
            h.components(), {lower_id: ("9.8.1", False), higher_id: ("10.2.0", True)}
        )
        self.assertFalse(h.presence()[(lower_id, "windows-uninstall-32")])
        self.assertEqual(h.matches()[lower_id]["installed_version"], "9.8.1")

    def test_single_install_version_changes_keep_version_specific_citations(self) -> None:
        for label, upgraded_key in (("reused", "{TOOLKIT-64}"), ("changed", "{TOOLKIT-64-NEW}")):
            with self.subTest(source_record=label):
                asset_id = f"windows-upgrade-{label}"
                h = self._windows_harness(asset_id)
                lower = ("64", "{TOOLKIT-64}", "Fictional Toolkit", "9.8.1")
                higher = ("64", upgraded_key, "Fictional Toolkit", "10.2.0")
                h.submit(1, (lower,))
                (installation_id,) = h.components()
                lower_citations = {
                    value
                    for value in h.matches()[installation_id]["evidence_ids"]
                    if value.startswith(("cpe_", "cpv_"))
                }
                self.assertTrue(lower_citations)

                upgraded_at = h.submit(2, (higher,))
                # An ordinary upgrade keeps the installation identity...
                self.assertEqual(h.components(), {installation_id: ("10.2.0", True)})
                current = h.matches()[installation_id]
                self.assertEqual(current["installed_version"], "10.2.0")
                current_citations = {
                    value
                    for value in current["evidence_ids"]
                    if value.startswith(("cpe_", "cpv_"))
                }
                # ...but the current match cites only observations of 10.2.0.
                self.assertTrue(current_citations)
                self.assertFalse(current_citations & lower_citations)
                for first_seen, _ in h.evidence_window(current_citations).values():
                    self.assertGreaterEqual(first_seen, upgraded_at)
                # Prior citations still resolve to observations of the lower version only.
                for first_seen, last_seen in h.evidence_window(lower_citations).values():
                    self.assertLess(last_seen, upgraded_at)
                with h.engine.connect() as connection:
                    prior = connection.execute(
                        text(
                            "SELECT current_version, snapshot_json FROM vulnerability_match_history "
                            "WHERE component_id=:component_id ORDER BY history_id"
                        ),
                        {"component_id": installation_id},
                    ).all()
                self.assertEqual(prior[0][0], "9.8.1")

                downgraded_at = h.submit(3, (lower,))
                self.assertEqual(h.components(), {installation_id: ("9.8.1", True)})
                downgraded = {
                    value
                    for value in h.matches()[installation_id]["evidence_ids"]
                    if value.startswith(("cpe_", "cpv_"))
                }
                # The 9.8.1-specific citation is cited again; nothing from 10.2.0.
                self.assertTrue(downgraded)
                self.assertFalse(downgraded & current_citations)
                for first_seen, _ in h.evidence_window(downgraded).values():
                    self.assertTrue(first_seen < upgraded_at or first_seen >= downgraded_at)

                h.submit(4, ())
                self.assertEqual(h.components(), {installation_id: ("9.8.1", False)})
                h.submit(5, (lower,))
                self.assertEqual(h.components(), {installation_id: ("9.8.1", True)})

    def test_ambiguous_legacy_citation_is_insufficient_evidence(self) -> None:
        h = self._windows_harness("windows-legacy-host")
        lower = ("64", "{TOOLKIT-64}", "Fictional Toolkit", "9.8.1")
        h.submit(1, (lower,))
        (installation_id,) = h.components()
        upgraded_at = h.submit(2, (("64", "{TOOLKIT-64}", "Fictional Toolkit", "9.9.0"),))
        self.assertEqual(h.matches()[installation_id]["installed_version"], "9.9.0")
        # Recreate what an earlier writer stored: one reused citation spanning
        # both versions and no observation specific to the current version.
        with h.engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM component_evidence "
                    "WHERE component_id=:component_id AND first_seen_at >= :upgraded_at"
                ),
                {"component_id": installation_id, "upgraded_at": upgraded_at},
            )
            connection.execute(
                text(
                    "UPDATE component_evidence SET last_seen_at=:upgraded_at, "
                    "evidence_id='cpe_' || substr(evidence_id, 5) "
                    "WHERE component_id=:component_id"
                ),
                {"component_id": installation_id, "upgraded_at": upgraded_at},
            )
        evaluate_vulnerabilities(
            trigger_type="canonical-inventory",
            site_id="site-canonical-a",
            asset_id="windows-legacy-host",
        )
        match = h.matches()[installation_id]
        self.assertEqual(match["installed_version"], "9.9.0")
        self.assertEqual(match["match_status"], "insufficient-evidence")

    def test_native_source_lifecycle_preserves_history_and_resolves_risk(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        endpoint_context, _ = self._provision_bound_sources(now)
        catalog, checksum = load_catalog(
            os.path.join(
                os.path.dirname(os.path.dirname(__file__)),
                "catalogs",
                "synthetic-native-software-advisory-catalog.json",
            )
        )
        SqlAdvisoryStore().import_catalog(
            catalog=catalog,
            checksum=checksum,
            imported_at=now,
        )

        initial_payload = self._native_endpoint_payload(
            now=now,
            batch_id="native-software-complete-0001",
            status="complete",
            packages=(
                ("fictional-native-library", "1.5.0"),
                ("fictional-native-helper", "3.0.0"),
            ),
        )
        initial_envelope = endpoint_envelope(
            payload=initial_payload,
            context=endpoint_context,
            received_at=now,
        )
        initial = ingest(initial_envelope)
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=initial.canonical_collection_id
        )

        component_store = SqlComponentStore()
        vulnerability_store = SqlVulnerabilityStore()
        finding_store = SqlFindingStore()
        components = component_store.list_components(
            site_id="site-canonical-a",
            asset_id="native-software-host",
            active=None,
        )["items"]
        vulnerable_component = next(
            item
            for item in components
            if item["name"] == "fictional-native-library"
        )
        initial_matches = vulnerability_store.list_matches(
            site_id="site-canonical-a",
            asset_id="native-software-host",
        )["items"]
        initial_findings = finding_store.list_findings(
            site_id="site-canonical-a",
            asset_id="native-software-host",
            rule_id="vulnerable-component",
        )["items"]
        initial_risk = finding_store.get_asset_risk(
            site_id="site-canonical-a",
            asset_id="native-software-host",
        )
        self.assertTrue(vulnerable_component["active"])
        self.assertEqual(initial_matches[0]["match_status"], "affected")
        self.assertEqual(initial_findings[0]["status"], "active")
        self.assertIsNotNone(initial_risk)
        self.assertTrue(
            any(
                factor.get("finding_id") == initial_findings[0]["finding_id"]
                and factor.get("category") == "vulnerability"
                for factor in initial_risk["factors"]
            ),
            initial_risk,
        )
        source_snapshot_id = vulnerable_component["collection_sources"][0][
            "source_snapshot_id"
        ]

        tools = main.build_read_only_hub_tools()
        advisor = run_advisor(
            request=AdvisorQueryRequest(
                question=(
                    "Explain the native software vulnerability, finding, and risk "
                    "contribution for native-software-host."
                ),
                site_id="site-canonical-a",
                asset_id="native-software-host",
            ),
            tools=tools,
            config=ProviderConfig("demo", False, None, None, None, 10),
        )
        evidence_ids = {item.evidence_id for item in advisor.evidence}
        self.assertIn(vulnerable_component["component_id"], evidence_ids)
        self.assertIn(initial_matches[0]["match_id"], evidence_ids)
        self.assertIn(
            f"finding:{initial_findings[0]['finding_id']}", evidence_ids
        )
        self.assertIn(source_snapshot_id, evidence_ids)
        self.assertTrue(any(value.startswith("risk:asset:") for value in evidence_ids))

        with self.database_engine.connect() as connection:
            replay_counts_before = {
                table: int(connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one())
                for table in (
                    "component_source_snapshots",
                    "component_source_presence",
                    "asset_component_history",
                    "vulnerability_matches",
                    "vulnerability_match_history",
                    "findings",
                    "finding_evaluation_runs",
                )
            }
        replay = ingest(initial_envelope)
        self.assertEqual(replay.status, "duplicate")
        self.assertEqual(replay.canonical_collection_id, initial.canonical_collection_id)
        with self.database_engine.connect() as connection:
            replay_counts_after = {
                table: int(connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one())
                for table in replay_counts_before
            }
        self.assertEqual(replay_counts_after, replay_counts_before)

        partial_time = now + timedelta(seconds=1)
        partial = ingest(
            endpoint_envelope(
                payload=self._native_endpoint_payload(
                    now=partial_time,
                    batch_id="native-software-partial-0002",
                    status="partial",
                    packages=(("fictional-native-helper", "3.0.0"),),
                ),
                context=endpoint_context,
                received_at=partial_time,
            )
        )
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=partial.canonical_collection_id
        )
        after_partial = component_store.list_components(
            site_id="site-canonical-a",
            asset_id="native-software-host",
            active=None,
        )["items"]
        self.assertTrue(
            next(
                item
                for item in after_partial
                if item["component_id"] == vulnerable_component["component_id"]
            )["active"]
        )
        preserved_component = next(
            item
            for item in after_partial
            if item["component_id"] == vulnerable_component["component_id"]
        )
        preserved_source = preserved_component["collection_sources"][0]
        self.assertEqual(
            preserved_source["canonical_collection_id"],
            initial.canonical_collection_id,
        )
        self.assertEqual(preserved_source["collection_status"], "complete")
        self.assertEqual(
            vulnerability_store.list_matches(
                site_id="site-canonical-a", asset_id="native-software-host"
            )["items"][0]["match_status"],
            "affected",
        )

        failed_time = now + timedelta(seconds=2)
        failed_projection = ingest(
            endpoint_envelope(
                payload=self._native_endpoint_payload(
                    now=failed_time,
                    batch_id="native-software-rollback-0003",
                    status="complete",
                    packages=(("fictional-native-helper", "3.0.0"),),
                ),
                context=endpoint_context,
                received_at=failed_time,
            )
        )
        with patch(
            "app.component_store._record_source_state",
            side_effect=RuntimeError("synthetic transactional rollback"),
        ):
            main._run_canonical_inventory_evaluation(
                canonical_collection_id=failed_projection.canonical_collection_id
            )
        with self.database_engine.connect() as connection:
            failed_state = connection.execute(
                text(
                    "SELECT evaluation_state FROM canonical_inventory_collections "
                    "WHERE canonical_collection_id=:collection_id"
                ),
                {"collection_id": failed_projection.canonical_collection_id},
            ).scalar_one()
            presence_after_rollback = connection.execute(
                text(
                    "SELECT active FROM component_source_presence "
                    "WHERE component_id=:component_id"
                ),
                {"component_id": vulnerable_component["component_id"]},
            ).scalar_one()
        self.assertEqual(failed_state, "retryable-failure")
        self.assertTrue(presence_after_rollback)

        complete_time = now + timedelta(seconds=3)
        withdrawn = ingest(
            endpoint_envelope(
                payload=self._native_endpoint_payload(
                    now=complete_time,
                    batch_id="native-software-complete-0004",
                    status="complete",
                    packages=(("fictional-native-helper", "3.0.0"),),
                ),
                context=endpoint_context,
                received_at=complete_time,
            )
        )
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=withdrawn.canonical_collection_id
        )

        final_components = component_store.list_components(
            site_id="site-canonical-a",
            asset_id="native-software-host",
            active=None,
        )["items"]
        historical = next(
            item
            for item in final_components
            if item["component_id"] == vulnerable_component["component_id"]
        )
        final_matches = vulnerability_store.list_matches(
            site_id="site-canonical-a",
            asset_id="native-software-host",
        )["items"]
        final_findings = finding_store.list_findings(
            site_id="site-canonical-a",
            asset_id="native-software-host",
            rule_id="vulnerable-component",
        )["items"]
        final_risk = finding_store.get_asset_risk(
            site_id="site-canonical-a",
            asset_id="native-software-host",
        )
        self.assertFalse(historical["active"])
        self.assertEqual(final_matches[0]["match_status"], "not-affected")
        self.assertEqual(final_findings[0]["status"], "resolved")
        self.assertIsNotNone(final_risk)
        self.assertFalse(
            any(
                factor.get("category") == "vulnerability"
                for factor in final_risk["factors"]
            )
        )
        self.assertLess(int(final_risk["score"]), int(initial_risk["score"]))

        self.database_engine.dispose()
        with self.database_engine.connect() as connection:
            persisted = connection.execute(
                text(
                    """
                    SELECT
                        (SELECT COUNT(*) FROM component_source_snapshots) AS snapshots,
                        (SELECT COUNT(*) FROM component_source_presence) AS presence,
                        (SELECT COUNT(*) FROM asset_component_history
                         WHERE component_id=:component_id) AS component_history,
                        (SELECT COUNT(*) FROM vulnerability_match_history) AS match_history,
                        (SELECT COUNT(*) FROM finding_evaluation_runs) AS finding_runs
                    """
                ),
                {"component_id": vulnerable_component["component_id"]},
            ).mappings().one()
        self.assertGreaterEqual(int(persisted["snapshots"]), 3)
        self.assertGreaterEqual(int(persisted["presence"]), 2)
        self.assertGreaterEqual(int(persisted["component_history"]), 2)
        self.assertGreaterEqual(int(persisted["match_history"]), 2)
        self.assertGreaterEqual(int(persisted["finding_runs"]), 2)

    def test_unsuccessful_native_sources_never_withdraw_prior_presence(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        endpoint_context, _ = self._provision_bound_sources(now)
        initial = ingest(
            endpoint_envelope(
                payload=self._native_endpoint_payload(
                    now=now,
                    batch_id="native-preserve-initial-0001",
                    status="complete",
                    packages=(("fictional-preserved-package", "1.0.0"),),
                ),
                context=endpoint_context,
                received_at=now,
            )
        )
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=initial.canonical_collection_id
        )
        component = next(
            item
            for item in SqlComponentStore().list_components(
                site_id="site-canonical-a",
                asset_id="native-software-host",
                active=None,
            )["items"]
            if item["name"] == "fictional-preserved-package"
        )

        attempts = (
            ("partial", False, "command-timeout", ("source-timeout",)),
            ("partial", True, "output-limit", ("output-truncated",)),
            ("failed", False, "command-failed", ()),
            ("unsupported", False, "package-manager-unavailable", ()),
        )
        for index, (status, truncated, error_code, limitations) in enumerate(
            attempts,
            start=1,
        ):
            attempt_time = now + timedelta(seconds=index)
            acknowledgement = ingest(
                endpoint_envelope(
                    payload=self._native_endpoint_payload(
                        now=attempt_time,
                        batch_id=f"native-preserve-{status}-{index:04d}",
                        status=status,
                        packages=(),
                        truncated=truncated,
                        error_code=error_code,
                        limitations=limitations,
                    ),
                    context=endpoint_context,
                    received_at=attempt_time,
                )
            )
            main._run_canonical_inventory_evaluation(
                canonical_collection_id=acknowledgement.canonical_collection_id
            )
            with self.subTest(status=status, error_code=error_code):
                with self.database_engine.connect() as connection:
                    state = connection.execute(
                        text(
                            "SELECT active, not_observed_at "
                            "FROM component_source_presence "
                            "WHERE component_id=:component_id"
                        ),
                        {"component_id": component["component_id"]},
                    ).mappings().one()
                self.assertTrue(state["active"])
                self.assertIsNone(state["not_observed_at"])

    def test_concurrent_native_snapshots_preserve_newest_source_state(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        endpoint_context, _ = self._provision_bound_sources(now)

        initial = ingest(
            endpoint_envelope(
                payload=self._native_endpoint_payload(
                    now=now,
                    batch_id="native-race-initial-0001",
                    status="complete",
                    packages=(("fictional-race-package", "1.0.0"),),
                ),
                context=endpoint_context,
                received_at=now,
            )
        )
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=initial.canonical_collection_id
        )
        component_id = SqlComponentStore().list_components(
            site_id="site-canonical-a",
            asset_id="native-software-host",
        )["items"][0]["component_id"]

        older_time = now + timedelta(seconds=1)
        newer_time = now + timedelta(seconds=2)
        older = ingest(
            endpoint_envelope(
                payload=self._native_endpoint_payload(
                    now=older_time,
                    batch_id="native-race-older-0002",
                    status="complete",
                    packages=(),
                ),
                context=endpoint_context,
                received_at=older_time,
            )
        )
        newer = ingest(
            endpoint_envelope(
                payload=self._native_endpoint_payload(
                    now=newer_time,
                    batch_id="native-race-newer-0003",
                    status="complete",
                    packages=(("fictional-race-package", "1.0.0"),),
                ),
                context=endpoint_context,
                received_at=newer_time,
            )
        )
        barrier = threading.Barrier(2)

        def evaluate(collection_id: str) -> None:
            barrier.wait(timeout=5)
            main._run_canonical_inventory_evaluation(
                canonical_collection_id=collection_id
            )

        workers = [
            threading.Thread(target=evaluate, args=(older.canonical_collection_id,)),
            threading.Thread(target=evaluate, args=(newer.canonical_collection_id,)),
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=20)
        self.assertFalse(any(worker.is_alive() for worker in workers))

        with self.database_engine.connect() as connection:
            component = connection.execute(
                text(
                    "SELECT active, not_observed_at FROM asset_components "
                    "WHERE component_id=:component_id"
                ),
                {"component_id": component_id},
            ).mappings().one()
            source = connection.execute(
                text(
                    """
                    SELECT collection_status, last_attempt_at,
                           canonical_collection_id
                    FROM component_collection_sources
                    WHERE site_id='site-canonical-a'
                      AND asset_id='native-software-host'
                      AND collection_source_id='linux-dpkg'
                    """
                )
            ).mappings().one()
            states = connection.execute(
                text(
                    "SELECT canonical_collection_id, evaluation_state "
                    "FROM canonical_inventory_collections "
                    "WHERE canonical_collection_id IN (:older, :newer)"
                ),
                {
                    "older": older.canonical_collection_id,
                    "newer": newer.canonical_collection_id,
                },
            ).mappings().all()
        self.assertTrue(component["active"])
        self.assertIsNone(component["not_observed_at"])
        self.assertEqual(source["last_attempt_at"], newer_time)
        self.assertEqual(source["canonical_collection_id"], newer.canonical_collection_id)
        self.assertEqual(
            {str(item["canonical_collection_id"]) for item in states},
            {older.canonical_collection_id, newer.canonical_collection_id},
        )
        self.assertTrue(
            all(
                item["evaluation_state"] in {"completed", "retryable-failure"}
                for item in states
            )
        )

    def test_stale_native_projection_fails_closed_after_newer_projection(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        endpoint_context, _ = self._provision_bound_sources(now)
        initial = ingest(
            endpoint_envelope(
                payload=self._native_endpoint_payload(
                    now=now,
                    batch_id="native-stale-initial-0001",
                    status="complete",
                    packages=(("fictional-stale-package", "1.0.0"),),
                ),
                context=endpoint_context,
                received_at=now,
            )
        )
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=initial.canonical_collection_id
        )
        older_time = now + timedelta(seconds=1)
        newer_time = now + timedelta(seconds=2)
        older = ingest(
            endpoint_envelope(
                payload=self._native_endpoint_payload(
                    now=older_time,
                    batch_id="native-stale-older-0002",
                    status="complete",
                    packages=(),
                ),
                context=endpoint_context,
                received_at=older_time,
            )
        )
        newer = ingest(
            endpoint_envelope(
                payload=self._native_endpoint_payload(
                    now=newer_time,
                    batch_id="native-stale-newer-0003",
                    status="complete",
                    packages=(("fictional-stale-package", "1.0.0"),),
                ),
                context=endpoint_context,
                received_at=newer_time,
            )
        )
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=newer.canonical_collection_id
        )
        main._run_canonical_inventory_evaluation(
            canonical_collection_id=older.canonical_collection_id
        )

        with self.database_engine.connect() as connection:
            source = connection.execute(
                text(
                    "SELECT canonical_collection_id, last_attempt_at "
                    "FROM component_collection_sources "
                    "WHERE site_id='site-canonical-a' "
                    "AND asset_id='native-software-host' "
                    "AND collection_source_id='linux-dpkg'"
                )
            ).mappings().one()
            component_active = connection.execute(
                text(
                    "SELECT active FROM asset_components "
                    "WHERE site_id='site-canonical-a' "
                    "AND asset_id='native-software-host' "
                    "AND normalized_name='fictional-stale-package'"
                )
            ).scalar_one()
            older_state = connection.execute(
                text(
                    "SELECT evaluation_state FROM canonical_inventory_collections "
                    "WHERE canonical_collection_id=:collection_id"
                ),
                {"collection_id": older.canonical_collection_id},
            ).scalar_one()
        self.assertEqual(source["canonical_collection_id"], newer.canonical_collection_id)
        self.assertEqual(source["last_attempt_at"], newer_time)
        self.assertTrue(component_active)
        self.assertEqual(older_state, "retryable-failure")

    def test_all_adapters_share_one_authority_and_replay_model(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        endpoint_context, sensor_context = self._provision_bound_sources(now)
        endpoint_payload = self._endpoint_payload(
            now=now,
            batch_id="canonical-endpoint-batch-0001",
            asset_id="shared-asset",
            hostname="endpoint-authority.example.test",
        )
        endpoint = endpoint_envelope(
            payload=endpoint_payload,
            context=endpoint_context,
            received_at=now,
        )
        endpoint_ack = ingest(endpoint)
        self.assertEqual(endpoint_ack.status, "accepted")
        self.assertEqual(endpoint_ack.evaluation_state, "queued")

        sensor_payload = ObservationBatchRequest.model_validate(
            {
                "schema_version": "oaw.observation-batch.v1",
                "observation_batch_id": "canonical-sensor-batch-0001",
                "site_id": "site-canonical-a",
                "sensor_id": "sensor-fictional-a",
                "sensor_name": "Fictional Sensor",
                "sensor_type": "passive-network-sensor",
                "observed_at": (now + timedelta(seconds=1)).isoformat(),
                "observation_source": "passive-network",
                "assets": [
                    {
                        "asset_id": "shared-asset",
                        "hostname": "passive-claim.example.test",
                    }
                ],
            }
        )
        sensor_ack = ingest(
            sensor_envelope(
                payload=sensor_payload,
                context=sensor_context,
                received_at=now + timedelta(seconds=1),
            )
        )
        self.assertEqual(sensor_ack.source_authority, "authenticated-passive-sensor")

        transitional_ack = ingest(
            transitional_envelope(
                payload={
                    "site_id": "site-canonical-a",
                    "observation_batch_id": "canonical-transitional-batch-0001",
                    "observed_at": (now + timedelta(days=1)).isoformat(),
                    "source_authority": "authenticated-endpoint",
                    "assets": [
                        {
                            "asset_id": "shared-asset",
                            "hostname": "untrusted-claim.example.test",
                            "trust_rank": 100,
                        }
                    ],
                },
                received_at=now + timedelta(days=1),
            )
        )
        self.assertEqual(transitional_ack.source_authority, "untrusted-transitional")

        collector_ack = ingest(
            legacy_collector_envelope(
                payload=CollectorInventoryRequest.model_validate(
                    {
                        "collector_id": "fictional-collector",
                        "mode": "device",
                        "collected_at": (now + timedelta(seconds=2)).isoformat(),
                        "deployment": {"site_id": "site-canonical-a"},
                        "device": {
                            "asset_id": "shared-asset",
                            "hostname": "collector-claim.example.test",
                        },
                    }
                ),
                received_at=now + timedelta(seconds=2),
                authentication_class="legacy-shared",
            )
        )
        self.assertEqual(collector_ack.source_authority, "legacy-collector")

        with self.database_engine.connect() as connection:
            authority = connection.execute(
                text(
                    """
                    SELECT cta.hostname, caa.source_authority, caa.trust_rank,
                           caa.canonical_collection_id
                    FROM control_tower_assets cta
                    JOIN canonical_asset_authority caa
                      ON caa.asset_key = cta.asset_key
                    WHERE cta.site_id = 'site-canonical-a'
                      AND cta.asset_id = 'shared-asset'
                    """
                )
            ).mappings().one()
            source_count = int(
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM canonical_ingestion_sources "
                        "WHERE site_id='site-canonical-a'"
                    )
                ).scalar_one()
            )
            collection_count = int(
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM canonical_inventory_collections "
                        "WHERE site_id='site-canonical-a'"
                    )
                ).scalar_one()
            )
            mapped_legacy = int(
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM legacy_submission_mappings "
                        "WHERE canonical_collection_id=:collection_id"
                    ),
                    {"collection_id": collector_ack.canonical_collection_id},
                ).scalar_one()
            )
        self.assertEqual(authority["hostname"], "endpoint-authority.example.test")
        self.assertEqual(authority["source_authority"], "authenticated-endpoint")
        self.assertEqual(authority["trust_rank"], 90)
        self.assertEqual(authority["canonical_collection_id"], endpoint_ack.canonical_collection_id)
        self.assertEqual(source_count, 4)
        self.assertEqual(collection_count, 4)
        self.assertEqual(mapped_legacy, 1)

        main._run_canonical_inventory_evaluation(
            canonical_collection_id=endpoint_ack.canonical_collection_id,
        )
        with self.database_engine.connect() as connection:
            before_replay = {
                table: int(
                    connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one()
                )
                for table in (
                    "control_tower_assets",
                    "asset_components",
                    "vulnerability_matches",
                    "findings",
                    "asset_risk_scores",
                )
            }
        replay = ingest(endpoint)
        self.assertEqual(replay.status, "duplicate")
        self.assertEqual(replay.canonical_collection_id, endpoint_ack.canonical_collection_id)
        self.assertEqual(replay.endpoint_storage_id, endpoint_ack.endpoint_storage_id)
        self.assertEqual(replay.evaluation_state, "completed")
        with self.database_engine.connect() as connection:
            after_replay = {
                table: int(
                    connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one()
                )
                for table in before_replay
            }
        self.assertEqual(after_replay, before_replay)

        conflict = endpoint_envelope(
            payload=self._endpoint_payload(
                now=now,
                batch_id="canonical-endpoint-batch-0001",
                asset_id="shared-asset",
                hostname="conflicting-replay.example.test",
            ),
            context=endpoint_context,
            received_at=now + timedelta(seconds=3),
        )
        with self.assertRaises(CanonicalReplayConflict):
            ingest(conflict)

        site_b = ingest(
            transitional_envelope(
                payload={
                    "site_id": "site-canonical-b",
                    "observation_batch_id": "canonical-site-b-batch-0001",
                    "assets": [
                        {
                            "asset_id": "shared-asset",
                            "hostname": "site-b.example.test",
                        }
                    ],
                },
                received_at=now,
            )
        )
        self.assertEqual(site_b.status, "accepted")
        with self.database_engine.connect() as connection:
            site_rows = int(
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM control_tower_assets "
                        "WHERE asset_id='shared-asset'"
                    )
                ).scalar_one()
            )
        self.assertEqual(site_rows, 2)

        race_endpoint = endpoint_envelope(
            payload=self._endpoint_payload(
                now=now,
                batch_id="canonical-endpoint-race-0001",
                asset_id="race-asset",
                hostname="race-endpoint.example.test",
            ),
            context=endpoint_context,
            received_at=now,
        )
        race_transitional = transitional_envelope(
            payload={
                "site_id": "site-canonical-a",
                "observation_batch_id": "canonical-transitional-race-0001",
                "observed_at": (now + timedelta(days=2)).isoformat(),
                "assets": [
                    {
                        "asset_id": "race-asset",
                        "hostname": "race-untrusted.example.test",
                    }
                ],
            },
            received_at=now + timedelta(days=2),
        )
        barrier = threading.Barrier(2)
        results: list[object] = []

        def submit(envelope: object) -> None:
            barrier.wait(timeout=5)
            try:
                results.append(ingest(envelope))  # type: ignore[arg-type]
            except Exception as exc:  # surfaced below.
                results.append(exc)

        workers = [
            threading.Thread(target=submit, args=(race_endpoint,)),
            threading.Thread(target=submit, args=(race_transitional,)),
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=15)
        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual(len(results), 2)
        self.assertFalse(any(isinstance(result, Exception) for result in results))
        with self.database_engine.connect() as connection:
            race_authority = connection.execute(
                text(
                    """
                    SELECT cta.hostname, caa.source_authority, caa.trust_rank
                    FROM control_tower_assets cta
                    JOIN canonical_asset_authority caa
                      ON caa.asset_key=cta.asset_key
                    WHERE cta.site_id='site-canonical-a'
                      AND cta.asset_id='race-asset'
                    """
                )
            ).mappings().one()
            duplicate_authority = int(
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM canonical_asset_authority "
                        "WHERE site_id='site-canonical-a' AND asset_id='race-asset'"
                    )
                ).scalar_one()
            )
        self.assertEqual(race_authority["hostname"], "race-endpoint.example.test")
        self.assertEqual(race_authority["source_authority"], "authenticated-endpoint")
        self.assertEqual(race_authority["trust_rank"], 90)
        self.assertEqual(duplicate_authority, 1)

        # A backend pool restart must not change canonical authority,
        # acknowledgement, evaluation, or compatibility history.
        self.database_engine.dispose()
        with self.database_engine.connect() as connection:
            persisted = connection.execute(
                text(
                    """
                    SELECT c.evaluation_state, a.source_authority,
                           a.canonical_collection_id,
                           COUNT(m.mapping_id) OVER () AS legacy_mapping_count
                    FROM canonical_inventory_collections c
                    JOIN canonical_asset_authority a
                      ON a.canonical_collection_id=c.canonical_collection_id
                    LEFT JOIN legacy_submission_mappings m ON TRUE
                    WHERE c.canonical_collection_id=:collection_id
                    LIMIT 1
                    """
                ),
                {"collection_id": endpoint_ack.canonical_collection_id},
            ).mappings().one()
        self.assertEqual(persisted["evaluation_state"], "completed")
        self.assertEqual(persisted["source_authority"], "authenticated-endpoint")
        self.assertEqual(
            persisted["canonical_collection_id"],
            endpoint_ack.canonical_collection_id,
        )
        self.assertGreaterEqual(int(persisted["legacy_mapping_count"]), 1)


if __name__ == "__main__":
    unittest.main()
