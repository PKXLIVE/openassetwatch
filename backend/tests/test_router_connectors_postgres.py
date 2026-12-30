"""Gated PostgreSQL tests for router connectors (EXPERIMENTAL).

Each test creates and drops its own randomly named database, applies the registered migrations and drives the
mounted product routes over HTTP with real operator sessions, CSRF and site grants. Providers are the offline
synthetic provider and test doubles; nothing contacts a network.
"""

from __future__ import annotations

import os
import re
import secrets
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from app import operator_access as oa
from app import router_connectors as framework
from app.operator_access_store import SqlOperatorAccessStore
from app.router_connectors_secrets import KEY_FILE_ENV
from app.router_connectors_store import RouterConnectorStore
from app.schema_migrations import migrate_database_schema, verify_database_schema
from tests.http_server import LiveServer
from tests.test_operator_access_postgres import ADMIN_PASSWORD, ORIGIN, Browser

ENABLED = os.getenv("OPENASSETWATCH_ROUTER_CONNECTOR_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_router_connector_test_[0-9a-f]{16}$")
LOGIN = framework.SyntheticProvider.LOGIN
CODE = framework.SyntheticProvider.CODE
SECRET_MARKERS = (LOGIN, "lab@", CODE, "synthetic-session", "synthetic-provisional-session")


class RejectingProvider(framework.SyntheticProvider):
    """Accepts sign-in, then ends the session at the provider on the first collection."""

    def descriptor(self) -> framework.ProviderDescriptor:
        d = super().descriptor()
        return framework.ProviderDescriptor("rejecting-mesh", "Rejecting", d.sign_in, "", d.capabilities,
                                            d.unsupported, "synthetic")

    def collect(self, session: str, network_ref: str) -> dict[str, Any]:
        raise framework.ProviderError("session_rejected", reauthorize=True)


@unittest.skipUnless(ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class RouterConnectorPostgresTests(unittest.TestCase):
    def setUp(self) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_router_connector_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(parsed.set(database="postgres"), isolation_level="AUTOCOMMIT",
                                          poolclass=NullPool)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
        self.engine = create_engine(parsed.set(database=self.database_name), poolclass=NullPool)
        self.migration = migrate_database_schema(self.engine)
        self.key_dir = tempfile.TemporaryDirectory()
        key_file = Path(self.key_dir.name) / "router_connector_key"
        key_file.write_text(secrets.token_hex(32), encoding="ascii")
        registry = framework.ProviderRegistry()
        registry.register(framework.SyntheticProvider())
        registry.register(RejectingProvider())
        framework.set_registry(registry)
        self.patchers = [
            patch("app.database.get_engine", return_value=self.engine),
            patch("app.database.ensure_database_schema"),
            patch("app.operator_access_api._store", side_effect=lambda: SqlOperatorAccessStore()),
            patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: ORIGIN, KEY_FILE_ENV: str(key_file)}),
        ]
        for patcher in self.patchers:
            patcher.start()
        with self.engine.begin() as connection:
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A'), ('site-b', 'Site B')"))
        operators = SqlOperatorAccessStore()
        operators.bootstrap_administrator(username="admin", display_name="Administrator",
                                          password_hash=oa.hash_password(ADMIN_PASSWORD))
        for username, site in (("viewer-a", "site-a"), ("viewer-b", "site-b")):
            operator_id = "opr_" + secrets.token_hex(16)
            with self.engine.begin() as connection:
                connection.execute(text(
                    "INSERT INTO operator_accounts (operator_id, username, display_name, password_hash, status,"
                    " administrator, must_change_password, revision, created_at, updated_at, password_changed_at)"
                    " VALUES (:id, :u, :u, :h, 'active', FALSE, FALSE, 1, NOW(), NOW(), NOW())"),
                    dict(id=operator_id, u=username, h=oa.hash_password(ADMIN_PASSWORD)))
                connection.execute(text("INSERT INTO operator_site_grants (operator_id, site_id, role, granted_at)"
                                        " VALUES (:id, :s, 'viewer', NOW())"), dict(id=operator_id, s=site))
        from app.main import app

        for target in ("app.main.get_engine", "app.sbom_history.get_engine"):
            patcher = patch(target, return_value=self.engine)
            patcher.start()
            self.patchers.append(patcher)
        self.server = LiveServer(app).__enter__()
        self.admin = self._login("admin")

    def tearDown(self) -> None:
        self.server.__exit__(None, None, None)
        for patcher in reversed(self.patchers):
            patcher.stop()
        framework.set_registry(None)
        self.key_dir.cleanup()
        self.engine.dispose()
        if not DATABASE_NAME.fullmatch(self.database_name):
            self.fail("refusing to drop a database outside the disposable prefix")
        with self.admin_engine.connect() as connection:
            connection.execute(text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                                    " WHERE datname = :name AND pid <> pg_backend_pid()"), {"name": self.database_name})
            connection.exec_driver_sql(f'DROP DATABASE "{self.database_name}"')
        self.admin_engine.dispose()

    # ------------------------------------------------------------------ helpers

    def _login(self, username: str) -> Browser:
        browser = Browser(self.server)
        reply = browser.login(username, ADMIN_PASSWORD)
        self.assertEqual(reply.status, 200, reply.body)
        return browser

    def _rows(self, sql: str, **params: Any) -> list[Any]:
        with self.engine.connect() as connection:
            return connection.execute(text(sql), params).mappings().all()

    def _connect(self, browser: Browser | None = None, provider: str = "synthetic-mesh") -> str:
        browser = browser or self.admin
        reply = browser.call("POST", "/sites/site-a/router-connectors", {"provider": provider, "login": LOGIN})
        self.assertEqual(reply.status, 201, reply.body)
        connector_id = reply.body["connector"]["connector_id"]
        reply = browser.call("POST", f"/sites/site-a/router-connectors/{connector_id}/verify", {"code": CODE})
        self.assertEqual(reply.status, 200, reply.body)
        reply = browser.call("POST", f"/sites/site-a/router-connectors/{connector_id}/network",
                             {"network_ref": "net-1001"})
        self.assertEqual(reply.status, 200, reply.body)
        return connector_id

    def _assert_no_secret_persisted(self) -> None:
        with self.engine.connect() as connection:
            tables = [r[0] for r in connection.execute(text(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"))]
            for table in tables:
                dump = connection.execute(text(f'SELECT COALESCE(string_agg(t::text, chr(10)), \'\') FROM "{table}" t')
                                          ).scalar_one()
                for marker in SECRET_MARKERS:
                    self.assertNotIn(marker, dump, f"{marker!r} persisted in {table}")

    # ------------------------------------------------------------------ tests

    def test_schema_is_current_and_verified(self) -> None:
        verify_database_schema(self.engine)
        names = {r["conname"] for r in self._rows(
            "SELECT conname FROM pg_constraint WHERE conrelid = 'canonical_asset_authority'::regclass")}
        self.assertIn("canonical_asset_authority_source_authority_check", names)

    def test_full_sign_in_network_selection_and_collection_lifecycle(self) -> None:
        providers = self.admin.call("GET", "/router-connectors/providers")
        self.assertEqual(providers.status, 200)
        self.assertEqual(providers.header("Cache-Control"), "no-store")
        self.assertIn("synthetic-mesh", [p["provider_id"] for p in providers.body["providers"]])

        refused = self.admin.call("POST", "/sites/site-a/router-connectors",
                                  {"provider": "synthetic-mesh", "login": "other@example.invalid"})
        self.assertEqual((refused.status, refused.code), (400, "sign_in_refused"))

        started = self.admin.call("POST", "/sites/site-a/router-connectors", {"provider": "synthetic-mesh", "login": LOGIN})
        self.assertEqual(started.status, 201, started.body)
        connector = started.body["connector"]
        connector_id = connector["connector_id"]
        self.assertEqual((connector["status"], connector["account_hint"]), ("verification_pending", "l***@example.invalid"))
        self.assertNotIn(LOGIN, started.raw.decode())

        wrong = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/verify", {"code": "654321"})
        self.assertEqual((wrong.status, wrong.code), (400, "verification_refused"))
        self.assertNotIn("654321", wrong.raw.decode())
        malformed = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/verify", {"code": "12ab"})
        self.assertEqual(malformed.status, 422)
        self.assertNotIn("12ab", malformed.raw.decode())

        verified = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/verify", {"code": CODE})
        self.assertEqual(verified.body["connector"]["status"], "network_selection")
        networks = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/networks", {})
        self.assertEqual([n["network_ref"] for n in networks.body["networks"]], ["net-1001", "net-1002"])
        unknown = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/network",
                                  {"network_ref": "net-9999"})
        self.assertEqual(unknown.status, 404)
        selected = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/network",
                                   {"network_ref": "net-1001"})
        self.assertEqual((selected.body["connector"]["status"], selected.body["connector"]["network_name"]),
                         ("active", "Synthetic Home"))

        synced = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/sync", {})
        self.assertEqual(synced.status, 200, synced.body)
        self.assertEqual((synced.body["connector"]["device_count"], synced.body["connector"]["node_count"]), (2, 1))
        self.assertIsNotNone(synced.body["connector"]["last_success_at"])
        again = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/sync", {})
        self.assertEqual((again.status, again.code), (429, "sync_too_soon"))

        detail = self.admin.call("GET", f"/sites/site-a/router-connectors/{connector_id}")
        snapshot = detail.body["latest_snapshot"]
        self.assertEqual(len(snapshot["snapshot"]["devices"]), 2)
        self.assertRegex(snapshot["canonical_collection_id"], r"^col_[0-9a-f]{32}$")
        assets = self._rows("SELECT asset_key, source_authority, adapter_type, trust_rank FROM canonical_asset_authority"
                            " ORDER BY asset_key")
        self.assertEqual([(a["asset_key"], a["source_authority"], a["trust_rank"]) for a in assets], [
            ("site-a:mac-02005e100001", "authenticated-router-connector", 70),
            ("site-a:mac-02005e100010", "authenticated-router-connector", 70),
            ("site-a:mac-02005e100011", "authenticated-router-connector", 70),
        ])
        projected = self._rows("SELECT asset_id, observation_source FROM control_tower_assets WHERE site_id = 'site-a'"
                               " ORDER BY asset_id")
        self.assertEqual([p["observation_source"] for p in projected], ["router-connector"] * 3)

        events = [r["event"] for r in self._rows("SELECT event FROM router_connector_events WHERE connector_id = :c"
                                                 " ORDER BY event_id", c=connector_id)]
        self.assertEqual(events, ["sign_in_started", "verification_failed", "signed_in", "network_selected",
                                  "sync_requested", "sync_succeeded"])

        disconnected = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/disconnect", {})
        self.assertEqual(disconnected.body["connector"]["status"], "disconnected")
        row = self._rows("SELECT session_sealed, session_generation FROM router_connectors WHERE connector_id = :c",
                         c=connector_id)[0]
        self.assertEqual((row["session_sealed"], row["session_generation"]), (None, None))
        self.assertEqual(self.admin.call("GET", "/sites/site-a/router-connectors").body["connectors"], [])
        self._assert_no_secret_persisted()

    def test_reconnect_keeps_the_selected_network(self) -> None:
        connector_id = self._connect()
        reply = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/reconnect", {"login": LOGIN})
        self.assertEqual(reply.body["connector"]["status"], "verification_pending")
        reply = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/verify", {"code": CODE})
        self.assertEqual((reply.body["connector"]["status"], reply.body["connector"]["network_ref"]),
                         ("active", "net-1001"))

    def test_site_isolation_and_authorization(self) -> None:
        connector_id = self._connect()
        viewer_a = self._login("viewer-a")
        viewer_b = self._login("viewer-b")
        self.assertEqual(len(viewer_a.call("GET", "/sites/site-a/router-connectors").body["connectors"]), 1)
        self.assertEqual(viewer_b.call("GET", "/sites/site-a/router-connectors").status, 404)
        self.assertEqual(viewer_b.call("GET", f"/sites/site-a/router-connectors/{connector_id}").status, 404)
        self.assertEqual(self.admin.call("GET", f"/sites/site-b/router-connectors/{connector_id}").status, 404)
        # Reading is not managing: a site viewer cannot sign in, synchronize or disconnect.
        for path, body in (("", {"provider": "synthetic-mesh", "login": LOGIN}), (f"/{connector_id}/sync", {}),
                           (f"/{connector_id}/disconnect", {})):
            with self.subTest(path=path):
                self.assertEqual(viewer_a.call("POST", "/sites/site-a/router-connectors" + path, body).status, 403)
                self.assertEqual(viewer_b.call("POST", "/sites/site-a/router-connectors" + path, body).status, 404)
        # The connector cannot be addressed through another site, even by an administrator.
        self.assertEqual(self.admin.call("POST", f"/sites/site-b/router-connectors/{connector_id}/sync", {}).status, 404)
        # A write without the session's CSRF token or from an untrusted origin is refused.
        self.assertEqual(self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/sync", {},
                                         csrf=False).status, 403)
        self.assertEqual(self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/sync", {},
                                         origin="https://evil.test").status, 403)
        anonymous = Browser(self.server)
        self.assertEqual(anonymous.call("GET", "/sites/site-a/router-connectors").status, 401)
        self.assertEqual(self._rows("SELECT status FROM router_connectors WHERE connector_id = :c", c=connector_id)[0]
                         ["status"], "active")

    def test_provider_session_rejection_requires_reauthorization_and_erases_the_session(self) -> None:
        connector_id = self._connect(provider="rejecting-mesh")
        reply = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/sync", {})
        self.assertEqual((reply.status, reply.code), (409, "session_rejected"))
        row = self._rows("SELECT status, session_sealed, last_error_code FROM router_connectors WHERE connector_id = :c",
                         c=connector_id)[0]
        self.assertEqual((row["status"], row["session_sealed"], row["last_error_code"]),
                         ("reauthorization_required", None, "session_rejected"))
        self.assertEqual(self._rows("SELECT count(*) AS n FROM canonical_asset_authority")[0]["n"], 0)

    def test_stale_session_generation_cannot_admit_inventory(self) -> None:
        from app.canonical_ingestion import CanonicalAuthorizationRejected, ingest
        from app.router_connectors_store import router_envelope
        from datetime import datetime, timezone

        connector_id = self._connect()
        row = dict(self._rows("SELECT connector_id, site_id, provider, network_ref, session_generation"
                              " FROM router_connectors WHERE connector_id = :c", c=connector_id)[0])
        snapshot = framework.validate_snapshot(framework.SyntheticProvider().collect("synthetic-session", "net-1001"),
                                               network_ref="net-1001")
        self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/disconnect", {})
        envelope = router_envelope(row=row, snapshot=snapshot, snapshot_id="rsn_" + "1" * 32,
                                   collected_at=datetime.now(timezone.utc))
        with self.assertRaises(CanonicalAuthorizationRejected):
            ingest(envelope)
        self.assertEqual(self._rows("SELECT count(*) AS n FROM canonical_asset_authority")[0]["n"], 0)

    def test_scheduler_collects_due_connectors_with_spacing_and_backoff(self) -> None:
        connector_id = self._connect()
        store = RouterConnectorStore()
        self.assertEqual(store.run_due(), 1)
        self.assertEqual(store.run_due(), 0)  # next collection is one interval away
        with self.engine.begin() as connection:
            connection.execute(text("UPDATE router_connectors SET next_sync_at = NOW() - interval '1 second'"
                                    " WHERE connector_id = :c"), dict(c=connector_id))
        self.assertEqual(store.run_due(), 0)  # still inside the minimum spacing after the last attempt

        class Failing(framework.SyntheticProvider):
            def collect(self, session: str, network_ref: str) -> dict[str, Any]:
                raise framework.ProviderError("provider_unreachable", retryable=True)

        registry = framework.ProviderRegistry()
        registry.register(Failing())
        failing = RouterConnectorStore(registry_factory=lambda: registry)
        with self.engine.begin() as connection:
            connection.execute(text("UPDATE router_connectors SET next_sync_at = NOW() - interval '1 second',"
                                    " last_attempt_at = NOW() - interval '2 minutes' WHERE connector_id = :c"),
                               dict(c=connector_id))
        self.assertEqual(failing.run_due(), 1)
        row = self._rows("SELECT status, consecutive_failures, last_error_code, next_sync_at - NOW() AS wait"
                         " FROM router_connectors WHERE connector_id = :c", c=connector_id)[0]
        self.assertEqual((row["status"], row["consecutive_failures"], row["last_error_code"]),
                         ("active", 1, "provider_unreachable"))
        self.assertGreater(row["wait"], timedelta(minutes=10))

    def test_missing_key_never_erases_active_sessions(self) -> None:
        connector_id = self._connect()
        with self.engine.begin() as connection:
            connection.execute(text("UPDATE router_connectors SET next_sync_at = NOW() - interval '1 second'"
                                    " WHERE connector_id = :c"), dict(c=connector_id))
        with patch.dict(os.environ, {KEY_FILE_ENV: str(Path(self.key_dir.name) / "absent")}):
            RouterConnectorStore().run_due()
            reply = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/sync", {})
            self.assertEqual((reply.status, reply.code), (503, "connector_key_unavailable"))
        row = self._rows("SELECT status, session_sealed IS NOT NULL AS sealed FROM router_connectors WHERE connector_id = :c",
                         c=connector_id)[0]
        self.assertEqual((row["status"], row["sealed"]), ("active", True))

    def test_disconnected_connector_cannot_be_reconnected_or_revived_by_a_racing_reconnect(self) -> None:
        connector_id = self._connect()
        store = RouterConnectorStore()
        original = framework.SyntheticProvider.start_sign_in

        def racing_start(provider_self, login):
            # A disconnect commits while the reconnect waits on the provider.
            store.disconnect(site_id="site-a", connector_id=connector_id, actor="other-operator")
            return original(provider_self, login)

        with patch.object(framework.SyntheticProvider, "start_sign_in", racing_start):
            with self.assertRaises(Exception) as caught:
                store.start(site_id="site-a", provider_id="synthetic-mesh", login=LOGIN, actor="admin",
                            connector_id=connector_id)
        self.assertEqual(getattr(caught.exception, "code", None), "connector_changed")
        row = self._rows("SELECT status, session_sealed FROM router_connectors WHERE connector_id = :c", c=connector_id)[0]
        self.assertEqual((row["status"], row["session_sealed"]), ("disconnected", None))
        reply = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/reconnect", {"login": LOGIN})
        self.assertEqual((reply.status, reply.code), (409, "connector_disconnected"))

    def test_expired_sign_in_requests_are_erased_and_do_not_count_toward_the_limit(self) -> None:
        for _ in range(4):
            reply = self.admin.call("POST", "/sites/site-a/router-connectors", {"provider": "synthetic-mesh", "login": LOGIN})
            self.assertEqual(reply.status, 201)
        with self.engine.begin() as connection:
            connection.execute(text("UPDATE router_connectors SET challenge_expires_at = NOW() - interval '1 second'"))
        reply = self.admin.call("POST", "/sites/site-a/router-connectors", {"provider": "synthetic-mesh", "login": LOGIN})
        self.assertEqual(reply.status, 201, reply.body)
        expired = self._rows("SELECT status, session_sealed FROM router_connectors WHERE status = 'disconnected'")
        self.assertEqual(len(expired), 4)
        self.assertTrue(all(row["session_sealed"] is None for row in expired))

    def test_a_running_collection_blocks_a_second_claim_until_it_expires(self) -> None:
        connector_id = self._connect()
        with self.engine.begin() as connection:
            connection.execute(text("UPDATE router_connectors SET last_attempt_at = NOW() - interval '5 minutes',"
                                    " collecting_until = NOW() + interval '5 minutes' WHERE connector_id = :c"),
                               dict(c=connector_id))
        reply = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/sync", {})
        self.assertEqual((reply.status, reply.code), (429, "sync_too_soon"))
        with self.engine.begin() as connection:
            connection.execute(text("UPDATE router_connectors SET collecting_until = NOW() - interval '1 second'"
                                    " WHERE connector_id = :c"), dict(c=connector_id))
        reply = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/sync", {})
        self.assertEqual(reply.status, 200, reply.body)
        self.assertIsNone(self._rows("SELECT collecting_until FROM router_connectors WHERE connector_id = :c",
                                     c=connector_id)[0]["collecting_until"])

    def test_lapsed_reconnect_requires_reauthorization_not_disconnection(self) -> None:
        connector_id = self._connect()
        self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/reconnect", {"login": LOGIN})
        with self.engine.begin() as connection:
            connection.execute(text("UPDATE router_connectors SET challenge_expires_at = NOW() - interval '1 second'"
                                    " WHERE connector_id = :c"), dict(c=connector_id))
        self.assertEqual(self.admin.call("POST", "/sites/site-a/router-connectors",
                                         {"provider": "synthetic-mesh", "login": LOGIN}).status, 201)
        row = self._rows("SELECT status, session_sealed, network_ref FROM router_connectors WHERE connector_id = :c",
                         c=connector_id)[0]
        self.assertEqual((row["status"], row["session_sealed"], row["network_ref"]),
                         ("reauthorization_required", None, "net-1001"))
        reply = self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/reconnect", {"login": LOGIN})
        self.assertEqual(reply.status, 200, reply.body)

    def test_collection_for_a_previous_network_cannot_admit_inventory(self) -> None:
        from app.canonical_ingestion import CanonicalAuthorizationRejected, ingest
        from app.router_connectors_store import router_envelope
        from datetime import datetime, timezone

        connector_id = self._connect()
        row = dict(self._rows("SELECT connector_id, site_id, provider, network_ref, session_generation"
                              " FROM router_connectors WHERE connector_id = :c", c=connector_id)[0])
        self.admin.call("POST", f"/sites/site-a/router-connectors/{connector_id}/network", {"network_ref": "net-1002"})
        snapshot = framework.validate_snapshot(framework.SyntheticProvider().collect("synthetic-session", "net-1001"),
                                               network_ref="net-1001")
        envelope = router_envelope(row=row, snapshot=snapshot, snapshot_id="rsn_" + "2" * 32,
                                   collected_at=datetime.now(timezone.utc))
        with self.assertRaises(CanonicalAuthorizationRejected):
            ingest(envelope)

    def test_existing_databases_upgrade_through_0030(self) -> None:
        from app.schema_migrations import discover_migrations

        available = discover_migrations()
        for applied in (18, 29):  # the deployed lab revision, and the revision just before router connectors
            name = f"openassetwatch_router_connector_test_{secrets.token_hex(8)}"
            with self.admin_engine.connect() as connection:
                connection.exec_driver_sql(f'CREATE DATABASE "{name}"')
            engine = create_engine(self.engine.url.set(database=name), poolclass=NullPool)
            try:
                migrate_database_schema(engine, migrations=available[:applied])
                migrate_database_schema(engine, migrations=available)
                with engine.connect() as connection:
                    latest = connection.execute(text("SELECT max(version) FROM oaw_schema_migrations")).scalar_one()
                    widened = connection.execute(text(
                        "SELECT count(*) FROM pg_constraint WHERE contype = 'c'"
                        " AND pg_get_constraintdef(oid) LIKE '%router-connector%'")).scalar_one()
                self.assertEqual(latest, available[-1].version, f"upgrade from {applied}")
                self.assertGreaterEqual(widened, 7)
            finally:
                engine.dispose()
                with self.admin_engine.connect() as connection:
                    connection.execute(text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                                            " WHERE datname = :n AND pid <> pg_backend_pid()"), {"n": name})
                    connection.exec_driver_sql(f'DROP DATABASE "{name}"')

    def test_missing_key_fails_closed(self) -> None:
        with patch.dict(os.environ, {KEY_FILE_ENV: str(Path(self.key_dir.name) / "absent")}):
            reply = self.admin.call("POST", "/sites/site-a/router-connectors",
                                    {"provider": "synthetic-mesh", "login": LOGIN})
        self.assertEqual((reply.status, reply.code), (503, "connector_key_unavailable"))
        self.assertEqual(self._rows("SELECT count(*) AS n FROM router_connectors")[0]["n"], 0)


if __name__ == "__main__":
    unittest.main()
