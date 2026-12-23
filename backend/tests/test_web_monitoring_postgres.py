"""Gated PostgreSQL tests for web page monitoring (EXPERIMENTAL lane).

Each test creates and drops its own randomly named database, applies only the
registered migrations (the lane schema is migration 0027), and drives the production
store: real scope records, real operator accounts, sessions and grants, real
triggers and locks. No network is used; captures are synthetic metadata.

``x_browser_standalone_seed`` seeds a disposable, laboratory-declared database
through the mounted product routes for the opt-in real-API browser check in
``frontend/tests/workspaces.browser.mjs`` (``OAW_X_REAL_API=1``; EXPERIMENTAL);
``test_x_browser_seed_contract`` pins what it seeds.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import ArgumentError, DBAPIError
from sqlalchemy.pool import NullPool

from app import operator_access as oa
from app.external_scope_store import SqlExternalScopeStore
from app.schema_migrations import discover_migrations, migrate_database_schema, verify_database_schema
from app.web_monitoring_contracts import WebMonitoringWatchView, WebMonitoringMutationResponse
from app.web_monitoring_store import SqlWebMonitoringStore, WebMonitoringError, database_clock
from tests.test_operator_access_postgres import ADMIN_PASSWORD, ORIGIN, Browser, Reply

ENABLED = os.getenv("OPENASSETWATCH_WEB_MONITORING_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_web_monitoring_test_[0-9a-f]{16}$")
H = "a" * 64
H2 = "b" * 64
TICK = timedelta(microseconds=1)
ADMIN = "opr_" + "a" * 32
REVIEWER = "opr_" + "b" * 32
VIEWER = "opr_" + "c" * 32
SESSIONS = {ADMIN: "ses_" + "a" * 32, REVIEWER: "ses_" + "b" * 32, VIEWER: "ses_" + "c" * 32}


def operator(operator_id: str = REVIEWER) -> dict[str, Any]:
    return {"operator_id": operator_id, "session_id": SESSIONS[operator_id], "administrator": operator_id == ADMIN}


@unittest.skipUnless(ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class WebMonitoringPostgresTests(unittest.TestCase):
    admin_engine: Engine
    database_engine: Engine

    def setUp(self) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_web_monitoring_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(parsed.set(database="postgres"), isolation_level="AUTOCOMMIT",
                                          poolclass=NullPool)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
        self.database_engine = create_engine(parsed.set(database=self.database_name), poolclass=NullPool)
        self.patchers = [patch("app.database.get_engine", return_value=self.database_engine),
                         patch("app.database.ensure_database_schema")]
        for patcher in self.patchers:
            patcher.start()
        from app import schema_migrations as migrations

        verify = migrations.verify_schema_compatibility

        def observed_verify(connection, contract, *, allow_missing_objects):
            try:
                return verify(connection, contract, allow_missing_objects=allow_missing_objects)
            except migrations.SchemaMigrationError:
                # Fixture databases are synthetic. Report the exact failing contract; never suppress refusal.
                actual = migrations._actual_check_constraints(connection)
                for table, required in contract.check_constraints.items():
                    missing = required - actual.get(table, set())
                    if missing:
                        print(f"schema check mismatch: {table}: missing={sorted(missing)!r}; "
                              f"actual={sorted(actual.get(table, set()))!r}", flush=True)
                raise

        with patch.object(migrations, "verify_schema_compatibility", side_effect=observed_verify):
            self.migration = migrate_database_schema(self.database_engine)
        self.now = datetime.now(timezone.utc)
        self._exec("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A'), ('site-b', 'Site B')")
        self._exec("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, first_seen_at, last_seen_at)"
                   " VALUES ('site-a:asset-1', 'asset-1', 'site-a', 'www.example.com', :at, :at)", at=self.now)
        for operator_id, administrator in ((ADMIN, True), (REVIEWER, False), (VIEWER, False)):
            self._account(operator_id, administrator)
        self._exec("INSERT INTO operator_site_grants (operator_id, site_id, role, granted_at) VALUES"
                   " (:r, 'site-a', 'reviewer', :at), (:v, 'site-a', 'viewer', :at)",
                   r=REVIEWER, v=VIEWER, at=self.now)
        self.scopes = SqlExternalScopeStore()
        self.store = SqlWebMonitoringStore()
        self.scope = self._scope("www.example.com")

    def tearDown(self) -> None:
        for patcher in reversed(self.patchers):
            patcher.stop()
        self.database_engine.dispose()
        if not DATABASE_NAME.fullmatch(self.database_name):
            self.fail("refusing to drop a database outside the disposable prefix")
        with self.admin_engine.connect() as connection:
            connection.execute(text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                                    " WHERE datname = :name AND pid <> pg_backend_pid()"),
                               {"name": self.database_name})
            connection.exec_driver_sql(f'DROP DATABASE "{self.database_name}"')
        self.admin_engine.dispose()

    # ----------------------------------------------------------------- helpers

    def _exec(self, sql: str, **params: Any) -> None:
        with self.database_engine.begin() as connection:
            connection.execute(text(sql), params)

    def _rows(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        with self.database_engine.begin() as connection:
            return [dict(row) for row in connection.execute(text(sql), params).mappings()]

    def _account(self, operator_id: str, administrator: bool) -> None:
        self._exec(
            "INSERT INTO operator_accounts (operator_id, username, display_name, password_hash, status,"
            " administrator, must_change_password, revision, created_at, updated_at, password_changed_at)"
            " VALUES (:id, :name, :name, 'scrypt$v1$fixture', 'active', :admin, FALSE, 1, :at, :at, :at)",
            id=operator_id, name="user-" + operator_id[-6:], admin=administrator, at=self.now - timedelta(days=1))
        self._exec(
            "INSERT INTO operator_sessions (session_id, operator_id, token_digest, csrf_nonce, created_at,"
            " authenticated_at, last_seen_at, idle_expires_at, expires_at) VALUES (:sid, :id, :digest, :nonce,"
            " :at, :at, :at, :idle, :end)",
            sid=SESSIONS[operator_id], id=operator_id, digest=operator_id[-1] * 64, nonce="f" * 64,
            at=self.now - timedelta(minutes=5), idle=self.now + timedelta(hours=1), end=self.now + timedelta(hours=8))

    def _scope(self, value: str, *, site: str = "site-a", capabilities=("provider-observation-lookup",),
               blocked=(), days: int = 30) -> dict[str, Any]:
        at = datetime.now(timezone.utc) - timedelta(minutes=1)
        proposed, _ = self.scopes.propose(site, scope_type="fqdn", scope_value=value,
                                          allowed_capabilities=list(capabilities), blocked_providers=list(blocked),
                                          retention_days=30, raw_payload_retention="discard", actor="sam",
                                          reason="owned web property", expected_revision=None, at=at)
        verified, _ = self.scopes.verify(site, proposed["scope_id"], actor="alex",
                                         verification_method="owner-attestation", evidence_reference="DOC-1",
                                         evidence_covers=[value], expires_at=at + timedelta(days=days),
                                         reason="attested", expected_revision=1, at=at)
        return verified

    def _watch(self, url: str = "https://www.example.com/login", *, site: str = "site-a", who: str = REVIEWER,
               asset_id: str | None = None, source: str = "fixture-import") -> dict[str, Any]:
        result = self.store.create_watch(site, url=url, source=source, asset_id=asset_id,
                                         reason="sign-in page", operator=operator(who))
        WebMonitoringMutationResponse.model_validate(result)
        return result["watch"]

    def _raw(self, number: int, **overrides) -> dict[str, Any]:
        """A synthetic imported capture; nothing is fetched."""

        raw = {"source": "fixture-import", "source_record_id": f"rec-{number}",
               "captured_at": self.now - timedelta(hours=100 - number), "status_code": 200,
               "content_type": "text/html", "body_sha256": H, "body_bytes": 100, "scripts": []}
        raw.update(overrides)
        return raw

    def _capture(self, watch: dict[str, Any], number: int, *, who: str = REVIEWER, **overrides) -> dict[str, Any]:
        return self.store.record_capture(watch["site_id"], watch["watch_id"], raw=self._raw(number, **overrides),
                                         operator=operator(who))

    def _scope_expiry(self) -> datetime:
        return self._rows("SELECT expires_at FROM external_scopes WHERE scope_id = :id",
                          id=self.scope["scope_id"])[0]["expires_at"]

    def _extend_sessions(self, until: datetime) -> None:
        # Writes recheck the session on the same clock as the scope, so a fixed future clock needs a session for it.
        self._exec("UPDATE operator_sessions SET idle_expires_at = :until, expires_at = :until", until=until)

    @staticmethod
    def _at(instant: datetime) -> SqlWebMonitoringStore:
        """The production store with every clock sample fixed at one instant."""

        return SqlWebMonitoringStore(clock=lambda connection: instant)

    def _replay(self, store: SqlWebMonitoringStore, watch: dict[str, Any], number: int, **overrides) -> dict[str, Any]:
        result = store.record_capture(watch["site_id"], watch["watch_id"], raw=self._raw(number, **overrides),
                                      operator=operator())
        WebMonitoringMutationResponse.model_validate(result)
        return result

    def _counts(self) -> tuple[int, int]:
        return (self._rows("SELECT count(*) AS n FROM web_monitor_captures")[0]["n"],
                self._rows("SELECT count(*) AS n FROM web_monitor_events")[0]["n"])

    def _view(self, watch: dict[str, Any], **kwargs) -> dict[str, Any]:
        view = self.store.watch_view(watch["site_id"], watch["watch_id"], **kwargs)
        WebMonitoringWatchView.model_validate(view)
        return view

    def _refused(self, code: str, call, *args, **kwargs) -> WebMonitoringError:
        with self.assertRaises(WebMonitoringError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code, raised.exception.detail)
        return raised.exception

    # ------------------------------------------------------------------ tests

    def test_the_registered_migration_creates_and_verifies_the_lane_schema(self) -> None:
        # Serially placed: provisional source retirement 0028 and license policy 0029 follow this lane's 0027.
        registered = discover_migrations()[26]
        self.assertEqual((registered.version, registered.name), (27, "web_monitoring"))
        self.assertEqual(self.migration.current_version, 29)
        applied = self._rows("SELECT version, name, checksum FROM oaw_schema_migrations WHERE version = :v", v=registered.version)
        self.assertEqual(applied, [{"version": 27, "name": "web_monitoring", "checksum": registered.checksum}])
        names = {row["tablename"] for row in self._rows("SELECT tablename FROM pg_tables WHERE tablename LIKE 'web_monitor%'")}
        self.assertEqual(names, {"web_monitor_watches", "web_monitor_captures", "web_monitor_events"})
        # A second run applies nothing, and the database matches the canonical contract.
        again = migrate_database_schema(self.database_engine)
        self.assertEqual((again.current_version, again.pending_migration_count), (29, 0))
        status = verify_database_schema(self.database_engine)
        self.assertEqual((status.state, status.compatibility_state, status.current_version), ("ready", "compatible", 29))

    def test_watch_needs_a_currently_verified_exact_scope_for_its_host_and_source(self) -> None:
        self._refused("scope_refused", self._watch, "https://other.example.com/")
        self._refused("scope_refused", self._watch, "https://example.com/")  # a parent domain is not the host
        blocked = self._scope("blocked.example.com", blocked=("fixture-import",))
        self._refused("scope_refused", self._watch, "https://" + blocked["scope_value"] + "/")
        no_capability = self._scope("dns.example.com", capabilities=("passive-dns-lookup",))
        self._refused("scope_refused", self._watch, "https://" + no_capability["scope_value"] + "/")
        self._scope("www.example.com", site="site-b")
        watch = self._watch()
        self.assertEqual((watch["url"], watch["host"], watch["enabled"], watch["revision"], watch["created_by"]),
                         ("https://www.example.com/login", "www.example.com", True, 1, REVIEWER))
        self._refused("watch_exists", self._watch, "HTTPS://WWW.EXAMPLE.COM:443/login")

    def test_unknown_site_asset_or_watch_refuses_without_disclosure(self) -> None:
        self._refused("not_found", self._watch, site="site-z", who=ADMIN)
        self._refused("asset_not_found", self._watch, asset_id="asset-9")
        watch = self._watch(asset_id="asset-1")
        self.assertEqual(watch["asset_id"], "asset-1")
        self.assertIsNone(self.store.watch_view("site-b", watch["watch_id"]))
        self._refused("not_found", self.store.record_capture, "site-b", watch["watch_id"],
                      raw={}, operator=operator(ADMIN))

    def test_asset_link_requires_the_exact_current_inventory_hostname(self) -> None:
        self._exec("UPDATE control_tower_assets SET hostname = 'shop.example.com' WHERE asset_id = 'asset-1'")
        self._refused("asset_host_unverified", self._watch, asset_id="asset-1")
        self._exec("UPDATE control_tower_assets SET hostname = NULL WHERE asset_id = 'asset-1'")
        self._refused("asset_host_unverified", self._watch, asset_id="asset-1")
        self._exec("UPDATE control_tower_assets SET hostname = 'WWW.EXAMPLE.COM' WHERE asset_id = 'asset-1'")
        watch = self._watch(asset_id="asset-1")
        self.assertTrue(self.store.watch_view("site-a", watch["watch_id"], include_asset_binding=True)["asset_host_bound"])
        self._exec("UPDATE control_tower_assets SET hostname = 'shop.example.com' WHERE asset_id = 'asset-1'")
        self.assertFalse(self.store.watch_view("site-a", watch["watch_id"], include_asset_binding=True)["asset_host_bound"])

    def test_session_and_scope_expiry_rechecked_at_the_locked_authority_gate(self) -> None:
        watch = self._watch()
        # Deterministic equivalent of a lock wait crossing expiration: early clock
        # samples permit the change, while the final sample after scope lock does not.
        before = database_clock_now(self.database_engine)
        after_session = self.now + timedelta(hours=2)
        samples = iter((before, before, after_session))
        store = SqlWebMonitoringStore(clock=lambda connection: next(samples))
        self._refused("session_expired", store.record_capture, "site-a", watch["watch_id"],
                      raw={"source": "fixture-import", "source_record_id": "rec-lock",
                           "captured_at": self.now - timedelta(hours=1), "status_code": 200,
                           "content_type": "text/html", "body_sha256": H, "body_bytes": 100, "scripts": []},
                      operator=operator(REVIEWER))
        self.assertEqual(self._view(watch)["captures_total"], 0)
        # The read's initial clock precedes scope expiry, but the guard samples
        # after the scope row lock, never disclosing any evidence at stale time.
        self._capture(watch, 1)
        samples = iter((database_clock_now(self.database_engine), self.now + timedelta(days=31)))
        store = SqlWebMonitoringStore(clock=lambda connection: next(samples))
        expired = store.watch_view("site-a", watch["watch_id"])
        self.assertFalse(expired["scope"]["current"])
        self.assertEqual(expired["result"]["captures"], [])

    def test_write_permission_is_rechecked_inside_the_transaction(self) -> None:
        self._refused("permission_denied", self._watch, who=VIEWER)
        self._exec("UPDATE operator_sessions SET revoked_at = now(), revocation_reason = 'revoked'"
                   " WHERE session_id = :s", s=SESSIONS[REVIEWER])
        self._refused("session_expired", self._watch)
        watch = self._watch(who=ADMIN)
        self._exec("UPDATE operator_accounts SET administrator = FALSE WHERE operator_id = :id", id=ADMIN)
        self._refused("permission_denied", self._capture, watch, 1, who=ADMIN)
        self.assertEqual(self._rows("SELECT count(*) AS n FROM web_monitor_captures")[0]["n"], 0)

    def test_revocation_waits_for_an_in_flight_write_or_the_write_is_refused(self) -> None:
        watch = self._watch()
        holder = self.database_engine.connect()
        transaction = holder.begin()
        # Revoke inside an open transaction: the write must wait for it, then be refused.
        holder.execute(text("UPDATE operator_sessions SET revoked_at = now(), revocation_reason = 'revoked'"
                            " WHERE session_id = :s"), {"s": SESSIONS[REVIEWER]})
        outcome: dict[str, Any] = {}

        def write() -> None:
            try:
                outcome["result"] = self._capture(watch, 1)
            except WebMonitoringError as exc:
                outcome["error"] = exc.code

        thread = threading.Thread(target=write)
        thread.start()
        time.sleep(0.5)
        self.assertTrue(thread.is_alive(), "the write did not wait for the revocation")
        transaction.commit()
        holder.close()
        thread.join(10)
        self.assertEqual(outcome, {"error": "session_expired"})

    def test_baseline_unchanged_change_and_history_through_the_store(self) -> None:
        watch = self._watch()
        first = self._capture(watch, 1)
        self.assertFalse(first["replayed"])
        self.assertEqual(first["capture"]["outcome"], "captured")
        self._capture(watch, 2)
        self._capture(watch, 3, scripts=[{"src": "https://cdn.vendor.example/lib.js?k=SECRET"}])
        view = self._view(watch)
        self.assertEqual(view["result"]["watch_state"], "changed")
        self.assertEqual([item["comparison"] for item in view["result"]["captures"]],
                         ["baseline", "unchanged", "changed"])
        self.assertEqual(view["result"]["changes"][0]["severity"], "high")
        self.assertEqual(view["result"]["unattributed_script_hosts"], ["cdn.vendor.example"])
        self.assertEqual(view["watch"]["revision"], 4)
        self.assertEqual(view["integrity_state"], "consistent")
        self.assertEqual((view["result"]["exposure_inference"], view["result"]["decision_input"]),
                         ("none", "not-used"))
        stored = repr(self._rows("SELECT * FROM web_monitor_captures")) + repr(self._rows("SELECT * FROM web_monitor_events"))
        self.assertNotIn("SECRET", stored)

    def test_identical_replay_returns_the_original_and_a_different_body_conflicts(self) -> None:
        watch = self._watch()
        first = self._capture(watch, 1)
        again = self._capture(watch, 1)
        self.assertTrue(again["replayed"])
        self.assertEqual(again["capture"]["capture_id"], first["capture"]["capture_id"])
        self._refused("replay_mismatch", self._capture, watch, 1, body_sha256=H2)
        self.assertEqual(self._rows("SELECT count(*) AS n FROM web_monitor_captures")[0]["n"], 1)
        self.assertEqual(self._view(watch)["watch"]["revision"], 2)

    def test_out_of_order_future_and_paused_captures_are_refused(self) -> None:
        watch = self._watch()
        self._capture(watch, 5)
        self._refused("capture_out_of_order", self._capture, watch, 4)
        self._refused("invalid_capture", self._capture, watch, 6, captured_at=datetime.now(timezone.utc)
                      + timedelta(hours=1))
        paused = self.store.set_enabled("site-a", watch["watch_id"], enabled=False, expected_revision=2,
                                        reason="maintenance", operator=operator())
        self.assertEqual((paused["watch"]["enabled"], paused["watch"]["revision"]), (False, 3))
        self._refused("watch_paused", self._capture, watch, 6)
        self._refused("revision_conflict", self.store.set_enabled, "site-a", watch["watch_id"], enabled=True,
                      expected_revision=2, reason="x", operator=operator())
        self._refused("revision_conflict", self.store.set_enabled, "site-a", watch["watch_id"], enabled=False,
                      expected_revision=3, reason="x", operator=operator())
        self.store.set_enabled("site-a", watch["watch_id"], enabled=True, expected_revision=3, reason="back",
                               operator=operator())
        self._capture(watch, 6)
        self.assertEqual(self._view(watch)["integrity_state"], "consistent")

    def test_withdrawal_applies_from_its_time_and_a_withdrawn_capture_cannot_be_replayed(self) -> None:
        watch = self._watch()
        self._capture(watch, 1)
        second = self._capture(watch, 2, body_sha256=H2)["capture"]
        before = database_clock_now(self.database_engine)
        result = self.store.withdraw_capture("site-a", second["capture_id"], expected_revision=3,
                                             reason="wrong page captured", operator=operator())
        self.assertEqual(result["event"]["event_type"], "capture-withdrawn")
        self.assertEqual(self._view(watch)["result"]["watch_state"], "baseline")
        self.assertEqual(self._view(watch, as_of=before)["result"]["watch_state"], "changed")
        self._refused("capture_withdrawn", self._capture, watch, 2, body_sha256=H2)
        self._refused("capture_withdrawn", self.store.withdraw_capture, "site-a", second["capture_id"],
                      expected_revision=4, reason="again", operator=operator())
        self._refused("invalid_cutoff", self._view, watch, as_of=datetime.now(timezone.utc) + timedelta(hours=1))

    def test_withdrawal_needs_the_current_revision_and_a_capture_of_this_site(self) -> None:
        watch = self._watch()
        captured = self._capture(watch, 1)["capture"]
        self._refused("revision_conflict", self.store.withdraw_capture, "site-a", captured["capture_id"],
                      expected_revision=1, reason="stale", operator=operator())
        self._refused("not_found", self.store.withdraw_capture, "site-b", captured["capture_id"],
                      expected_revision=2, reason="other site", operator=operator(ADMIN))
        self.assertEqual(self._view(watch)["watch"]["revision"], 2)

    def test_a_source_record_replayed_on_another_watch_is_a_mismatch(self) -> None:
        self._scope("shop.example.com")
        first = self._watch()
        second = self._watch("https://shop.example.com/")
        self._capture(first, 1)
        self._refused("replay_mismatch", self._capture, second, 1)

    def test_a_database_clock_behind_the_history_refuses_the_change(self) -> None:
        watch = self._watch()
        behind = SqlWebMonitoringStore(clock=lambda connection: database_clock(connection) - timedelta(hours=1))
        self._refused("clock_backwards", behind.set_enabled, "site-a", watch["watch_id"], enabled=False,
                      expected_revision=1, reason="x", operator=operator())

    def test_withdrawal_discloses_the_capture_only_while_its_scope_approval_is_current(self) -> None:
        watch = self._watch()
        first = self._capture(watch, 1)["capture"]
        second = self._capture(watch, 2)["capture"]
        shown = self.store.withdraw_capture("site-a", first["capture_id"], expected_revision=3, reason="mistaken",
                                            operator=operator())
        self.assertEqual(shown["capture"]["capture_id"], first["capture_id"])
        self.scopes.reject("site-a", self.scope["scope_id"], actor="alex", reason="ownership disputed",
                           expected_revision=2, at=datetime.now(timezone.utc))
        # Withdrawal still works after the scope lapses, but the withheld capture is not disclosed by it.
        hidden = self.store.withdraw_capture("site-a", second["capture_id"], expected_revision=4, reason="mistaken",
                                             operator=operator())
        WebMonitoringMutationResponse.model_validate(hidden)
        self.assertIsNone(hidden["capture"])
        self.assertEqual(hidden["event"]["capture_id"], second["capture_id"])

    def _renew(self, at: datetime, revision: int) -> None:
        self.scopes.verify("site-a", self.scope["scope_id"], actor="alex", verification_method="owner-attestation",
                           evidence_reference="DOC-3", evidence_covers=["www.example.com"],
                           expires_at=at + timedelta(days=30), reason="renewed", expected_revision=revision, at=at)

    def _view_at(self, watch: dict[str, Any], offset: timedelta) -> dict[str, Any]:
        later = SqlWebMonitoringStore(clock=lambda connection: database_clock(connection) + offset)
        view = later.watch_view("site-a", watch["watch_id"])
        WebMonitoringWatchView.model_validate(view)
        return view

    def test_a_renewal_after_the_approval_lapsed_does_not_disclose_earlier_captures(self) -> None:
        watch = self._watch()
        self._capture(watch, 1)
        # The approval expires 30 days after verification; this renewal comes after it lapsed.
        self._renew(datetime.now(timezone.utc) + timedelta(days=31), revision=2)
        view = self._view_at(watch, timedelta(days=32))
        self.assertEqual((view["scope"]["current"], view["result"]["watch_state"], view["result"]["captures"],
                          view["result"]["withheld_captures"]), (True, "no-captures", [], 1))

    def test_a_renewal_before_expiry_continues_the_approval(self) -> None:
        watch = self._watch()
        self._capture(watch, 1)
        self._renew(datetime.now(timezone.utc) + timedelta(days=10), revision=2)
        view = self._view_at(watch, timedelta(days=11))
        self.assertEqual((view["result"]["watch_state"], view["result"]["withheld_captures"]), ("baseline", 0))

    def test_an_expired_scope_withholds_every_capture(self) -> None:
        watch = self._watch()
        self._capture(watch, 1)
        later = SqlWebMonitoringStore(clock=lambda connection: database_clock(connection) + timedelta(days=31))
        view = later.watch_view("site-a", watch["watch_id"])
        WebMonitoringWatchView.model_validate(view)
        self.assertEqual((view["scope"]["current"], view["result"]["watch_state"], view["result"]["captures"],
                          view["result"]["withheld_captures"]), (False, "unknown", [], 1))

    def test_a_replay_is_honored_until_the_instant_the_verified_scope_expires(self) -> None:
        watch = self._watch()
        first = self._capture(watch, 1)
        expiry = self._scope_expiry()
        self._extend_sessions(expiry + timedelta(days=1))
        just_before = self._at(expiry - TICK)
        again = self._replay(just_before, watch, 1)
        self.assertTrue(again["replayed"])
        self.assertEqual(again["capture"]["capture_id"], first["capture"]["capture_id"])
        self.assertEqual((again["event"]["event_id"], again["event"]["event_digest"]),
                         (first["event"]["event_id"], first["event"]["event_digest"]))
        self.assertEqual(again["watch"]["revision"], 2)
        view = just_before.watch_view("site-a", watch["watch_id"])
        self.assertEqual((view["scope"]["current"], view["result"]["watch_state"], view["result"]["withheld_captures"]),
                         (True, "baseline", 0))
        at_expiry = self._at(expiry)
        for number in (1, 2):
            with self.subTest(number=number):
                refused = self._refused("scope_refused", self._replay, at_expiry, watch, number)
                self.assertIn("SCOPE_EXPIRED", refused.detail)
        view = at_expiry.watch_view("site-a", watch["watch_id"])
        WebMonitoringWatchView.model_validate(view)
        self.assertEqual((view["scope"]["current"], view["scope"]["reason_code"], view["result"]["watch_state"],
                          view["result"]["captures"], view["result"]["withheld_captures"]),
                         (False, "SCOPE_EXPIRED", "unknown", [], 1))
        # Neither the honored replay nor the refusals wrote anything.
        self.assertEqual(self._counts(), (1, 2))
        self.assertEqual(self._view(watch)["integrity_state"], "consistent")

    def test_a_replay_after_an_on_time_renewal_is_still_the_original(self) -> None:
        watch = self._watch()
        first = self._capture(watch, 1)
        expiry = self._scope_expiry()
        self._renew(expiry - timedelta(days=1), revision=2)
        self._extend_sessions(expiry + timedelta(days=40))
        later = self._at(expiry + timedelta(days=1))
        again = self._replay(later, watch, 1)
        self.assertEqual((again["replayed"], again["capture"]["capture_id"], again["capture"]["scope_revision"]),
                         (True, first["capture"]["capture_id"], 2))
        view = later.watch_view("site-a", watch["watch_id"])
        self.assertEqual((view["result"]["watch_state"], view["result"]["withheld_captures"]), ("baseline", 0))
        self.assertEqual(self._counts(), (1, 2))

    def _replay_after_lapse(self, renewal_offset: timedelta) -> None:
        watch = self._watch()
        first = self._capture(watch, 1)
        expiry = self._scope_expiry()
        self._renew(expiry + renewal_offset, revision=2)
        self._extend_sessions(expiry + timedelta(days=40))
        instant = expiry + renewal_offset + timedelta(hours=1)
        later = self._at(instant)
        self._refused("capture_superseded", self._replay, later, watch, 1)
        fresh = self._replay(later, watch, 2)
        self.assertEqual((fresh["replayed"], fresh["capture"]["scope_revision"], fresh["capture"]["recorded_at"]),
                         (False, 3, instant))
        again = self._replay(later, watch, 2)
        self.assertEqual((again["replayed"], again["capture"]["capture_id"]), (True, fresh["capture"]["capture_id"]))
        # A capture recorded at an instant is known only to cutoffs after it.
        view = self._at(instant + timedelta(seconds=1)).watch_view("site-a", watch["watch_id"])
        WebMonitoringWatchView.model_validate(view)
        self.assertEqual([item["capture_id"] for item in view["result"]["captures"]], [fresh["capture"]["capture_id"]])
        self.assertNotEqual(fresh["capture"]["capture_id"], first["capture"]["capture_id"])
        self.assertEqual((view["result"]["watch_state"], view["result"]["withheld_captures"]), ("baseline", 1))
        self.assertEqual(self._counts(), (2, 3))

    def test_a_replay_after_a_renewal_exactly_at_expiry_is_superseded(self) -> None:
        self._replay_after_lapse(timedelta(0))

    def test_a_replay_after_a_renewal_past_expiry_is_superseded(self) -> None:
        self._replay_after_lapse(timedelta(days=1))

    def test_an_equivalently_spelled_replay_is_the_original_and_keeps_no_query_value(self) -> None:
        watch = self._watch()
        instant = self.now - timedelta(hours=99)
        first = self._capture(watch, 1, captured_at=instant,
                              scripts=[{"src": "https://cdn.vendor.example/lib.js?k=FIRSTSECRET"},
                                       {"inline_sha256": H2}])
        again = self._capture(watch, 1, captured_at=instant.astimezone(timezone(timedelta(hours=-7))),
                              scripts=[{"inline_sha256": H2},
                                       {"src": "https://CDN.vendor.example/%6Cib.js?k=SECONDSECRET"}])
        self.assertEqual((again["replayed"], again["capture"]["capture_id"]), (True, first["capture"]["capture_id"]))
        self._refused("replay_mismatch", self._capture, watch, 1, captured_at=instant + TICK)
        self.assertEqual(self._counts(), (1, 2))
        stored = repr(self._rows("SELECT * FROM web_monitor_captures")) + repr(self._rows("SELECT * FROM web_monitor_events"))
        self.assertNotIn("FIRSTSECRET", stored)
        self.assertNotIn("SECONDSECRET", stored)

    def test_a_replay_on_a_paused_watch_returns_the_original_without_a_new_revision(self) -> None:
        watch = self._watch()
        first = self._capture(watch, 1)
        self.store.set_enabled("site-a", watch["watch_id"], enabled=False, expected_revision=2, reason="maintenance",
                               operator=operator())
        again = self._capture(watch, 1)
        self.assertEqual((again["replayed"], again["capture"]["capture_id"], again["watch"]["enabled"],
                          again["watch"]["revision"]), (True, first["capture"]["capture_id"], False, 3))
        self._refused("watch_paused", self._capture, watch, 2)
        self.assertEqual(self._counts(), (1, 3))

    def test_replies_that_are_not_page_content_are_stored_without_content(self) -> None:
        watch = self._watch()
        self._capture(watch, 1)
        stub = self._capture(watch, 2, status_code=304, scripts=[{"inline_sha256": H2}])["capture"]
        self.assertEqual((stub["outcome"], stub["body_sha256"], stub["scripts"]), ("no-content", None, []))
        self.assertEqual(self._view(watch)["result"]["watch_state"], "no-content")

    def test_deleting_a_site_removes_its_monitoring_history(self) -> None:
        watch = self._watch()
        self._capture(watch, 1)
        self._exec("DELETE FROM control_tower_assets WHERE site_id = 'site-a'")
        self._exec("DELETE FROM sites WHERE site_id = 'site-a'")
        for table in ("web_monitor_watches", "web_monitor_captures", "web_monitor_events"):
            with self.subTest(table=table):
                self.assertEqual(self._rows(f"SELECT count(*) AS n FROM {table}")[0]["n"], 0)

    def test_scope_expiry_rejection_or_reapproval_withholds_earlier_evidence(self) -> None:
        watch = self._watch()
        self._capture(watch, 1)
        self.assertEqual(self._view(watch)["result"]["withheld_captures"], 0)
        self.scopes.reject("site-a", self.scope["scope_id"], actor="alex", reason="ownership disputed",
                           expected_revision=2, at=datetime.now(timezone.utc))
        view = self._view(watch)
        self.assertEqual((view["result"]["watch_state"], view["result"]["captures"], view["result"]["withheld_captures"]),
                         ("unknown", [], 1))
        self._refused("scope_refused", self._capture, watch, 2)
        at = datetime.now(timezone.utc)
        self.scopes.propose("site-a", scope_type="fqdn", scope_value="www.example.com",
                            allowed_capabilities=["provider-observation-lookup"], blocked_providers=[],
                            retention_days=30, raw_payload_retention="discard", actor="sam", reason="again",
                            expected_revision=3, at=at)
        self.scopes.verify("site-a", self.scope["scope_id"], actor="alex", verification_method="owner-attestation",
                           evidence_reference="DOC-2", evidence_covers=["www.example.com"],
                           expires_at=at + timedelta(days=30), reason="re-attested", expected_revision=4, at=at)
        view = self._view(watch)
        # The earlier capture was recorded under the rejected approval: it stays withheld.
        self.assertEqual((view["result"]["watch_state"], view["result"]["withheld_captures"]), ("no-captures", 1))
        self._refused("capture_superseded", self._capture, watch, 1)
        self._capture(watch, 2)
        self.assertEqual(self._view(watch)["result"]["watch_state"], "baseline")

    def test_nested_delete_cannot_remove_history_while_site_exists(self) -> None:
        watch = self._watch()
        self._capture(watch, 1)
        for table in ("web_monitor_watches", "web_monitor_captures", "web_monitor_events"):
            with self.subTest(table=table):
                with self.database_engine.begin() as connection:
                    connection.exec_driver_sql("CREATE TEMP TABLE nested_delete_probe (id integer)")
                    connection.exec_driver_sql(
                        f"CREATE FUNCTION pg_temp.nested_delete_probe() RETURNS trigger LANGUAGE plpgsql AS "
                        f"$$ BEGIN DELETE FROM public.{table} WHERE site_id = 'site-a'; RETURN NEW; END; $$"
                    )
                    connection.exec_driver_sql(
                        "CREATE TRIGGER nested_delete_probe AFTER INSERT ON nested_delete_probe "
                        "FOR EACH ROW EXECUTE FUNCTION pg_temp.nested_delete_probe()"
                    )
                    with self.assertRaises(DBAPIError), connection.begin_nested():
                        connection.exec_driver_sql("INSERT INTO nested_delete_probe VALUES (1)")
                    connection.exec_driver_sql("DROP TABLE nested_delete_probe")
                    connection.exec_driver_sql("DROP FUNCTION pg_temp.nested_delete_probe()")
                self.assertTrue(self._rows(f"SELECT 1 FROM {table} WHERE site_id = 'site-a'"))

    def test_append_only_triggers_and_tamper_detection(self) -> None:
        watch = self._watch()
        captured = self._capture(watch, 1)["capture"]
        for sql in ("UPDATE web_monitor_captures SET body_sha256 = :h", "DELETE FROM web_monitor_captures",
                    "UPDATE web_monitor_events SET reason = 'x'", "DELETE FROM web_monitor_events",
                    "TRUNCATE web_monitor_events CASCADE", "UPDATE web_monitor_watches SET url = 'https://x.example.com/'",
                    "UPDATE web_monitor_watches SET revision = revision + 2", "DELETE FROM web_monitor_watches"):
            with self.subTest(sql=sql), self.assertRaises(DBAPIError):
                self._exec(sql, h=H2)
        # A privileged writer that disables the triggers and edits a capture is detected.
        self._exec("ALTER TABLE web_monitor_captures DISABLE TRIGGER USER")
        self._exec("UPDATE web_monitor_captures SET body_sha256 = :h WHERE capture_id = :id", h=H2,
                   id=captured["capture_id"])
        view = self._view(watch)
        self.assertEqual((view["integrity_state"], view["result"]["watch_state"]), ("inconsistent", "unknown"))
        self._refused("history_inconsistent", self._capture, watch, 2)
        self._refused("history_inconsistent", self._capture, watch, 1)

    def test_listing_is_site_bound_and_paged(self) -> None:
        self._scope("shop.example.com")
        first = self._watch()
        second = self._watch("https://shop.example.com/")
        listing = self.store.list_watches("site-a", limit=1, offset=0)
        self.assertEqual((listing["total"], listing["truncated"], len(listing["items"])), (2, True, 1))
        ids = [item["watch_id"] for item in self.store.list_watches("site-a", limit=10, offset=0)["items"]]
        self.assertEqual(sorted(ids), sorted([first["watch_id"], second["watch_id"]]))
        self.assertEqual(self.store.list_watches("site-b", limit=10, offset=0)["total"], 0)
        self.assertIsNone(self.store.list_watches("site-z", limit=10, offset=0))

    def test_concurrent_identical_captures_record_once(self) -> None:
        watch = self._watch()
        results: list[Any] = []

        def write() -> None:
            try:
                results.append(self._capture(watch, 1)["replayed"])
            except WebMonitoringError as exc:
                results.append(exc.code)

        threads = [threading.Thread(target=write) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        self.assertEqual(sorted(results, key=str), [False, True, True, True])
        self.assertEqual(self._rows("SELECT count(*) AS n FROM web_monitor_captures")[0]["n"], 1)
        self.assertEqual(self._view(watch)["integrity_state"], "consistent")

    def test_capacity_limits(self) -> None:
        watch = self._watch()
        with patch("app.web_monitoring_store.MAX_CAPTURES_PER_WATCH", 2):
            self._capture(watch, 1)
            self._capture(watch, 2)
            self._refused("capacity", self._capture, watch, 3)
        with patch("app.web_monitoring_store.MAX_WATCHES_PER_SITE", 1):
            self._scope("shop.example.com")
            self._refused("capacity", self._watch, "https://shop.example.com/")

    def test_store_runs_at_read_committed_whatever_the_server_default(self) -> None:
        self._exec(f'ALTER DATABASE "{self.database_name}" SET default_transaction_isolation = \'serializable\'')
        self.database_engine.dispose()
        watch = self._watch()
        self._capture(watch, 1)
        self.assertEqual(self._view(watch)["result"]["watch_state"], "baseline")

    def test_mounted_monitoring_unexpected_fault_is_private_and_bounded(self) -> None:
        """A real authenticated PostgreSQL-backed request gets a constant, non-cacheable 500 on an unexpected fault."""
        from app.main import app
        from tests.test_web_monitoring_api import _drive

        token = oa.new_session_token()
        self._exec("UPDATE operator_sessions SET token_digest = :digest WHERE session_id = :session",
                   digest=oa.token_digest(token), session=SESSIONS[REVIEWER])
        path = "/api/v1/sites/site-a/web-monitoring/watches"
        headers = (("cookie", f"{oa.SESSION_COOKIE}={token}"),)
        fault = RuntimeError("synthetic private monitoring fault")
        watch = self._watch()
        # The existing in-process ASGI helper invokes the whole mounted app (including its outer server-error
        # middleware). No lifespan/startup or live service; the fixture's engine is the disposable database.
        normal = _drive(app, "GET", path, headers=headers)
        self.assertEqual(normal[:2], (200, ["no-store"]))
        self.assertIn(watch["watch_id"], {item["watch_id"] for item in json.loads(normal[2])["items"]})
        with patch.object(SqlWebMonitoringStore, "list_watches", side_effect=fault) as read:
            denied = _drive(app, "GET", path.replace("site-a", "site-b"), headers=headers)
            self.assertEqual(denied[:2], (404, ["no-store"]))
            read.assert_not_called()
            response = _drive(app, "GET", path, headers=headers, expected_fault=fault)
            read.assert_called_once()
        self.assertEqual(response[:2], (500, ["private, no-store"]))
        self.assertEqual(json.loads(response[2]), {"detail": "Internal server error"})
        self.assertNotIn(str(fault).encode(), response[2])
        self.assertEqual(_drive(app, "GET", path, headers=headers)[:2], (200, ["no-store"]))

    def test_x_browser_seed_contract(self) -> None:
        """The standalone real-API browser seed, run end to end against the mounted product application.

        Uses the operator-access harness (the real ``app.main.app`` on a loopback port, real sessions, CSRF and
        site grants, in a laboratory-declared disposable database) and pins the records, roles and server answers
        ``workspaces.browser.mjs`` relies on with ``OAW_X_REAL_API=1``. Nothing is fetched: captures are synthetic.
        """
        from tests import test_operator_access_postgres as operators

        pg = operators.OperatorAccessPostgresTests()
        pg.setUp()
        # Torn down here, before this fixture's own tearDown, so the stacked engine patches unwind in order.
        try:
            frontend = "http://127.0.0.1:3313"
            database_url = pg.database_engine.url.render_as_string(hide_password=False)
            seeded_sites = "SELECT site_id FROM sites ORDER BY site_id"
            sites_before = pg.rows(seeded_sites)
            scratch = tempfile.TemporaryDirectory()
            self.addCleanup(scratch.cleanup)

            def private_file(path: Path, data: str) -> None:
                # Created exclusively and owner-only: never replaces, follows or widens an existing path.
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                try:
                    handle = os.fdopen(descriptor, "w", encoding="utf-8", newline="\n")
                except BaseException:
                    os.close(descriptor)
                    raise
                with handle:
                    handle.write(data)
                created = os.lstat(path)
                self.assertTrue(stat.S_ISREG(created.st_mode))
                self.assertEqual((stat.S_IMODE(created.st_mode), created.st_uid), (0o600, os.geteuid()))

            def seed_dir(name: str) -> Path:
                directory = Path(scratch.name) / name
                directory.mkdir(mode=0o700)
                private_file(directory / "administrator-password", ADMIN_PASSWORD + "\n")
                return directory

            first = seed_dir("first")
            # The fixture password file is owner-only, and a second creation is refused with its bytes intact.
            password_path = first / "administrator-password"
            password_status, password_bytes = os.lstat(password_path), password_path.read_bytes()
            self.assertEqual((stat.S_IMODE(password_status.st_mode), password_status.st_uid), (0o600, os.geteuid()))
            with self.assertRaises(FileExistsError):
                private_file(password_path, "replacement\n")
            self.assertEqual(password_path.read_bytes(), password_bytes)
            env = {X_BROWSER_STANDALONE_FLAG: "1", "DATABASE_URL": database_url, "OAW_X_API_BASE": pg.server.base,
                   "OAW_X_FRONTEND_ORIGIN": frontend, "OAW_X_ADMINISTRATOR": "admin", "OAW_X_SEED_DIR": str(first)}

            def standalone(**overrides: str) -> tuple[int, str, str]:
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err), \
                        patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: f"{ORIGIN},{frontend}"}):
                    code = x_browser_standalone_seed({**env, **overrides})
                return code, out.getvalue(), err.getvalue()

            # Refused before any change: no opt-in, or a non-loopback or non-http API, frontend or database.
            foreign_database = make_url(database_url).set(host="db.invalid").render_as_string(hide_password=False)
            for overrides in ({X_BROWSER_STANDALONE_FLAG: "0"}, {"OAW_X_API_BASE": "http://192.0.2.1:8000"},
                              {"OAW_X_API_BASE": "https://127.0.0.1:8000"}, {"OAW_X_API_BASE": "http://127.0.0.1"},
                              {"OAW_X_FRONTEND_ORIGIN": ORIGIN}, {"OAW_X_FRONTEND_ORIGIN": frontend + "/path"},
                              {"DATABASE_URL": foreign_database}, {"OAW_X_SEED_DIR": str(first / "missing")},
                              {"OAW_X_SEED_DIR": "relative-seed-dir"}, {"OAW_X_ADMINISTRATOR": ""}):
                with self.subTest(refused=overrides):
                    code, out, err = standalone(**overrides)
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("nothing was changed", err)
            self.assertEqual(pg.rows(seeded_sites), sites_before)
            self.assertEqual(sorted(path.name for path in first.iterdir()), ["administrator-password"])

            code, out, err = standalone()
            self.assertEqual((code, err), (0, ""), err)
            manifest_path, credentials_path = first / "manifest.json", first / "credentials.json"
            manifest_bytes = manifest_path.read_bytes()
            self.assertEqual(json.loads(out), {"result": "seeded", "contract": X_BROWSER_SEED_CONTRACT,
                                               "manifest": str(manifest_path),
                                               "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                                               "credentials": str(credentials_path)})
            for path in (manifest_path, credentials_path):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path.name)
            credentials = json.loads(credentials_path.read_text("utf-8"))
            self.assertEqual({role: entry["username"] for role, entry in credentials.items()},
                             {"administrator": "admin", **X_BROWSER_ROLES})
            generated = [credentials[role]["password"] for role in X_BROWSER_ROLES]
            self.assertEqual(len(set(generated)), len(generated))
            for password in (*generated, ADMIN_PASSWORD):
                self.assertNotIn(password, out)
                self.assertNotIn(password, manifest_bytes.decode())

            # Seeding twice is refused before any change: the same output files, or the seeded sites, already exist.
            code, out, err = standalone()
            self.assertEqual((code, out), (2, ""))
            self.assertIn("seed output already exists", err)
            code, out, err = standalone(OAW_X_SEED_DIR=str(seed_dir("second")))
            self.assertEqual((code, out), (2, ""))
            self.assertIn("already holds the seeded sites", err)

            # The manifest names exactly the server-generated records; the database holds exactly those.
            accounts = {row["username"]: row for row in pg.rows(
                "SELECT operator_id, username, status, administrator, must_change_password FROM operator_accounts")}
            for username in X_BROWSER_ROLES.values():
                self.assertEqual((accounts[username]["status"], accounts[username]["administrator"],
                                  accounts[username]["must_change_password"]), ("active", False, False), username)
            operator_id = {role: accounts[username]["operator_id"] for role, username in X_BROWSER_ROLES.items()}
            self.assertEqual(pg.rows("SELECT operator_id, site_id, role FROM operator_site_grants "
                                     "WHERE site_id LIKE 'x-browser-%' ORDER BY role"),
                             [{"operator_id": operator_id[role], "site_id": X_BROWSER_SITE, "role": role}
                              for role in ("reviewer", "viewer")])
            self.assertEqual(pg.rows("SELECT site_id, scope_value, status FROM external_scopes "
                                     "WHERE site_id LIKE 'x-browser-%' ORDER BY site_id, scope_value"),
                             [{"site_id": X_BROWSER_SITE, "scope_value": "portal.example.com", "status": "verified"},
                              {"site_id": X_BROWSER_SITE, "scope_value": "www.example.com", "status": "verified"},
                              {"site_id": X_BROWSER_FOREIGN_SITE, "scope_value": "status.example.org",
                               "status": "verified"}])
            watch_rows = {row["url"]: row for row in pg.rows(
                "SELECT watch_id, site_id, url, source, asset_id, enabled, revision, created_by "
                "FROM web_monitor_watches WHERE site_id LIKE 'x-browser-%'")}
            self.assertEqual({url: (row["site_id"], row["source"], row["asset_id"], row["enabled"], row["revision"],
                                    row["created_by"]) for url, row in watch_rows.items()}, {
                "https://www.example.com/login": (X_BROWSER_SITE, X_BROWSER_SOURCE, None, True, 3,
                                                  operator_id["reviewer"]),
                "https://portal.example.com/": (X_BROWSER_SITE, X_BROWSER_SOURCE, None, True, 1,
                                                operator_id["reviewer"]),
                "https://status.example.org/health": (X_BROWSER_FOREIGN_SITE, X_BROWSER_SOURCE, None, True, 1,
                                                      pg.admin_id)})
            captures = pg.rows("SELECT capture_id, watch_id, source_record_id, captured_at, recorded_by "
                               "FROM web_monitor_captures WHERE site_id LIKE 'x-browser-%' ORDER BY captured_at")
            changed_id = watch_rows["https://www.example.com/login"]["watch_id"]
            self.assertEqual([(c["watch_id"], c["source_record_id"], c["recorded_by"]) for c in captures],
                             [(changed_id, record, operator_id["reviewer"]) for record, *_ in X_BROWSER_CAPTURES])
            self.assertEqual(pg.rows("SELECT watch_id, event_type FROM web_monitor_events "
                                     "WHERE site_id LIKE 'x-browser-%' ORDER BY event_id"),
                             [{"watch_id": watch_rows[url]["watch_id"], "event_type": "created"}
                              for _, url in X_BROWSER_WATCHES.values()]
                             + [{"watch_id": changed_id, "event_type": "capture-recorded"}] * 2)
            manifest = json.loads(manifest_bytes)

            def watch_entry(key: str, captured: list[dict[str, Any]]) -> dict[str, Any]:
                site, url = X_BROWSER_WATCHES[key]
                row = watch_rows[url]
                return {"site_id": site, "watch_id": row["watch_id"], "url": url, "revision": row["revision"],
                        "enabled": True, "captures": captured}

            self.assertEqual(manifest, {
                "contract": X_BROWSER_SEED_CONTRACT, "synthetic": True,
                "sites": {"primary": X_BROWSER_SITE, "foreign": X_BROWSER_FOREIGN_SITE},
                "source": X_BROWSER_SOURCE,
                "operators": {"administrator": {"username": "admin", "operator_id": pg.admin_id,
                                                "administrator": True},
                              **{role: {"username": username, "operator_id": operator_id[role], "role": role,
                                        "site_id": X_BROWSER_SITE} for role, username in X_BROWSER_ROLES.items()}},
                "watches": {"changed": watch_entry("changed", [
                                {"capture_id": c["capture_id"], "source_record_id": c["source_record_id"],
                                 "captured_at": manifest["watches"]["changed"]["captures"][index]["captured_at"]}
                                for index, c in enumerate(captures)]),
                            "quiet": watch_entry("quiet", []), "foreign": watch_entry("foreign", [])},
                "change": {"watch_state": "changed", "severity": "high",
                           "new_unattributed_hosts": [X_BROWSER_UNATTRIBUTED_HOST], "scripts_added": 1},
            })
            for recorded, listed in zip(captures, manifest["watches"]["changed"]["captures"]):
                self.assertEqual(datetime.fromisoformat(listed["captured_at"]), recorded["captured_at"])
                self.assertEqual(recorded["captured_at"].microsecond, 0)

            # Each role signs in with its generated password only; grants are exactly the seeded ones.
            clients: dict[str, Browser] = {}
            for role, entry in credentials.items():
                with self.subTest(role=role):
                    refused = pg.browser().login(entry["username"], "not the seeded password")
                    self.assertEqual(refused.status, 401, refused.body)
                    client = pg.browser()
                    session = client.login(entry["username"], entry["password"])
                    self.assertEqual(session.status, 200, session.body)
                    self.assertFalse(session.body["account"]["must_change_password"])
                    if role == "administrator":
                        self.assertIs(session.body["administrator"], True)
                        self.assertTrue({X_BROWSER_SITE, X_BROWSER_FOREIGN_SITE}
                                        <= {site["site_id"] for site in session.body["sites"]})
                    else:
                        self.assertIs(session.body["administrator"], False)
                        self.assertEqual([(s["site_id"], s["role"], s["permissions"]) for s in session.body["sites"]],
                                         [(X_BROWSER_SITE, role, oa.site_permissions(role))])
                    clients[role] = client

            def answered(client: Browser, method: str, path: str, body: Any = None) -> Reply:
                reply = client.call(method, path, body)
                self.assertIn("no-store", reply.header("Cache-Control") or "", (method, path))
                return reply

            watches = manifest["watches"]
            site_a = f"/sites/{X_BROWSER_SITE}/web-monitoring/watches"
            site_b = f"/sites/{X_BROWSER_FOREIGN_SITE}/web-monitoring/watches"
            changed, quiet, foreign = (watches[key] for key in ("changed", "quiet", "foreign"))
            viewer, reviewer = clients["viewer"], clients["reviewer"]
            # A site reader sees the seeded list and the derived change, read-only.
            for client in (viewer, reviewer):
                listing = answered(client, "GET", site_a)
                self.assertEqual(listing.status, 200, listing.body)
                self.assertEqual([item["watch_id"] for item in listing.body["items"]],
                                 [quiet["watch_id"], changed["watch_id"]])
            view = answered(viewer, "GET", f"{site_a}/{changed['watch_id']}").body
            WebMonitoringWatchView.model_validate(view)
            self.assertEqual((view["scope"]["current"], view["integrity_state"], view["result"]["watch_state"],
                              view["result"]["unattributed_script_hosts"], view["result"]["withheld_captures"]),
                             (True, "consistent", "changed", [X_BROWSER_UNATTRIBUTED_HOST], 0))
            self.assertEqual([(item["capture_id"], item["captured_at"]) for item in view["result"]["captures"]],
                             [(item["capture_id"], item["captured_at"]) for item in changed["captures"]])
            self.assertEqual([(c["severity"], c["diff"]["new_unattributed_hosts"], len(c["diff"]["scripts_added"]))
                              for c in view["result"]["changes"]], [("high", [X_BROWSER_UNATTRIBUTED_HOST], 1)])
            toggle = {"expected_revision": changed["revision"], "reason": "Synthetic seed contract"}
            pause = f"{site_a}/{changed['watch_id']}/pause"
            denied = answered(viewer, "POST", pause, toggle)
            self.assertEqual((denied.status, denied.code), (403, "permission_denied"), denied.body)
            # Another site is refused like an unknown one for every seeded non-administrator, reads and writes alike.
            for client in (viewer, reviewer):
                for method, path, body in (("GET", site_b, None), ("GET", f"{site_b}/{foreign['watch_id']}", None),
                                           ("POST", f"{site_b}/{foreign['watch_id']}/pause",
                                            {**toggle, "expected_revision": foreign["revision"]})):
                    with self.subTest(method=method, path=path):
                        self.assertEqual(answered(client, method, path, body).status, 404)
            # A watch of another site named under the granted site is not found; a stale revision conflicts.
            crossed = answered(reviewer, "POST", f"{site_a}/{foreign['watch_id']}/pause", toggle)
            self.assertEqual(crossed.status, 404, crossed.body)
            stale = answered(reviewer, "POST", pause, {**toggle, "expected_revision": changed["revision"] - 1})
            self.assertEqual((stale.status, stale.code), (409, "revision_conflict"), stale.body)
            revisions = "SELECT url, enabled, revision FROM web_monitor_watches WHERE site_id LIKE 'x-browser-%' ORDER BY url"
            seeded_revisions = pg.rows(revisions)
            self.assertEqual(len(pg.rows("SELECT 1 FROM web_monitor_events WHERE site_id LIKE 'x-browser-%'")), 5,
                             "No refusal recorded an event.")
            # The reviewer's authority is real: pause and resume each advance the revision once.
            paused = answered(reviewer, "POST", pause, toggle)
            self.assertEqual((paused.status, paused.body["watch"]["enabled"], paused.body["watch"]["revision"],
                              paused.body["event"]["actor_id"]), (200, False, changed["revision"] + 1,
                                                                  operator_id["reviewer"]), paused.body)
            resumed = answered(reviewer, "POST", f"{site_a}/{changed['watch_id']}/resume",
                               {**toggle, "expected_revision": changed["revision"] + 1})
            self.assertEqual((resumed.status, resumed.body["watch"]["enabled"], resumed.body["watch"]["revision"]),
                             (200, True, changed["revision"] + 2), resumed.body)
            self.assertEqual([row for row in pg.rows(revisions) if row["url"] != changed["url"]],
                             [row for row in seeded_revisions if row["url"] != changed["url"]])

            # A database without the laboratory declaration is refused before any change.
            with pg.admin_engine.connect() as connection:
                connection.exec_driver_sql(f'ALTER DATABASE "{pg.database_name}" RESET openassetwatch.isolation')
            before = pg.rows(seeded_sites)
            code, out, err = standalone(OAW_X_SEED_DIR=str(seed_dir("undeclared")))
            self.assertEqual((code, out), (2, ""))
            self.assertIn("not declared an isolated laboratory", err)
            self.assertEqual(pg.rows(seeded_sites), before)
        finally:
            pg.tearDown()


# ----- synthetic seed for the real-API web monitoring browser check (EXPERIMENTAL) -------------

X_BROWSER_SEED_CONTRACT = "oaw.x-browser-seed.v1"
X_BROWSER_SITE = "x-browser-a"
X_BROWSER_FOREIGN_SITE = "x-browser-b"
X_BROWSER_ROLES = {"reviewer": "x-reviewer", "viewer": "x-viewer"}
X_BROWSER_SOURCE = "x-browser-import"
# Reserved example names only. Watched pages and script hosts are recorded text and are never requested.
X_BROWSER_WATCHES = {"changed": (X_BROWSER_SITE, "https://www.example.com/login"),
                     "quiet": (X_BROWSER_SITE, "https://portal.example.com/"),
                     "foreign": (X_BROWSER_FOREIGN_SITE, "https://status.example.org/health")}
X_BROWSER_UNATTRIBUTED_HOST = "cdn.vendor.example"
# Synthetic imported captures of the changed page (record, hours before seeding, body digest, script sources):
# a baseline, then a change that adds a script from a host other than the page host.
X_BROWSER_CAPTURES = (
    ("x-browser-rec-1", 3, "1" * 64, ("https://www.example.com/app.js",)),
    ("x-browser-rec-2", 2, "2" * 64, ("https://www.example.com/app.js", f"https://{X_BROWSER_UNATTRIBUTED_HOST}/x.js")),
)
X_BROWSER_STANDALONE_FLAG = "OAW_X_SYNTHETIC_VALIDATION"
X_BROWSER_FILES = ("manifest.json", "credentials.json")
_X_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


class XBrowserSeedError(RuntimeError):
    """A refused or failed seed step; the message names the step and status only, never a body or secret."""


class _XBrowserScopeStore(SqlExternalScopeStore):
    """The production scope store bound to the seeded database, whose schema was verified before seeding."""

    def __init__(self, engine: Engine) -> None:
        self._bound = engine

    def _engine(self) -> Engine:
        return self._bound

    def ensure_schema(self) -> None:
        return None


def _x_loopback_http_origin(value: str | None) -> str:
    parts = urlsplit(value or "")
    try:
        port = parts.port
    except ValueError:
        port = None
    if parts.scheme != "http" or parts.hostname not in _X_LOOPBACK_HOSTS or port is None or parts.username \
            or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise XBrowserSeedError("only a loopback http origin with an explicit port is accepted")
    return f"http://{parts.hostname}:{port}"


def seed_x_browser_dataset(engine: Engine, api: Any, *, administrator: str, administrator_password: str,
                           passwords: Mapping[str, str], origin: str) -> dict[str, Any]:
    """Seed the synthetic web monitoring records into a laboratory-declared database served by ``api``.

    Sites are inserted directly and exact host scopes are approved through the production scope store, as in this
    module's fixture. Every operator, grant, password change, watch and capture goes through the real mounted routes
    with real sessions, CSRF and ``origin``. Returns a manifest of server-generated identifiers, never a password.
    Pausing and resuming are deliberately left for the browser.
    """
    from app.advisory_store import laboratory_declared

    if set(passwords) != set(X_BROWSER_ROLES):
        raise XBrowserSeedError("a password is needed for exactly each seeded role")
    with engine.connect() as connection:
        if not laboratory_declared(connection):
            raise XBrowserSeedError("the database is not declared an isolated laboratory; nothing was seeded")

    def expect(reply: Reply, status: int, step: str) -> Any:
        if reply.status != status:
            raise XBrowserSeedError(f"{step} answered {reply.status}, expected {status}")
        return reply.body

    # The administrator signs in through the trusted origin before anything is written.
    admin = Browser(api, origin=origin)
    session = expect(admin.login(administrator, administrator_password), 200, "administrator sign-in")
    if not session["account"].get("operator_id") or session.get("administrator") is not True:
        raise XBrowserSeedError("the seeding account is not an active administrator")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO sites (site_id, name) VALUES (:a, 'X browser site A'), "
                                "(:b, 'X browser site B')"), {"a": X_BROWSER_SITE, "b": X_BROWSER_FOREIGN_SITE})
    approved_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    scopes = _XBrowserScopeStore(engine)
    for site, url in X_BROWSER_WATCHES.values():
        host = urlsplit(url).hostname
        proposed, _ = scopes.propose(site, scope_type="fqdn", scope_value=host,
                                     allowed_capabilities=["provider-observation-lookup"], blocked_providers=[],
                                     retention_days=30, raw_payload_retention="discard", actor="x-seed-requester",
                                     reason="synthetic browser validation", expected_revision=None, at=approved_at)
        scopes.verify(site, proposed["scope_id"], actor="x-seed-approver", verification_method="owner-attestation",
                      evidence_reference="X-SEED-1", evidence_covers=[host], expires_at=approved_at + timedelta(days=30),
                      reason="synthetic browser validation", expected_revision=1, at=approved_at)

    operators: dict[str, Any] = {"administrator": {"username": administrator,
                                                   "operator_id": session["account"]["operator_id"],
                                                   "administrator": True}}
    clients: dict[str, Browser] = {}
    for role, username in X_BROWSER_ROLES.items():
        temporary = secrets.token_urlsafe(24)
        summary = expect(admin.call("POST", "/admin/operators", {
            "username": username, "display_name": f"X browser {role}", "temporary_password": temporary,
            "administrator": False}), 201, f"create {role}")
        expect(admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants", {
            "expected_revision": summary["revision"], "site_id": X_BROWSER_SITE, "role": role}), 200, f"grant {role}")
        clients[role] = Browser(api, origin=origin)
        expect(clients[role].login(username, temporary), 200, f"{role} first sign-in")
        expect(clients[role].call("POST", "/auth/password", {"current_password": temporary,
                                                             "new_password": passwords[role]}), 200, f"{role} password")
        operators[role] = {"username": username, "operator_id": summary["operator_id"], "role": role,
                           "site_id": X_BROWSER_SITE}

    # The site reviewer creates and records the granted site's watches; only an administrator reaches site B.
    watches: dict[str, Any] = {}
    for key, (site, url) in X_BROWSER_WATCHES.items():
        client = admin if site == X_BROWSER_FOREIGN_SITE else clients["reviewer"]
        created = expect(client.call("POST", f"/sites/{site}/web-monitoring/watches", {
            "url": url, "source": X_BROWSER_SOURCE, "reason": "Synthetic browser validation watch"}), 201, f"{key} watch")
        watches[key] = {"site_id": site, "watch_id": created["watch"]["watch_id"], "url": created["watch"]["url"],
                        "revision": created["watch"]["revision"], "enabled": created["watch"]["enabled"],
                        "captures": []}
    changed = watches["changed"]
    path = f"/sites/{X_BROWSER_SITE}/web-monitoring/watches/{changed['watch_id']}"
    instant = datetime.now(timezone.utc).replace(microsecond=0)
    for record, hours, digest, sources in X_BROWSER_CAPTURES:
        recorded = expect(clients["reviewer"].call("POST", path + "/captures", {
            "source": X_BROWSER_SOURCE, "source_record_id": record,
            "captured_at": (instant - timedelta(hours=hours)).isoformat(), "status_code": 200,
            "content_type": "text/html", "body_sha256": digest, "body_bytes": 2048,
            "scripts": [{"src": source} for source in sources]}), 201, f"capture {record}")
        changed["captures"].append({"capture_id": recorded["capture"]["capture_id"], "source_record_id": record,
                                    "captured_at": recorded["capture"]["captured_at"]})
        changed["revision"] = recorded["watch"]["revision"]
    view = expect(clients["reviewer"].call("GET", path), 200, "changed watch view")
    changes = view["result"]["changes"]
    if view["result"]["watch_state"] != "changed" or len(changes) != 1:
        raise XBrowserSeedError("the seeded captures did not derive exactly one change")
    return {
        "contract": X_BROWSER_SEED_CONTRACT,
        "synthetic": True,
        "sites": {"primary": X_BROWSER_SITE, "foreign": X_BROWSER_FOREIGN_SITE},
        "source": X_BROWSER_SOURCE,
        "operators": operators,
        "watches": watches,
        "change": {"watch_state": view["result"]["watch_state"], "severity": changes[0]["severity"],
                   "new_unattributed_hosts": changes[0]["diff"]["new_unattributed_hosts"],
                   "scripts_added": len(changes[0]["diff"]["scripts_added"])},
    }


def _x_write_private(path: Path, value: Any) -> str:
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def x_browser_standalone_seed(environ: Mapping[str, str] | None = None) -> int:
    """Seed a standalone validation backend for the real-API web monitoring browser check (EXPERIMENTAL).

    Needs ``OAW_X_SYNTHETIC_VALIDATION=1``; a loopback ``DATABASE_URL`` naming the database the running backend
    serves, migrated, laboratory-declared and holding only the administrator created by
    ``python -m app.operator_bootstrap``; ``OAW_X_API_BASE`` (that backend, loopback http);
    ``OAW_X_FRONTEND_ORIGIN`` (loopback http, trusted by that backend); ``OAW_X_ADMINISTRATOR``; and an absolute
    ``OAW_X_SEED_DIR`` holding the administrator password in ``administrator-password``. Writes ``manifest.json``
    and private ``credentials.json`` there, never replacing a file, and prints only their paths and the manifest
    digest. Returns 0; 2 when refused before any change; 1 when seeding failed part-way (discard that disposable
    database). One seed serves one browser run: the run changes the seeded watch and the reviewer's grant.
    """
    from app.advisory_store import laboratory_declared

    env = os.environ if environ is None else environ
    engine: Engine | None = None
    try:
        if env.get(X_BROWSER_STANDALONE_FLAG) != "1":
            raise XBrowserSeedError(f"set {X_BROWSER_STANDALONE_FLAG}=1 to seed a synthetic validation database")
        database = make_url(env.get("DATABASE_URL", ""))
        if database.host not in _X_LOOPBACK_HOSTS or not database.database:
            raise XBrowserSeedError("DATABASE_URL must name a database on a loopback host")
        api = _x_loopback_http_origin(env.get("OAW_X_API_BASE"))
        origin = _x_loopback_http_origin(env.get("OAW_X_FRONTEND_ORIGIN"))
        administrator = env.get("OAW_X_ADMINISTRATOR", "")
        directory = Path(env.get("OAW_X_SEED_DIR", ""))
        if not administrator or not directory.is_absolute() or not directory.is_dir():
            raise XBrowserSeedError("OAW_X_ADMINISTRATOR and an existing absolute OAW_X_SEED_DIR are required")
        if any((directory / name).exists() for name in X_BROWSER_FILES):
            raise XBrowserSeedError("seed output already exists; use a new seed directory")
        administrator_password = (directory / "administrator-password").read_text("utf-8").rstrip("\r\n")
        engine = create_engine(database, poolclass=NullPool)
        with engine.connect() as connection:
            if not laboratory_declared(connection):
                raise XBrowserSeedError("the database is not declared an isolated laboratory")
            if connection.execute(text("SELECT count(*) FROM sites WHERE site_id IN (:a, :b)"),
                                  {"a": X_BROWSER_SITE, "b": X_BROWSER_FOREIGN_SITE}).scalar_one():
                raise XBrowserSeedError("the database already holds the seeded sites")
        try:
            compatible = verify_database_schema(engine).compatibility_state == "compatible"
        except Exception:  # noqa: BLE001 - any verifier refusal means the schema is not the packaged one
            compatible = False
        if not compatible:
            raise XBrowserSeedError("the database schema is not migrated to the packaged version")
    except (XBrowserSeedError, OSError, ValueError, ArgumentError, DBAPIError) as exc:
        if engine is not None:
            engine.dispose()
        message = str(exc) if isinstance(exc, XBrowserSeedError) else "the seed configuration is unusable"
        print(f"X browser seed refused: {message}; nothing was changed", file=sys.stderr)
        return 2
    passwords = {role: secrets.token_urlsafe(24) for role in X_BROWSER_ROLES}
    try:
        manifest = seed_x_browser_dataset(engine, SimpleNamespace(base=api), administrator=administrator,
                                          administrator_password=administrator_password, passwords=passwords,
                                          origin=origin)
    except Exception as exc:  # noqa: BLE001 - any part-way failure leaves a database to discard
        message = str(exc) if isinstance(exc, XBrowserSeedError) else type(exc).__name__
        print(f"X browser seed failed part-way: {message}; discard this disposable database", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    credentials = {"administrator": {"username": administrator, "password": administrator_password}}
    credentials.update({role: {"username": X_BROWSER_ROLES[role], "password": passwords[role]}
                        for role in X_BROWSER_ROLES})
    manifest_digest = _x_write_private(directory / "manifest.json", manifest)
    _x_write_private(directory / "credentials.json", credentials)
    print(json.dumps({"result": "seeded", "contract": X_BROWSER_SEED_CONTRACT,
                      "manifest": str(directory / "manifest.json"), "manifest_sha256": manifest_digest,
                      "credentials": str(directory / "credentials.json")}))
    return 0


def database_clock_now(engine: Engine) -> datetime:
    with engine.connect() as connection:
        return database_clock(connection)


if __name__ == "__main__":
    unittest.main()
