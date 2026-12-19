"""Gated PostgreSQL tests for remediation notifications (EXPERIMENTAL lane).

Each test creates and drops its own randomly named database, applies the
packaged migrations plus the lane's proposed migration through the real
migration framework, and calls the real operator session, CSRF and site
authorization path over HTTP on a loopback port. Only the explicitly fake
transport is used: no external channel, credential or recipient exists.

``bcd_browser_standalone_seed`` reuses the integrated B/C/D fixture's records
to seed a disposable, laboratory-declared database for the opt-in real-API
browser check in ``frontend/tests/workspaces.browser.mjs`` (EXPERIMENTAL;
``test_bcd_browser_seed_contract`` pins what it seeds).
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
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import FastAPI
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import ArgumentError, DBAPIError
from sqlalchemy.pool import NullPool

from app import operator_access as oa
from app.operator_access_api import (
    ProtectedReadNoStoreMiddleware,
    operator_access_error_response,
    router as operator_router,
)
from app.operator_access_store import SqlOperatorAccessStore, database_clock
from app.remediation_notification_api import build_remediation_notification_router
from app.remediation_notification_contracts import (
    EVENT_TYPES,
    MAX_ATTEMPTS,
    RemediationEventInput,
    SettingsUpdateRequest,
)
from app.remediation_notification_store import (
    RemediationNotificationError,
    SqlRemediationNotificationStore,
)
from app.remediation_notification_transport import FakeNotificationTransport
from app.schema_migrations import (
    discover_migrations,
    migrate_database_schema,
    schema_contract,
    verify_database_schema,
)
from tests.http_server import LiveServer
from tests.test_operator_access_postgres import ADMIN_PASSWORD, CHOSEN, ORIGIN, TEMPORARY, Browser, Reply

ENABLED = os.getenv("OPENASSETWATCH_REMEDIATION_NOTIFICATION_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_remediation_notification_test_[0-9a-f]{16}$")
FINDING = "fnd_" + "a" * 32
WORK = "fwi_" + "b" * 32
BASE = "/sites/{site}/remediation-notifications"
NOTIFICATION_TABLES = (
    "remediation_notification_settings",
    "remediation_notification_recipients",
    "remediation_notification_events",
    "remediation_notification_deliveries",
    "remediation_notification_attempts",
    "remediation_notification_audit",
)
FOREIGN_KEY_VIOLATION = "23503"
CHECK_VIOLATION = "23514"


class RemediationNotificationSiteDeletionContractTests(unittest.TestCase):
    """The packaged migration's deletion paths, checked without a database.

    Only a whole-site delete may cascade into notification history; every
    notification parent keeps refusing deletion while its children exist. The
    gated PostgreSQL tests below prove the same rules against a real server.
    """

    def setUp(self) -> None:
        migrations = discover_migrations()
        self.migration = migrations[22]
        self.assertEqual((self.migration.version, self.migration.name), (23, "remediation_notifications"))
        self.foreign_keys = schema_contract(migrations).foreign_keys

    def test_every_table_cascades_only_from_its_whole_site(self) -> None:
        site = (("site_id",), "sites", ("site_id",), "cascade")
        expected = {
            "remediation_notification_settings": {site},
            "remediation_notification_recipients": {
                site, (("operator_id",), "operator_accounts", ("operator_id",), "no action")},
            "remediation_notification_events": {site},
            "remediation_notification_deliveries": {
                site,
                (("site_id", "event_id"), "remediation_notification_events", ("site_id", "event_id"), "no action"),
                (("site_id", "recipient_id"), "remediation_notification_recipients", ("site_id", "recipient_id"),
                 "no action"),
            },
            "remediation_notification_attempts": {
                site,
                (("site_id", "delivery_id"), "remediation_notification_deliveries", ("site_id", "delivery_id"),
                 "no action"),
            },
            "remediation_notification_audit": {site},
        }
        self.assertEqual(set(expected), set(NOTIFICATION_TABLES))
        for table, keys in expected.items():
            with self.subTest(table=table):
                self.assertEqual(set(self.foreign_keys[table]), keys)

    def test_history_deletion_needs_a_trigger_induced_delete_and_a_missing_site(self) -> None:
        function = re.search(
            r"FUNCTION public\.oaw_remediation_notification_append_only\(\).*?\$\$(?P<body>.*?)\$\$",
            self.migration.sql, re.DOTALL)
        self.assertIsNotNone(function)
        body = " ".join(function.group("body").split())
        trigger_induced = body.find("IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN")
        site_missing = body.find("IF NOT EXISTS (SELECT 1 FROM public.sites WHERE site_id = OLD.site_id) THEN")
        allowed = body.find("RETURN OLD;")
        refused = body.find("RAISE EXCEPTION 'remediation notification history is append-only'")
        self.assertTrue(0 <= trigger_induced < site_missing < allowed < refused, body)
        self.assertEqual(body.count("RETURN"), 1, body)
        sql = " ".join(self.migration.sql.split())
        for table in ("remediation_notification_attempts", "remediation_notification_audit"):
            with self.subTest(table=table):
                self.assertIn(f"BEFORE UPDATE OR DELETE ON {table} FOR EACH ROW EXECUTE FUNCTION "
                              "public.oaw_remediation_notification_append_only();", sql)
                self.assertIn(f"BEFORE TRUNCATE ON {table} FOR EACH STATEMENT EXECUTE FUNCTION "
                              "public.oaw_remediation_notification_append_only();", sql)


@unittest.skipUnless(ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class RemediationNotificationPostgresTests(unittest.TestCase):
    admin_engine: Engine
    database_engine: Engine

    def setUp(self) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_remediation_notification_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(parsed.set(database="postgres"), isolation_level="AUTOCOMMIT",
                                          poolclass=NullPool)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
        self.database_engine = create_engine(parsed.set(database=self.database_name), poolclass=NullPool)
        status = migrate_database_schema(self.database_engine)
        self.assertEqual(status.current_version, 24)
        self.offset = timedelta(0)
        self.patchers = [
            patch("app.database.get_engine", return_value=self.database_engine),
            patch("app.database.ensure_database_schema"),
            patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: ORIGIN}),
        ]
        for patcher in self.patchers:
            patcher.start()
        with self.database_engine.begin() as connection:
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A'), "
                                    "('site-b', 'Site B')"))
        self.access = SqlOperatorAccessStore()
        self.admin_id = self.access.bootstrap_administrator(
            username="admin", display_name="Administrator", password_hash=oa.hash_password(ADMIN_PASSWORD))
        self.transport = FakeNotificationTransport()
        self.server = LiveServer(self.application(self.transport)).__enter__()

    def application(self, transport: FakeNotificationTransport | None) -> FastAPI:
        app = FastAPI()
        app.add_exception_handler(oa.OperatorAccessError, operator_access_error_response)
        app.include_router(operator_router)
        app.include_router(build_remediation_notification_router(transport=transport, store_factory=self.store))
        app.add_middleware(ProtectedReadNoStoreMiddleware)
        return app

    def _clock(self, connection: Any) -> datetime:
        return database_clock(connection) + self.offset

    def store(self, **kwargs: Any) -> SqlRemediationNotificationStore:
        return SqlRemediationNotificationStore(clock=self._clock, **kwargs)

    def tearDown(self) -> None:
        self.server.__exit__(None, None, None)
        for patcher in reversed(self.patchers):
            patcher.stop()
        self.database_engine.dispose()
        self.assertRegex(self.database_name, DATABASE_NAME)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'DROP DATABASE IF EXISTS "{self.database_name}" WITH (FORCE)')
        self.admin_engine.dispose()

    # ----- helpers -----------------------------------------------------------

    def admin(self) -> Browser:
        browser = Browser(self.server)
        self.assertEqual(browser.login("admin", ADMIN_PASSWORD).status, 200)
        return browser

    def operator(self, admin: Browser, username: str, *, site: str | None = "site-a",
                 role: str = "viewer") -> tuple[str, Browser]:
        created = admin.call("POST", "/admin/operators", {"username": username, "display_name": username.title(),
                                                          "temporary_password": TEMPORARY, "administrator": False})
        self.assertEqual(created.status, 201, created.body)
        summary = created.body
        if site:
            granted = admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants",
                                 {"expected_revision": summary["revision"], "site_id": site, "role": role})
            self.assertEqual(granted.status, 200, granted.body)
        browser = Browser(self.server)
        self.assertEqual(browser.login(username, TEMPORARY).status, 200)
        changed = browser.call("POST", "/auth/password", {"current_password": TEMPORARY, "new_password": CHOSEN})
        self.assertEqual(changed.status, 200, changed.body)
        return summary["operator_id"], browser

    def path(self, suffix: str = "", site: str = "site-a") -> str:
        return BASE.format(site=site) + suffix

    def configure(self, admin: Browser, *, site: str = "site-a", enabled: bool = True,
                  event_types: list[str] | None = None, recipients: list[str] = ()) -> int:
        current = admin.call("GET", self.path("/settings", site)).body["revision"]
        reply = admin.call("POST", self.path("/settings", site), {
            "enabled": enabled,
            "event_types": event_types if event_types is not None else
            ["work_item_created", "work_status_changed", "work_owner_changed", "verification_recorded"],
            "expected_revision": current})
        self.assertEqual(reply.status, 200, reply.body)
        revision = reply.body["revision"]
        for operator_id in recipients:
            added = admin.call("POST", self.path("/recipients", site),
                               {"operator_id": operator_id, "expected_revision": revision})
            self.assertEqual(added.status, 201, added.body)
            revision = added.body["revision"]
        return revision

    def record(self, *, site: str = "site-a", revision: int = 1, event_type: str = "work_status_changed",
               facts: dict[str, Any] | None = None, source: str = WORK) -> dict[str, Any]:
        facts = facts or {"finding_id": FINDING, "work_item_id": WORK, "from_status": "open",
                          "to_status": "in_progress"}
        return self.store().record_event(RemediationEventInput(
            site_id=site, event_type=event_type, source_id=source, source_revision=revision,
            occurred_at=datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc), facts=facts))

    def rows(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        with self.database_engine.connect() as connection:
            return [dict(row) for row in connection.execute(text(sql), params).mappings().all()]

    def deliveries(self, admin: Browser, site: str = "site-a", **query: str) -> list[dict[str, Any]]:
        suffix = "/deliveries" + (("?" + "&".join(f"{k}={v}" for k, v in query.items())) if query else "")
        reply = admin.call("GET", self.path(suffix, site))
        self.assertEqual(reply.status, 200, reply.body)
        return reply.body["items"]

    def dispatch(self, admin: Browser, site: str = "site-a") -> Reply:
        return admin.call("POST", self.path("/dispatch", site), {"limit": 50})

    def assertRefused(self, reply: Reply, status: int, code: str | None = None) -> None:
        self.assertEqual(reply.status, status, reply.body)
        if code is not None:
            self.assertEqual(reply.code, code, reply.body)
        self.assertEqual(reply.header("Cache-Control"), "no-store")

    # ----- schema -------------------------------------------------------------

    def test_the_proposed_migration_applies_and_verifies_after_the_current_set(self) -> None:
        status = verify_database_schema(self.database_engine)
        self.assertEqual(status.current_version, 24)
        self.assertEqual(status.compatibility_state, "compatible")
        with self.assertRaises(DBAPIError):
            with self.database_engine.begin() as connection:
                connection.execute(text("INSERT INTO remediation_notification_recipients (recipient_id, site_id, "
                                        "operator_id, channel, status, added_principal, added_at) VALUES "
                                        "(:r, 'site-a', :o, 'email', 'active', :o, now())"),
                                   {"r": "rnr_" + "1" * 32, "o": self.admin_id})

    # ----- disabled mode --------------------------------------------------------

    def test_notifications_are_off_by_default_and_record_history_without_deliveries(self) -> None:
        admin = self.admin()
        settings = admin.call("GET", self.path("/settings"))
        self.assertEqual(settings.status, 200, settings.body)
        self.assertEqual((settings.body["enabled"], settings.body["event_types"], settings.body["revision"]),
                         (False, [], 0))
        self.assertEqual(settings.body["external_channels"], "off")
        self.assertEqual(settings.body["status"], "experimental")
        recorded = self.record()
        self.assertEqual(recorded["event"]["disposition"], "suppressed_disabled")
        self.assertEqual(self.deliveries(admin), [])
        reply = self.dispatch(admin)
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(reply.body["state"], "disabled")
        self.assertEqual(self.transport.accepted, [])
        events = admin.call("GET", self.path("/events")).body
        self.assertEqual([e["disposition"] for e in events["items"]], ["suppressed_disabled"])

    def test_disabling_after_queueing_holds_deliveries_and_sends_nothing(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        revision = self.configure(admin, recipients=[viewer_id])
        self.record()
        admin.call("POST", self.path("/settings"), {"enabled": False, "event_types": ["work_status_changed"],
                                                    "expected_revision": revision})
        self.assertEqual(self.dispatch(admin).body["state"], "disabled")
        self.assertEqual(self.transport.accepted, [])
        self.assertEqual([d["status"] for d in self.deliveries(admin)], ["pending"])

    def test_without_a_configured_transport_dispatch_is_refused(self) -> None:
        self.server.__exit__(None, None, None)
        self.server = LiveServer(self.application(None)).__enter__()
        admin = self.admin()
        settings = admin.call("GET", self.path("/settings")).body
        self.assertEqual(settings["transport"], "disabled")
        self.assertRefused(self.dispatch(admin), 409, "transport_disabled")

    def test_unsubscribed_event_types_and_empty_audiences_are_suppressed_visibly(self) -> None:
        admin = self.admin()
        self.configure(admin, event_types=["verification_recorded"])
        self.assertEqual(self.record()["event"]["disposition"], "suppressed_unsubscribed")
        self.assertEqual(self.record(event_type="verification_recorded", revision=2,
                                     facts={"finding_id": FINDING, "verification_state": "verified"},
                                     source=FINDING)["event"]["disposition"], "suppressed_no_recipients")

    # ----- authorization and tenant isolation ----------------------------------

    def test_settings_writes_need_an_administrator_session_csrf_origin_and_current_revision(self) -> None:
        admin = self.admin()
        _, reviewer = self.operator(admin, "reviewer1", role="reviewer")
        body = {"enabled": True, "event_types": ["work_status_changed"], "expected_revision": 0}
        self.assertRefused(reviewer.call("POST", self.path("/settings"), body), 403, "permission_denied")
        self.assertRefused(admin.call("POST", self.path("/settings"), body, csrf=False), 403, "csrf_failed")
        self.assertRefused(admin.call("POST", self.path("/settings"), body, origin="https://evil.test"),
                           403, "csrf_failed")
        anonymous = Browser(self.server)
        self.assertRefused(anonymous.call("POST", self.path("/settings"), body), 401, "authentication_required")
        token_only = admin.call("POST", self.path("/settings"), body,
                                headers={"X-OpenAssetWatch-Admin-Token": "synthetic"})
        self.assertRefused(token_only, 400, "ambiguous_principal")
        self.assertEqual(admin.call("POST", self.path("/settings"), body).status, 200)
        self.assertRefused(admin.call("POST", self.path("/settings"), body), 409, "stale_revision")
        self.assertRefused(admin.call("POST", self.path("/settings", "site-missing"), body), 404)
        audit = admin.call("GET", self.path("/audit")).body["items"]
        self.assertEqual([a["action"] for a in audit], ["settings_changed"])
        self.assertEqual(audit[0]["principal"], self.admin_id)

    def test_reads_are_scoped_to_granted_sites_and_hide_other_sites(self) -> None:
        admin = self.admin()
        viewer_id, viewer = self.operator(admin, "viewer1")
        _, outsider = self.operator(admin, "outsider", site="site-b")
        self.configure(admin, recipients=[viewer_id])
        self.record()
        self.assertEqual(viewer.call("GET", self.path("/settings")).status, 200)
        self.assertEqual(len(viewer.call("GET", self.path("/events")).body["items"]), 1)
        for suffix in ("/settings", "/events", "/deliveries"):
            self.assertRefused(outsider.call("GET", self.path(suffix)), 404)
        self.assertEqual(outsider.call("GET", self.path("/events", "site-b")).body["items"], [])
        # Recipient lists and audit are administrator-only.
        self.assertRefused(viewer.call("GET", self.path("/recipients")), 403, "permission_denied")
        self.assertRefused(viewer.call("GET", self.path("/audit")), 403, "permission_denied")
        self.assertRefused(viewer.call("GET", self.path("/events?limit=500")), 422)
        self.assertRefused(viewer.call("GET", self.path("/events?unexpected=1")), 400)

    def test_events_and_deliveries_never_cross_sites(self) -> None:
        admin = self.admin()
        a_id, _ = self.operator(admin, "viewera")
        b_id, _ = self.operator(admin, "viewerb", site="site-b")
        self.configure(admin, site="site-a", recipients=[a_id])
        self.configure(admin, site="site-b", recipients=[b_id])
        self.record(site="site-a")
        self.record(site="site-b")
        a = self.deliveries(admin, "site-a")
        b = self.deliveries(admin, "site-b")
        self.assertEqual([d["operator_id"] for d in a], [a_id])
        self.assertEqual([d["operator_id"] for d in b], [b_id])
        # A delivery is addressed only under its own site.
        self.assertRefused(admin.call("POST", self.path(f"/deliveries/{a[0]['delivery_id']}/retry", "site-b"),
                                      {"expected_attempts": 0}), 404)
        # A recipient cannot be added for a site the operator cannot see.
        current = admin.call("GET", self.path("/settings", "site-b")).body["revision"]
        self.assertRefused(admin.call("POST", self.path("/recipients", "site-b"),
                                      {"operator_id": a_id, "expected_revision": current}),
                           409, "recipient_not_eligible")
        # Each site's dispatch touches only its own outbox.
        self.dispatch(admin, "site-a")
        self.assertEqual([m.site_id for m in self.transport.accepted], ["site-a"])
        self.assertEqual([d["status"] for d in self.deliveries(admin, "site-b")], ["pending"])

    def test_recipients_must_be_active_operators_with_read_access(self) -> None:
        admin = self.admin()
        revision = self.configure(admin)
        unknown = "opr_" + "9" * 32
        self.assertRefused(admin.call("POST", self.path("/recipients"),
                                      {"operator_id": unknown, "expected_revision": revision}),
                           409, "recipient_not_eligible")
        ungranted_id, _ = self.operator(admin, "nogrant", site=None)
        self.assertRefused(admin.call("POST", self.path("/recipients"),
                                      {"operator_id": ungranted_id, "expected_revision": revision}),
                           409, "recipient_not_eligible")
        viewer_id, _ = self.operator(admin, "viewer1")
        added = admin.call("POST", self.path("/recipients"), {"operator_id": viewer_id, "expected_revision": revision})
        self.assertEqual(added.status, 201, added.body)
        self.assertRefused(admin.call("POST", self.path("/recipients"),
                                      {"operator_id": viewer_id, "expected_revision": added.body["revision"]}),
                           409, "recipient_exists")
        listed = admin.call("GET", self.path("/recipients")).body["items"]
        self.assertEqual([(r["operator_id"], r["status"], r["eligible"]) for r in listed],
                         [(viewer_id, "active", True)])
        self.assertNotIn("password_hash", str(listed))

    # ----- replay and idempotency --------------------------------------------------

    def test_a_replayed_event_is_recorded_once_with_one_delivery_per_recipient(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        first = self.record()
        again = self.record()
        self.assertFalse(first["replayed"])
        self.assertTrue(again["replayed"])
        self.assertEqual(first["event"]["event_id"], again["event"]["event_id"])
        events = admin.call("GET", self.path("/events")).body["items"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["replay_count"], 1)
        self.assertEqual(len(self.deliveries(admin)), 1)
        with self.assertRaises(RemediationNotificationError) as raised:
            self.record(facts={"finding_id": FINDING, "work_item_id": WORK, "from_status": "open",
                               "to_status": "blocked"})
        self.assertEqual(raised.exception.code, "event_replay_mismatch")

    def test_concurrent_replays_of_one_event_create_one_event(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        barrier = threading.Barrier(4)
        results: list[dict[str, Any]] = []

        def replay() -> None:
            barrier.wait()
            results.append(self.record())

        threads = [threading.Thread(target=replay) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(len({r["event"]["event_id"] for r in results}), 1)
        self.assertEqual(sum(not r["replayed"] for r in results), 1)
        self.assertEqual(len(self.rows("SELECT delivery_id FROM remediation_notification_deliveries")), 1)

    def test_an_event_can_join_the_caller_transaction_and_roll_back_with_it(self) -> None:
        store = self.store()
        with self.assertRaises(RuntimeError):
            with self.database_engine.begin() as connection:
                store.record_event(RemediationEventInput(
                    site_id="site-a", event_type="work_item_created", source_id=WORK, source_revision=1,
                    occurred_at=datetime(2026, 12, 15, tzinfo=timezone.utc),
                    facts={"finding_id": FINDING, "work_item_id": WORK, "work_status": "open"}),
                    connection=connection)
                raise RuntimeError("the originating change failed")
        self.assertEqual(self.rows("SELECT event_id FROM remediation_notification_events"), [])

    # ----- recipient removal and lost access -------------------------------------

    def test_removing_a_recipient_cancels_pending_deliveries_and_nothing_is_sent(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        revision = self.configure(admin, recipients=[viewer_id])
        self.record()
        recipient = admin.call("GET", self.path("/recipients")).body["items"][0]
        self.assertRefused(admin.call("POST", self.path(f"/recipients/{recipient['recipient_id']}/remove"),
                                      {"expected_revision": revision - 1}), 409, "stale_revision")
        removed = admin.call("POST", self.path(f"/recipients/{recipient['recipient_id']}/remove"),
                             {"expected_revision": revision})
        self.assertEqual(removed.status, 200, removed.body)
        delivery = self.deliveries(admin)[0]
        self.assertEqual((delivery["status"], delivery["outcome_reason"]), ("cancelled", "recipient_removed"))
        self.dispatch(admin)
        self.assertEqual(self.transport.accepted, [])
        self.assertEqual(self.record(revision=2)["event"]["disposition"], "suppressed_no_recipients")
        actions = [a["action"] for a in admin.call("GET", self.path("/audit")).body["items"]]
        self.assertEqual(actions, ["settings_changed", "recipient_added", "recipient_removed", "dispatch_run"])

    def test_a_recipient_who_loses_site_access_is_cancelled_at_dispatch(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        self.record()
        summary = admin.call("GET", f"/admin/operators/{viewer_id}").body
        revoked = admin.call("POST", f"/admin/operators/{viewer_id}/site-grants/site-a/revoke",
                             {"expected_revision": summary["revision"]})
        self.assertEqual(revoked.status, 200, revoked.body)
        result = self.dispatch(admin)
        self.assertEqual(result.body["cancelled"], 1, result.body)
        delivery = self.deliveries(admin)[0]
        self.assertEqual((delivery["status"], delivery["outcome_reason"]), ("cancelled", "recipient_unauthorized"))
        self.assertEqual(self.transport.accepted, [])
        recipient = admin.call("GET", self.path("/recipients")).body["items"][0]
        self.assertFalse(recipient["eligible"])

    # ----- untrusted input, escaping and redacted previews ----------------------------

    def test_untrusted_labels_are_redacted_before_storage_and_escaped_in_previews(self) -> None:
        admin = self.admin()
        viewer_id, viewer = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        hostile = "<img src=x onerror=alert(1)> ops@example.test https://evil.example token=abcd1234abcd1234‮"
        recorded = self.record(event_type="work_owner_changed",
                               facts={"finding_id": FINDING, "work_item_id": WORK, "owner_kind": "team",
                                      "owner_label": hostile[:120]})
        stored = self.rows("SELECT facts::text AS facts FROM remediation_notification_events")[0]["facts"]
        for raw in ("ops@example.test", "evil.example", "abcd1234abcd1234", "‮"):
            self.assertNotIn(raw, stored)
        preview = viewer.call("POST", self.path("/preview"), {"event_id": recorded["event"]["event_id"]})
        self.assertEqual(preview.status, 200, preview.body)
        self.assertEqual(preview.header("Cache-Control"), "no-store")
        self.assertNotIn("<img", preview.body["html"])
        self.assertIn("&lt;img", preview.body["html"])
        kinds = {kind for item in preview.body["redactions"] for kind in item["kinds"]}
        self.assertTrue({"email", "link", "secret", "format"} <= kinds, kinds)
        self.dispatch(admin)
        message = self.transport.accepted[0]
        self.assertNotIn("<img", message.html)
        self.assertNotIn("ops@example.test", message.text)

    def test_a_sample_preview_uses_synthetic_facts_and_preview_is_site_scoped(self) -> None:
        admin = self.admin()
        viewer_id, viewer = self.operator(admin, "viewer1")
        _, outsider = self.operator(admin, "outsider", site="site-b")
        self.configure(admin, recipients=[viewer_id])
        sample = viewer.call("POST", self.path("/preview"), {"event_type": "verification_recorded"})
        self.assertEqual(sample.status, 200, sample.body)
        self.assertEqual(sample.body["source"], "sample")
        recorded = self.record()
        self.assertRefused(outsider.call("POST", self.path("/preview", "site-b"),
                                         {"event_id": recorded["event"]["event_id"]}), 404)
        self.assertRefused(outsider.call("POST", self.path("/preview"), {"event_type": "work_item_created"}), 404)
        self.assertRefused(viewer.call("POST", self.path("/preview"), {"event_type": "work_item_created"},
                                       csrf=False), 403, "csrf_failed")

    # ----- delivery, retries and failure visibility -----------------------------------

    def test_a_successful_dispatch_delivers_once_with_a_stable_idempotency_key(self) -> None:
        admin = self.admin()
        viewer_id, viewer = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        self.record()
        result = self.dispatch(admin)
        self.assertEqual((result.body["state"], result.body["delivered"]), ("completed", 1), result.body)
        self.assertEqual(self.dispatch(admin).body["claimed"], 0)
        delivery = self.deliveries(viewer)[0]
        self.assertEqual((delivery["status"], delivery["attempts"]), ("delivered", 1))
        self.assertEqual([h["outcome"] for h in delivery["history"]], ["delivered"])
        self.assertEqual(self.transport.accepted[0].idempotency_key, delivery["delivery_id"])
        self.assertEqual(self.transport.accepted[0].operator_id, viewer_id)
        # A viewer may observe the outbox but not operate it.
        self.assertRefused(viewer.call("POST", self.path("/dispatch"), {"limit": 5}), 403, "permission_denied")

    def test_failures_back_off_then_exhaust_visibly_and_a_dead_delivery_can_be_retried_once(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        self.record()
        self.transport.failures.extend(["timeout"] * MAX_ATTEMPTS)
        self.assertEqual(self.dispatch(admin).body["failed"], 1)
        delivery = self.deliveries(admin)[0]
        self.assertEqual((delivery["status"], delivery["attempts"], delivery["last_error_code"]),
                         ("pending", 1, "timeout"))
        # Not yet due: nothing is claimed before the backoff elapses.
        self.assertEqual(self.dispatch(admin).body["claimed"], 0)
        for _ in range(MAX_ATTEMPTS - 1):
            self.offset += timedelta(hours=3)
            self.dispatch(admin)
        dead = self.deliveries(admin, status="dead")
        self.assertEqual(len(dead), 1)
        self.assertEqual((dead[0]["attempts"], dead[0]["outcome_reason"]), (MAX_ATTEMPTS, "retries_exhausted"))
        self.assertEqual([h["outcome"] for h in dead[0]["history"]], ["failed"] * MAX_ATTEMPTS)
        events = admin.call("GET", self.path("/events")).body["items"]
        self.assertEqual(events[0]["deliveries"]["dead"], 1)
        delivery_id = dead[0]["delivery_id"]
        self.assertRefused(admin.call("POST", self.path(f"/deliveries/{delivery_id}/retry"),
                                      {"expected_attempts": 1}), 409, "stale_revision")
        retried = admin.call("POST", self.path(f"/deliveries/{delivery_id}/retry"),
                             {"expected_attempts": MAX_ATTEMPTS})
        self.assertEqual(retried.status, 200, retried.body)
        self.assertEqual((retried.body["status"], retried.body["manual_retries"]), ("pending", 1))
        self.assertEqual(self.dispatch(admin).body["delivered"], 1)
        self.assertRefused(admin.call("POST", self.path(f"/deliveries/{delivery_id}/retry"),
                                      {"expected_attempts": MAX_ATTEMPTS + 1}), 409, "delivery_not_retryable")
        actions = [a["action"] for a in admin.call("GET", self.path("/audit")).body["items"]]
        self.assertIn("delivery_retried", actions)

    def test_unexpected_transport_errors_are_recorded_with_a_bounded_code(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        self.record()
        self.transport.raise_unexpected = RuntimeError("smtp relay said user@example.test is unknown")
        self.dispatch(admin)
        delivery = self.deliveries(admin)[0]
        self.assertEqual(delivery["last_error_code"], "transport_error")
        self.assertNotIn("example.test", str(delivery))

    # ----- crash recovery and duplicate deliveries --------------------------------------

    def test_an_abandoned_claim_is_recovered_after_its_lease_and_resent_with_the_same_key(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        self.record()
        store = self.store()
        claimed = store.claim_due("site-a", limit=10)
        self.assertEqual(len(claimed), 1)
        # The worker sent the message and then crashed before recording the outcome.
        self.transport.send(claimed[0])
        self.assertEqual(self.dispatch(admin).body["claimed"], 0)  # still leased
        self.offset += timedelta(minutes=10)
        result = self.dispatch(admin)
        self.assertEqual(result.body["delivered"], 1, result.body)
        delivery = self.deliveries(admin)[0]
        self.assertEqual([h["outcome"] for h in delivery["history"]], ["lease_expired", "delivered"])
        self.assertEqual(len(self.transport.accepted), 1)
        self.assertEqual(self.transport.duplicates, 1)
        # The stale worker's late completion is ignored.
        self.assertFalse(store.complete_delivery(claimed[0], error=None))

    def test_a_stale_worker_cannot_complete_a_delivery_another_worker_has_re_leased(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        self.record()
        store = self.store()
        first = store.claim_due("site-a", limit=10)[0]
        self.offset += timedelta(minutes=10)
        second = store.claim_due("site-a", limit=10)[0]
        self.assertEqual((first.delivery_id, second.attempt), (second.delivery_id, 2))
        self.assertNotEqual(first.lease_token, second.lease_token)
        # The first worker reports a failure late: it no longer holds the lease, so nothing changes.
        self.assertFalse(store.complete_delivery(first, error="timeout"))
        delivery = self.deliveries(admin)[0]
        self.assertEqual((delivery["status"], delivery["attempts"]), ("delivering", 2))
        self.assertEqual(store.complete_delivery(second, error=None), "delivered")
        self.assertEqual([h["outcome"] for h in self.deliveries(admin)[0]["history"]], ["lease_expired", "delivered"])

    def test_store_writes_reauthorize_the_live_administrator_session(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1", role="reviewer")

        def context(operator_id: str, administrator: bool) -> dict[str, Any]:
            session = self.rows("SELECT session_id FROM operator_sessions WHERE operator_id = :o AND revoked_at IS NULL "
                                "ORDER BY created_at DESC LIMIT 1", o=operator_id)[0]["session_id"]
            return {"operator_id": operator_id, "session_id": session, "administrator": administrator}

        request = SettingsUpdateRequest(enabled=True, event_types=["work_status_changed"], expected_revision=0)
        with self.assertRaises(RemediationNotificationError) as raised:
            self.store(operator_context=context(viewer_id, False)).update_settings("site-a", request)
        self.assertEqual(raised.exception.status, 403)
        # A non-administrator presenting an administrator flag is refused by the live account row.
        with self.assertRaises(RemediationNotificationError) as raised:
            self.store(operator_context=context(viewer_id, True)).update_settings("site-a", request)
        self.assertEqual(raised.exception.code, "session_expired")
        admin_context = context(self.admin_id, True)
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE operator_sessions SET revoked_at = clock_timestamp(), "
                                    "revocation_reason = 'revoked' WHERE session_id = :s"),
                               {"s": admin_context["session_id"]})
        with self.assertRaises(RemediationNotificationError) as raised:
            self.store(operator_context=admin_context).update_settings("site-a", request)
        self.assertEqual(raised.exception.code, "session_expired")
        self.assertEqual(self.rows("SELECT site_id FROM remediation_notification_settings"), [])

    def admin_context(self) -> dict[str, Any]:
        session = self.rows("SELECT session_id FROM operator_sessions WHERE operator_id = :o AND revoked_at IS NULL "
                            "ORDER BY created_at DESC LIMIT 1", o=self.admin_id)[0]["session_id"]
        return {"operator_id": self.admin_id, "session_id": session, "administrator": True}

    def test_concurrent_first_settings_writes_refuse_the_loser_as_stale(self) -> None:
        self.admin()
        context = self.admin_context()
        barrier = threading.Barrier(2)
        outcomes: list[str] = []

        def save() -> None:
            barrier.wait()
            try:
                self.store(operator_context=context).update_settings("site-a", SettingsUpdateRequest(
                    enabled=True, event_types=["work_status_changed"], expected_revision=0))
                outcomes.append("saved")
            except RemediationNotificationError as error:
                outcomes.append(str(error.code))
            except Exception as error:  # pragma: no cover - the failure being guarded against
                outcomes.append(type(error).__name__)

        threads = [threading.Thread(target=save) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(sorted(outcomes), ["saved", "stale_revision"])

    def test_dispatch_reauthorizes_inside_its_transaction_and_sends_nothing_when_revoked(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        self.record()
        context = self.admin_context()
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE operator_sessions SET revoked_at = clock_timestamp(), "
                                    "revocation_reason = 'revoked' WHERE session_id = :s"), {"s": context["session_id"]})
        with self.assertRaises(RemediationNotificationError) as raised:
            self.store(operator_context=context).dispatch("site-a", self.transport, limit=10)
        self.assertEqual(raised.exception.code, "session_expired")
        self.assertEqual(self.transport.accepted, [])
        self.assertEqual([r["status"] for r in self.rows("SELECT status FROM remediation_notification_deliveries")],
                         ["pending"])

    def test_viewers_see_delivery_state_but_not_who_the_recipients_are(self) -> None:
        admin = self.admin()
        other_id, _ = self.operator(admin, "recipient1")
        _, viewer = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[other_id])
        recorded = self.record()
        items = viewer.call("GET", self.path("/deliveries")).body["items"]
        self.assertEqual([item["status"] for item in items], ["pending"])
        self.assertNotIn(other_id, str(items))
        self.assertNotIn("rnr_", str(items))
        preview = viewer.call("POST", self.path("/preview"), {"event_id": recorded["event"]["event_id"]}).body
        self.assertIsNone(preview["eligible_recipients"])
        self.assertIn(other_id, str(self.deliveries(admin)))

    def test_removing_a_recipient_also_stops_a_delivery_in_flight(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        revision = self.configure(admin, recipients=[viewer_id])
        self.record()
        claimed = self.store().claim_due("site-a", limit=10)[0]
        recipient = admin.call("GET", self.path("/recipients")).body["items"][0]
        removed = admin.call("POST", self.path(f"/recipients/{recipient['recipient_id']}/remove"),
                             {"expected_revision": revision})
        self.assertEqual(removed.status, 200, removed.body)
        self.assertFalse(self.store().complete_delivery(claimed, error=None))
        delivery = self.deliveries(admin)[0]
        self.assertEqual((delivery["status"], delivery["outcome_reason"]), ("cancelled", "recipient_removed"))

    def test_concurrent_dispatchers_send_each_delivery_once(self) -> None:
        admin = self.admin()
        operators = [self.operator(admin, f"viewer{n}")[0] for n in range(3)]
        self.configure(admin, recipients=operators)
        for revision in range(1, 4):
            self.record(revision=revision)
        barrier = threading.Barrier(3)
        errors: list[BaseException] = []

        def run() -> None:
            try:
                barrier.wait()
                self.store().dispatch("site-a", self.transport, limit=50)
            except BaseException as exc:  # pragma: no cover - reported below
                errors.append(exc)

        threads = [threading.Thread(target=run) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(errors, [])
        self.assertEqual(len(self.transport.accepted), 9)
        self.assertEqual(self.transport.duplicates, 0)
        self.assertEqual({d["status"] for d in self.deliveries(admin)}, {"delivered"})

    # ----- audit -------------------------------------------------------------------------

    def test_audit_and_attempt_history_are_append_only(self) -> None:
        admin = self.admin()
        viewer_id, _ = self.operator(admin, "viewer1")
        self.configure(admin, recipients=[viewer_id])
        self.record()
        self.dispatch(admin)
        for table in ("remediation_notification_audit", "remediation_notification_attempts"):
            with self.subTest(table=table):
                with self.assertRaises(DBAPIError):
                    with self.database_engine.begin() as connection:
                        connection.execute(text(f"UPDATE {table} SET site_id = 'site-b'"))
                with self.assertRaises(DBAPIError):
                    with self.database_engine.begin() as connection:
                        connection.execute(text(f"DELETE FROM {table}"))

    # ----- whole-site deletion ---------------------------------------------------------

    def site_rows(self, site: str) -> dict[str, list[dict[str, Any]]]:
        return {table: self.rows(f"SELECT * FROM {table} WHERE site_id = :s ORDER BY 1, 2", s=site)
                for table in NOTIFICATION_TABLES}

    def delete_site(self, site: str, isolation: str | None = None) -> None:
        engine = self.database_engine
        if isolation is not None:
            engine = engine.execution_options(isolation_level=isolation)
        with engine.begin() as connection:
            self.assertEqual(connection.execute(text("DELETE FROM sites WHERE site_id = :s"), {"s": site}).rowcount, 1)

    def refused(self, statements: list[str], code: str, message: str | None = None) -> None:
        """Run the statements in one transaction and require it to fail and roll back."""

        with self.assertRaises(DBAPIError) as raised:
            with self.database_engine.begin() as connection:
                for statement in statements:
                    connection.execute(text(statement))
        self.assertEqual(raised.exception.orig.pgcode, code, str(raised.exception.orig))
        if message is not None:
            self.assertIn(message, str(raised.exception.orig))

    def full_history(self, admin: Browser, site: str) -> None:
        """Configured, failed, delivered, pending, cancelled and audited history on one site."""

        suffix = site[-1]
        kept_id, _ = self.operator(admin, f"kept{suffix}", site=site)
        removed_id, _ = self.operator(admin, f"gone{suffix}", site=site)
        revision = self.configure(admin, site=site, recipients=[kept_id, removed_id])
        self.record(site=site, revision=1)
        self.transport.failures.append("timeout")
        dispatched = self.dispatch(admin, site)
        self.assertEqual((dispatched.status, dispatched.body["failed"]), (200, 1), dispatched.body)
        self.record(site=site, revision=2)
        recipient = next(item for item in admin.call("GET", self.path("/recipients", site)).body["items"]
                         if item["operator_id"] == removed_id)
        removed = admin.call("POST", self.path(f"/recipients/{recipient['recipient_id']}/remove", site),
                             {"expected_revision": revision})
        self.assertEqual(removed.status, 200, removed.body)
        rows = self.site_rows(site)
        for table in NOTIFICATION_TABLES:
            self.assertTrue(rows[table], f"{site} has no {table} rows to delete")
        self.assertTrue({"delivered", "pending", "cancelled"} <= {d["status"] for d in
                                                                  rows["remediation_notification_deliveries"]})
        self.assertEqual({a["outcome"] for a in rows["remediation_notification_attempts"]}, {"delivered", "failed"})
        self.assertTrue({"settings_changed", "recipient_added", "dispatch_run", "recipient_removed"}
                        <= {a["action"] for a in rows["remediation_notification_audit"]})

    def test_whole_site_deletion_removes_suppressed_only_history_and_keeps_other_sites(self) -> None:
        self.assertEqual(self.record()["event"]["disposition"], "suppressed_disabled")
        self.assertEqual(self.record(site="site-b")["event"]["disposition"], "suppressed_disabled")
        retained = self.site_rows("site-b")
        self.delete_site("site-a")
        self.assertEqual(self.site_rows("site-a"), {table: [] for table in NOTIFICATION_TABLES})
        self.assertEqual(self.site_rows("site-b"), retained)
        self.assertEqual(len(retained["remediation_notification_events"]), 1)
        self.assertEqual(verify_database_schema(self.database_engine).compatibility_state, "compatible")

    def test_whole_site_deletion_removes_configured_delivered_attempt_and_audit_history(self) -> None:
        admin = self.admin()
        self.full_history(admin, "site-a")
        self.full_history(admin, "site-b")
        retained = self.site_rows("site-b")
        self.delete_site("site-a")
        self.assertEqual(self.site_rows("site-a"), {table: [] for table in NOTIFICATION_TABLES})
        self.assertEqual(self.site_rows("site-b"), retained)
        # The same cascade under a transaction snapshot sees its own site deletion.
        self.delete_site("site-b", isolation="REPEATABLE READ")
        self.assertEqual(self.site_rows("site-b"), {table: [] for table in NOTIFICATION_TABLES})
        self.assertEqual(verify_database_schema(self.database_engine).compatibility_state, "compatible")

    def test_notification_evidence_survives_every_deletion_other_than_its_whole_site(self) -> None:
        admin = self.admin()
        self.full_history(admin, "site-a")
        self.full_history(admin, "site-b")
        before = {site: self.site_rows(site) for site in ("site-a", "site-b")}

        # Direct changes to evidence stay refused.
        for table in ("remediation_notification_attempts", "remediation_notification_audit"):
            for statement in (f"UPDATE {table} SET site_id = site_id", f"DELETE FROM {table}",
                              f"DELETE FROM {table} WHERE site_id = 'site-a'", f"TRUNCATE {table}"):
                with self.subTest(statement=statement):
                    self.refused([statement], CHECK_VIOLATION, "append-only")
        # Notification parents with children stay protected by their own foreign keys.
        for table in ("remediation_notification_deliveries", "remediation_notification_events",
                      "remediation_notification_recipients"):
            with self.subTest(parent=table):
                self.refused([f"DELETE FROM {table} WHERE site_id = 'site-a'"], FOREIGN_KEY_VIOLATION)
        # A trigger-induced delete is still refused while the row's site exists.
        for table in ("remediation_notification_attempts", "remediation_notification_audit"):
            with self.subTest(nested=table):
                self.refused([
                    "CREATE FUNCTION public.oaw_test_nested_erase() RETURNS trigger LANGUAGE plpgsql AS $$ "
                    f"BEGIN DELETE FROM {table} WHERE site_id = NEW.site_id; RETURN NEW; END $$",
                    "CREATE TRIGGER trg_oaw_test_nested_erase AFTER UPDATE ON remediation_notification_settings "
                    "FOR EACH ROW EXECUTE FUNCTION public.oaw_test_nested_erase()",
                    "UPDATE remediation_notification_settings SET enabled = enabled WHERE site_id = 'site-a'",
                ], CHECK_VIOLATION, "append-only")
        # A non-site referential cascade (a delivery cascading to its attempts) is refused too.
        constraint = self.rows("""
            SELECT conname FROM pg_constraint
            WHERE conrelid = 'remediation_notification_attempts'::regclass
              AND confrelid = 'remediation_notification_deliveries'::regclass
        """)
        self.assertEqual(len(constraint), 1)
        self.refused([
            f'ALTER TABLE remediation_notification_attempts DROP CONSTRAINT "{constraint[0]["conname"]}"',
            "ALTER TABLE remediation_notification_attempts ADD CONSTRAINT oaw_test_non_site_cascade "
            "FOREIGN KEY (site_id, delivery_id) REFERENCES remediation_notification_deliveries(site_id, delivery_id) "
            "ON DELETE CASCADE",
            "DELETE FROM remediation_notification_deliveries WHERE site_id = 'site-a'",
        ], CHECK_VIOLATION, "append-only")

        # Every refusal rolled back: history, schema and probes are as before.
        self.assertEqual({site: self.site_rows(site) for site in ("site-a", "site-b")}, before)
        self.assertEqual(self.rows("SELECT proname FROM pg_proc WHERE proname = 'oaw_test_nested_erase'"), [])
        self.assertEqual(verify_database_schema(self.database_engine).compatibility_state, "compatible")
        # Only the whole site removes its history, and only its own.
        self.delete_site("site-a", isolation="SERIALIZABLE")
        self.assertEqual(self.site_rows("site-a"), {table: [] for table in NOTIFICATION_TABLES})
        self.assertEqual(self.site_rows("site-b"), before["site-b"])


    def test_append_only_guard_mutants_are_detected_in_disposable_postgres(self) -> None:
        """Exercise the actual trigger function against deliberate mutations; every DDL change rolls back."""
        self.assertRegex(self.database_name, DATABASE_NAME)
        migration = discover_migrations()[22]
        function = re.search(
            r"CREATE OR REPLACE FUNCTION public\.oaw_remediation_notification_append_only\(\)"
            r".*?\$\$;", migration.sql, re.DOTALL)
        self.assertIsNotNone(function)
        original = function.group()
        depth_guard = "IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN"
        site_guard = "IF NOT EXISTS (SELECT 1 FROM public.sites WHERE site_id = OLD.site_id) THEN"
        self.assertEqual(original.count(depth_guard), 1)
        self.assertEqual(original.count(site_guard), 1)
        variants = {
            "cascade-only": original.replace(site_guard, "IF TRUE THEN"),
            "site-only": original.replace(depth_guard, "IF TG_OP = 'DELETE' THEN"),
            "no-guard": original.replace(depth_guard, "IF TRUE THEN").replace(site_guard, "IF TRUE THEN"),
        }
        missing_site = "oaw-mutation-missing"
        with self.database_engine.connect() as connection:
            before = connection.exec_driver_sql(
                "SELECT pg_get_functiondef('public.oaw_remediation_notification_append_only()'::regprocedure)"
            ).scalar_one()
            connection.rollback()
            transaction = connection.begin()
            try:
                self.assertEqual(connection.execute(
                    text("SELECT count(*) FROM public.sites WHERE site_id = :site"), {"site": missing_site}
                ).scalar_one(), 0)
                self.assertEqual(connection.exec_driver_sql(
                    "SELECT count(*) FROM public.sites WHERE site_id = 'site-a'"
                ).scalar_one(), 1)
                # Temporary probes expose both guard predicates without weakening any real table or FK.
                connection.exec_driver_sql("CREATE TEMP TABLE oaw_history_probe (site_id text NOT NULL)")
                connection.exec_driver_sql("CREATE TEMP TABLE oaw_parent_probe (site_id text NOT NULL)")
                for table in ("oaw_history_probe", "oaw_parent_probe"):
                    connection.execute(text(f"INSERT INTO {table} VALUES ('site-a'), (:site)"), {"site": missing_site})
                connection.exec_driver_sql(
                    "CREATE TRIGGER oaw_history_probe_guard BEFORE DELETE ON oaw_history_probe "
                    "FOR EACH ROW EXECUTE FUNCTION public.oaw_remediation_notification_append_only()")
                connection.exec_driver_sql(
                    "CREATE FUNCTION pg_temp.oaw_nested_probe() RETURNS trigger LANGUAGE plpgsql AS $$ "
                    "BEGIN DELETE FROM pg_temp.oaw_history_probe WHERE site_id = NEW.site_id; RETURN NEW; END $$")
                connection.exec_driver_sql(
                    "CREATE TRIGGER oaw_nested_probe AFTER UPDATE ON oaw_parent_probe "
                    "FOR EACH ROW EXECUTE FUNCTION pg_temp.oaw_nested_probe()")

                def allowed(*, nested: bool, site: str) -> bool:
                    statement = ("UPDATE pg_temp.oaw_parent_probe SET site_id = site_id WHERE site_id = :site"
                                 if nested else "DELETE FROM pg_temp.oaw_history_probe WHERE site_id = :site")
                    savepoint = connection.begin_nested()
                    try:
                        result = connection.execute(text(statement), {"site": site})
                        self.assertEqual(result.rowcount, 1)
                        self.assertEqual(connection.execute(
                            text("SELECT count(*) FROM pg_temp.oaw_history_probe WHERE site_id = :site"),
                            {"site": site}).scalar_one(), 0)
                        return True
                    except DBAPIError as error:
                        self.assertEqual(error.orig.pgcode, CHECK_VIOLATION)
                        self.assertIn("append-only", str(error.orig))
                        return False
                    finally:
                        savepoint.rollback()

                def observed():
                    return tuple(allowed(nested=nested, site=site)
                                 for nested in (False, True) for site in ("site-a", missing_site))

                # Direct deletes always fail; nested deletes may proceed only after the site is absent.
                contract = (False, False, False, True)
                self.assertEqual(observed(), contract)
                for name, changed in variants.items():
                    with self.subTest(mutant=name):
                        self.assertNotEqual(changed, original)
                        connection.exec_driver_sql(changed)
                        outcome = observed()
                        self.assertNotEqual(outcome, contract, name)
                        expected = {"cascade-only": (False, False, True, True),
                                    "site-only": (False, True, False, True),
                                    "no-guard": (True, True, True, True)}[name]
                        self.assertEqual(outcome, expected)
                connection.exec_driver_sql(original)
                self.assertEqual(observed(), contract)
            finally:
                transaction.rollback()
            self.assertEqual(connection.exec_driver_sql(
                "SELECT pg_get_functiondef('public.oaw_remediation_notification_append_only()'::regprocedure)"
            ).scalar_one(), before)
            self.assertIsNone(connection.exec_driver_sql("SELECT to_regclass('pg_temp.oaw_history_probe')").scalar_one())
        self.assertEqual(verify_database_schema(self.database_engine).compatibility_state, "compatible")


F_A = "fnd_" + "1" * 32
F_FOREIGN = "fnd_" + "2" * 32


# ----- synthetic seed for the real-API B/C/D browser check (EXPERIMENTAL) -------------

BCD_BROWSER_SEED_CONTRACT = "oaw.bcd-browser-seed.v1"
BCD_BROWSER_SITE = "bcd-browser-a"
BCD_BROWSER_FOREIGN_SITE = "bcd-browser-b"
# ui: requested through the retest form; replay: written twice through the bridge with one key; foreign: site B.
BCD_BROWSER_FINDINGS = {"ui": ("fnd_" + "c" * 32, BCD_BROWSER_SITE),
                        "replay": ("fnd_" + "d" * 32, BCD_BROWSER_SITE),
                        "foreign": ("fnd_" + "e" * 32, BCD_BROWSER_FOREIGN_SITE)}
BCD_BROWSER_ROLES = {"reviewer": "bcd-reviewer", "responder": "bcd-responder", "viewer": "bcd-viewer"}
# One adapter seen by an agent and a passive sensor in site A (one candidate); the same adapter in site B never pairs.
BCD_BROWSER_MAC = "00:00:5e:00:53:01"  # documentation-reserved universal unicast address
BCD_BROWSER_ASSETS = (("bcd-host-1", BCD_BROWSER_SITE, "bcd-host-1", "192.0.2.10", BCD_BROWSER_MAC, "bcd-agent-1"),
                      ("mac-00005e005301", BCD_BROWSER_SITE, None, "192.0.2.10", BCD_BROWSER_MAC.upper(), None),
                      ("bcd-host-1-b", BCD_BROWSER_FOREIGN_SITE, "bcd-host-1", "192.0.2.20", BCD_BROWSER_MAC, None))
BCD_BROWSER_STANDALONE_FLAG = "OAW_BCD_SYNTHETIC_VALIDATION"
BCD_BROWSER_FILES = ("manifest.json", "credentials.json")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


class BcdBrowserSeedError(RuntimeError):
    """A refused or failed seed step; the message names the step and status only, never a body or secret."""


def _loopback_http_origin(value: str | None) -> str:
    parts = urlsplit(value or "")
    try:
        port = parts.port
    except ValueError:
        port = None
    if parts.scheme != "http" or parts.hostname not in _LOOPBACK_HOSTS or port is None or parts.username \
            or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise BcdBrowserSeedError("only a loopback http origin with an explicit port is accepted")
    return f"http://{parts.hostname}:{port}"


def seed_bcd_browser_dataset(engine: Engine, api: Any, *, administrator: str, administrator_password: str,
                             passwords: Mapping[str, str], origin: str) -> dict[str, Any]:
    """Seed the integrated B/C/D records into a laboratory-declared database served by ``api``.

    Sites, findings and inventory assets are inserted directly, as in the integrated fixture; every operator,
    grant, password change, notification setting, recipient and the work item go through the real mounted routes
    with real sessions, CSRF and ``origin``. Returns a manifest of server-generated identifiers, never a password.
    Retests and duplicate candidates are deliberately left for the browser to create.
    """
    from app.advisory_store import laboratory_declared

    if set(passwords) != set(BCD_BROWSER_ROLES):
        raise BcdBrowserSeedError("a password is needed for exactly each seeded role")
    with engine.connect() as connection:
        if not laboratory_declared(connection):
            raise BcdBrowserSeedError("the database is not declared an isolated laboratory; nothing was seeded")

    def expect(reply: Reply, status: int, step: str) -> Any:
        if reply.status != status:
            raise BcdBrowserSeedError(f"{step} answered {reply.status}, expected {status}")
        return reply.body

    # The administrator signs in through the trusted origin before anything is written.
    admin = Browser(api, origin=origin)
    session = expect(admin.login(administrator, administrator_password), 200, "administrator sign-in")
    if not session["account"].get("operator_id") or session.get("administrator") is not True:
        raise BcdBrowserSeedError("the seeding account is not an active administrator")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO sites (site_id, name) VALUES (:a, 'BCD browser site A'), "
                                "(:b, 'BCD browser site B')"), {"a": BCD_BROWSER_SITE, "b": BCD_BROWSER_FOREIGN_SITE})
        connection.execute(text("""
            INSERT INTO finding_evaluation_runs (run_id, trigger_type, ruleset_version, status, started_at)
            VALUES ('frun_bcd_browser', 'test', 'oaw.findings.v1', 'completed', NOW())
        """))
        for finding, site in BCD_BROWSER_FINDINGS.values():
            connection.execute(text("""
                INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category,
                    subject_type, site_id, title, description, recommendation, severity, confidence, status,
                    evidence_freshness, first_seen_at, last_seen_at, evaluated_at, last_evaluation_run_id, updated_at)
                VALUES (:f, :k, 'unknown-asset', 1, 'oaw.findings.v1', 'inventory', 'site', :s, :t, 'd', 'r',
                    'low', 0.5, 'active', 'fresh', NOW() - interval '2 days', NOW() - interval '1 day',
                    NOW() - interval '1 day', 'frun_bcd_browser', NOW() - interval '1 day')
            """), {"f": finding, "k": "fdk_" + finding[-1] * 64, "s": site, "t": "Synthetic BCD browser finding"})
        for asset_id, site, hostname, ip, mac, agent in BCD_BROWSER_ASSETS:
            connection.execute(text("""
                INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, primary_ip, mac,
                    source_agent_id, first_seen_at, last_seen_at)
                VALUES (:key, :id, :site, :h, :ip, :mac, :agent, NOW() - interval '1 day', NOW() - interval '1 hour')
            """), {"key": f"{site}:{asset_id}", "id": asset_id, "site": site, "h": hostname, "ip": ip, "mac": mac,
                   "agent": agent})

    operators: dict[str, Any] = {"administrator": {"username": administrator,
                                                   "operator_id": session["account"]["operator_id"],
                                                   "administrator": True}}
    for role, username in BCD_BROWSER_ROLES.items():
        temporary = secrets.token_urlsafe(24)
        summary = expect(admin.call("POST", "/admin/operators", {
            "username": username, "display_name": f"BCD browser {role}", "temporary_password": temporary,
            "administrator": False}), 201, f"create {role}")
        expect(admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants", {
            "expected_revision": summary["revision"], "site_id": BCD_BROWSER_SITE, "role": role}), 200, f"grant {role}")
        browser = Browser(api, origin=origin)
        expect(browser.login(username, temporary), 200, f"{role} first sign-in")
        expect(browser.call("POST", "/auth/password", {"current_password": temporary,
                                                       "new_password": passwords[role]}), 200, f"{role} password")
        operators[role] = {"username": username, "operator_id": summary["operator_id"], "role": role,
                           "site_id": BCD_BROWSER_SITE, "_browser": browser}

    notifications = BASE.format(site=BCD_BROWSER_SITE)
    settings = expect(admin.call("POST", notifications + "/settings", {
        "enabled": True, "event_types": list(EVENT_TYPES), "expected_revision": 0}), 200, "notification settings")
    recipient = operators["responder"]["operator_id"]
    added = expect(admin.call("POST", notifications + "/recipients", {
        "operator_id": recipient, "expected_revision": settings["revision"]}), 201, "notification recipient")
    ui_finding = BCD_BROWSER_FINDINGS["ui"][0]
    work = expect(operators["responder"]["_browser"].call(
        "POST", f"/sites/{BCD_BROWSER_SITE}/findings/{ui_finding}/work-item", {}), 201, "work item")
    for entry in operators.values():
        entry.pop("_browser", None)
    return {
        "contract": BCD_BROWSER_SEED_CONTRACT,
        "synthetic": True,
        "sites": {"primary": BCD_BROWSER_SITE, "foreign": BCD_BROWSER_FOREIGN_SITE},
        "findings": {key: {"finding_id": finding, "site_id": site}
                     for key, (finding, site) in BCD_BROWSER_FINDINGS.items()},
        "operators": operators,
        "work_item_id": work["work_item_id"],
        "notification": {"event_type": "work_item_created", "source_revision": 1, "disposition": "queued",
                         "pending": 1, "replay_count": 0, "max_attempts": MAX_ATTEMPTS,
                         "recipient_operator_id": recipient, "settings_revision": added["revision"],
                         "transport": "disabled"},
        "duplicates": {"site_id": BCD_BROWSER_SITE, "asset_ids": sorted(a[0] for a in BCD_BROWSER_ASSETS[:2]),
                       "signal": "same-hardware-address", "confidence": "high",
                       "foreign_asset_id": BCD_BROWSER_ASSETS[2][0]},
    }


def _write_private(path: Path, value: Any) -> str:
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def bcd_browser_standalone_seed(environ: Mapping[str, str] | None = None) -> int:
    """Seed a standalone validation backend for the real-API B/C/D browser check (EXPERIMENTAL).

    Needs ``OAW_BCD_SYNTHETIC_VALIDATION=1``; a loopback ``DATABASE_URL`` naming the database the running
    backend serves, already migrated, laboratory-declared and holding only the administrator created by
    ``python -m app.operator_bootstrap``; ``OAW_BCD_API_BASE`` (that backend, loopback http);
    ``OAW_BCD_FRONTEND_ORIGIN`` (loopback http, trusted by that backend); ``OAW_BCD_ADMINISTRATOR``; and
    ``OAW_BCD_SEED_DIR`` holding the administrator password in ``administrator-password``. Writes
    ``manifest.json`` and private ``credentials.json`` there, never replacing a file, and prints only their
    paths and the manifest digest. Returns 0; 2 when refused before any change; 1 when seeding failed part-way
    (discard that disposable database).
    """
    from app.advisory_store import laboratory_declared

    env = os.environ if environ is None else environ
    engine: Engine | None = None
    try:
        if env.get(BCD_BROWSER_STANDALONE_FLAG) != "1":
            raise BcdBrowserSeedError(f"set {BCD_BROWSER_STANDALONE_FLAG}=1 to seed a synthetic validation database")
        database = make_url(env.get("DATABASE_URL", ""))
        if database.host not in _LOOPBACK_HOSTS or not database.database:
            raise BcdBrowserSeedError("DATABASE_URL must name a database on a loopback host")
        api = _loopback_http_origin(env.get("OAW_BCD_API_BASE"))
        origin = _loopback_http_origin(env.get("OAW_BCD_FRONTEND_ORIGIN"))
        administrator = env.get("OAW_BCD_ADMINISTRATOR", "")
        directory = Path(env.get("OAW_BCD_SEED_DIR", ""))
        if not administrator or not directory.is_absolute() or not directory.is_dir():
            raise BcdBrowserSeedError("OAW_BCD_ADMINISTRATOR and an existing absolute OAW_BCD_SEED_DIR are required")
        if any((directory / name).exists() for name in BCD_BROWSER_FILES):
            raise BcdBrowserSeedError("seed output already exists; use a new seed directory")
        administrator_password = (directory / "administrator-password").read_text("utf-8").rstrip("\r\n")
        engine = create_engine(database, poolclass=NullPool)
        with engine.connect() as connection:
            if not laboratory_declared(connection):
                raise BcdBrowserSeedError("the database is not declared an isolated laboratory")
            if connection.execute(text("SELECT count(*) FROM sites WHERE site_id IN (:a, :b)"),
                                  {"a": BCD_BROWSER_SITE, "b": BCD_BROWSER_FOREIGN_SITE}).scalar_one():
                raise BcdBrowserSeedError("the database already holds the seeded sites")
    except (BcdBrowserSeedError, OSError, ValueError, ArgumentError, DBAPIError) as exc:
        if engine is not None:
            engine.dispose()
        message = str(exc) if isinstance(exc, BcdBrowserSeedError) else "the seed configuration is unusable"
        print(f"BCD browser seed refused: {message}; nothing was changed", file=sys.stderr)
        return 2
    passwords = {role: secrets.token_urlsafe(24) for role in BCD_BROWSER_ROLES}
    try:
        manifest = seed_bcd_browser_dataset(engine, SimpleNamespace(base=api), administrator=administrator,
                                            administrator_password=administrator_password, passwords=passwords,
                                            origin=origin)
    except (BcdBrowserSeedError, DBAPIError, OSError) as exc:
        message = str(exc) if isinstance(exc, BcdBrowserSeedError) else type(exc).__name__
        print(f"BCD browser seed failed part-way: {message}; discard this disposable database", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    credentials = {"administrator": {"username": administrator, "password": administrator_password}}
    credentials.update({role: {"username": BCD_BROWSER_ROLES[role], "password": passwords[role]}
                        for role in BCD_BROWSER_ROLES})
    manifest_digest = _write_private(directory / "manifest.json", manifest)
    _write_private(directory / "credentials.json", credentials)
    print(json.dumps({"result": "seeded", "contract": BCD_BROWSER_SEED_CONTRACT,
                      "manifest": str(directory / "manifest.json"), "manifest_sha256": manifest_digest,
                      "credentials": str(directory / "credentials.json")}))
    return 0


@unittest.skipUnless(ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class RemediationWorkEventProducerPostgresTests(unittest.TestCase):
    """The production app's mounted work routes produce events in the writing transaction.

    Uses the operator-access harness: the real ``app.main.app`` with its
    mounted operator work and notification routes, real sessions and CSRF, and
    no transport (dispatch stays refused).
    """

    def setUp(self) -> None:
        from tests import test_operator_access_postgres as operators

        pg = operators.OperatorAccessPostgresTests()
        pg.setUp()
        self.addCleanup(pg.tearDown)
        self.pg = pg
        with pg.database_engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO finding_evaluation_runs (run_id, trigger_type, ruleset_version, status, started_at)
                VALUES ('frun_notify', 'test', 'oaw.findings.v1', 'completed', NOW())
            """))
            for finding, site in ((F_A, "site-a"), (F_FOREIGN, "site-b")):
                connection.execute(text("""
                    INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category,
                        subject_type, site_id, title, description, recommendation, severity, confidence, status,
                        evidence_freshness, first_seen_at, last_seen_at, evaluated_at, last_evaluation_run_id,
                        updated_at)
                    VALUES (:f, :k, 'unknown-asset', 1, 'oaw.findings.v1', 'inventory', 'site', :s, 't', 'd', 'r',
                        'low', 0.5, 'active', 'fresh', NOW() - interval '2 days', NOW() - interval '1 day',
                        NOW() - interval '1 day', 'frun_notify', NOW() - interval '1 day')
                """), {"f": finding, "k": "fdk_" + finding[-1] * 64, "s": site})
        self.admin = pg.admin()
        self.responder_summary, self.responder = pg.ready_operator(self.admin, "rory", site="site-a",
                                                                   role="responder")
        _, self.viewer = pg.ready_operator(self.admin, "vera", site="site-a")

    # ----- helpers -----------------------------------------------------------

    WORK = "/sites/site-a/findings/" + F_A + "/work-item"

    def subscribe(self) -> None:
        settings = self.admin.call("POST", BASE.format(site="site-a") + "/settings", {
            "enabled": True, "event_types": list(EVENT_TYPES), "expected_revision": 0})
        self.assertEqual(settings.status, 200, settings.body)
        added = self.admin.call("POST", BASE.format(site="site-a") + "/recipients", {
            "operator_id": self.responder_summary["operator_id"], "expected_revision": settings.body["revision"]})
        self.assertEqual(added.status, 201, added.body)

    def events(self) -> list[dict[str, Any]]:
        return self.pg.rows("""
            SELECT e.*, (SELECT count(*) FROM remediation_notification_deliveries d
                         WHERE d.event_id = e.event_id AND d.status = 'pending') AS pending
            FROM remediation_notification_events e ORDER BY e.source_revision, e.event_type
        """)

    def work_revision(self) -> int | None:
        rows = self.pg.rows("SELECT revision FROM finding_work_items WHERE finding_id = :f", f=F_A)
        return int(rows[0]["revision"]) if rows else None

    def create(self, client: Any = None, body: dict[str, Any] | None = None) -> Any:
        return (client or self.responder).call("POST", self.WORK, body or {})

    # ----- tests -------------------------------------------------------------

    def test_integrated_duplicate_retest_work_and_notification_routes_share_site_authority(self) -> None:
        """One migrated product application and signed-in operator session across B, C and D."""
        self.subscribe()
        duplicate_path = "/sites/site-a/asset-duplicates"
        retest_path = "/sites/site-a/remediation/retests"
        notification_path = BASE.format(site="site-a") + "/events"

        refreshed = self.admin.call("POST", duplicate_path + "/refresh")
        self.assertEqual(refreshed.status, 200, refreshed.body)
        duplicate_list = self.responder.call("GET", duplicate_path)
        self.assertEqual(duplicate_list.status, 200, duplicate_list.body)
        self.assertIn("no-store", duplicate_list.header("Cache-Control") or "")

        created = self.create()
        self.assertEqual(created.status, 201, created.body)
        finding = self.pg.rows("SELECT status, updated_at FROM findings WHERE finding_id = :f", f=F_A)[0]
        synthetic_retest_id = "test-" + uuid4().hex
        body = {"finding_id": F_A, "idempotency_key": synthetic_retest_id,
                "method": "manual-check", "expected_finding_status": finding["status"],
                "expected_finding_updated_at": finding["updated_at"].isoformat()}
        requested = self.responder.call("POST", retest_path, body)
        self.assertEqual(requested.status, 201, requested.body)
        self.assertIn("no-store", requested.header("Cache-Control") or "")
        replay = self.responder.call("POST", retest_path, body)
        self.assertEqual(replay.status, 200, replay.body)
        self.assertTrue(replay.body["replayed"])
        self.assertEqual(replay.body["request"]["request_id"], requested.body["request"]["request_id"])

        # Queuing/replaying a manual retest is not verification; only the committed work event exists.
        notification_list = self.responder.call("GET", notification_path)
        self.assertEqual(notification_list.status, 200, notification_list.body)
        self.assertIn("no-store", notification_list.header("Cache-Control") or "")
        events = self.events()
        self.assertEqual([(e["site_id"], e["event_type"], e["source_id"], e["source_revision"]) for e in events],
                         [("site-a", "work_item_created", created.body["work_item_id"], 1)])
        self.assertEqual(events[0]["disposition"], "queued")
        self.assertEqual(events[0]["pending"], 1)

        for method, path, denied_body in (
            ("GET", duplicate_path.replace("site-a", "site-b"), None),
            ("POST", retest_path.replace("site-a", "site-b"), body),
            ("GET", notification_path.replace("site-a", "site-b"), None),
        ):
            with self.subTest(method=method, path=path):
                refusal = self.responder.call(method, path, denied_body)
                self.assertIn(refusal.status, (403, 404), refusal.body)
                self.assertIn("no-store", refusal.header("Cache-Control") or "")
        self.assertEqual(self.events(), events)
        self.assertEqual(self.work_revision(), 1)

    def test_committed_work_changes_produce_each_event_exactly_once(self) -> None:
        self.subscribe()
        created = self.create(body={"owner_kind": "team", "owner_label": "Blue team",
                                    "note": "call 555-0100 before patching"})
        self.assertEqual(created.status, 201, created.body)
        work_item_id = created.body["work_item_id"]
        owner = {"owner_kind": "person", "owner_label": "Sam ops.lead@corp-mail.org", "expected_revision": 1}
        self.assertEqual(self.responder.call("POST", self.WORK + "/owner", owner).status, 200)
        status = {"status": "in_progress", "expected_revision": 2, "note": "private operator note"}
        self.assertEqual(self.responder.call("POST", self.WORK + "/status", status).status, 200)
        # Replays of the same requests are stale and committed nothing new.
        self.assertEqual(self.responder.call("POST", self.WORK + "/owner", owner).status, 409)
        self.assertEqual(self.responder.call("POST", self.WORK + "/status", status).status, 409)
        self.assertEqual(self.create().status, 409)

        from app.finding_work_store import SqlFindingWorkStore

        # A note is history only; the administrative token path produces events like the operator path.
        work = SqlFindingWorkStore()
        work.add_note(F_A, actor="sam", note="secret note text", expected_revision=3,
                      at=datetime.now(timezone.utc))
        work.change_status(F_A, actor="sam", status="blocked", expected_revision=4, note="another private note",
                           at=datetime.now(timezone.utc))

        events = self.events()
        self.assertEqual([(e["event_type"], e["source_id"], e["source_revision"]) for e in events], [
            ("work_item_created", work_item_id, 1), ("work_owner_changed", work_item_id, 2),
            ("work_status_changed", work_item_id, 3), ("work_status_changed", work_item_id, 5)])
        self.assertEqual({(e["site_id"], e["disposition"], e["replay_count"], e["pending"]) for e in events},
                         {("site-a", "queued", 0, 1)})
        self.assertEqual(events[0]["facts"], {"finding_id": F_A, "work_item_id": work_item_id, "work_status": "open"})
        self.assertEqual(events[2]["facts"], {"finding_id": F_A, "work_item_id": work_item_id,
                                              "from_status": "open", "to_status": "in_progress"})
        self.assertEqual(events[3]["facts"]["from_status"], "in_progress")
        self.assertEqual(events[3]["facts"]["to_status"], "blocked")
        owner_facts = events[1]["facts"]
        self.assertEqual(owner_facts["owner_kind"], "person")
        self.assertNotIn("corp-mail", owner_facts["owner_label"])
        self.assertNotEqual(events[1]["redactions"], [])
        stored = repr([e["facts"] for e in events])
        for private in ("555", "private operator note", "secret note", "another private", "rory"):
            self.assertNotIn(private, stored)
        # The mounted read route shows the same four events to a site reader.
        listed = self.responder.call("GET", BASE.format(site="site-a") + "/events")
        self.assertEqual(listed.status, 200, listed.body)
        self.assertEqual(sorted(item["source_revision"] for item in listed.body["items"]), [1, 2, 3, 5])

    def test_refused_stale_and_no_op_changes_record_nothing(self) -> None:
        self.subscribe()
        self.assertEqual(self.create(self.viewer).status, 403)
        foreign = "/sites/site-a/findings/" + F_FOREIGN + "/work-item"
        self.assertEqual(self.responder.call("POST", foreign, {}).status, 404)
        self.assertEqual(self.responder.call("POST", self.WORK + "/status",
                                             {"status": "in_progress", "expected_revision": 1}).status, 404)
        self.assertEqual(self.events(), [])
        self.assertEqual(self.create().status, 201)
        refused = [
            ("/status", {"status": "in_progress", "expected_revision": 7}),
            ("/status", {"status": "open", "expected_revision": 1}),
            ("/owner", {"owner_kind": None, "owner_label": None, "expected_revision": 1}),
        ]
        for suffix, body in refused:
            with self.subTest(body=body):
                self.assertEqual(self.responder.call("POST", self.WORK + suffix, body).status, 409)
        self.assertEqual(self.viewer.call("POST", self.WORK + "/status",
                                          {"status": "in_progress", "expected_revision": 1}).status, 403)
        self.assertEqual([e["source_revision"] for e in self.events()], [1])
        self.assertEqual(self.work_revision(), 1)

    def test_rolled_back_changes_leave_neither_the_change_nor_its_event(self) -> None:
        from app.finding_work_store import SqlFindingWorkStore
        from app.remediation_notification_store import SqlRemediationNotificationStore

        self.subscribe()
        self.assertEqual(self.create().status, 201)
        work = SqlFindingWorkStore()
        # A failure before the event is recorded.
        with patch("app.finding_work_store.capture_baseline", side_effect=RuntimeError("baseline failed")):
            with self.assertRaises(RuntimeError):
                work.change_status(F_A, actor="sam", status="done", expected_revision=1, note=None,
                                   at=datetime.now(timezone.utc))
        # A failure after the event row was written in the same transaction.
        original = SqlRemediationNotificationStore._record

        def record_then_fail(store: Any, connection: Any, event: Any) -> Any:
            original(store, connection, event)
            raise RuntimeError("failed after recording")

        with patch.object(SqlRemediationNotificationStore, "_record", record_then_fail):
            with self.assertRaises(RuntimeError):
                work.change_status(F_A, actor="sam", status="in_progress", expected_revision=1, note=None,
                                   at=datetime.now(timezone.utc))
            reply = self.responder.call("POST", self.WORK + "/owner",
                                        {"owner_kind": "team", "owner_label": "Ops", "expected_revision": 1})
            self.assertEqual(reply.status, 500)
        self.assertEqual(self.work_revision(), 1)
        self.assertEqual([e["source_revision"] for e in self.events()], [1])
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM remediation_notification_deliveries")[0]["n"], 1)
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM finding_work_events")[0]["n"], 1)
        # The same revision then commits once, with exactly one event.
        reply = self.responder.call("POST", self.WORK + "/status", {"status": "in_progress", "expected_revision": 1})
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual([e["source_revision"] for e in self.events()], [1, 2])

    def test_default_disabled_settings_keep_history_without_deliveries_or_transport(self) -> None:
        self.assertEqual(self.create().status, 201)
        events = self.events()
        self.assertEqual([(e["event_type"], e["disposition"], e["pending"]) for e in events],
                         [("work_item_created", "suppressed_disabled", 0)])
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM remediation_notification_deliveries")[0]["n"], 0)
        settings = self.admin.call("GET", BASE.format(site="site-a") + "/settings")
        self.assertEqual((settings.status, settings.body["enabled"], settings.body["transport"]),
                         (200, False, "disabled"))
        dispatch = self.admin.call("POST", BASE.format(site="site-a") + "/dispatch", {"limit": 5})
        self.assertEqual((dispatch.status, dispatch.code), (409, "transport_disabled"))

    def test_work_changes_take_the_site_lock_before_the_finding_and_work_item(self) -> None:
        """A site-first writer (ingestion, projection, exclusions) never meets a lock-order inversion."""

        self.subscribe()
        self.assertEqual(self.create().status, 201)
        replies: list[Any] = []
        engine = self.pg.database_engine
        with engine.connect() as holder, engine.connect() as observer:
            holder.execute(text("SELECT site_id FROM sites WHERE site_id = 'site-a' FOR UPDATE"))
            writer = threading.Thread(target=lambda: replies.append(self.responder.call(
                "POST", self.WORK + "/status", {"status": "in_progress", "expected_revision": 1})))
            writer.start()
            deadline = datetime.now(timezone.utc) + timedelta(seconds=20)
            while True:
                observer.execute(text("SELECT pg_stat_clear_snapshot()"))
                waiting = observer.execute(text("""
                    SELECT count(*) FROM pg_stat_activity
                    WHERE datname = current_database() AND wait_event_type = 'Lock'
                """)).scalar_one()
                observer.commit()
                if waiting:
                    break
                self.assertLess(datetime.now(timezone.utc), deadline, "the work change never waited for the site")
                threading.Event().wait(0.05)
            # The waiting work change holds neither the finding nor the work item yet.
            holder.execute(text("SELECT 1 FROM findings WHERE finding_id = :f FOR UPDATE NOWAIT"), {"f": F_A})
            holder.execute(text("SELECT 1 FROM finding_work_items WHERE finding_id = :f FOR UPDATE NOWAIT"),
                           {"f": F_A})
            holder.commit()
            writer.join(60)
        self.assertEqual(replies[0].status, 200, replies[0].body)
        self.assertEqual([e["source_revision"] for e in self.events()], [1, 2])

    def test_whole_site_deletion_removes_work_and_notification_history_together(self) -> None:
        """The finding-work cascade is unchanged and now also removes the site's notification history."""

        from app.finding_work_store import SqlFindingWorkStore

        self.subscribe()
        self.assertEqual(self.create().status, 201)
        reply = self.responder.call("POST", self.WORK + "/status", {"status": "in_progress", "expected_revision": 1})
        self.assertEqual(reply.status, 200, reply.body)
        # Another site's work produces suppressed-only history that must be kept.
        SqlFindingWorkStore().create_work_item(F_FOREIGN, actor="sam", owner_kind=None, owner_label=None,
                                               note=None, at=datetime.now(timezone.utc))
        work_tables = ("findings", "finding_work_items", "finding_work_references", "finding_work_events")

        def site_rows(site: str) -> dict[str, list[dict[str, Any]]]:
            return {table: self.pg.rows(f"SELECT * FROM {table} WHERE site_id = :s ORDER BY 1, 2", s=site)
                    for table in (*work_tables, *NOTIFICATION_TABLES)}

        before_a = site_rows("site-a")
        for table in ("finding_work_items", "finding_work_events", "remediation_notification_events",
                      "remediation_notification_deliveries"):
            self.assertTrue(before_a[table], table)
        retained = site_rows("site-b")
        self.assertEqual([e["disposition"] for e in retained["remediation_notification_events"]],
                         ["suppressed_disabled"])
        self.assertEqual(len(retained["finding_work_items"]), 1)

        # A work item alone is still removable only with its finding.
        with self.assertRaises(DBAPIError) as direct_delete:
            with self.pg.database_engine.begin() as connection:
                connection.execute(text("DELETE FROM finding_work_items WHERE site_id = 'site-a'"))
        self.assertIn("removed only with their finding", str(direct_delete.exception.orig))
        self.assertEqual(site_rows("site-a"), before_a)

        with self.pg.database_engine.begin() as connection:
            self.assertEqual(connection.execute(text("DELETE FROM sites WHERE site_id = 'site-a'")).rowcount, 1)
        self.assertEqual(site_rows("site-a"), {table: [] for table in (*work_tables, *NOTIFICATION_TABLES)})
        self.assertEqual(site_rows("site-b"), retained)

    def test_bcd_browser_seed_contract(self) -> None:
        """The standalone real-API browser seed, run end to end against this fixture's mounted product application.

        Pins the records, roles and server answers ``workspaces.browser.mjs`` relies on with ``OAW_BCD_REAL_API=1``.
        """
        frontend = "http://127.0.0.1:3312"
        database_url = self.pg.database_engine.url.render_as_string(hide_password=False)
        seeded_sites = "SELECT site_id FROM sites ORDER BY site_id"
        sites_before = self.pg.rows(seeded_sites)
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)

        # The shared harness starts with a fixed synthetic credential. Keep that
        # credential in memory: rotate this disposable administrator through
        # the mounted API to a fresh, test-local passphrase before relaying it.
        administrator_password = secrets.token_urlsafe(32)
        changed = self.admin.call("POST", "/auth/password", {
            "current_password": ADMIN_PASSWORD, "new_password": administrator_password})
        self.assertEqual(changed.status, 200)

        def seed_dir(name: str) -> Path:
            directory = Path(scratch.name) / name
            directory.mkdir(mode=0o700)
            password_path = directory / "administrator-password"
            descriptor = os.open(password_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(administrator_password + "\n")
            self.assertEqual(stat.S_IMODE(password_path.stat().st_mode), 0o600)
            return directory

        first = seed_dir("first")
        env = {BCD_BROWSER_STANDALONE_FLAG: "1", "DATABASE_URL": database_url, "OAW_BCD_API_BASE": self.pg.server.base,
               "OAW_BCD_FRONTEND_ORIGIN": frontend, "OAW_BCD_ADMINISTRATOR": "admin", "OAW_BCD_SEED_DIR": str(first)}

        def standalone(**overrides: str) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err), \
                    patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: f"{ORIGIN},{frontend}"}):
                code = bcd_browser_standalone_seed({**env, **overrides})
            return code, out.getvalue(), err.getvalue()

        # Refused before any change: no opt-in, or a non-loopback or non-http API, frontend or database.
        foreign_database = make_url(database_url).set(host="db.invalid").render_as_string(hide_password=False)
        for overrides in ({BCD_BROWSER_STANDALONE_FLAG: "0"}, {"OAW_BCD_API_BASE": "http://192.0.2.1:8000"},
                          {"OAW_BCD_API_BASE": "https://127.0.0.1:8000"}, {"OAW_BCD_API_BASE": "http://127.0.0.1"},
                          {"OAW_BCD_FRONTEND_ORIGIN": ORIGIN},
                          {"OAW_BCD_FRONTEND_ORIGIN": frontend + "/path"}, {"DATABASE_URL": foreign_database},
                          {"OAW_BCD_SEED_DIR": str(first / "missing")}, {"OAW_BCD_ADMINISTRATOR": ""}):
            with self.subTest(refused=overrides):
                code, out, err = standalone(**overrides)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("nothing was changed", err)
        self.assertEqual(self.pg.rows(seeded_sites), sites_before)
        self.assertEqual(sorted(path.name for path in first.iterdir()), ["administrator-password"])

        code, out, err = standalone()
        self.assertEqual((code, err), (0, ""), err)
        manifest_path, credentials_path = first / "manifest.json", first / "credentials.json"
        manifest_bytes = manifest_path.read_bytes()
        self.assertEqual(json.loads(out), {"result": "seeded", "contract": BCD_BROWSER_SEED_CONTRACT,
                                           "manifest": str(manifest_path),
                                           "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                                           "credentials": str(credentials_path)})
        for path in (manifest_path, credentials_path):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path.name)
        credentials = json.loads(credentials_path.read_text("utf-8"))
        self.assertEqual({role: entry["username"] for role, entry in credentials.items()},
                         {"administrator": "admin", **BCD_BROWSER_ROLES})
        self.assertTrue(credentials["administrator"]["password"] == administrator_password)
        generated = [credentials[role]["password"] for role in BCD_BROWSER_ROLES]
        self.assertEqual(len(set(generated)), len(generated))
        for password in (*generated, ADMIN_PASSWORD, administrator_password):
            # Never include the credential or the purportedly public output in
            # a failure diagnostic if the no-secret boundary regresses.
            self.assertFalse(password in out, "a credential appeared on stdout")
            self.assertFalse(password in manifest_bytes.decode(), "a credential appeared in the manifest")

        # Seeding twice is refused before any change: the same output files, or the seeded sites, already exist.
        code, out, err = standalone()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("seed output already exists", err)
        code, out, err = standalone(OAW_BCD_SEED_DIR=str(seed_dir("second")))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("already holds the seeded sites", err)

        # The manifest names exactly the server-generated records; the database holds exactly those.
        accounts = {row["username"]: row for row in self.pg.rows(
            "SELECT operator_id, username, status, administrator, must_change_password FROM operator_accounts")}
        for username in BCD_BROWSER_ROLES.values():
            self.assertEqual((accounts[username]["status"], accounts[username]["administrator"],
                              accounts[username]["must_change_password"]), ("active", False, False), username)
        operator_id = {role: accounts[username]["operator_id"] for role, username in BCD_BROWSER_ROLES.items()}
        self.assertEqual(self.pg.rows("SELECT operator_id, site_id, role FROM operator_site_grants "
                                      "WHERE site_id LIKE 'bcd-browser-%' ORDER BY role"),
                         [{"operator_id": operator_id[role], "site_id": BCD_BROWSER_SITE, "role": role}
                          for role in ("responder", "reviewer", "viewer")])
        work = self.pg.rows("SELECT work_item_id, finding_id FROM finding_work_items WHERE site_id LIKE 'bcd-browser-%'")
        self.assertEqual([row["finding_id"] for row in work], [BCD_BROWSER_FINDINGS["ui"][0]])
        settings = self.pg.rows("SELECT site_id, enabled, revision FROM remediation_notification_settings "
                                "WHERE site_id LIKE 'bcd-browser-%'")
        self.assertEqual([(row["site_id"], row["enabled"]) for row in settings], [(BCD_BROWSER_SITE, True)])
        manifest = json.loads(manifest_bytes)
        self.assertEqual(manifest, {
            "contract": BCD_BROWSER_SEED_CONTRACT, "synthetic": True,
            "sites": {"primary": BCD_BROWSER_SITE, "foreign": BCD_BROWSER_FOREIGN_SITE},
            "findings": {key: {"finding_id": finding, "site_id": site}
                         for key, (finding, site) in BCD_BROWSER_FINDINGS.items()},
            "operators": {"administrator": {"username": "admin", "operator_id": self.pg.admin_id, "administrator": True},
                          **{role: {"username": username, "operator_id": operator_id[role], "role": role,
                                    "site_id": BCD_BROWSER_SITE} for role, username in BCD_BROWSER_ROLES.items()}},
            "work_item_id": work[0]["work_item_id"],
            "notification": {"event_type": "work_item_created", "source_revision": 1, "disposition": "queued",
                             "pending": 1, "replay_count": 0, "max_attempts": MAX_ATTEMPTS,
                             "recipient_operator_id": operator_id["responder"],
                             "settings_revision": settings[0]["revision"], "transport": "disabled"},
            "duplicates": {"site_id": BCD_BROWSER_SITE, "asset_ids": ["bcd-host-1", "mac-00005e005301"],
                           "signal": "same-hardware-address", "confidence": "high",
                           "foreign_asset_id": "bcd-host-1-b"},
        })
        self.assertEqual([(e["site_id"], e["event_type"], e["source_id"], e["source_revision"], e["disposition"],
                           e["replay_count"]) for e in self.pg.rows(
            "SELECT * FROM remediation_notification_events WHERE site_id LIKE 'bcd-browser-%'")],
            [(BCD_BROWSER_SITE, "work_item_created", manifest["work_item_id"], 1, "queued", 0)])
        self.assertEqual(self.pg.rows("""
            SELECT d.status, r.operator_id FROM remediation_notification_deliveries d
            JOIN remediation_notification_recipients r ON r.site_id = d.site_id AND r.recipient_id = d.recipient_id
            WHERE d.site_id LIKE 'bcd-browser-%'
        """), [{"status": "pending", "operator_id": operator_id["responder"]}])
        for table in ("remediation_retest_requests", "asset_duplicate_candidates"):
            self.assertEqual(self.pg.rows(f"SELECT count(*) AS n FROM {table} WHERE site_id LIKE 'bcd-browser-%'"),
                             [{"n": 0}], table)

        # Each role signs in with its generated password only; grants are exactly the seeded ones.
        clients: dict[str, Browser] = {}
        for role, entry in credentials.items():
            with self.subTest(role=role):
                refused = self.pg.browser().login(entry["username"], "not the seeded password")
                self.assertEqual(refused.status, 401, refused.body)
                client = self.pg.browser()
                session = client.login(entry["username"], entry["password"])
                self.assertEqual(session.status, 200, session.body)
                self.assertFalse(session.body["account"]["must_change_password"])
                if role == "administrator":
                    self.assertIs(session.body["administrator"], True)
                    self.assertTrue({BCD_BROWSER_SITE, BCD_BROWSER_FOREIGN_SITE}
                                    <= {site["site_id"] for site in session.body["sites"]})
                else:
                    self.assertIs(session.body["administrator"], False)
                    self.assertEqual([(s["site_id"], s["role"], s["permissions"]) for s in session.body["sites"]],
                                     [(BCD_BROWSER_SITE, role, oa.site_permissions(role))])
                clients[role] = client

        def answered(client: Browser, method: str, path: str, body: Any = None) -> Reply:
            reply = client.call(method, path, body)
            self.assertIn("no-store", reply.header("Cache-Control") or "", (method, path))
            return reply

        site_a, site_b = f"/sites/{BCD_BROWSER_SITE}", f"/sites/{BCD_BROWSER_FOREIGN_SITE}"
        notifications_a, notifications_b = BASE.format(site=BCD_BROWSER_SITE), BASE.format(site=BCD_BROWSER_FOREIGN_SITE)
        viewer, responder, reviewer, admin = (clients[role] for role in ("viewer", "responder", "reviewer",
                                                                         "administrator"))
        # A site reader sees the queued event and its delivery, but not the recipient, and changes nothing.
        events = answered(viewer, "GET", notifications_a + "/events")
        self.assertEqual(events.status, 200, events.body)
        self.assertEqual([(i["event_type"], i["source_id"], i["source_revision"], i["disposition"], i["replay_count"])
                          for i in events.body["items"]],
                         [("work_item_created", manifest["work_item_id"], 1, "queued", 0)])
        deliveries = answered(viewer, "GET", notifications_a + "/deliveries")
        self.assertEqual([(d["status"], d["operator_id"], d["attempts"], d["max_attempts"])
                          for d in deliveries.body["items"]], [("pending", None, 0, MAX_ATTEMPTS)])
        current = answered(viewer, "GET", notifications_a + "/settings").body
        self.assertEqual((current["enabled"], current["transport"], current["revision"]),
                         (True, "disabled", manifest["notification"]["settings_revision"]))
        self.assertEqual(answered(viewer, "POST", notifications_a + "/settings", {
            "enabled": False, "event_types": list(EVENT_TYPES), "expected_revision": current["revision"]}).status, 403)
        ui_finding, replay_finding, foreign_finding = (BCD_BROWSER_FINDINGS[key][0]
                                                       for key in ("ui", "replay", "foreign"))
        guard = answered(responder, "GET", f"/findings/{ui_finding}")
        self.assertEqual((guard.status, guard.body["site_id"], guard.body["status"]), (200, BCD_BROWSER_SITE, "active"))
        retest = {"finding_id": replay_finding, "idempotency_key": "bcd-seed-contract-0001", "method": "manual-check",
                  "expected_finding_status": "active", "expected_finding_updated_at": guard.body["updated_at"]}
        self.assertEqual(answered(viewer, "POST", site_a + "/remediation/retests", retest).status, 403)
        # Another site is refused for every seeded non-administrator, for reads and writes alike.
        for client in (viewer, responder, reviewer):
            for method, path, body in (("GET", notifications_b + "/events", None), ("GET", site_b + "/asset-duplicates", None),
                                       ("GET", f"/findings/{foreign_finding}", None),
                                       ("POST", site_b + "/remediation/retests", {**retest, "finding_id": foreign_finding})):
                with self.subTest(method=method, path=path):
                    self.assertIn(answered(client, method, path, body).status, (403, 404))
        # Duplicate refresh is an administrator action; a site reviewer is refused.
        self.assertEqual(answered(reviewer, "POST", site_a + "/asset-duplicates/refresh").status, 403)
        self.assertEqual(self.pg.rows("SELECT count(*) AS n FROM remediation_retest_requests "
                                      "WHERE site_id LIKE 'bcd-browser-%'"), [{"n": 0}])
        # The administrator's refresh finds exactly the seeded pair in site A and nothing across sites.
        refreshed = answered(admin, "POST", site_a + "/asset-duplicates/refresh")
        self.assertEqual((refreshed.status, refreshed.body["detected"]), (200, 1), refreshed.body)
        listed = answered(admin, "GET", site_a + "/asset-duplicates?state=all").body["items"]
        self.assertEqual([(sorted(a["asset_id"] for a in c["assets"]), c["confidence"],
                           manifest["duplicates"]["signal"] in [s["code"] for s in c["signals"]]) for c in listed],
                         [(manifest["duplicates"]["asset_ids"], "high", True)])
        self.assertEqual(answered(admin, "POST", site_b + "/asset-duplicates/refresh").body["detected"], 0)
        self.assertEqual(answered(admin, "GET", site_b + "/asset-duplicates?state=all").body["items"], [])
        # Neither the refusals nor the refresh recorded a notification event.
        self.assertEqual(len(self.pg.rows("SELECT 1 FROM remediation_notification_events "
                                          "WHERE site_id LIKE 'bcd-browser-%'")), 1)

        # A database without the laboratory declaration is refused before any change.
        with self.pg.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'ALTER DATABASE "{self.pg.database_name}" RESET openassetwatch.isolation')
        before = self.pg.rows(seeded_sites)
        code, out, err = standalone(OAW_BCD_SEED_DIR=str(seed_dir("undeclared")))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("not declared an isolated laboratory", err)
        self.assertEqual(self.pg.rows(seeded_sites), before)


if __name__ == "__main__":
    unittest.main()
