"""Gated PostgreSQL tests for the verified external scope registry (CTEM-GAP-03).

Each test creates and drops its own randomly named database. Nothing performs
an external call; the guard is exercised exactly as a future provider adapter
would call it.
"""

from __future__ import annotations

import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.pool import NullPool

from app.external_scope import ScopeValueError
from app.external_scope_contracts import ExternalScopeEventResponse, ExternalScopeResponse
from app.external_scope_store import ExternalScopeError, SqlExternalScopeStore
from app.schema_migrations import discover_migrations, migrate_database_schema

ENABLED = os.getenv("OPENASSETWATCH_SCOPE_POSTGRES_TEST") == "1"
DATABASE_NAME = re.compile(r"^openassetwatch_scope_test_[0-9a-f]{16}$")
T = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
CT = "certificate-transparency-lookup"


@unittest.skipUnless(ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class ExternalScopePostgresTests(unittest.TestCase):
    admin_engine: Engine
    database_engine: Engine
    database_name: str

    def setUp(self) -> None:
        parsed = make_url(os.environ["DATABASE_URL"])
        self.database_name = f"openassetwatch_scope_test_{uuid4().hex[:16]}"
        self.assertRegex(self.database_name, DATABASE_NAME)
        self.admin_engine = create_engine(parsed.set(database="postgres"), isolation_level="AUTOCOMMIT",
                                          poolclass=NullPool)
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{self.database_name}"')
        self.database_engine = create_engine(parsed.set(database=self.database_name), poolclass=NullPool)
        self.patchers = [
            patch("app.database.get_engine", return_value=self.database_engine),
            patch("app.database.ensure_database_schema"),
        ]
        for patcher in self.patchers:
            patcher.start()
        self.store = SqlExternalScopeStore()

    def _migrate(self) -> None:
        self.assertEqual(migrate_database_schema(self.database_engine).current_version, 10)
        self._exec("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A'), ('site-b', 'Site B')")

    def tearDown(self) -> None:
        for patcher in reversed(self.patchers):
            patcher.stop()
        self.database_engine.dispose()
        if not DATABASE_NAME.fullmatch(self.database_name):
            self.fail("refusing to drop a database outside the disposable prefix")
        with self.admin_engine.connect() as connection:
            connection.execute(
                text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                     " WHERE datname = :name AND pid <> pg_backend_pid()"),
                {"name": self.database_name},
            )
            connection.exec_driver_sql(f'DROP DATABASE "{self.database_name}"')
        self.admin_engine.dispose()

    # ----------------------------------------------------------------- helpers

    def _exec(self, sql: str, **params: Any) -> None:
        with self.database_engine.begin() as connection:
            connection.execute(text(sql), params)

    def _rows(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        with self.database_engine.begin() as connection:
            return [dict(row) for row in connection.execute(text(sql), params).mappings()]

    def _propose(self, site: str = "site-a", scope_type: str = "fqdn", value: str = "portal.example.com", *,
                 capabilities=(CT,), blocked=("provider-x",), revision: int | None = None, at: datetime = T):
        return self.store.propose(site, scope_type=scope_type, scope_value=value,
                                  allowed_capabilities=list(capabilities), blocked_providers=list(blocked),
                                  retention_days=90, raw_payload_retention="discard", actor="alex",
                                  reason="operator portal", expected_revision=revision, at=at)

    def _verify(self, scope: dict, *, covers=None, days: int = 30, at: datetime = T + timedelta(hours=1),
                method: str = "owner-attestation", revision: int | None = None):
        return self.store.verify(scope["site_id"], scope["scope_id"], actor="sam", verification_method=method,
                                 evidence_reference="DOC-2026-001",
                                 evidence_covers=list(covers if covers is not None else [scope["scope_value"]]),
                                 expires_at=at + timedelta(days=days), reason="ownership attested",
                                 expected_revision=revision if revision is not None else scope["revision"], at=at)

    def _verified(self, site: str = "site-a", scope_type: str = "fqdn", value: str = "portal.example.com"):
        scope, _ = self._propose(site, scope_type, value)
        return self._verify(scope)[0]

    def _guard(self, site: str = "site-a", scope_type: str = "fqdn", value: str = "portal.example.com", *,
               capability: str = CT, provider: str = "provider-y", at: datetime = T + timedelta(days=1)):
        return self.store.authorize(site, scope_type=scope_type, scope_value=value, capability=capability,
                                    provider=provider, at=at)

    def _code(self, **kwargs: Any) -> str:
        return self._guard(**kwargs)["reason_code"]

    # ------------------------------------------------------------------- tests

    def test_version_eight_database_upgrades_without_changing_existing_rows(self) -> None:
        migrations = discover_migrations()
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations[:8]).current_version, 8)
        self._exec("INSERT INTO sites (site_id, name) VALUES ('site-a', 'Site A')")
        before = self._rows("SELECT * FROM sites ORDER BY site_id")
        upgraded = migrate_database_schema(self.database_engine, migrations=migrations)
        self.assertEqual(upgraded.current_version, 10)
        self.assertEqual(self._rows("SELECT * FROM sites ORDER BY site_id"), before)
        for table in ("external_scopes", "external_scope_events"):
            self.assertEqual(self._rows(f"SELECT COUNT(*) AS n FROM {table}")[0]["n"], 0)
        self.assertEqual(migrate_database_schema(self.database_engine, migrations=migrations), upgraded)

    def test_values_are_stored_canonical_and_invalid_values_are_rejected(self) -> None:
        self._migrate()
        scope, event = self._propose(value="Portal.EXAMPLE.com.")
        ExternalScopeResponse.model_validate(scope)
        ExternalScopeEventResponse.model_validate(event)
        self.assertEqual((scope["scope_value"], scope["status"], scope["effective_status"], scope["revision"]),
                         ("portal.example.com", "proposed", "proposed", 1))
        self.assertEqual(scope["integrity_state"], "consistent")
        # The same name in another spelling is the same record.
        with self.assertRaises(ExternalScopeError) as raised:
            self._propose(value="PORTAL.example.com")
        self.assertEqual(raised.exception.kind, "conflict")
        for scope_type, value in (("fqdn", "*.example.com"), ("public-ip", "10.0.0.1"), ("cidr", "1.2.3.4/24"),
                                  ("asn", "AS64512"), ("root-domain", "http://example.com")):
            with self.subTest(value=value), self.assertRaises(ScopeValueError):
                self._propose(scope_type=scope_type, value=value)
        with self.assertRaises(ExternalScopeError) as raised:
            self._propose(site="site-missing")
        self.assertEqual(raised.exception.kind, "site_not_found")
        self.assertEqual(self._rows("SELECT COUNT(*) AS n FROM external_scopes")[0]["n"], 1)

    def test_verification_requires_a_documented_method_and_evidence_covering_the_exact_scope(self) -> None:
        self._migrate()
        scope, _ = self._propose()
        # Evidence for the root domain does not cover the hostname.
        with self.assertRaises(ScopeValueError):
            self._verify(scope, covers=["example.com"])
        # A certificate, DNS, or registry association is not a verification method.
        for method in ("certificate-association", "dns-record", "registration-record"):
            with self.subTest(method=method), self.assertRaises(ValueError):
                self._verify(scope, method=method)
        self.assertEqual(self._code(), "SCOPE_NOT_VERIFIED")
        # Failed attempts changed nothing.
        self.assertEqual(self._rows("SELECT COUNT(*) AS n FROM external_scope_events")[0]["n"], 1)
        verified, event = self._verify(scope, covers=["portal.example.com", "api.example.com"])
        self.assertEqual((verified["status"], verified["approver_label"], verified["requester_label"],
                          verified["verification_method"], verified["evidence_covers"], verified["revision"]),
                         ("verified", "sam", "alex", "owner-attestation", ["api.example.com", "portal.example.com"], 2))
        self.assertEqual((event["event_type"], event["previous_status"], event["actor_label"]),
                         ("verified", "proposed", "sam"))
        self.assertEqual(verified["independent_review"], "recommended-not-enforced")
        self.assertEqual(self._guard(), {"allowed": True, "reason_code": "SCOPE_AUTHORIZED",
                                         "scope_id": verified["scope_id"], "revision": 2})
        # Expiry must follow approval and stay within the maximum validity.
        with self.assertRaises(ScopeValueError):
            self._verify(verified, days=367, at=T + timedelta(hours=2))

    def test_approval_is_exact_and_never_extends_to_related_scope(self) -> None:
        self._migrate()
        self._verified(scope_type="root-domain", value="example.com")
        self._verified(scope_type="asn", value="AS13335")
        self._verified(scope_type="cidr", value="1.2.3.0/24")
        self.assertEqual(self._code(scope_type="root-domain", value="EXAMPLE.com"), "SCOPE_AUTHORIZED")
        for scope_type, value in (("fqdn", "portal.example.com"), ("fqdn", "example.com"),
                                  ("root-domain", "sub.example.com"), ("public-ip", "1.2.3.4"),
                                  ("cidr", "1.2.3.0/25"), ("cidr", "1.2.0.0/16"), ("asn", "AS13336")):
            with self.subTest(value=value):
                self.assertEqual(self._code(scope_type=scope_type, value=value), "SCOPE_NOT_REGISTERED")
        self.assertEqual(self._code(scope_type="public-ip", value="10.0.0.1"), "SCOPE_INVALID")

    def test_same_scope_value_approved_at_one_site_only(self) -> None:
        self._migrate()
        verified = self._verified("site-a")
        self.assertTrue(self._guard("site-a")["allowed"])
        cross = self._guard("site-b")
        self.assertEqual((cross["allowed"], cross["reason_code"], cross["scope_id"]),
                         (False, "SCOPE_NOT_REGISTERED", None))
        # The same value is an independent record at site B, still unverified there.
        site_b, _ = self._propose("site-b")
        self.assertNotEqual(site_b["scope_id"], verified["scope_id"])
        self.assertEqual(self._code(site="site-b"), "SCOPE_NOT_VERIFIED")
        # A record cannot be changed or read through another site's path.
        with self.assertRaises(ExternalScopeError) as raised:
            self.store.verify("site-b", verified["scope_id"], actor="sam", verification_method="owner-attestation",
                              evidence_reference="DOC", evidence_covers=["portal.example.com"],
                              expires_at=T + timedelta(days=10), reason="r", expected_revision=2, at=T)
        self.assertEqual(raised.exception.kind, "not_found")
        self.assertIsNone(self.store.list_history("site-b", verified["scope_id"]))
        listed = self.store.list_scopes(site_id="site-b", now=T)
        self.assertEqual([item["scope_id"] for item in listed["items"]], [site_b["scope_id"]])
        self.assertTrue(self._guard("site-a")["allowed"])

    def test_list_requires_a_site_and_shows_only_that_sites_records(self) -> None:
        self._migrate()
        site_a = self._verified("site-a")
        site_b, _ = self._propose("site-b")
        for site_id in (None, ""):
            with self.subTest(site_id=site_id), self.assertRaises(ValueError):
                self.store.list_scopes(site_id=site_id, now=T)
        with self.assertRaises(TypeError):
            self.store.list_scopes(now=T)  # pylint: disable=missing-kwoa
        for site_id, expected in (("site-a", site_a), ("site-b", site_b)):
            with self.subTest(site_id=site_id):
                listed = self.store.list_scopes(site_id=site_id, now=T)
                self.assertEqual([(item["site_id"], item["scope_id"]) for item in listed["items"]],
                                 [(site_id, expected["scope_id"])])
                self.assertEqual(listed["total"], 1)
        self.assertEqual(self.store.list_scopes(site_id="site-missing", now=T)["total"], 0)

    def test_history_keeps_requester_approver_and_actor_and_drift_is_denied(self) -> None:
        self._migrate()
        verified = self._verified()
        rejected, _ = self.store.reject("site-a", verified["scope_id"], actor="riley", reason="contract ended",
                                        expected_revision=2, at=T + timedelta(days=2))
        events = self.store.list_history("site-a", verified["scope_id"])["items"]
        self.assertEqual([(item["event_type"], item["requester_label"], item["approver_label"], item["actor_label"])
                          for item in events],
                         [("proposed", "alex", None, "alex"), ("verified", "alex", "sam", "sam"),
                          ("rejected", "alex", "sam", "riley")])
        self.assertEqual((rejected["requester_label"], rejected["approver_label"]), ("alex", "sam"))

    def test_requester_changed_after_approval_is_inconsistent_and_denied(self) -> None:
        self._migrate()
        verified = self._verified()
        self.assertTrue(self._guard()["allowed"])
        self._exec("UPDATE external_scopes SET requester_label = 'mallory'")
        self.assertEqual(self._code(), "SCOPE_RECORD_INCONSISTENT")
        self.assertEqual(self.store.list_scopes(site_id="site-a", now=T)["items"][0]["integrity_state"], "inconsistent")
        with self.assertRaises(ExternalScopeError) as raised:
            self.store.reject("site-a", verified["scope_id"], actor="sam", reason="r", expected_revision=2, at=T)
        self.assertEqual(raised.exception.kind, "conflict")
        self._exec("UPDATE external_scopes SET requester_label = 'alex', approver_label = 'mallory'")
        self.assertEqual(self._code(), "SCOPE_RECORD_INCONSISTENT")

    def _insert_event(self, scope_id: str, *, revision: int, event_type: str, previous_status: str,
                      approver: str | None, actor: str) -> None:
        """Append a history row directly, copying the verified snapshot (revision 2)."""

        self._exec(
            """
            INSERT INTO external_scope_events (
                scope_id, site_id, revision, event_type, previous_status, status, scope_type, scope_value,
                allowed_capabilities, blocked_providers, retention_days, raw_payload_retention,
                verification_method, evidence_reference, evidence_covers, approved_at, expires_at, reason,
                principal, requester_label, approver_label, actor_label, actor_verification, occurred_at
            )
            SELECT scope_id, site_id, :revision, :event_type, :previous_status, 'verified', scope_type, scope_value,
                   allowed_capabilities, blocked_providers, retention_days, raw_payload_retention,
                   verification_method, evidence_reference, evidence_covers, approved_at, expires_at, reason,
                   principal, requester_label, :approver, :actor, actor_verification, occurred_at
            FROM external_scope_events WHERE scope_id = :scope_id AND revision = 2
            """,
            scope_id=scope_id, revision=revision, event_type=event_type, previous_status=previous_status,
            approver=approver, actor=actor,
        )

    def test_database_requires_the_approver_as_actor_for_verified_and_renewed_events(self) -> None:
        self._migrate()
        scope_id = self._verified()["scope_id"]
        revision = 3
        for event_type, previous_status in (("verified", "proposed"), ("renewed", "verified")):
            for approver, actor in ((None, "sam"), ("sam", "alex")):
                with self.subTest(event_type=event_type, approver=approver), self.assertRaises(IntegrityError):
                    self._insert_event(scope_id, revision=revision, event_type=event_type,
                                       previous_status=previous_status, approver=approver, actor=actor)
            # A valid event of the same type is still accepted.
            self._insert_event(scope_id, revision=revision, event_type=event_type, previous_status=previous_status,
                               approver="sam", actor="sam")
            revision += 1
        rows = self._rows("SELECT event_type, approver_label, actor_label FROM external_scope_events"
                          " WHERE revision >= 3 ORDER BY revision")
        self.assertEqual(rows, [{"event_type": "verified", "approver_label": "sam", "actor_label": "sam"},
                                {"event_type": "renewed", "approver_label": "sam", "actor_label": "sam"}])

    def test_expiry_denies_at_the_exact_cutoff_and_renewal_restores(self) -> None:
        self._migrate()
        verified = self._verified()
        expires = verified["expires_at"]
        self.assertTrue(self._guard(at=expires - timedelta(microseconds=1))["allowed"])
        self.assertEqual(self._code(at=expires), "SCOPE_EXPIRED")
        self.assertEqual(self._code(at=expires + timedelta(days=1)), "SCOPE_EXPIRED")
        self.assertEqual(self._code(at=verified["approved_at"] - timedelta(microseconds=1)), "SCOPE_NOT_YET_APPROVED")
        self.assertEqual([item["effective_status"] for item in self.store.list_scopes(site_id="site-a", status="expired",
                                                                                     now=expires)["items"]],
                         ["expired"])
        self.assertEqual(self.store.list_scopes(site_id="site-a", status="verified", now=expires)["total"], 0)
        renewed, event = self._verify(verified, at=expires + timedelta(days=1))
        self.assertEqual((event["event_type"], event["previous_status"], renewed["revision"]), ("renewed", "verified", 3))
        self.assertTrue(self._guard(at=expires + timedelta(days=2))["allowed"])

    def test_capability_and_provider_checks(self) -> None:
        self._migrate()
        self._verified()
        self.assertEqual(self._code(capability="passive-dns-lookup"), "CAPABILITY_NOT_ALLOWED")
        self.assertEqual(self._code(capability="active-scan"), "CAPABILITY_UNKNOWN")
        self.assertEqual(self._code(provider="provider-x"), "PROVIDER_BLOCKED")
        self.assertEqual(self._code(provider="PROVIDER-X"), "PROVIDER_BLOCKED")
        self.assertEqual(self._code(provider="not a provider"), "PROVIDER_INVALID")
        self.assertEqual(self._code(provider="provider-y"), "SCOPE_AUTHORIZED")

    def test_rejection_revokes_and_re_proposal_needs_new_verification(self) -> None:
        self._migrate()
        verified = self._verified()
        rejected, event = self.store.reject("site-a", verified["scope_id"], actor="sam", reason="contract ended",
                                            expected_revision=2, at=T + timedelta(days=2))
        self.assertEqual((rejected["status"], event["event_type"], event["previous_status"]),
                         ("rejected", "rejected", "verified"))
        self.assertEqual(self._code(at=T + timedelta(days=3)), "SCOPE_REJECTED")
        with self.assertRaises(ExternalScopeError):
            self._verify(rejected, at=T + timedelta(days=3))
        again, event = self._propose(revision=3, at=T + timedelta(days=4))
        self.assertEqual((again["status"], again["revision"], event["previous_status"], again["approved_at"]),
                         ("proposed", 4, "rejected", None))
        self.assertEqual(self._code(at=T + timedelta(days=5)), "SCOPE_NOT_VERIFIED")
        history = self.store.list_history("site-a", verified["scope_id"])
        self.assertEqual([item["event_type"] for item in history["items"]], ["proposed", "verified", "rejected", "proposed"])
        self.assertEqual(history["items"][1]["evidence_reference"], "DOC-2026-001")

    def test_revision_conflicts_and_failed_changes_roll_back(self) -> None:
        self._migrate()
        scope, _ = self._propose()
        for revision in (2, 5):
            with self.subTest(revision=revision), self.assertRaises(ExternalScopeError) as raised:
                self._verify(scope, revision=revision)
            self.assertEqual(raised.exception.kind, "conflict")
        with self.assertRaises(ExternalScopeError) as raised:
            self._propose(revision=1)  # a proposed record cannot be proposed again
        self.assertEqual(raised.exception.kind, "conflict")
        verified, _ = self._verify(scope)
        with self.assertRaises(ExternalScopeError) as raised:
            self._verify(scope)  # the stale revision 1
        self.assertEqual(raised.exception.kind, "conflict")
        # A failure inside the transaction leaves the record and history unchanged.
        with patch.object(SqlExternalScopeStore, "_append_event", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.store.reject("site-a", scope["scope_id"], actor="sam", reason="r", expected_revision=2, at=T)
        row = self._rows("SELECT status, revision FROM external_scopes")[0]
        self.assertEqual((row["status"], row["revision"]), ("verified", 2))
        self.assertEqual(self._rows("SELECT COUNT(*) AS n FROM external_scope_events")[0]["n"], 2)
        self.assertTrue(self._guard()["allowed"])
        # Concurrent first proposals: the unique key lets exactly one through.
        with self.assertRaises(IntegrityError):
            with self.database_engine.begin() as connection:
                connection.execute(text(
                    "INSERT INTO external_scopes (scope_id, site_id, scope_type, scope_value, status,"
                    " allowed_capabilities, blocked_providers, retention_days, raw_payload_retention,"
                    " requester_label, reason, revision, principal, created_at, updated_at) VALUES"
                    " ('scp_" + "f" * 32 + "', 'site-a', 'fqdn', 'portal.example.com', 'proposed', '[\"" + CT
                    + "\"]', '[]', 90, 'discard', 'x', 'r', 1, 'api-admin-token', now(), now())"))

    def test_history_is_append_only_and_tampering_is_denied(self) -> None:
        self._migrate()
        verified = self._verified()
        for sql in ("UPDATE external_scope_events SET reason = 'edited'",
                    "DELETE FROM external_scope_events",
                    "TRUNCATE external_scope_events",
                    "DELETE FROM external_scopes"):
            with self.subTest(sql=sql), self.assertRaises(DBAPIError):
                self._exec(sql)
        # A record edited behind the registry's back disagrees with its history.
        self._exec("UPDATE external_scopes SET expires_at = expires_at + interval '300 days'")
        self.assertEqual(self._code(at=verified["expires_at"] + timedelta(days=1)), "SCOPE_RECORD_INCONSISTENT")
        self.assertEqual(self._code(), "SCOPE_RECORD_INCONSISTENT")
        self.assertEqual(self.store.list_scopes(site_id="site-a", now=T)["items"][0]["integrity_state"], "inconsistent")
        with self.assertRaises(ExternalScopeError) as raised:
            self.store.reject("site-a", verified["scope_id"], actor="sam", reason="r", expected_revision=2, at=T)
        self.assertEqual(raised.exception.kind, "conflict")
        # Database constraints refuse a verified record without evidence covering it.
        with self.assertRaises(IntegrityError):
            self._exec("UPDATE external_scopes SET evidence_covers = '[\"other.example.com\"]'::jsonb")
        # Removing the site removes its scope and history through the cascade only.
        self._exec("DELETE FROM sites WHERE site_id = 'site-a'")
        self.assertEqual(self._rows("SELECT COUNT(*) AS n FROM external_scope_events")[0]["n"], 0)


if __name__ == "__main__":
    unittest.main()
