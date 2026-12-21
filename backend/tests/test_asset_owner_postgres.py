"""Gated PostgreSQL tests for site-scoped asset ownership.

Runs with the operator access gate (``OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1``) against a disposable
PostgreSQL server only. Each test creates and drops its own database through the operator fixture.

Each test exercises the integrated product path: the operator fixture migrates its database through every
packaged migration (including ``0025_asset_ownership``) and serves the product application, which
mounts the ownership router with the real ``ownership.manage`` mapping (reviewers and administrators).

``f_browser_standalone_seed`` seeds a disposable, laboratory-declared database for the opt-in real-API asset
ownership browser check in ``frontend/tests/workspaces.browser.mjs`` (``OAW_F_REAL_API=1``; EXPERIMENTAL).
``test_f_browser_seed_contract`` pins what it seeds and the server answers that check relies on.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import stat
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping
from unittest.mock import patch
from urllib.parse import urlsplit

from sqlalchemy import bindparam, create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import ArgumentError, DBAPIError
from sqlalchemy.pool import NullPool

from app import operator_access as oa
from tests import test_operator_access_postgres as operators

MIGRATION = Path(__file__).resolve().parents[1] / "app" / "migration_sql" / "0025_asset_ownership.sql"
KEY = "fixed-replay-key-0001"  # Never produced by key(), which yields owner-key-NNN.


class AssetOwnerPostgresTests(unittest.TestCase):
    """Composes the operator fixture (its own disposable database) without inheriting its tests."""

    def __getattr__(self, name: str) -> Any:
        fixture = self.__dict__.get("pg")
        if fixture is None:
            raise AttributeError(name)
        return getattr(fixture, name)

    def setUp(self) -> None:
        if not operators.ENABLED:
            self.skipTest("requires isolated disposable operator PostgreSQL")
        self.pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(self.pg.doCleanups)
        from app import schema_migrations as migrations

        actual_checks = migrations._actual_check_constraints
        declared = migrations.schema_contract(migrations.discover_migrations()).check_constraints

        def observed_checks(connection):
            checks = actual_checks(connection)
            for table in ("asset_owner_sets", "asset_owner_links", "asset_owner_events"):
                if table in checks and (missing := declared[table] - checks[table]):
                    print(f"asset-owner check mismatch: {table}: missing={sorted(missing)!r}; actual={sorted(checks[table])!r}")
            return checks

        with patch.object(migrations, "_actual_check_constraints", side_effect=observed_checks):
            self.pg.setUp()
        self.addCleanup(self.pg.tearDown)
        # The product application and migrated schema from the fixture; nothing is applied or patched here.
        with self.database_engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, first_seen_at, last_seen_at)
                VALUES ('key-a1', 'asset-a1', 'site-a', 'host-a1', now(), now()),
                       ('key-a2', 'asset-a2', 'site-a', 'host-a2', now(), now()),
                       ('key-b1', 'asset-b1', 'site-b', 'host-b1', now(), now()),
                       ('key-a-shared', 'shared', 'site-a', 'host-shared-a', now(), now()),
                       ('key-b-shared', 'shared', 'site-b', 'host-shared-b', now(), now())
            """))
        self.root = self.admin()
        self.viewer, self.viewer_browser = self.ready_operator(self.root, "vera", site="site-a")
        self.reviewer, self.reviewer_browser = self.ready_operator(self.root, "rita", site="site-a", role="reviewer")
        self.foreign, self.foreign_browser = self.ready_operator(self.root, "fred", site="site-b", role="reviewer")
        self.keys = 0

    # ----- helpers -----------------------------------------------------------

    def key(self) -> str:
        self.keys += 1
        return f"owner-key-{self.keys:012d}"

    def assign(self, browser: Any, owner_id: str, *, role: str = "responsible", revision: int = 0,
               asset: str = "asset-a1", site: str = "site-a", key: str | None = None, reason: str = "On call") -> Any:
        return browser.call("POST", f"/sites/{site}/asset-owners/assign",
                            {"asset_id": asset, "owner_id": owner_id, "role": role, "reason": reason,
                             "expected_revision": revision}, headers={"Idempotency-Key": key or self.key()})

    def change(self, browser: Any, link: str, action: str, revision: int, *, site: str = "site-a",
               key: str | None = None, **fields: Any) -> Any:
        body = {"reason": "Rotation", "expected_revision": revision, **fields}
        return browser.call("POST", f"/sites/{site}/asset-owners/{link}/{action}", body,
                            headers={"Idempotency-Key": key or self.key()})

    def detail(self, browser: Any, asset: str = "asset-a1", site: str = "site-a") -> Any:
        return browser.call("GET", f"/sites/{site}/asset-owners/asset?asset_id={asset}")

    def owner_rows(self) -> list[dict[str, Any]]:
        return self.rows("SELECT * FROM asset_owner_links ORDER BY assigned_at, link_id")

    def asset_rows(self) -> list[dict[str, Any]]:
        return self.rows("SELECT * FROM control_tower_assets ORDER BY asset_key")


class AssetOwnerScopeTests(AssetOwnerPostgresTests):
    def test_assign_list_detail_and_history_use_the_session_actor(self) -> None:
        before = self.asset_rows()
        reply = self.assign(self.reviewer_browser, self.viewer["operator_id"], role="accountable")
        self.assertEqual(reply.status, 200, reply.body)
        self.assertIn("no-store", reply.header("Cache-Control"))
        self.assertFalse(reply.body["replayed"])
        asset = reply.body["asset"]
        self.assertEqual((asset["site_id"], asset["asset_id"], asset["revision"]), ("site-a", "asset-a1", 1))
        self.assertEqual(asset["responsibility"], "accountable")
        [link] = asset["owners"]
        self.assertEqual(link["owner"], {"operator_id": self.viewer["operator_id"], "display_name": "Vera"})
        self.assertEqual(link["assigned_by"], {"operator_id": self.reviewer["operator_id"], "display_name": "Rita"})
        self.assertEqual((link["role"], link["state"], link["eligibility"], link["source"]),
                         ("accountable", "active", "eligible", "operator"))
        self.assertNotIn("username", str(reply.body))

        # A viewer reads; the asset with no owners is unowned at revision 0.
        self.assertEqual(self.detail(self.viewer_browser).body["owners"][0]["link_id"], link["link_id"])
        empty = self.detail(self.viewer_browser, "asset-a2").body
        self.assertEqual((empty["revision"], empty["responsibility"], empty["owners"]), (0, "unowned", []))
        listed = self.viewer_browser.call("GET", "/sites/site-a/asset-owners")
        self.assertEqual((listed.status, listed.body["total"]), (200, 1))
        history = self.viewer_browser.call("GET", "/sites/site-a/asset-owners/history?asset_id=asset-a1")
        [event] = history.body["items"]
        self.assertEqual((event["action"], event["revision"], event["actor"]["operator_id"], event["actor_role"]),
                         ("assigned", 1, self.reviewer["operator_id"], "reviewer"))
        self.assertEqual(self.rows("SELECT actor_id FROM asset_owner_events"),
                         [{"actor_id": self.reviewer["operator_id"]}])
        # Inventory identity is never changed by ownership.
        self.assertEqual(self.asset_rows(), before)

    def test_client_supplied_actors_and_unbounded_input_are_refused(self) -> None:
        owner = self.viewer["operator_id"]
        base = {"asset_id": "asset-a1", "owner_id": owner, "role": "responsible", "reason": "x",
                "expected_revision": 0}
        for body in [{**base, "actor_id": self.root_id()}, {**base, "assigned_by": owner}, {**base, "source": "import"},
                     {**base, "role": "owner"}, {**base, "reason": "r" * 501}, {**base, "asset_id": "a" * 161},
                     {**base, "expected_revision": -1}, {**base, "expected_revision": "0"},
                     {**base, "owner_id": "someone"}, {k: v for k, v in base.items() if k != "reason"}]:
            reply = self.reviewer_browser.call("POST", "/sites/site-a/asset-owners/assign", body,
                                               headers={"Idempotency-Key": self.key()})
            self.assertEqual(reply.status, 422, body)
            self.assertIn("no-store", reply.header("Cache-Control"))
        blank = self.assign(self.reviewer_browser, owner, reason="  \t")
        self.assertEqual((blank.status, blank.code), (400, "invalid_reason"))
        for query in ["limit=101", "offset=10001", "role=owner", "owner_id=x"]:
            self.assertEqual(self.viewer_browser.call("GET", f"/sites/site-a/asset-owners?{query}").status, 422, query)
        self.assertEqual(self.owner_rows(), [])

    def root_id(self) -> str:
        return self.admin_id

    def test_missing_session_csrf_origin_or_idempotency_key_is_refused_before_any_write(self) -> None:
        owner = self.viewer["operator_id"]
        self.assertRefused(self.assign(self.browser(), owner), 401, "authentication_required")
        self.assertRefused(self.browser().call("GET", "/sites/site-a/asset-owners"), 401, "authentication_required")
        body = {"asset_id": "asset-a1", "owner_id": owner, "role": "responsible", "reason": "x",
                "expected_revision": 0}
        path = "/sites/site-a/asset-owners/assign"
        headers = {"Idempotency-Key": KEY}
        self.assertRefused(self.reviewer_browser.call("POST", path, body, csrf=False, headers=headers), 403,
                           "csrf_failed")
        self.assertRefused(self.reviewer_browser.call("POST", path, body, csrf="0" * 64, headers=headers), 403,
                           "csrf_failed")
        self.assertRefused(self.reviewer_browser.call("POST", path, body, origin="https://evil.test",
                                                      headers=headers), 403, "csrf_failed")
        self.assertRefused(self.reviewer_browser.call("POST", path, body, origin=False, headers=headers), 403,
                           "csrf_failed")
        self.assertRefused(self.reviewer_browser.call("POST", path, body), 400, "idempotency_key_required")
        self.assertRefused(self.reviewer_browser.call("POST", path, body, headers={"Idempotency-Key": "short"}), 400,
                           "idempotency_key_required")
        both = self.reviewer_browser.call("POST", path, body, headers={**headers, "X-OpenAssetWatch-Admin-Token": "t"})
        self.assertRefused(both, 400, "ambiguous_principal")
        self.assertEqual(self.owner_rows(), [])

    def test_viewers_and_responders_cannot_manage_and_cannot_list_candidates(self) -> None:
        _, responder = self.ready_operator(self.root, "rosa", site="site-a", role="responder")
        for browser in (self.viewer_browser, responder):
            self.assertRefused(self.assign(browser, self.viewer["operator_id"]), 403, "permission_denied")
            self.assertRefused(browser.call("GET", "/sites/site-a/asset-owners/candidates"), 403, "permission_denied")
        self.assertEqual(self.owner_rows(), [])

    def test_foreign_site_assets_links_and_actors_are_indistinguishable_from_unknown(self) -> None:
        owner = self.viewer["operator_id"]
        link = self.assign(self.reviewer_browser, owner).body["asset"]["owners"][0]["link_id"]
        before = self.owner_rows()
        # A reviewer of another site gets the unknown-site answer for everything on site-a.
        for reply in [self.assign(self.foreign_browser, owner), self.detail(self.foreign_browser),
                      self.foreign_browser.call("GET", "/sites/site-a/asset-owners"),
                      self.foreign_browser.call("GET", "/sites/site-a/asset-owners/history?asset_id=asset-a1"),
                      self.change(self.foreign_browser, link, "remove", 1)]:
            self.assertRefused(reply, 404, None)
        # Site-b's asset and site-a's link are unknown on the other site, with identical bodies.
        unknown = self.detail(self.reviewer_browser, "asset-zz")
        foreign_asset = self.detail(self.reviewer_browser, "asset-b1")
        self.assertRefused(foreign_asset, 404, None)
        self.assertEqual(foreign_asset.body, unknown.body)
        self.assertEqual(self.assign(self.reviewer_browser, owner, asset="asset-b1").body, unknown.body)
        fred_owner = self.foreign["operator_id"]
        cross = self.change(self.foreign_browser, link, "remove", 1, site="site-b")
        missing = self.change(self.foreign_browser, "aol_" + "0" * 32, "remove", 1, site="site-b")
        self.assertRefused(cross, 404, None)
        self.assertEqual(cross.body, missing.body)
        self.assertEqual(self.owner_rows(), before)
        self.assertNotIn(fred_owner, str(self.owner_rows()))

    def test_unknown_foreign_disabled_and_revoked_owners_get_one_identical_refusal(self) -> None:
        disabled, _ = self.ready_operator(self.root, "dora", site="site-a")
        reply = self.root.call("POST", f"/admin/operators/{disabled['operator_id']}/disable",
                               {"expected_revision": disabled["revision"], "reason": "left"})
        self.assertEqual(reply.status, 200, reply.body)
        ungranted = self.create(self.root, "uma")
        refusals = [self.assign(self.reviewer_browser, candidate) for candidate in
                    ("opr_" + "f" * 32, self.foreign["operator_id"], disabled["operator_id"],
                     ungranted["operator_id"], self.admin_id)]
        for refusal in refusals:
            self.assertRefused(refusal, 409, "owner_ineligible")
            self.assertEqual(refusal.body, refusals[0].body)
        self.assertEqual(self.owner_rows(), [])
        audit = self.events("asset-owner-change")
        self.assertEqual({(e["outcome"], e["reason"]) for e in audit}, {("refused", "owner_ineligible")})
        self.assertTrue(all(e["operator_id"] == self.reviewer["operator_id"] and e["site_id"] == "site-a"
                            for e in audit))

    def test_duplicate_owner_second_accountable_and_owner_limit_are_conflicts(self) -> None:
        vera = self.viewer["operator_id"]
        rita = self.reviewer["operator_id"]
        self.assertEqual(self.assign(self.reviewer_browser, vera, role="accountable").status, 200)
        self.assertRefused(self.assign(self.reviewer_browser, vera, role="informed", revision=1), 409,
                           "owner_already_assigned")
        self.assertRefused(self.assign(self.reviewer_browser, rita, role="accountable", revision=1), 409,
                           "accountable_taken")
        self.assertEqual(self.assign(self.reviewer_browser, rita, role="stakeholder", revision=1).status, 200)
        from app import asset_owner_store

        with patch.object(asset_owner_store, "MAX_ACTIVE_OWNERS", 2):
            _, extra = self.ready_operator(self.root, "ivan", site="site-a")
            ivan = self.rows("SELECT operator_id FROM operator_accounts WHERE username = 'ivan'")[0]["operator_id"]
            self.assertRefused(self.assign(self.reviewer_browser, ivan, revision=2), 409, "owner_limit")
        self.assertEqual(len(self.owner_rows()), 2)

    def test_stale_revision_is_refused_without_writing(self) -> None:
        vera = self.viewer["operator_id"]
        rita = self.reviewer["operator_id"]
        link = self.assign(self.reviewer_browser, vera).body["asset"]["owners"][0]["link_id"]
        before = self.owner_rows()
        self.assertRefused(self.assign(self.reviewer_browser, rita, revision=0), 409, "revision_conflict")
        self.assertRefused(self.change(self.reviewer_browser, link, "role", 0, role="informed"), 409,
                           "revision_conflict")
        self.assertRefused(self.change(self.reviewer_browser, link, "remove", 2), 409, "revision_conflict")
        self.assertEqual(self.owner_rows(), before)
        self.assertEqual(len(self.rows("SELECT * FROM asset_owner_events")), 1)

    def test_identical_replay_returns_the_original_receipt_and_a_reused_key_is_refused(self) -> None:
        vera = self.viewer["operator_id"]
        first = self.assign(self.reviewer_browser, vera, key=KEY)
        again = self.assign(self.reviewer_browser, vera, key=KEY)
        self.assertEqual(again.status, 200, again.body)
        self.assertTrue(again.body["replayed"])
        self.assertEqual(again.body["event"], first.body["event"])
        self.assertEqual(len(self.owner_rows()), 1)
        reused = self.assign(self.reviewer_browser, self.reviewer["operator_id"], revision=1, key=KEY)
        self.assertRefused(reused, 409, "idempotency_key_reused")
        # The key belongs to one actor: another manager's request with it is independent.
        _, other = self.ready_operator(self.root, "omar", site="site-a", role="reviewer")
        independent = self.assign(other, self.reviewer["operator_id"], revision=1, key=KEY)
        self.assertEqual(independent.status, 200, independent.body)
        self.assertFalse(independent.body["replayed"])
        self.assertEqual(len(self.rows("SELECT * FROM asset_owner_events")), 2)

    def test_role_change_and_removal_keep_history_and_never_delete(self) -> None:
        vera = self.viewer["operator_id"]
        link = self.assign(self.reviewer_browser, vera).body["asset"]["owners"][0]["link_id"]
        self.assertRefused(self.change(self.reviewer_browser, link, "role", 1, role="responsible"), 409, "no_change")
        changed = self.change(self.reviewer_browser, link, "role", 1, role="accountable")
        self.assertEqual(changed.status, 200, changed.body)
        self.assertEqual(changed.body["asset"]["responsibility"], "accountable")
        removed = self.change(self.reviewer_browser, link, "remove", 2)
        self.assertEqual(removed.status, 200, removed.body)
        self.assertEqual((removed.body["asset"]["owners"], removed.body["asset"]["responsibility"]), ([], "unowned"))
        self.assertRefused(self.change(self.reviewer_browser, link, "remove", 3), 409, "link_not_active")
        self.assertRefused(self.change(self.reviewer_browser, link, "role", 3, role="informed"), 409,
                           "link_not_active")
        kept = self.viewer_browser.call("GET", "/sites/site-a/asset-owners?include_removed=true").body["items"]
        self.assertEqual([(i["link_id"], i["state"]) for i in kept], [(link, "removed")])
        self.assertEqual(self.viewer_browser.call("GET", "/sites/site-a/asset-owners").body["items"], [])
        history = self.viewer_browser.call("GET", "/sites/site-a/asset-owners/history?asset_id=asset-a1").body
        self.assertEqual([(e["action"], e["revision"], e["previous_role"], e["role"]) for e in history["items"]],
                         [("removed", 3, "accountable", "accountable"), ("role_changed", 2, "responsible",
                                                                          "accountable"),
                          ("assigned", 1, None, "responsible")])
        # Re-adding the same operator creates a new link; the removed one stays in history.
        readded = self.assign(self.reviewer_browser, vera, revision=3)
        self.assertNotEqual(readded.body["asset"]["owners"][0]["link_id"], link)
        with self.database_engine.begin() as connection:
            for statement in ("UPDATE asset_owner_events SET reason = 'x'", "DELETE FROM asset_owner_events"):
                with self.assertRaises(Exception):
                    with connection.begin_nested():
                        connection.execute(text(statement))

    def test_revoked_or_disabled_owners_stay_listed_as_ineligible_without_their_identity(self) -> None:
        vera = self.viewer["operator_id"]
        self.assign(self.reviewer_browser, vera, role="accountable")
        current = self.root.call("GET", f"/admin/operators/{vera}").body
        revoked = self.root.call("POST", f"/admin/operators/{vera}/site-grants/site-a/revoke",
                                 {"expected_revision": current["revision"]})
        self.assertEqual(revoked.status, 200, revoked.body)
        detail = self.detail(self.reviewer_browser).body
        [link] = detail["owners"]
        self.assertEqual((link["eligibility"], link["owner"]), ("ineligible", {"operator_id": vera,
                                                                              "display_name": None}))
        self.assertEqual(detail["responsibility"], "accountable_ineligible")
        self.assertNotIn("Vera", str(detail))
        # No automatic reconciliation: the link stays until a manager removes it, and an ineligible owner cannot
        # be given a new role.
        self.assertEqual(self.owner_rows()[0]["state"], "active")
        self.assertRefused(self.change(self.reviewer_browser, link["link_id"], "role", 1, role="informed"), 409,
                           "owner_ineligible")
        removed = self.change(self.reviewer_browser, link["link_id"], "remove", 1)
        self.assertEqual(removed.status, 200, removed.body)
        self.assertEqual(removed.body["asset"]["responsibility"], "unowned")

    def test_actor_names_are_shown_only_while_the_actor_holds_a_grant_on_the_site(self) -> None:
        reply = self.root.call("POST", "/sites/site-a/asset-owners/assign",
                               {"asset_id": "asset-a1", "owner_id": self.viewer["operator_id"], "role": "informed",
                                "reason": "Administrator assignment", "expected_revision": 0},
                               headers={"Idempotency-Key": KEY})
        self.assertEqual(reply.status, 200, reply.body)
        [link] = self.detail(self.viewer_browser).body["owners"]
        self.assertEqual(link["assigned_by"], {"operator_id": self.admin_id, "display_name": None})
        [event] = self.viewer_browser.call("GET", "/sites/site-a/asset-owners/history?asset_id=asset-a1").body["items"]
        self.assertEqual((event["actor"]["display_name"], event["actor_role"]), (None, "administrator"))
        self.assertNotIn("Administrator\"", str(self.detail(self.viewer_browser).raw))

    def test_owner_filter_and_candidates_never_reveal_operators_outside_the_site(self) -> None:
        vera = self.viewer["operator_id"]
        rita = self.reviewer["operator_id"]
        self.assign(self.reviewer_browser, vera)
        self.assign(self.reviewer_browser, rita, asset="asset-a2")
        fred = self.foreign["operator_id"]
        self.assertEqual(self.assign(self.foreign_browser, fred, asset="asset-b1", site="site-b").status, 200)
        everything = self.viewer_browser.call("GET", "/sites/site-a/asset-owners?include_removed=true").body
        self.assertEqual(({i["site_id"] for i in everything["items"]}, everything["total"]), ({"site-a"}, 2))
        self.assertNotIn(fred, str(everything))
        mine =self.viewer_browser.call("GET", f"/sites/site-a/asset-owners?owner_id={vera}").body
        self.assertEqual([i["asset_id"] for i in mine["items"]], ["asset-a1"])
        by_role = self.viewer_browser.call("GET", "/sites/site-a/asset-owners?role=accountable").body
        self.assertEqual(by_role["items"], [])
        foreign = self.viewer_browser.call("GET", f"/sites/site-a/asset-owners?owner_id={self.foreign['operator_id']}")
        unknown = self.viewer_browser.call("GET", f"/sites/site-a/asset-owners?owner_id=opr_{'e' * 32}")
        self.assertEqual((foreign.status, foreign.body), (unknown.status, unknown.body))
        self.assertEqual(foreign.body["items"], [])
        candidates = self.reviewer_browser.call("GET", "/sites/site-a/asset-owners/candidates")
        self.assertEqual(candidates.status, 200, candidates.body)
        self.assertIn("no-store", candidates.header("Cache-Control"))
        listed = {c["operator_id"]: c for c in candidates.body["items"]}
        self.assertEqual(set(listed), {vera, rita})
        self.assertEqual(listed[vera], {"operator_id": vera, "display_name": "Vera", "site_role": "viewer"})
        self.assertNotIn("fred", str(candidates.body).lower())
        self.assertNotIn(self.admin_id, str(candidates.body))

    def test_one_asset_id_on_two_sites_keeps_separate_owners_revisions_and_history(self) -> None:
        vera, fred = self.viewer["operator_id"], self.foreign["operator_id"]
        self.assertEqual(self.assign(self.reviewer_browser, vera, asset="shared", role="accountable").status, 200)
        b = self.assign(self.foreign_browser, fred, asset="shared", site="site-b", role="informed")
        self.assertEqual(b.status, 200, b.body)
        self.assertEqual(b.body["asset"]["revision"], 1, "Each site counts its own revision.")
        a = self.detail(self.viewer_browser, "shared").body
        self.assertEqual(([o["owner"]["operator_id"] for o in a["owners"]], a["revision"], a["responsibility"]),
                         ([vera], 1, "accountable"))
        history = self.viewer_browser.call("GET", "/sites/site-a/asset-owners/history?asset_id=shared").body
        self.assertEqual(([e["owner"]["operator_id"] for e in history["items"]], history["total"]), ([vera], 1))
        listed = self.viewer_browser.call("GET", "/sites/site-a/asset-owners?asset_id=shared").body
        self.assertEqual([i["owner"]["operator_id"] for i in listed["items"]], [vera])
        # A site-a link id cannot be acted on through site-b even though the asset id exists there.
        link = a["owners"][0]["link_id"]
        self.assertRefused(self.change(self.foreign_browser, link, "remove", 1, site="site-b"), 404, None)
        self.assertEqual(self.detail(self.viewer_browser, "shared").body["owners"][0]["state"], "active")

    def test_concurrent_writes_with_one_revision_commit_exactly_once(self) -> None:
        owners = [self.viewer["operator_id"], self.reviewer["operator_id"]]
        replies: list[Any] = [None, None]
        barrier = threading.Barrier(2)

        def run(index: int) -> None:
            barrier.wait()
            replies[index] = self.assign(self.reviewer_browser, owners[index], role="accountable")

        threads = [threading.Thread(target=run, args=(i,)) for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(sorted(r.status for r in replies), [200, 409], [r.body for r in replies])
        self.assertEqual([r.code for r in replies if r.status == 409], ["revision_conflict"])
        # The per-asset lock refused the loser in the ordinary revision check, not a constraint backstop.
        self.assertEqual([e["reason"] for e in self.events("asset-owner-change")], ["revision_conflict"])
        self.assertEqual(len(self.owner_rows()), 1)
        self.assertEqual(self.rows("SELECT revision FROM asset_owner_sets"), [{"revision": 1}])

    def test_the_asset_lock_holds_a_second_writer_until_the_first_commits(self) -> None:
        """Once the asset's revision row exists, only its row lock keeps two writers apart.

        Each writer pauses just after taking the lock. With the lock, the second cannot reach the pause, the first
        times out alone and commits, and the second then fails the ordinary revision check. Without the lock both
        pause together, overlap, and only a constraint backstop could stop the second.
        """

        from app import asset_owner_store

        self.assertEqual(self.assign(self.reviewer_browser, self.foreign_id_on_a(), role="informed").status, 200)
        original = asset_owner_store.SqlAssetOwnerStore._lock_set
        pause = threading.Barrier(2)

        def held(connection: Any, site_id: str, asset_id: str) -> int:
            revision = original(connection, site_id, asset_id)
            try:
                pause.wait(timeout=3)
            except threading.BrokenBarrierError:
                pass
            return revision

        owners = [self.viewer["operator_id"], self.reviewer["operator_id"]]
        replies: list[Any] = [None, None]

        def run(index: int) -> None:
            replies[index] = self.assign(self.reviewer_browser, owners[index], revision=1)

        with patch.object(asset_owner_store.SqlAssetOwnerStore, "_lock_set", staticmethod(held)):
            threads = [threading.Thread(target=run, args=(i,)) for i in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
        self.assertEqual(sorted(r.status for r in replies), [200, 409], [r.body for r in replies])
        self.assertEqual([r.code for r in replies if r.status == 409], ["revision_conflict"])
        self.assertEqual([e["reason"] for e in self.events("asset-owner-change")], ["revision_conflict"])
        self.assertEqual(self.rows("SELECT revision FROM asset_owner_sets"), [{"revision": 2}])

    def foreign_id_on_a(self) -> str:
        """A third operator granted on site-a, so the warm-up owner differs from both racers."""

        return self.ready_operator(self.root, "wren", site="site-a")[0]["operator_id"]

    def test_a_failure_after_the_event_rolls_the_whole_change_back(self) -> None:
        from app import asset_owner_store

        original = asset_owner_store.SqlAssetOwnerStore._bump_set

        def broken(*args: Any, **kwargs: Any) -> None:
            original(*args, **kwargs)
            raise RuntimeError("synthetic failure after every write")

        with patch.object(asset_owner_store.SqlAssetOwnerStore, "_bump_set", broken):
            reply = self.assign(self.reviewer_browser, self.viewer["operator_id"])
        self.assertEqual(reply.status, 500)
        self.assertEqual((self.owner_rows(), self.rows("SELECT * FROM asset_owner_events"),
                          self.rows("SELECT * FROM asset_owner_sets")), ([], [], []))

    def test_the_store_rechecks_the_actor_inside_the_write_transaction(self) -> None:
        from app.asset_owner_store import AssetOwnerError, SqlAssetOwnerStore

        session = self.rows("SELECT session_id FROM operator_sessions WHERE operator_id = :o AND revoked_at IS NULL",
                            o=self.reviewer["operator_id"])[0]["session_id"]
        context = {"operator_id": self.reviewer["operator_id"], "session_id": session, "site_id": "site-a",
                   "administrator": False}
        current = self.root.call("GET", f"/admin/operators/{self.reviewer['operator_id']}").body
        self.root.call("POST", f"/admin/operators/{self.reviewer['operator_id']}/site-grants/site-a/revoke",
                       {"expected_revision": current["revision"]})
        with self.assertRaises(AssetOwnerError) as refused:
            SqlAssetOwnerStore(context).assign(asset_id="asset-a1", owner_id=self.viewer["operator_id"],
                                               role="informed", reason="stale context", expected_revision=0,
                                               idempotency_key=KEY)
        self.assertEqual(refused.exception.status, 404)
        self.assertEqual(self.owner_rows(), [])

    def store_context(self, operator: dict[str, Any]) -> dict[str, Any]:
        session = self.rows("SELECT session_id FROM operator_sessions WHERE operator_id = :o AND revoked_at IS NULL"
                            " ORDER BY created_at DESC", o=operator["operator_id"])[0]["session_id"]
        return {"operator_id": operator["operator_id"], "session_id": session, "site_id": "site-a",
                "administrator": False}

    def test_the_store_refuses_a_granted_role_without_the_manage_permission(self) -> None:
        from app.asset_owner_store import AssetOwnerError, SqlAssetOwnerStore

        for operator in (self.viewer, self.ready_operator(self.root, "rosa", site="site-a", role="responder")[0]):
            with self.assertRaises(AssetOwnerError) as refused:
                SqlAssetOwnerStore(self.store_context(operator)).assign(
                    asset_id="asset-a1", owner_id=self.viewer["operator_id"], role="informed", reason="bypass",
                    expected_revision=0, idempotency_key=KEY)
            self.assertEqual(refused.exception.status, 404)
        self.assertEqual(self.owner_rows(), [])

    def test_the_store_refuses_a_session_that_signed_out(self) -> None:
        from app.asset_owner_store import AssetOwnerError, SqlAssetOwnerStore

        context = self.store_context(self.reviewer)
        self.assertEqual(self.reviewer_browser.call("POST", "/auth/logout").status, 204)
        with self.assertRaises(AssetOwnerError):
            SqlAssetOwnerStore(context).assign(asset_id="asset-a1", owner_id=self.viewer["operator_id"],
                                               role="informed", reason="after logout", expected_revision=0,
                                               idempotency_key=KEY)
        self.assertEqual(self.owner_rows(), [])

    # ----- a session that expires while its write waits for the ownership set lock ------------------------------

    # (expiry, asset, manager): each subcase uses its own fresh reviewer session and its own asset.
    EXPIRY_SUBCASES = (("idle", "asset-a1", "iris"), ("absolute", "asset-a2", "abel"))
    _SET_LOCK_WAITER = """
        SELECT pid FROM pg_stat_activity
        WHERE datname = current_database() AND wait_event_type = 'Lock' AND :holder = ANY(pg_blocking_pids(pid))
          AND strpos(query, 'FROM asset_owner_sets') > 0 AND strpos(query, 'FOR UPDATE') > 0
    """

    def ownership_state(self) -> dict[str, list[dict[str, Any]]]:
        return {"sets": self.rows("SELECT * FROM asset_owner_sets ORDER BY site_id, asset_id"),
                "links": self.rows("SELECT * FROM asset_owner_links ORDER BY link_id"),
                "events": self.rows("SELECT * FROM asset_owner_events ORDER BY event_id")}

    def lock_waiters(self) -> int:
        return self.rows("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database()"
                         " AND wait_event_type = 'Lock'")[0]["n"]

    def seeded_manager(self, name: str, asset: str) -> tuple[Any, dict[str, Any], dict[str, Any]]:
        """A fresh site-a reviewer who assigned ``asset`` with ``KEY``: its browser, store context and receipt."""

        manager, browser = self.ready_operator(self.root, name, site="site-a", role="reviewer")
        seeded = self.assign(browser, self.viewer["operator_id"], role="accountable", asset=asset, key=KEY,
                             reason="Seeded")
        self.assertEqual((seeded.status, seeded.body["replayed"]), (200, False), seeded.body)
        [session] = self.rows("SELECT session_id FROM operator_sessions WHERE token_digest = :d AND revoked_at IS NULL",
                              d=oa.token_digest(browser.session_cookie))
        context = {"operator_id": manager["operator_id"], "session_id": session["session_id"], "site_id": "site-a",
                   "administrator": False}
        return browser, context, seeded.body

    def expire_while_waiting_for_the_set_lock(self, browser: Any, expiry: str, asset: str,
                                              call: Any) -> dict[str, Any]:
        """Run the store ``call`` while another transaction holds the asset's ``asset_owner_sets`` row lock.

        The session is made to expire (idle or absolute) 3 seconds ahead on the database clock. The lock is released
        only once the worker has passed its real initial authority check, PostgreSQL shows it waiting on the holder's
        set row lock, and the database clock is past the session's expiry. No clock is mocked: ``_authorize`` is only
        observed, never replaced.
        """

        from app.asset_owner_store import SqlAssetOwnerStore

        digest = oa.token_digest(browser.session_cookie)
        original = SqlAssetOwnerStore._authorize
        authorized = threading.Event()
        roles: list[str] = []
        outcome: dict[str, Any] = {}
        kind = {"idle": "idle_expires_at < expires_at", "absolute": "idle_expires_at = expires_at"}[expiry]

        def observed(store: Any, connection: Any) -> str:
            role = original(store, connection)
            roles.append(role)
            authorized.set()
            return role

        def run() -> None:
            try:
                outcome["result"] = call()
            except BaseException as error:  # reported to the test thread, never swallowed
                outcome["error"] = error

        thread = threading.Thread(target=run, name=f"expiring-{expiry}-waiter", daemon=True)
        holder = self.database_engine.connect()
        try:
            held = holder.begin()
            holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
            holder.execute(text("SELECT revision FROM asset_owner_sets WHERE site_id = 'site-a' AND asset_id = :a"
                                " FOR UPDATE"), {"a": asset}).scalar_one()
            self.expiring(browser, expiry, within=timedelta(seconds=3))
            with patch.object(SqlAssetOwnerStore, "_authorize", observed):
                thread.start()
                if not authorized.wait(10):
                    self.fail(f"setup: the worker never passed its initial authority check: {outcome!r}")
                self.assertEqual(roles, ["reviewer"], "setup: the initial authority check is the reviewer's")
                deadline = time.monotonic() + 15
                while not self.rows(self._SET_LOCK_WAITER, holder=holder_pid):
                    if not thread.is_alive() or time.monotonic() > deadline:
                        self.fail(f"setup: the authorized worker never waited on the held set lock: {outcome!r}")
                    time.sleep(0.02)
                deadline = time.monotonic() + 15
                while True:
                    [session] = self.rows(f"""
                        SELECT LEAST(expires_at, idle_expires_at) <= clock_timestamp() AS expired, {kind} AS kind,
                               revoked_at IS NULL AS unrevoked
                        FROM operator_sessions WHERE token_digest = :d""", d=digest)
                    self.assertTrue(session["kind"] and session["unrevoked"], f"setup: {expiry} expiry only: {session}")
                    if session["expired"]:
                        break
                    if time.monotonic() > deadline:
                        self.fail("setup: the session never expired on the database clock")
                    time.sleep(0.05)
                # Still waiting on the set lock, with the session now expired by PostgreSQL's own clock.
                self.assertTrue(thread.is_alive() and self.rows(self._SET_LOCK_WAITER, holder=holder_pid),
                                f"setup: the worker stopped waiting before the release: {outcome!r}")
                held.rollback()
                thread.join(30)
                self.assertFalse(thread.is_alive(), "the worker did not finish after the set lock was released")
        finally:
            holder.close()
            if thread.is_alive():
                thread.join(30)
        self.assertFalse(thread.is_alive(), "cleanup: the worker thread is still running")
        self.assertEqual(self.lock_waiters(), 0, "cleanup: a lock wait outlived the test")
        return outcome

    def assertExpiredWaiterRefused(self, outcome: dict[str, Any]) -> None:
        from app.asset_owner_store import AssetOwnerError

        if "result" in outcome:
            result = outcome["result"]
            self.fail(f"expired session answered after waiting for the set lock: replayed={result['replayed']}"
                      f" action={result['event']['action']} revision={result['event']['revision']}")
        error = outcome.get("error")
        self.assertIsInstance(error, AssetOwnerError, repr(error))
        self.assertEqual((error.status, error.code), (404, None), error.detail)

    def test_session_expiry_while_waiting_for_ownership_set_lock_refuses_mutation(self) -> None:
        from app.asset_owner_store import SqlAssetOwnerStore

        for expiry, asset, name in self.EXPIRY_SUBCASES:
            with self.subTest(expiry=expiry):
                browser, context, seeded = self.seeded_manager(name, asset)
                before = self.ownership_state()
                self.assertEqual(seeded["asset"]["revision"], 1)

                def mutate(context: dict[str, Any] = context, asset: str = asset) -> dict[str, Any]:
                    return SqlAssetOwnerStore(context).assign(
                        asset_id=asset, owner_id=self.reviewer["operator_id"], role="informed",
                        reason="Expired waiter", expected_revision=1, idempotency_key=self.key())

                self.assertExpiredWaiterRefused(self.expire_while_waiting_for_the_set_lock(browser, expiry, asset,
                                                                                           mutate))
                self.assertEqual(self.ownership_state(), before)

    def test_session_expiry_while_waiting_for_ownership_set_lock_refuses_replay(self) -> None:
        from app.asset_owner_store import SqlAssetOwnerStore

        for expiry, asset, name in self.EXPIRY_SUBCASES:
            with self.subTest(expiry=expiry):
                browser, context, seeded = self.seeded_manager(name, asset)

                def replay(context: dict[str, Any] = context, asset: str = asset) -> dict[str, Any]:
                    return SqlAssetOwnerStore(context).assign(
                        asset_id=asset, owner_id=self.viewer["operator_id"], role="accountable", reason="Seeded",
                        expected_revision=0, idempotency_key=KEY)

                # While the session is live, the identical request really is a replay of the seeded receipt.
                live = replay()
                self.assertEqual((live["replayed"], live["event"]), (True, seeded["event"]))
                before = self.ownership_state()
                self.assertExpiredWaiterRefused(self.expire_while_waiting_for_the_set_lock(browser, expiry, asset,
                                                                                           replay))
                self.assertEqual(self.ownership_state(), before)

    # ----- a session that expires while its change waits for the target owner's or link's row lock -------------

    # Exactly the statements of ``_owner_eligible`` and ``_locked_link``, as PostgreSQL reports the waiting query.
    _OWNER_LOCK_SQL = ("FROM operator_accounts a", "JOIN operator_site_grants g", "FOR SHARE OF a, g")
    _LINK_LOCK_SQL = ("SELECT * FROM asset_owner_links WHERE link_id", "FOR UPDATE")
    _TARGET_LOCK_WAITER = """
        SELECT query FROM pg_stat_activity
        WHERE datname = current_database() AND pid = :worker AND wait_event_type = 'Lock'
          AND :holder = ANY(pg_blocking_pids(pid))
    """

    def fresh_asset(self, asset_id: str) -> str:
        with self.database_engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, first_seen_at, last_seen_at)
                VALUES (:key, :asset, 'site-a', :host, now(), now())
            """), {"key": f"key-{asset_id}", "asset": asset_id, "host": f"host-{asset_id}"})
        return asset_id

    def expire_while_waiting_for_a_target_lock(self, browser: Any, expiry: str, asset: str, lock_sql: str,
                                               lock_params: dict[str, Any], waiting_sql: tuple[str, ...],
                                               call: Any) -> dict[str, Any]:
        """Run the store ``call`` while another transaction holds one target row the change itself must lock.

        The holder locks ``lock_sql`` (the owner's account and grant, or the link), never the ownership set or the
        actor's own rows. The session is made to expire (idle or absolute) 3 seconds ahead on the database clock. The
        lock is released only once the worker has passed both its real initial and post-set authority checks,
        PostgreSQL shows that worker's ``waiting_sql`` statement blocked by the holder, and the database clock is past
        the session's expiry. ``_authorize`` and ``_bump_set`` are observed, never replaced; no clock is mocked.

        Returns the worker's outcome, every authority check in order, and what the worker's own transaction held
        just after its revision bump (the uncommitted write the final check must roll back).
        """

        from app.asset_owner_store import AssetOwnerError, SqlAssetOwnerStore

        digest = oa.token_digest(browser.session_cookie)
        original_authorize, original_bump = SqlAssetOwnerStore._authorize, SqlAssetOwnerStore._bump_set
        reauthorized = threading.Event()
        checks: list[tuple[Any, ...]] = []
        bumped: list[dict[str, Any]] = []
        worker: list[int] = []
        outcome: dict[str, Any] = {"checks": checks, "bumped": bumped}
        kind = {"idle": "idle_expires_at < expires_at", "absolute": "idle_expires_at = expires_at"}[expiry]

        def observed_authorize(store: Any, connection: Any) -> str:
            try:
                role = original_authorize(store, connection)
            except AssetOwnerError as error:
                checks.append(("refused", error.status, error.code))
                raise
            checks.append(("authorized", role))
            if len(checks) == 1:
                worker.append(connection.execute(text("SELECT pg_backend_pid()")).scalar_one())
            if len(checks) == 2:
                reauthorized.set()
            return role

        def observed_bump(store: Any, connection: Any, site_id: str, asset_id: str, revision: int, at: Any) -> None:
            original_bump(store, connection, site_id, asset_id, revision, at)
            event = connection.execute(text("""
                SELECT e.revision, e.action, e.link_id, e.owner_id, e.role, s.revision AS set_revision
                FROM asset_owner_events e JOIN asset_owner_sets s ON s.site_id = e.site_id AND s.asset_id = e.asset_id
                WHERE e.site_id = :site_id AND e.asset_id = :asset_id AND e.revision = :revision
            """), {"site_id": site_id, "asset_id": asset_id, "revision": revision}).mappings().one()
            link = connection.execute(text("SELECT role, state FROM asset_owner_links WHERE link_id = :l"),
                                      {"l": event["link_id"]}).mappings().one()
            bumped.append({**event, "link_role": link["role"], "link_state": link["state"]})

        def run() -> None:
            try:
                outcome["result"] = call()
            except BaseException as error:  # reported to the test thread, never swallowed
                outcome["error"] = error

        thread = threading.Thread(target=run, name=f"expiring-{expiry}-target-waiter", daemon=True)
        holder = self.database_engine.connect()
        try:
            held = holder.begin()
            holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
            self.assertEqual(len(holder.execute(text(lock_sql), lock_params).all()), 1, "setup: one target row held")
            self.expiring(browser, expiry, within=timedelta(seconds=3))
            with patch.object(SqlAssetOwnerStore, "_authorize", observed_authorize), \
                    patch.object(SqlAssetOwnerStore, "_bump_set", observed_bump):
                thread.start()
                if not reauthorized.wait(10):
                    self.fail(f"setup: the worker never passed its post-set authority check: {outcome!r}")
                deadline = time.monotonic() + 15
                while not (waiting := self.rows(self._TARGET_LOCK_WAITER, worker=worker[0], holder=holder_pid)):
                    if not thread.is_alive() or time.monotonic() > deadline:
                        self.fail(f"setup: the authorized worker never waited on the held target row: {outcome!r}")
                    time.sleep(0.02)
                [query] = [row["query"] for row in waiting]
                self.assertTrue(all(part in query for part in waiting_sql), f"setup: waiting on another lock: {query}")
                self.assertEqual(checks, [("authorized", "reviewer")] * 2,
                                 "setup: exactly the initial and post-set checks passed before the wait")
                self.assertEqual(bumped, [], "setup: nothing was written before the wait")
                outcome["waiting_query"] = " ".join(query.split())
                deadline = time.monotonic() + 15
                while True:
                    [session] = self.rows(f"""
                        SELECT LEAST(expires_at, idle_expires_at) <= clock_timestamp() AS expired, {kind} AS kind,
                               revoked_at IS NULL AS unrevoked
                        FROM operator_sessions WHERE token_digest = :d""", d=digest)
                    self.assertTrue(session["kind"] and session["unrevoked"], f"setup: {expiry} expiry only: {session}")
                    if session["expired"]:
                        break
                    if time.monotonic() > deadline:
                        self.fail("setup: the session never expired on the database clock")
                    time.sleep(0.05)
                # Still blocked by the holder on that statement, with the session now expired by PostgreSQL's clock.
                self.assertTrue(thread.is_alive() and self.rows(self._TARGET_LOCK_WAITER, worker=worker[0],
                                                                holder=holder_pid),
                                f"setup: the worker stopped waiting before the release: {outcome!r}")
                held.rollback()
                thread.join(30)
                self.assertFalse(thread.is_alive(), "the worker did not finish after the target lock was released")
        finally:
            holder.close()
            if thread.is_alive():
                thread.join(30)
        self.assertFalse(thread.is_alive(), "cleanup: the worker thread is still running")
        self.assertEqual(self.lock_waiters(), 0, "cleanup: a lock wait outlived the test")
        return outcome

    def assertExpiredWriterRolledBack(self, outcome: dict[str, Any], written: dict[str, Any]) -> None:
        """The change really wrote its link, event and revision, then the final check refused and rolled back."""

        self.assertExpiredWaiterRefused(outcome)
        self.assertEqual(outcome["checks"], [("authorized", "reviewer"), ("authorized", "reviewer"),
                                             ("refused", 404, None)])
        self.assertEqual(outcome["bumped"], [written], "the refused change had written exactly this, uncommitted")

    # (expiry, asset, manager, target owner): fresh reviewer, owner and asset per subcase.
    TARGET_OWNER_SUBCASES = (("idle", "asset-to-idle", "olive", "oscar"),
                             ("absolute", "asset-to-absolute", "otis", "opal"))

    def test_session_expiry_while_waiting_for_target_owner_lock_refuses_assignment(self) -> None:
        from app.asset_owner_store import SqlAssetOwnerStore

        for expiry, asset, name, owner_name in self.TARGET_OWNER_SUBCASES:
            with self.subTest(expiry=expiry):
                owner = self.ready_operator(self.root, owner_name, site="site-a")[0]["operator_id"]
                browser, context, seeded = self.seeded_manager(name, self.fresh_asset(asset))
                self.assertNotEqual(owner, context["operator_id"])
                self.assertEqual((seeded["asset"]["revision"], [o["owner"]["operator_id"] for o in
                                                                seeded["asset"]["owners"]]),
                                 (1, [self.viewer["operator_id"]]))
                before = self.ownership_state()

                def assign(context: dict[str, Any] = context, asset: str = asset,
                           owner: str = owner) -> dict[str, Any]:
                    return SqlAssetOwnerStore(context).assign(
                        asset_id=asset, owner_id=owner, role="responsible", reason="Expired target waiter",
                        expected_revision=1, idempotency_key=self.key())

                outcome = self.expire_while_waiting_for_a_target_lock(
                    browser, expiry, asset,
                    """SELECT a.operator_id FROM operator_accounts a
                       JOIN operator_site_grants g ON g.operator_id = a.operator_id AND g.site_id = 'site-a'
                       WHERE a.operator_id = :o AND a.status = 'active' FOR UPDATE OF a, g""",
                    {"o": owner}, self._OWNER_LOCK_SQL, assign)
                [written] = outcome["bumped"] or [None]
                self.assertIsNotNone(written, outcome)
                self.assertTrue(written["link_id"].startswith("aol_"))
                self.assertExpiredWriterRolledBack(outcome, {
                    "revision": 2, "action": "assigned", "link_id": written["link_id"], "owner_id": owner,
                    "role": "responsible", "set_revision": 2, "link_role": "responsible", "link_state": "active"})
                self.assertEqual(self.ownership_state(), before)

    # (expiry, action, asset, manager): fresh reviewer, seeded link and asset per subcase.
    TARGET_LINK_SUBCASES = (("idle", "role", "asset-tl-idle-role", "lena"),
                            ("absolute", "role", "asset-tl-absolute-role", "liam"),
                            ("idle", "remove", "asset-tl-idle-remove", "lola"),
                            ("absolute", "remove", "asset-tl-absolute-remove", "luke"))

    def test_session_expiry_while_waiting_for_target_link_lock_refuses_role_change_and_removal(self) -> None:
        from app.asset_owner_store import SqlAssetOwnerStore

        vera = self.viewer["operator_id"]
        for expiry, action, asset, name in self.TARGET_LINK_SUBCASES:
            with self.subTest(expiry=expiry, action=action):
                browser, context, seeded = self.seeded_manager(name, self.fresh_asset(asset))
                [link] = seeded["asset"]["owners"]
                self.assertEqual((seeded["asset"]["revision"], link["role"], link["state"],
                                  link["owner"]["operator_id"]), (1, "accountable", "active", vera))
                link_id = link["link_id"]
                before = self.ownership_state()

                def change(context: dict[str, Any] = context, link_id: str = link_id,
                           action: str = action) -> dict[str, Any]:
                    store = SqlAssetOwnerStore(context)
                    if action == "role":  # accountable -> responsible: a real change no other owner contests
                        return store.change_role(link_id=link_id, role="responsible", reason="Expired link waiter",
                                                 expected_revision=1, idempotency_key=self.key())
                    return store.remove(link_id=link_id, reason="Expired link waiter", expected_revision=1,
                                        idempotency_key=self.key())

                outcome = self.expire_while_waiting_for_a_target_lock(
                    browser, expiry, asset,
                    "SELECT link_id FROM asset_owner_links WHERE link_id = :l AND state = 'active' FOR UPDATE",
                    {"l": link_id}, self._LINK_LOCK_SQL, change)
                written = {"revision": 2, "link_id": link_id, "owner_id": vera, "set_revision": 2}
                written.update({"action": "role_changed", "role": "responsible", "link_role": "responsible",
                                "link_state": "active"} if action == "role" else
                               {"action": "removed", "role": "accountable", "link_role": "accountable",
                                "link_state": "removed"})
                self.assertExpiredWriterRolledBack(outcome, written)
                self.assertEqual(self.ownership_state(), before)

    def test_a_replay_after_later_changes_still_returns_the_original_receipt(self) -> None:
        vera = self.viewer["operator_id"]
        first = self.assign(self.reviewer_browser, vera, key=KEY)
        self.assertEqual(self.assign(self.reviewer_browser, self.reviewer["operator_id"], revision=1).status, 200)
        again = self.assign(self.reviewer_browser, vera, key=KEY)
        self.assertEqual((again.status, again.body["replayed"]), (200, True), again.body)
        self.assertEqual(again.body["event"], first.body["event"])
        self.assertEqual(again.body["asset"]["revision"], 2)
        self.assertEqual(len(self.owner_rows()), 2)

    def test_an_asset_that_returns_with_the_same_id_starts_clean_and_can_be_owned(self) -> None:
        self.assign(self.reviewer_browser, self.viewer["operator_id"], role="accountable", reason="First life", key=KEY)
        with self.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM control_tower_assets WHERE asset_id = 'asset-a1'"))
            connection.execute(text("""
                INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, first_seen_at, last_seen_at)
                VALUES ('key-a1-again', 'asset-a1', 'site-a', 'host-a1', now(), now())
            """))
        reborn = self.detail(self.viewer_browser).body
        self.assertEqual((reborn["owners"], reborn["responsibility"], reborn["revision"]), ([], "unowned", 1))
        empty = self.viewer_browser.call("GET", "/sites/site-a/asset-owners/history?asset_id=asset-a1").body
        self.assertEqual((empty["items"], empty["total"]), ([], 0))
        # A lost-ack retry from a deleted incarnation cannot expose its old event or attach it to the new asset.
        replay = self.assign(self.reviewer_browser, self.viewer["operator_id"], role="accountable",
                             reason="First life", key=KEY)
        self.assertRefused(replay, 409, "idempotency_key_reused")
        self.assertNotIn("First life", str(replay.body))
        self.assertEqual(self.owner_rows(), [])
        again = self.assign(self.reviewer_browser, self.reviewer["operator_id"], revision=1, reason="Second life")
        self.assertEqual(again.status, 200, again.body)
        history = self.viewer_browser.call("GET", "/sites/site-a/asset-owners/history?asset_id=asset-a1").body
        self.assertEqual([(e["revision"], e["reason"]) for e in history["items"]], [(2, "Second life")])
        self.assertNotIn("First life", str(history))
        self.assertEqual(len(self.rows("SELECT * FROM asset_owner_events")), 2, "Earlier history stays recorded.")

    def test_deleting_an_asset_removes_its_links_but_retains_the_audit_history(self) -> None:
        self.assign(self.reviewer_browser, self.viewer["operator_id"])
        with self.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM control_tower_assets WHERE asset_id = 'asset-a1'"))
        self.assertEqual(self.owner_rows(), [])
        self.assertEqual(len(self.rows("SELECT * FROM asset_owner_events WHERE asset_id = 'asset-a1'")), 1)
        self.assertRefused(self.detail(self.viewer_browser), 404, None)

    def test_f_browser_seed_contract(self) -> None:
        """The standalone real-API ownership browser seed, run end to end against this fixture's mounted application.

        Pins the records, roles and server answers ``workspaces.browser.mjs`` relies on with ``OAW_F_REAL_API=1``.
        """
        frontend = "http://127.0.0.1:3313"
        database_url = self.database_engine.url.render_as_string(hide_password=False)
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)

        # Keep the shared synthetic credential in memory; rotate through the
        # mounted API to a fresh test-local passphrase before relaying it.
        administrator_password = secrets.token_urlsafe(32)
        changed = self.root.call("POST", "/auth/password", {
            "current_password": operators.ADMIN_PASSWORD, "new_password": administrator_password})
        self.assertEqual(changed.status, 200)

        def seeded() -> dict[str, list[dict[str, Any]]]:
            return {
                "sites": self.rows("SELECT site_id FROM sites WHERE site_id LIKE 'f-browser-%' ORDER BY site_id"),
                "assets": self.rows("SELECT site_id, asset_id FROM control_tower_assets"
                                    " WHERE site_id LIKE 'f-browser-%' ORDER BY site_id, asset_id"),
                "accounts": self.rows("SELECT username FROM operator_accounts WHERE username LIKE 'f-%' ORDER BY username"),
                "links": self.rows("SELECT * FROM asset_owner_links WHERE site_id LIKE 'f-browser-%' ORDER BY link_id"),
                "events": self.rows("SELECT * FROM asset_owner_events WHERE site_id LIKE 'f-browser-%' ORDER BY event_id"),
            }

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
        env = {F_BROWSER_STANDALONE_FLAG: "1", "DATABASE_URL": database_url, "OAW_F_API_BASE": self.server.base,
               "OAW_F_FRONTEND_ORIGIN": frontend, "OAW_F_ADMINISTRATOR": "admin", "OAW_F_SEED_DIR": str(first)}

        def standalone(**overrides: str) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err), \
                    patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: f"{operators.ORIGIN},{frontend}"}):
                code = f_browser_standalone_seed({**env, **overrides})
            return code, out.getvalue(), err.getvalue()

        # Refused before any change: no opt-in, or a non-loopback or non-http API, frontend or database.
        empty = seeded()
        self.assertEqual(empty, {key: [] for key in empty})
        foreign_database = make_url(database_url).set(host="db.invalid").render_as_string(hide_password=False)
        for overrides in ({F_BROWSER_STANDALONE_FLAG: "0"}, {F_BROWSER_STANDALONE_FLAG: "true"},
                          {"OAW_F_API_BASE": "http://192.0.2.1:8000"}, {"OAW_F_API_BASE": "https://127.0.0.1:8000"},
                          {"OAW_F_API_BASE": "http://127.0.0.1"}, {"OAW_F_FRONTEND_ORIGIN": operators.ORIGIN},
                          {"OAW_F_FRONTEND_ORIGIN": frontend + "/path"}, {"OAW_F_FRONTEND_ORIGIN": "http://user@127.0.0.1:3313"},
                          {"DATABASE_URL": foreign_database}, {"OAW_F_SEED_DIR": str(first / "missing")},
                          {"OAW_F_SEED_DIR": "relative-seed"}, {"OAW_F_ADMINISTRATOR": ""}):
            with self.subTest(refused=overrides):
                code, out, err = standalone(**overrides)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("nothing was changed", err)
                for password in (operators.ADMIN_PASSWORD, administrator_password):
                    self.assertFalse(password in err, "a credential appeared in diagnostics")
        self.assertEqual(seeded(), empty)
        self.assertEqual(sorted(path.name for path in first.iterdir()), ["administrator-password"])

        code, out, err = standalone()
        self.assertEqual((code, err), (0, ""), err)
        manifest_path, credentials_path = first / "manifest.json", first / "credentials.json"
        manifest_bytes = manifest_path.read_bytes()
        self.assertEqual(json.loads(out), {"result": "seeded", "contract": F_BROWSER_SEED_CONTRACT,
                                           "manifest": str(manifest_path),
                                           "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                                           "credentials": str(credentials_path)})
        for path in (manifest_path, credentials_path):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path.name)
        credentials = json.loads(credentials_path.read_text("utf-8"))
        self.assertEqual({role: entry["username"] for role, entry in credentials.items()},
                         {"administrator": "admin", **F_BROWSER_ROLES})
        self.assertTrue(credentials["administrator"]["password"] == administrator_password)
        generated = [credentials[role]["password"] for role in F_BROWSER_ROLES]
        self.assertEqual(len(set(generated)), len(generated))
        for password in (*generated, operators.ADMIN_PASSWORD, administrator_password):
            # Keep credentials and purportedly public output out of diagnostics.
            self.assertFalse(password in out, "a credential appeared on stdout")
            self.assertFalse(password in manifest_bytes.decode(), "a credential appeared in the manifest")
        after_seed = seeded()

        # Seeding twice is refused before any change: the same output files, or the seeded sites, already exist.
        code, out, err = standalone()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("seed output already exists", err)
        code, out, err = standalone(OAW_F_SEED_DIR=str(seed_dir("second")))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("already holds the seeded sites or operators", err)
        self.assertEqual(seeded(), after_seed)

        # The manifest names exactly the server-generated records; the database holds exactly those.
        accounts = {row["username"]: row for row in self.rows(
            "SELECT operator_id, username, display_name, status, administrator, must_change_password"
            " FROM operator_accounts WHERE username LIKE 'f-%'")}
        self.assertEqual(set(accounts), {*F_BROWSER_ROLES.values(), F_BROWSER_FOREIGN_OPERATOR})
        for username in F_BROWSER_ROLES.values():
            self.assertEqual((accounts[username]["status"], accounts[username]["administrator"],
                              accounts[username]["must_change_password"]), ("active", False, False), username)
        foreign_account = accounts[F_BROWSER_FOREIGN_OPERATOR]
        self.assertEqual((foreign_account["status"], foreign_account["administrator"],
                          foreign_account["must_change_password"]), ("active", False, True),
                         "The foreign owner never signs in; no password for it exists anywhere.")
        operator_id = {role: accounts[username]["operator_id"] for role, username in F_BROWSER_ROLES.items()}
        operator_id["foreign"] = foreign_account["operator_id"]
        self.assertEqual(self.rows("SELECT operator_id, site_id, role FROM operator_site_grants"
                                   " WHERE site_id LIKE 'f-browser-%' ORDER BY site_id, role"),
                         [{"operator_id": operator_id[role], "site_id": F_BROWSER_SITE, "role": role}
                          for role in ("responder", "reviewer", "viewer")]
                         + [{"operator_id": operator_id["foreign"], "site_id": F_BROWSER_FOREIGN_SITE, "role": "reviewer"}])
        self.assertEqual(self.rows("SELECT g.site_id FROM operator_site_grants g JOIN operator_accounts a"
                                   " ON a.operator_id = g.operator_id WHERE a.username LIKE 'f-%'"
                                   " AND g.site_id NOT LIKE 'f-browser-%'"), [], "Seeded operators hold no other grant.")
        self.assertEqual(after_seed["assets"], sorted(({"site_id": site, "asset_id": asset_id}
                                                       for asset_id, site, _ in F_BROWSER_ASSETS.values()),
                                                      key=lambda row: (row["site_id"], row["asset_id"])))
        manifest = json.loads(manifest_bytes)
        links = {row["link_id"]: row for row in after_seed["links"]}
        self.assertEqual(len(links), len(F_BROWSER_LINKS))
        expected_links, revisions = [], {name: 0 for name in F_BROWSER_ASSETS}
        for (asset_name, owner, role), recorded in zip(F_BROWSER_LINKS, manifest["links"]):
            asset_id, site, _ = F_BROWSER_ASSETS[asset_name]
            actor = "administrator" if site == F_BROWSER_FOREIGN_SITE else "reviewer"
            revisions[asset_name] += 1
            expected_links.append({"link_id": recorded["link_id"], "site_id": site, "asset_id": asset_id,
                                   "owner": owner, "owner_id": operator_id.get(owner), "role": role, "actor": actor,
                                   "revision": revisions[asset_name]})
            row = links[recorded["link_id"]]
            self.assertEqual((row["site_id"], row["asset_id"], row["owner_id"], row["role"], row["state"],
                              row["assigned_by"]),
                             (site, asset_id, operator_id[owner], role, "active",
                              self.admin_id if actor == "administrator" else operator_id["reviewer"]))
        self.assertEqual(manifest, {
            "contract": F_BROWSER_SEED_CONTRACT, "synthetic": True,
            "sites": {"primary": F_BROWSER_SITE, "foreign": F_BROWSER_FOREIGN_SITE},
            "assets": {name: {"asset_id": asset_id, "site_id": site}
                       for name, (asset_id, site, _) in F_BROWSER_ASSETS.items()},
            "operators": {
                "administrator": {"username": "admin", "operator_id": self.admin_id, "administrator": True},
                **{role: {"username": username, "operator_id": operator_id[role], "display_name": f"F browser {role}",
                          "role": role, "site_id": F_BROWSER_SITE} for role, username in F_BROWSER_ROLES.items()},
                "foreign": {"username": F_BROWSER_FOREIGN_OPERATOR, "operator_id": operator_id["foreign"],
                            "display_name": "F browser foreign reviewer", "role": "reviewer",
                            "site_id": F_BROWSER_FOREIGN_SITE}},
            "links": expected_links,
            "revisions": revisions,
        })
        self.assertEqual([(e["site_id"], e["asset_id"], e["link_id"], e["revision"], e["action"], e["owner_id"],
                           e["role"], e["actor_id"], e["actor_role"]) for e in after_seed["events"]],
                         [(link["site_id"], link["asset_id"], link["link_id"], link["revision"], "assigned",
                           link["owner_id"], link["role"],
                           self.admin_id if link["actor"] == "administrator" else operator_id["reviewer"],
                           link["actor"]) for link in expected_links])
        self.assertEqual(self.rows("SELECT site_id, asset_id, revision FROM asset_owner_sets"
                                   " WHERE site_id LIKE 'f-browser-%' ORDER BY site_id, asset_id"),
                         sorted(({"site_id": F_BROWSER_ASSETS[name][1], "asset_id": F_BROWSER_ASSETS[name][0],
                                  "revision": revision} for name, revision in revisions.items() if revision),
                                key=lambda row: (row["site_id"], row["asset_id"])))

        # Each role signs in with its generated password only, and holds exactly the approved role map on site A.
        clients: dict[str, Any] = {}
        for role, entry in credentials.items():
            with self.subTest(role=role):
                refused = self.browser().login(entry["username"], "not the seeded password")
                self.assertEqual(refused.status, 401, refused.body)
                client = self.browser()
                session = client.login(entry["username"], entry["password"])
                self.assertEqual(session.status, 200, session.body)
                self.assertFalse(session.body["account"]["must_change_password"])
                self.assertEqual(session.body["account"]["operator_id"], manifest["operators"][role]["operator_id"])
                if role == "administrator":
                    self.assertIs(session.body["administrator"], True)
                    self.assertTrue({F_BROWSER_SITE, F_BROWSER_FOREIGN_SITE}
                                    <= {site["site_id"] for site in session.body["sites"]})
                else:
                    self.assertIs(session.body["administrator"], False)
                    self.assertEqual([(s["site_id"], s["role"], s["permissions"]) for s in session.body["sites"]],
                                     [(F_BROWSER_SITE, role, oa.site_permissions(role))])
                    self.assertEqual("ownership.manage" in session.body["sites"][0]["permissions"], role == "reviewer")
                clients[role] = client

        def answered(client: Any, method: str, path: str, body: Any = None, key: str | None = None) -> Any:
            reply = client.call(method, path, body, headers={"Idempotency-Key": key} if key else None)
            self.assertIn("no-store", reply.header("Cache-Control") or "", (method, path))
            return reply

        site_a, site_b = f"/sites/{F_BROWSER_SITE}/asset-owners", f"/sites/{F_BROWSER_FOREIGN_SITE}/asset-owners"
        asset = {name: values[0] for name, values in F_BROWSER_ASSETS.items()}
        name = {role: manifest["operators"][role]["display_name"] for role in (*F_BROWSER_ROLES, "foreign")}
        viewer, responder, reviewer = (clients[role] for role in ("viewer", "responder", "reviewer"))

        def listed(client: Any, query: str = "") -> list[tuple[str, str, str, str]]:
            reply = answered(client, "GET", site_a + query)
            self.assertEqual(reply.status, 200, reply.body)
            self.assertEqual({item["site_id"] for item in reply.body["items"]} | {reply.body["site_id"]}, {F_BROWSER_SITE})
            return sorted((i["asset_id"], i["owner"]["display_name"], i["role"], i["state"]) for i in reply.body["items"])

        # Every seeded reader sees the same site-A links, filtered on the rows returned; site B never appears.
        everything = [(asset["owned"], name["responder"], "responsible", "active"),
                      (asset["owned"], name["viewer"], "informed", "active"),
                      (asset["second"], name["viewer"], "accountable", "active")]
        for client in (viewer, responder, reviewer):
            self.assertEqual(listed(client), sorted(everything))
        self.assertEqual(listed(viewer, "?role=responsible"), [everything[0]])
        self.assertEqual(listed(viewer, "?role=accountable"), [everything[2]])
        self.assertEqual(listed(viewer, f"?owner_id={operator_id['viewer']}"), sorted(everything[1:]))
        self.assertEqual(listed(viewer, f"?asset_id={asset['second']}"), [everything[2]])
        self.assertEqual(listed(viewer, f"?owner_id={operator_id['foreign']}"), [], "A foreign operator filters to nothing.")
        detail = answered(viewer, "GET", f"{site_a}/asset?asset_id={asset['owned']}").body
        self.assertEqual((detail["revision"], detail["responsibility"]), (2, "no_accountable"))
        self.assertEqual({o["owner"]["operator_id"]: o["assigned_by"] for o in detail["owners"]},
                         {operator_id[role]: {"operator_id": operator_id["reviewer"], "display_name": name["reviewer"]}
                          for role in ("responder", "viewer")})
        for key, expected in (("second", (1, "accountable")), ("open", (0, "unowned")), ("replay", (0, "unowned"))):
            body = answered(viewer, "GET", f"{site_a}/asset?asset_id={asset[key]}").body
            self.assertEqual((body["revision"], body["responsibility"]), expected, key)
        history = answered(viewer, "GET", f"{site_a}/history?asset_id={asset['owned']}").body
        self.assertEqual([(e["action"], e["revision"], e["owner"]["display_name"], e["role"], e["actor"], e["actor_role"])
                          for e in history["items"]],
                         [("assigned", 2, name["viewer"], "informed",
                           {"operator_id": operator_id["reviewer"], "display_name": name["reviewer"]}, "reviewer"),
                          ("assigned", 1, name["responder"], "responsible",
                           {"operator_id": operator_id["reviewer"], "display_name": name["reviewer"]}, "reviewer")])
        candidates = answered(reviewer, "GET", f"{site_a}/candidates").body["items"]
        self.assertEqual([(c["display_name"], c["site_role"]) for c in candidates],
                         [(name["responder"], "responder"), (name["reviewer"], "reviewer"), (name["viewer"], "viewer")])

        # Viewers and responders read only: every change and the candidate list are refused, and nothing is written.
        assign_open = {"asset_id": asset["open"], "owner_id": operator_id["responder"], "role": "accountable",
                       "reason": "Synthetic contract change", "expected_revision": 0}
        for client in (viewer, responder):
            self.assertRefused(answered(client, "POST", f"{site_a}/assign", assign_open, "f-contract-readonly-01"), 403,
                               "permission_denied")
            self.assertRefused(answered(client, "GET", f"{site_a}/candidates"), 403, "permission_denied")
            self.assertRefused(answered(client, "POST", f"{site_a}/{manifest['links'][0]['link_id']}/remove",
                                        {"reason": "Synthetic", "expected_revision": 2}, "f-contract-readonly-02"),
                               403, "permission_denied")
        self.assertEqual(seeded(), after_seed)

        # Another site is answered exactly as an unknown site, for every seeded role and every operation.
        foreign_link = manifest["links"][-1]["link_id"]
        unknown_site = "/sites/f-browser-unknown/asset-owners"
        for client in (viewer, responder, reviewer):
            for path, body in ((site_b, None), (f"{site_b}/asset?asset_id={asset['foreign']}", None),
                               (f"{site_b}/history?asset_id={asset['foreign']}", None), (f"{site_b}/candidates", None),
                               (f"{site_b}/assign", {**assign_open, "asset_id": asset["foreign"]}),
                               (f"{site_b}/{foreign_link}/remove", {"reason": "Synthetic", "expected_revision": 1})):
                with self.subTest(path=path):
                    method = "POST" if body else "GET"
                    foreign = answered(client, method, path, body, "f-contract-foreign-01" if body else None)
                    unknown = answered(client, method, unknown_site + path[len(site_b):], body,
                                       "f-contract-foreign-02" if body else None)
                    self.assertRefused(foreign, 404, None)
                    self.assertEqual((foreign.status, foreign.body), (unknown.status, unknown.body))
        # On site A, site B's asset and link are answered as unknown ones.
        foreign_asset = answered(reviewer, "GET", f"{site_a}/asset?asset_id={asset['foreign']}")
        self.assertRefused(foreign_asset, 404, None)
        self.assertEqual(foreign_asset.body, answered(reviewer, "GET", f"{site_a}/asset?asset_id=f-asset-unknown").body)
        cross = answered(reviewer, "POST", f"{site_a}/{foreign_link}/remove", {"reason": "Synthetic", "expected_revision": 1},
                         "f-contract-foreign-03")
        missing = answered(reviewer, "POST", f"{site_a}/aol_{'0' * 32}/remove", {"reason": "Synthetic", "expected_revision": 1},
                           "f-contract-foreign-04")
        self.assertRefused(cross, 404, None)
        self.assertEqual(cross.body, missing.body)
        self.assertEqual(seeded(), after_seed)

        # The reviewer's assignment is recorded under the session actor; one key replays the original receipt.
        replay = {"asset_id": asset["replay"], "owner_id": operator_id["responder"], "role": "informed",
                  "reason": "Synthetic replayed assignment", "expected_revision": 0}
        created = answered(reviewer, "POST", f"{site_a}/assign", replay, "f-contract-replay-0001")
        self.assertEqual((created.status, created.body["replayed"]), (200, False), created.body)
        [link] = created.body["asset"]["owners"]
        self.assertEqual(link["assigned_by"], {"operator_id": operator_id["reviewer"], "display_name": name["reviewer"]})
        again = answered(reviewer, "POST", f"{site_a}/assign", replay, "f-contract-replay-0001")
        self.assertEqual((again.status, again.body["replayed"], again.body["event"]), (200, True, created.body["event"]))
        self.assertEqual([o["link_id"] for o in again.body["asset"]["owners"]], [link["link_id"]])
        self.assertRefused(answered(reviewer, "POST", f"{site_a}/assign", {**replay, "reason": "Another change"},
                                    "f-contract-replay-0001"), 409, "idempotency_key_reused")
        removed = answered(reviewer, "POST", f"{site_a}/{link['link_id']}/remove",
                           {"reason": "Synthetic removal", "expected_revision": 1}, "f-contract-replay-0002")
        self.assertEqual((removed.status, removed.body["asset"]["owners"], removed.body["asset"]["revision"]),
                         (200, [], 2), removed.body)
        kept = answered(viewer, "GET", f"{site_a}?include_removed=true&asset_id={asset['replay']}").body["items"]
        self.assertEqual([(i["link_id"], i["state"], i["removed_by"]["operator_id"]) for i in kept],
                         [(link["link_id"], "removed", operator_id["reviewer"])])
        self.assertEqual([(e["action"], e["actor_id"], e["actor_role"]) for e in self.rows(
            "SELECT * FROM asset_owner_events WHERE site_id = :s AND asset_id = :a ORDER BY revision",
            s=F_BROWSER_SITE, a=asset["replay"])],
            [("assigned", operator_id["reviewer"], "reviewer"), ("removed", operator_id["reviewer"], "reviewer")])
        self.assertEqual([row for row in seeded()["links"] if row["site_id"] == F_BROWSER_FOREIGN_SITE],
                         [row for row in after_seed["links"] if row["site_id"] == F_BROWSER_FOREIGN_SITE])

        # A database without the laboratory declaration is refused before any change.
        with self.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'ALTER DATABASE "{self.database_name}" RESET openassetwatch.isolation')
        before = self.rows("SELECT site_id FROM sites ORDER BY site_id")
        code, out, err = standalone(OAW_F_SEED_DIR=str(seed_dir("undeclared")))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("not declared an isolated laboratory", err)
        self.assertEqual(self.rows("SELECT site_id FROM sites ORDER BY site_id"), before)


class AssetOwnerIntegrationTests(AssetOwnerPostgresTests):
    def test_the_database_was_migrated_by_the_ownership_migration(self) -> None:
        applied = self.rows("SELECT version, name, checksum FROM oaw_schema_migrations WHERE version = 25")
        self.assertEqual(applied, [{"version": 25, "name": "asset_ownership",
                                    "checksum": hashlib.sha256(MIGRATION.read_bytes()).hexdigest()}])
        tables = {row["table_name"] for row in self.rows(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
            " AND table_name LIKE 'asset_owner_%'")}
        self.assertEqual(tables, {"asset_owner_sets", "asset_owner_links", "asset_owner_events"})
        # Named constraints the store relies on (the receipt name is how a lost race is told apart).
        constraints = {row["conname"]: row["definition"] for row in self.rows(
            "SELECT conname, pg_get_constraintdef(oid) AS definition FROM pg_constraint"
            " WHERE conrelid = 'public.asset_owner_events'::regclass AND contype = 'u'")}
        self.assertEqual(constraints, {
            "uq_asset_owner_events_revision": "UNIQUE (site_id, asset_id, revision)",
            "uq_asset_owner_events_receipt": "UNIQUE (site_id, actor_id, idempotency_digest)",
        })
        triggers = {row["tgname"] for row in self.rows(
            "SELECT tgname FROM pg_trigger WHERE tgrelid = 'public.asset_owner_events'::regclass AND NOT tgisinternal")}
        self.assertEqual(triggers, {"trg_asset_owner_events_append_only", "trg_asset_owner_events_no_truncate"})

    def test_reviewers_and_administrators_manage_through_the_product_application(self) -> None:
        reviewer = self.assign(self.reviewer_browser, self.viewer["operator_id"], asset="asset-a1")
        self.assertEqual(reviewer.status, 200, reviewer.body)
        self.assertEqual(reviewer.body["event"]["actor_role"], "reviewer")
        administrator = self.assign(self.root, self.reviewer["operator_id"], asset="asset-a2")
        self.assertEqual(administrator.status, 200, administrator.body)
        self.assertEqual(administrator.body["event"]["actor_role"], "administrator")
        for browser in (self.reviewer_browser, self.root):
            candidates = browser.call("GET", "/sites/site-a/asset-owners/candidates")
            self.assertEqual(candidates.status, 200, candidates.body)
            self.assertEqual(candidates.header("Cache-Control"), "no-store")
        # A reviewer on another site manages nothing here, and learns nothing about it.
        self.assertRefused(self.assign(self.foreign_browser, self.viewer["operator_id"], asset="asset-a2",
                                       revision=1), 404, None)

    def test_owning_an_asset_grants_no_access(self) -> None:
        grants = self.rows("SELECT operator_id, site_id, role FROM operator_site_grants ORDER BY operator_id, site_id")
        before = self.viewer_browser.call("GET", "/auth/session").body
        reply = self.assign(self.reviewer_browser, self.viewer["operator_id"], role="accountable")
        self.assertEqual(reply.status, 200, reply.body)
        after = self.viewer_browser.call("GET", "/auth/session").body
        self.assertEqual(after["sites"], before["sites"])
        self.assertEqual(after["global_permissions"], before["global_permissions"])
        self.assertNotIn("ownership.manage", after["sites"][0]["permissions"])
        self.assertEqual(self.rows("SELECT operator_id, site_id, role FROM operator_site_grants"
                                   " ORDER BY operator_id, site_id"), grants)
        # The accountable owner still cannot change owners or list candidates.
        self.assertRefused(self.assign(self.viewer_browser, self.reviewer["operator_id"], revision=1), 403,
                           "permission_denied")
        self.assertRefused(self.viewer_browser.call("GET", "/sites/site-a/asset-owners/candidates"), 403,
                           "permission_denied")
        self.assertEqual(len(self.owner_rows()), 1)

    def test_unhandled_protected_fault_is_constant_no_store_on_mounted_application(self) -> None:
        from app.asset_owner_store import SqlAssetOwnerStore

        # Use the already authenticated real viewer session through the fixture's loopback LiveServer.
        path = "/sites/site-a/asset-owners"
        with patch.object(SqlAssetOwnerStore, "list_links",
                          side_effect=RuntimeError("synthetic sensitive protected fault")):
            response = self.viewer_browser.call("GET", path)
        self.assertEqual(response.status, 500)
        self.assertEqual(response.header("Cache-Control"), "no-store")
        self.assertEqual(response.body, {"detail": "internal server error"})
        successful = self.viewer_browser.call("GET", path)
        self.assertEqual(successful.status, 200)
        self.assertEqual(successful.header("Cache-Control"), "no-store")

    def test_refusals_before_routing_on_the_product_application_are_no_store(self) -> None:
        oversized = self.reviewer_browser.call("POST", "/sites/site-a/asset-owners/assign",
                                               {"asset_id": "asset-a1", "owner_id": self.viewer["operator_id"],
                                                "role": "informed", "reason": "r" * (20 << 10),
                                                "expected_revision": 0},
                                               headers={"Idempotency-Key": self.key()})
        self.assertEqual(oversized.status, 413)
        self.assertEqual(oversized.header("Cache-Control"), "no-store")
        unmatched = self.reviewer_browser.call("GET", "/sites/site-a/asset-owners/assign")
        self.assertEqual(unmatched.status, 405)
        self.assertEqual(unmatched.header("Cache-Control"), "no-store")
        self.assertEqual(self.owner_rows(), [])


# ----- synthetic seed for the real-API asset ownership browser check (EXPERIMENTAL) ---------------------------------

F_BROWSER_SEED_CONTRACT = "oaw.f-browser-seed.v1"
F_BROWSER_SITE = "f-browser-a"
F_BROWSER_FOREIGN_SITE = "f-browser-b"
F_BROWSER_ROLES = {"reviewer": "f-reviewer", "responder": "f-responder", "viewer": "f-viewer"}
# Granted only on site B as a reviewer. It owns site B's asset, never signs in and has no stored password.
F_BROWSER_FOREIGN_OPERATOR = "f-foreign-reviewer"
# owned: two seeded owners and their history; second: one accountable owner; open: assigned and removed through the
# page; replay: written twice through the bridge with one key; foreign: site B only. Addresses are documentation-only.
F_BROWSER_ASSETS = {"owned": ("f-asset-owned", F_BROWSER_SITE, "192.0.2.31"),
                    "second": ("f-asset-second", F_BROWSER_SITE, "192.0.2.32"),
                    "open": ("f-asset-open", F_BROWSER_SITE, "192.0.2.33"),
                    "replay": ("f-asset-replay", F_BROWSER_SITE, "192.0.2.34"),
                    "foreign": ("f-asset-foreign", F_BROWSER_FOREIGN_SITE, "192.0.2.41")}
# (asset, owner, role) in write order. Site A links are assigned by the seeded reviewer, site B's by the administrator.
F_BROWSER_LINKS = (("owned", "responder", "responsible"), ("owned", "viewer", "informed"),
                   ("second", "viewer", "accountable"), ("foreign", "foreign", "accountable"))
F_BROWSER_STANDALONE_FLAG = "OAW_F_SYNTHETIC_VALIDATION"
F_BROWSER_FILES = ("manifest.json", "credentials.json")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


class FBrowserSeedError(RuntimeError):
    """A refused or failed seed step; the message names the step and status only, never a body or secret."""


def _f_loopback_http_origin(value: str | None) -> str:
    parts = urlsplit(value or "")
    try:
        port = parts.port
    except ValueError:
        port = None
    if parts.scheme != "http" or parts.hostname not in _LOOPBACK_HOSTS or port is None or parts.username \
            or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise FBrowserSeedError("only a loopback http origin with an explicit port is accepted")
    return f"http://{parts.hostname}:{port}"


def seed_f_browser_dataset(engine: Engine, api: Any, *, administrator: str, administrator_password: str,
                           passwords: Mapping[str, str], origin: str) -> dict[str, Any]:
    """Seed the synthetic ownership records into a laboratory-declared database served by ``api``.

    Sites and inventory assets are inserted directly, as in the integrated fixture; every operator, grant, password
    change and owner link goes through the real mounted routes with real sessions, CSRF, ``origin`` and an
    Idempotency-Key. Returns a manifest of server-generated identifiers, never a password.
    """
    from app.advisory_store import laboratory_declared

    if set(passwords) != set(F_BROWSER_ROLES):
        raise FBrowserSeedError("a password is needed for exactly each seeded role")
    with engine.connect() as connection:
        if not laboratory_declared(connection):
            raise FBrowserSeedError("the database is not declared an isolated laboratory; nothing was seeded")

    def expect(reply: Any, status: int, step: str) -> Any:
        if reply.status != status:
            raise FBrowserSeedError(f"{step} answered {reply.status}, expected {status}")
        return reply.body

    # The administrator signs in through the trusted origin before anything is written.
    admin = operators.Browser(api, origin=origin)
    session = expect(admin.login(administrator, administrator_password), 200, "administrator sign-in")
    if not session["account"].get("operator_id") or session.get("administrator") is not True:
        raise FBrowserSeedError("the seeding account is not an active administrator")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO sites (site_id, name) VALUES (:a, 'F browser site A'), "
                                "(:b, 'F browser site B')"), {"a": F_BROWSER_SITE, "b": F_BROWSER_FOREIGN_SITE})
        for asset_id, site, _address in F_BROWSER_ASSETS.values():
            connection.execute(text("""
                INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, first_seen_at, last_seen_at)
                VALUES (:key, :id, :site, :id, NOW() - interval '1 day', NOW() - interval '1 hour')
            """), {"key": f"{site}:{asset_id}", "id": asset_id, "site": site})

    people: dict[str, Any] = {"administrator": {"username": administrator,
                                                "operator_id": session["account"]["operator_id"],
                                                "administrator": True}}
    clients: dict[str, Any] = {"administrator": admin}
    for role, username in (*F_BROWSER_ROLES.items(), ("foreign", F_BROWSER_FOREIGN_OPERATOR)):
        site, site_role = (F_BROWSER_FOREIGN_SITE, "reviewer") if role == "foreign" else (F_BROWSER_SITE, role)
        display_name = "F browser foreign reviewer" if role == "foreign" else f"F browser {role}"
        temporary = secrets.token_urlsafe(24)
        summary = expect(admin.call("POST", "/admin/operators", {
            "username": username, "display_name": display_name, "temporary_password": temporary,
            "administrator": False}), 201, f"create {role}")
        expect(admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants", {
            "expected_revision": summary["revision"], "site_id": site, "role": site_role}), 200, f"grant {role}")
        if role != "foreign":
            browser = operators.Browser(api, origin=origin)
            expect(browser.login(username, temporary), 200, f"{role} first sign-in")
            expect(browser.call("POST", "/auth/password", {"current_password": temporary,
                                                           "new_password": passwords[role]}), 200, f"{role} password")
            clients[role] = browser
        people[role] = {"username": username, "operator_id": summary["operator_id"], "display_name": display_name,
                        "role": site_role, "site_id": site}

    links: list[dict[str, Any]] = []
    revisions = {name: 0 for name in F_BROWSER_ASSETS}
    for index, (asset_name, owner, role) in enumerate(F_BROWSER_LINKS, 1):
        asset_id, site, _address = F_BROWSER_ASSETS[asset_name]
        actor = "administrator" if site == F_BROWSER_FOREIGN_SITE else "reviewer"
        owner_id = people[owner]["operator_id"]
        reply = expect(clients[actor].call("POST", f"/sites/{site}/asset-owners/assign", {
            "asset_id": asset_id, "owner_id": owner_id, "role": role, "reason": f"Synthetic seed {role} owner",
            "expected_revision": revisions[asset_name]}, headers={"Idempotency-Key": f"f-browser-seed-{index:04d}"}),
            200, f"assign {asset_name} to {owner}")
        revisions[asset_name] = reply["asset"]["revision"]
        [link] = [item for item in reply["asset"]["owners"] if item["owner"]["operator_id"] == owner_id]
        links.append({"link_id": link["link_id"], "site_id": site, "asset_id": asset_id, "owner": owner,
                      "owner_id": owner_id, "role": role, "actor": actor, "revision": revisions[asset_name]})
    return {
        "contract": F_BROWSER_SEED_CONTRACT,
        "synthetic": True,
        "sites": {"primary": F_BROWSER_SITE, "foreign": F_BROWSER_FOREIGN_SITE},
        "assets": {name: {"asset_id": asset_id, "site_id": site} for name, (asset_id, site, _) in F_BROWSER_ASSETS.items()},
        "operators": people,
        "links": links,
        "revisions": revisions,
    }


def _f_write_private(path: Path, value: Any) -> str:
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def f_browser_standalone_seed(environ: Mapping[str, str] | None = None) -> int:
    """Seed a standalone validation backend for the real-API asset ownership browser check (EXPERIMENTAL).

    Needs ``OAW_F_SYNTHETIC_VALIDATION=1``; a loopback ``DATABASE_URL`` naming the database the running backend
    serves, already migrated, laboratory-declared and holding only the administrator created by
    ``python -m app.operator_bootstrap``; ``OAW_F_API_BASE`` (that backend, loopback http); ``OAW_F_FRONTEND_ORIGIN``
    (loopback http, trusted by that backend); ``OAW_F_ADMINISTRATOR``; and ``OAW_F_SEED_DIR`` holding the
    administrator password in ``administrator-password``. Writes ``manifest.json`` and private ``credentials.json``
    there, never replacing a file, and prints only their paths and the manifest digest. Returns 0; 2 when refused
    before any change; 1 when seeding failed part-way (discard that disposable database). From ``backend``:
    ``python -c "import sys; from tests.test_asset_owner_postgres import f_browser_standalone_seed as s; sys.exit(s())"``
    """
    from app.advisory_store import laboratory_declared

    env = os.environ if environ is None else environ
    engine: Engine | None = None
    try:
        if env.get(F_BROWSER_STANDALONE_FLAG) != "1":
            raise FBrowserSeedError(f"set {F_BROWSER_STANDALONE_FLAG}=1 to seed a synthetic validation database")
        database = make_url(env.get("DATABASE_URL", ""))
        if database.host not in _LOOPBACK_HOSTS or not database.database:
            raise FBrowserSeedError("DATABASE_URL must name a database on a loopback host")
        api = _f_loopback_http_origin(env.get("OAW_F_API_BASE"))
        origin = _f_loopback_http_origin(env.get("OAW_F_FRONTEND_ORIGIN"))
        administrator = env.get("OAW_F_ADMINISTRATOR", "")
        directory = Path(env.get("OAW_F_SEED_DIR", ""))
        if not administrator or not directory.is_absolute() or not directory.is_dir():
            raise FBrowserSeedError("OAW_F_ADMINISTRATOR and an existing absolute OAW_F_SEED_DIR are required")
        if any((directory / name).exists() for name in F_BROWSER_FILES):
            raise FBrowserSeedError("seed output already exists; use a new seed directory")
        administrator_password = (directory / "administrator-password").read_text("utf-8").rstrip("\r\n")
        engine = create_engine(database, poolclass=NullPool)
        with engine.connect() as connection:
            if not laboratory_declared(connection):
                raise FBrowserSeedError("the database is not declared an isolated laboratory")
            sites = connection.execute(text("SELECT count(*) FROM sites WHERE site_id IN (:a, :b)"),
                                       {"a": F_BROWSER_SITE, "b": F_BROWSER_FOREIGN_SITE}).scalar_one()
            accounts = connection.execute(text("SELECT count(*) FROM operator_accounts WHERE username IN :names")
                                          .bindparams(bindparam("names", expanding=True)),
                                          {"names": (*F_BROWSER_ROLES.values(), F_BROWSER_FOREIGN_OPERATOR)}).scalar_one()
            if sites or accounts:
                raise FBrowserSeedError("the database already holds the seeded sites or operators")
    except (FBrowserSeedError, OSError, ValueError, ArgumentError, DBAPIError) as exc:
        if engine is not None:
            engine.dispose()
        message = str(exc) if isinstance(exc, FBrowserSeedError) else "the seed configuration is unusable"
        print(f"F browser seed refused: {message}; nothing was changed", file=sys.stderr)
        return 2
    passwords = {role: secrets.token_urlsafe(24) for role in F_BROWSER_ROLES}
    try:
        manifest = seed_f_browser_dataset(engine, SimpleNamespace(base=api), administrator=administrator,
                                          administrator_password=administrator_password, passwords=passwords,
                                          origin=origin)
    except (FBrowserSeedError, DBAPIError, OSError, KeyError, TypeError, ValueError) as exc:
        message = str(exc) if isinstance(exc, FBrowserSeedError) else type(exc).__name__
        print(f"F browser seed failed part-way: {message}; discard this disposable database", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    credentials = {"administrator": {"username": administrator, "password": administrator_password}}
    credentials.update({role: {"username": F_BROWSER_ROLES[role], "password": passwords[role]}
                        for role in F_BROWSER_ROLES})
    manifest_digest = _f_write_private(directory / "manifest.json", manifest)
    _f_write_private(directory / "credentials.json", credentials)
    print(json.dumps({"result": "seeded", "contract": F_BROWSER_SEED_CONTRACT,
                      "manifest": str(directory / "manifest.json"), "manifest_sha256": manifest_digest,
                      "credentials": str(directory / "credentials.json")}))
    return 0


del AssetOwnerPostgresTests  # The base holds no tests of its own.

if __name__ == "__main__":
    unittest.main()
