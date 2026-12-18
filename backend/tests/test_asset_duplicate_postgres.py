"""Gated PostgreSQL tests for duplicate candidates and reviewed identity merges.

Runs only with OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1 and
OPENASSETWATCH_ASSET_DUPLICATE_POSTGRES_TEST=1 against a disposable server. Each
test creates and drops its own database through the operator-access harness,
applies the packaged migrations, and calls the real application over HTTP
with real operator sessions, origins and CSRF tokens.
"""

from __future__ import annotations

import hashlib
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests import test_operator_access_postgres as operators

ENABLED = operators.ENABLED and os.getenv("OPENASSETWATCH_ASSET_DUPLICATE_POSTGRES_TEST") == "1"
NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
MAC = "00:1a:2b:3c:4d:5e"


@unittest.skipUnless(ENABLED, "requires isolated disposable PostgreSQL and the asset duplicate gate")
class AssetDuplicatePostgresTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(self.pg.doCleanups)
        self.pg.setUp()
        self.addCleanup(self.pg.tearDown)
        self.seed()
        self.admin = self.pg.admin()

    # ----- fixtures ------------------------------------------------------------

    def sql(self, statement: str, **params) -> None:
        with self.pg.database_engine.begin() as connection:
            connection.execute(text(statement), params)

    def asset(self, site, asset_id, *, hostname=None, ip=None, mac=None, agent=None) -> None:
        self.sql("INSERT INTO control_tower_assets (asset_key, asset_id, site_id, hostname, primary_ip, mac, "
                 "source_agent_id, first_seen_at, last_seen_at) VALUES (:key, :id, :site, :h, :ip, :mac, :agent, "
                 ":now, :now)", key=f"{site}:{asset_id}", id=asset_id, site=site, h=hostname, ip=ip, mac=mac,
                 agent=agent, now=NOW)

    def finding(self, site, asset_id, rule) -> str:
        fid = "fnd_" + hashlib.sha256(f"{site}|{asset_id}|{rule}".encode()).hexdigest()[:32]
        self.sql("INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category, "
                 "subject_type, site_id, asset_id, title, description, recommendation, severity, confidence, status, "
                 "evidence_freshness, first_seen_at, last_seen_at, evaluated_at, last_evaluation_run_id) VALUES "
                 "(:fid, :key, :rule, 1, 'oaw.findings.v1', 'hygiene', 'asset', :site, :asset, 'T', 'D', 'R', "
                 "'medium', 0.9, 'active', 'fresh', :now, :now, :now, 'run-1')",
                 fid=fid, key="fdk_" + fid, rule=rule, site=site, asset=asset_id, now=NOW)
        return fid

    def component(self, site, asset_id, cid, name, version) -> None:
        self.sql("INSERT INTO asset_components (component_id, asset_id, site_id, component_type, ecosystem, name, "
                 "normalized_name, version, normalized_version, canonical_identifier, install_scope, source_type, "
                 "source_id, firmware_evidence_type, first_seen_at, last_seen_at, observed_at, freshness, confidence, "
                 "normalization_status, model_version) VALUES (:cid, :asset, :site, 'application', 'windows', :name, "
                 ":name, :version, :version, :canonical, 'system', 'endpoint-agent', 'src', 'unknown', :now, :now, "
                 ":now, 'fresh', 0.9, 'normalized', 'v1')",
                 cid=cid, asset=asset_id, site=site, name=name, version=version,
                 canonical=f"windows:{name}", now=NOW)

    def seed(self) -> None:
        self.sql("INSERT INTO finding_evaluation_runs (run_id, trigger_type, ruleset_version, status, started_at) "
                 "VALUES ('run-1', 'test', 'v1', 'completed', :now)", now=NOW)
        self.asset("site-a", "laptop-7", hostname="laptop-7", ip="10.0.0.5", mac=MAC, agent="agt-1")
        self.asset("site-a", "mac-001a2b3c4d5e", ip="10.0.0.5", mac=MAC.upper())
        # DHCP reuse: two different devices that held one address.
        self.asset("site-a", "printer", hostname="printer", ip="10.0.0.6")
        self.asset("site-a", "copier", hostname="copier", ip="10.0.0.6")
        # Two enrolled endpoints with the same display name.
        self.asset("site-a", "desk-a", hostname="desk", agent="agt-2")
        self.asset("site-a", "desk-b", hostname="desk", agent="agt-3")
        # The same hardware address in another site is never a candidate across sites.
        self.asset("site-b", "laptop-7-b", hostname="laptop-7", mac=MAC)
        self.f_survivor = self.finding("site-a", "laptop-7", "oaw.rule.patch-age")
        self.f_same = self.finding("site-a", "mac-001a2b3c4d5e", "oaw.rule.patch-age")
        self.f_unique = self.finding("site-a", "mac-001a2b3c4d5e", "oaw.rule.open-share")
        self.component("site-a", "laptop-7", "cmp-s1", "git", "2.49.0")
        self.component("site-a", "mac-001a2b3c4d5e", "cmp-r1", "git", "2.49.0")
        self.component("site-a", "mac-001a2b3c4d5e", "cmp-r2", "openssl", "3.0.1")

    def evidence_state(self) -> str:
        """Everything a merge must never rewrite or delete."""

        rows = {}
        for table, order in (("control_tower_assets", "asset_key"), ("findings", "finding_id"),
                             ("asset_components", "component_id")):
            rows[table] = [{k: str(v) for k, v in row.items()} for row in self.pg.rows(f"SELECT * FROM {table} ORDER BY {order}")]
        return json.dumps(rows, sort_keys=True)

    def call(self, client, method, path, body=None, **kwargs):
        return client.call(method, "/sites/" + path, body, **kwargs)

    def refresh(self, client=None, site="site-a"):
        return self.call(client or self.admin, "POST", f"{site}/asset-duplicates/refresh")

    def open_candidates(self, site="site-a"):
        reply = self.call(self.admin, "GET", f"{site}/asset-duplicates?state=all")
        self.assertEqual(reply.status, 200, reply.body)
        return reply.body["items"]

    def laptop_candidate(self):
        return next(c for c in self.open_candidates() if {a["asset_id"] for a in c["assets"]} ==
                    {"laptop-7", "mac-001a2b3c4d5e"})

    def preview(self, candidate, survivor="laptop-7", client=None):
        return self.call(client or self.admin, "GET",
                         f"site-a/asset-duplicates/{candidate['candidate_id']}/preview?survivor_asset_id={survivor}")

    def merge_body(self, candidate, plan, **overrides):
        body = dict(expected_revision=candidate["revision"], survivor_asset_id=plan["survivor_asset_id"],
                    preview_digest=plan["preview_digest"], idempotency_key="merge-key-0000000001",
                    reason="Agent and passive sensor report the same adapter")
        body.update(overrides)
        return body

    def merge(self, candidate, body, client=None):
        return self.call(client or self.admin, "POST", f"site-a/asset-duplicates/{candidate['candidate_id']}/merge", body)

    # ----- access ----------------------------------------------------------------

    def test_routes_default_deny_and_are_site_scoped(self):
        _, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        _, reviewer = self.pg.ready_operator(self.admin, "ritareview", site="site-a", role="reviewer")
        _, foreign = self.pg.ready_operator(self.admin, "bobforeign", site="site-b", role="reviewer")
        anonymous = self.pg.browser()
        self.assertEqual(self.call(anonymous, "GET", "site-a/asset-duplicates").status, 401)
        self.assertEqual(self.refresh(anonymous).status, 401)
        self.assertEqual(self.call(foreign, "GET", "site-a/asset-duplicates").status, 404)
        self.assertEqual(self.call(viewer, "GET", "site-unknown/asset-duplicates").status, 404)
        # Writes need the administrator identity permission, a trusted origin and the CSRF token.
        self.assertEqual(self.refresh(viewer).status, 403)
        self.assertEqual(self.refresh(reviewer).status, 403)
        self.assertEqual(self.call(self.admin, "POST", "site-a/asset-duplicates/refresh", csrf=False).status, 403)
        self.assertEqual(self.call(self.admin, "POST", "site-a/asset-duplicates/refresh",
                                   origin="https://evil.test").status, 403)
        self.assertEqual(self.refresh().status, 200)
        listed = self.call(viewer, "GET", "site-a/asset-duplicates")
        self.assertEqual(listed.status, 200)
        self.assertIn("no-store", listed.header("Cache-Control"))
        candidate = listed.body["items"][0]
        self.assertEqual(self.preview(candidate, client=viewer).status, 200)
        self.assertEqual(self.preview(candidate, client=foreign).status, 404)
        plan = self.preview(candidate).body
        self.assertEqual(self.merge(candidate, self.merge_body(candidate, plan), client=reviewer).status, 403)
        self.assertEqual(self.pg.rows("SELECT * FROM asset_identity_merges"), [])

    # ----- discovery -------------------------------------------------------------

    def test_refresh_finds_evidence_backed_candidates_only_within_the_site(self):
        reply = self.refresh()
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(reply.body["detected"], 2)
        pairs = {frozenset(a["asset_id"] for a in c["assets"]): c for c in self.open_candidates()}
        self.assertEqual(set(pairs), {frozenset({"laptop-7", "mac-001a2b3c4d5e"}), frozenset({"desk-a", "desk-b"})})
        laptop = pairs[frozenset({"laptop-7", "mac-001a2b3c4d5e"})]
        self.assertEqual(laptop["confidence"], "high")
        self.assertEqual([s["code"] for s in laptop["signals"]], ["same-hardware-address", "same-primary-ip"])
        desk = pairs[frozenset({"desk-a", "desk-b"})]
        self.assertTrue(desk["blocking"])
        self.assertEqual(self.open_candidates("site-b"), [])
        # A repeated refresh with unchanged evidence changes nothing.
        events = len(self.pg.rows("SELECT * FROM asset_duplicate_events"))
        again = self.refresh().body
        self.assertEqual((again["detected"], again["unchanged"]), (0, 2))
        self.assertEqual(len(self.pg.rows("SELECT * FROM asset_duplicate_events")), events)
        self.assertEqual(self.laptop_candidate()["revision"], 1)

    def test_dismissal_holds_until_evidence_changes_and_vanished_pairs_are_superseded(self):
        self.refresh()
        candidate = self.laptop_candidate()
        path = f"site-a/asset-duplicates/{candidate['candidate_id']}"
        self.assertEqual(self.call(self.admin, "POST", path + "/dismiss", {"expected_revision": 1}).status, 400)
        dismissed = self.call(self.admin, "POST", path + "/dismiss",
                              {"expected_revision": 1, "reason": "Two adapters on a lab bench"})
        self.assertEqual((dismissed.status, dismissed.body["state"]), (200, "dismissed"))
        audit = self.pg.rows("SELECT details_json FROM asset_duplicate_events WHERE event_type = 'dismissed'")
        self.assertEqual(audit[0]["details_json"]["reason"], "Two adapters on a lab bench")
        self.assertEqual(self.call(self.admin, "POST", path + "/dismiss",
                                   {"expected_revision": 1, "reason": "again"}).status, 409)
        self.refresh()
        self.assertEqual(self.laptop_candidate()["state"], "dismissed")
        self.sql("UPDATE control_tower_assets SET primary_ip = '10.0.0.77' WHERE asset_id = 'mac-001a2b3c4d5e'")
        self.refresh()
        reopened = self.laptop_candidate()
        self.assertEqual((reopened["state"], reopened["revision"]), ("open", 3))
        self.sql("UPDATE control_tower_assets SET mac = NULL WHERE asset_id = 'mac-001a2b3c4d5e'")
        self.assertEqual(self.refresh().body["superseded"], 1)
        self.assertEqual(self.laptop_candidate()["state"], "superseded")
        kinds = [e["event_type"] for e in self.call(self.admin, "GET", "site-a/asset-duplicates/events").body["items"]
                 if e["candidate_id"] == candidate["candidate_id"]]
        self.assertEqual(kinds, ["superseded", "reopened", "dismissed", "detected"])

    # ----- preview and merge -----------------------------------------------------

    def test_merge_refuses_candidate_when_site_shared_identity_becomes_ambiguous(self):
        self.refresh()
        candidate = self.laptop_candidate()
        plan = self.preview(candidate).body
        self.assertEqual(plan["blocking"], [])

        # Two existing assets share this MAC. Fifteen new identities make the
        # group exceed MAX_GROUP_SIZE without changing either reviewed asset.
        for index in range(15):
            self.asset("site-a", f"shared-adapter-{index}", mac=MAC)
        changed = self.preview(candidate)
        self.assertEqual(changed.status, 200, changed.body)
        self.assertIn("evidence-changed", changed.body["blocking"])
        refused = self.merge(candidate, self.merge_body(candidate, plan))
        self.assertEqual((refused.status, refused.body["code"]), (409, "stale_candidate"))
        self.assertEqual(self.pg.rows("SELECT * FROM asset_identity_merges"), [])
        self.assertEqual(self.laptop_candidate()["revision"], candidate["revision"])

    def test_preview_refuses_incomplete_survivor_counterpart_census(self):
        self.refresh()
        candidate = self.laptop_candidate()
        plan = self.preview(candidate).body
        self.assertEqual(plan["blocking"], [])
        self.assertEqual(len(plan["references"]), 4)

        # Exercise the actual overflow path at a smaller limit. The retired
        # reference census fits; the survivor-only findings exceed the cap.
        for index in range(6):
            self.finding("site-a", "laptop-7", f"oaw.rule.extra-{index}")
        with patch("app.asset_duplicate_store.MAX_REFERENCES", 5):
            changed = self.preview(candidate)
            self.assertEqual(changed.status, 200, changed.body)
            self.assertIn("too-many-references", changed.body["blocking"])
            self.assertTrue(changed.body["references_truncated"])
            self.assertEqual(changed.body["references"], [])
            self.assertEqual(changed.body["reference_counts"], {})
            refused = self.merge(candidate, self.merge_body(candidate, plan))
            self.assertEqual((refused.status, refused.body["code"]), (409, "unsafe_merge"))
        self.assertEqual(self.pg.rows("SELECT * FROM asset_identity_merges"), [])

    def test_preview_is_explicit_and_the_merge_reconciles_without_rewriting_evidence(self):
        self.refresh()
        candidate = self.laptop_candidate()
        no_survivor = self.call(self.admin, "GET", f"site-a/asset-duplicates/{candidate['candidate_id']}/preview")
        self.assertEqual(no_survivor.status, 422)
        self.assertEqual(self.preview(candidate, survivor="printer").status, 400)
        plan = self.preview(candidate).body
        self.assertEqual(plan["blocking"], [])
        self.assertEqual(plan["retired_asset_id"], "mac-001a2b3c4d5e")
        self.assertEqual(plan["reference_counts"]["finding"],
                         {"same-rule-on-survivor": 1, "unique-to-retired": 1})
        self.assertEqual(plan["reference_counts"]["component"],
                         {"equivalent-on-survivor": 1, "retained-distinct": 1})
        self.assertEqual(self.preview(candidate).body["preview_digest"], plan["preview_digest"])
        before = self.evidence_state()

        self.assertEqual(self.merge(candidate, self.merge_body(candidate, plan, expected_revision=2)).body["code"],
                         "stale_revision")
        self.assertEqual(self.merge(candidate, self.merge_body(candidate, plan, preview_digest="0" * 64)).body["code"],
                         "stale_preview")
        done = self.merge(candidate, self.merge_body(candidate, plan))
        self.assertEqual(done.status, 200, done.body)
        self.assertFalse(done.body["replayed"])
        self.assertEqual((done.body["survivor_asset_id"], done.body["retired_asset_id"], done.body["state"]),
                         ("laptop-7", "mac-001a2b3c4d5e", "merged"))
        # The write reply stays small; the ledger is read from the merge record.
        self.assertNotIn("references", done.body)
        self.assertEqual(done.body["reference_total"], 4)
        detail = self.call(self.admin, "GET", f"site-a/asset-duplicates/merges/{done.body['merge_id']}").body
        ledger = {(r["reference_kind"], r["reference_id"]): r for r in detail["references"]}
        self.assertEqual(ledger[("finding", self.f_same)]["counterpart_id"], self.f_survivor)
        self.assertEqual(ledger[("finding", self.f_unique)]["disposition"], "unique-to-retired")
        self.assertEqual(ledger[("component", "cmp-r1")]["counterpart_id"], "cmp-s1")
        self.assertEqual(ledger[("component", "cmp-r2")]["disposition"], "retained-distinct")
        # No asset, finding or component row was deleted or rewritten.
        self.assertEqual(self.evidence_state(), before)
        self.assertEqual(self.laptop_candidate()["state"], "merged")

        # Replay with the same key returns the original merge and records nothing new.
        events = len(self.pg.rows("SELECT * FROM asset_duplicate_events"))
        replay = self.merge(candidate, self.merge_body(candidate, plan))
        self.assertEqual((replay.status, replay.body["merge_id"], replay.body["replayed"]),
                         (200, done.body["merge_id"], True))
        self.assertEqual(len(self.pg.rows("SELECT * FROM asset_duplicate_events")), events)
        reused = self.merge(candidate, self.merge_body(candidate, plan, reason="different"))
        self.assertEqual((reused.status, reused.body["code"]), (409, "idempotency_key_reused"))
        second = self.merge(candidate, self.merge_body(candidate, plan, idempotency_key="merge-key-0000000002"))
        self.assertEqual(second.status, 409)
        self.assertEqual(len(self.pg.rows("SELECT * FROM asset_identity_merges")), 1)

        # The retired identity no longer produces candidates; history and lineage are readable.
        self.assertEqual(self.refresh().body["detected"], 0)
        history = self.call(self.admin, "GET", "site-a/asset-duplicates/merges?asset_id=mac-001a2b3c4d5e").body
        self.assertEqual([m["merge_id"] for m in history["items"]], [done.body["merge_id"]])
        from app.asset_duplicate_store import survivor_for
        with self.pg.database_engine.connect() as connection:
            self.assertEqual(survivor_for(connection, "site-a", "mac-001a2b3c4d5e"), "laptop-7")
            self.assertIsNone(survivor_for(connection, "site-b", "mac-001a2b3c4d5e"))

        # Audit and reconciliation records are append-only in the database itself.
        for statement in ("UPDATE asset_duplicate_events SET actor_id = 'x'",
                          "DELETE FROM asset_identity_merge_references",
                          "DELETE FROM asset_identity_merges",
                          "UPDATE asset_identity_merges SET survivor_asset_id = 'printer'"):
            with self.assertRaises(DBAPIError, msg=statement):
                self.sql(statement)

        # Revert restores review, keeps the record, and is not repeatable.
        mid = done.body["merge_id"]
        reverted = self.call(self.admin, "POST", f"site-a/asset-duplicates/merges/{mid}/revert",
                             {"expected_revision": 1, "reason": "Wrong pairing"})
        self.assertEqual((reverted.status, reverted.body["state"]), (200, "reverted"), reverted.body)
        self.assertEqual(self.call(self.admin, "POST", f"site-a/asset-duplicates/merges/{mid}/revert",
                                   {"expected_revision": 1, "reason": "again"}).status, 409)
        self.assertEqual(self.laptop_candidate()["state"], "open")
        with self.pg.database_engine.connect() as connection:
            self.assertIsNone(survivor_for(connection, "site-a", "mac-001a2b3c4d5e"))
        self.assertEqual(self.evidence_state(), before)

    def test_unsafe_stale_foreign_and_unacknowledged_merges_are_refused(self):
        self.refresh()
        desk = next(c for c in self.open_candidates() if c["blocking"])
        desk_plan = self.preview(desk, survivor="desk-a").body
        self.assertIn("distinct-endpoint-agent", desk_plan["blocking"])
        refused = self.merge(desk, self.merge_body(desk, desk_plan))
        self.assertEqual((refused.status, refused.body["code"]), (409, "unsafe_merge"))
        self.assertIn("distinct-endpoint-agent", refused.body["reasons"])

        candidate = self.laptop_candidate()
        plan = self.preview(candidate).body
        # The same candidate addressed under another site does not exist there.
        other = self.call(self.admin, "POST", f"site-b/asset-duplicates/{candidate['candidate_id']}/merge",
                          self.merge_body(candidate, plan))
        self.assertEqual(other.status, 404)
        # Evidence changed after review: the merge is stale until refreshed and reviewed again.
        self.sql("UPDATE control_tower_assets SET hostname = 'laptop-8' WHERE asset_id = 'mac-001a2b3c4d5e'")
        stale = self.merge(candidate, self.merge_body(candidate, plan))
        self.assertEqual((stale.status, stale.body["code"]), (409, "stale_candidate"))
        self.refresh()
        candidate = self.laptop_candidate()
        plan = self.preview(candidate).body
        self.assertTrue(plan["requires_acknowledgement"])
        unacknowledged = self.merge(candidate, self.merge_body(candidate, plan))
        self.assertEqual((unacknowledged.status, unacknowledged.body["code"]), (409, "acknowledgement_required"))
        accepted = self.merge(candidate, self.merge_body(candidate, plan, acknowledge_conflicts=True))
        self.assertEqual(accepted.status, 200, accepted.body)
        self.assertTrue(accepted.body["conflicts_acknowledged"])
        # Unknown request fields (an actor, for example) are refused.
        self.assertEqual(self.merge(candidate, self.merge_body(candidate, plan, actor_id="opr_x")).status, 422)

    def test_a_failed_merge_rolls_back_every_record(self):
        self.refresh()
        candidate = self.laptop_candidate()
        plan = self.preview(candidate).body
        before = self.evidence_state()
        events = len(self.pg.rows("SELECT * FROM asset_duplicate_events"))
        from app import asset_duplicate_store

        original = asset_duplicate_store.record_references

        def fail_midway(connection, mid, references):
            original(connection, mid, references[:1])
            raise RuntimeError("simulated failure after partial reconciliation")

        with patch.object(asset_duplicate_store, "record_references", side_effect=fail_midway):
            self.assertEqual(self.merge(candidate, self.merge_body(candidate, plan)).status, 500)
        self.assertEqual(self.pg.rows("SELECT * FROM asset_identity_merges"), [])
        self.assertEqual(self.pg.rows("SELECT * FROM asset_identity_merge_references"), [])
        self.assertEqual(len(self.pg.rows("SELECT * FROM asset_duplicate_events")), events)
        self.assertEqual(self.laptop_candidate()["state"], "open")
        self.assertEqual(self.evidence_state(), before)
        # The same request succeeds afterwards with the same key.
        self.assertEqual(self.merge(candidate, self.merge_body(candidate, plan)).status, 200)

    def test_concurrent_merges_of_one_candidate_commit_exactly_once(self):
        self.refresh()
        candidate = self.laptop_candidate()
        plan = self.preview(candidate).body
        bodies = [self.merge_body(candidate, plan, idempotency_key=f"merge-key-concurrent-{i:04d}") for i in range(4)]
        replies = operators.OperatorAccessPostgresTests.at_once([lambda b=b: self.merge(candidate, b) for b in bodies])
        self.assertEqual(sorted(r.status for r in replies), [200, 409, 409, 409])
        self.assertEqual(len(self.pg.rows("SELECT * FROM asset_identity_merges")), 1)

    def test_concurrent_retries_with_one_key_replay_and_concurrent_refreshes_both_succeed(self):
        self.refresh()
        candidate = self.laptop_candidate()
        plan = self.preview(candidate).body
        body = self.merge_body(candidate, plan)
        replies = operators.OperatorAccessPostgresTests.at_once([lambda: self.merge(candidate, body)] * 4)
        self.assertEqual([r.status for r in replies], [200] * 4, [r.body for r in replies])
        self.assertEqual(sorted(r.body["replayed"] for r in replies), [False, True, True, True])
        self.assertEqual(len({r.body["merge_id"] for r in replies}), 1)
        self.assertEqual(len(self.pg.rows("SELECT * FROM asset_duplicate_events WHERE event_type = 'merged'")), 1)
        refreshes = operators.OperatorAccessPostgresTests.at_once([lambda: self.refresh()] * 3)
        self.assertEqual([r.status for r in refreshes], [200] * 3)

    def test_merge_is_labelled_record_only_and_reobserved_retired_assets_are_reported(self):
        self.refresh()
        candidate = self.laptop_candidate()
        plan = self.preview(candidate).body
        self.assertTrue(any("record-only" in effect.lower() for effect in plan["effects"]))
        self.assertEqual(self.merge(candidate, self.merge_body(candidate, plan)).status, 200)
        self.assertEqual(self.refresh().body["retired_reobserved"], 0)
        self.sql("UPDATE control_tower_assets SET last_seen_at = NOW() + interval '1 minute' "
                 "WHERE asset_id = 'mac-001a2b3c4d5e'")
        self.assertEqual(self.refresh().body["retired_reobserved"], 1)


if __name__ == "__main__":
    unittest.main()
