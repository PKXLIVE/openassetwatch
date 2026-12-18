"""Gated PostgreSQL tests for the remediation retest queue (EXPERIMENTAL).

Uses the operator-access harness: a randomly named disposable database, the
reviewed migrations, real operator sessions with CSRF over a loopback HTTP
server. The packaged migration supplies the schema, and the retest router is
replaced only for a deterministic clock. Every finding is synthetic, every
"worker" is a signed-in operator recording manual evidence, and no check,
scan or network call to a target exists anywhere in the path.
"""

from __future__ import annotations

import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests import test_operator_access_postgres as operators


F_A = "fnd_" + "a" * 32
F_B = "fnd_" + "b" * 32
F_FOREIGN = "fnd_" + "c" * 32
F_RESOLVED = "fnd_" + "d" * 32
BASE = "/sites/site-a/remediation/retests"


def claim_id(n: int) -> str:
    return f"{n:032x}"


@unittest.skipUnless(operators.ENABLED, "requires isolated disposable operator PostgreSQL")
class RemediationRetestPostgres(unittest.TestCase):
    def setUp(self) -> None:
        pg = operators.OperatorAccessPostgresTests()
        pg.setUp()
        self.addCleanup(pg.tearDown)
        self.pg = pg
        self.offset = timedelta(0)
        with pg.database_engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO finding_evaluation_runs (run_id, trigger_type, ruleset_version, status, started_at)
                VALUES ('frun_retest', 'test', 'oaw.findings.v1', 'completed', NOW())
            """))
            for finding, site, status in ((F_A, "site-a", "active"), (F_B, "site-a", "acknowledged"),
                                          (F_FOREIGN, "site-b", "active"), (F_RESOLVED, "site-a", "resolved")):
                connection.execute(text("""
                    INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category,
                        subject_type, site_id, title, description, recommendation, severity, confidence, status,
                        evidence_freshness, first_seen_at, last_seen_at, evaluated_at, last_evaluation_run_id,
                        updated_at)
                    VALUES (:f, :k, 'unknown-asset', 1, 'oaw.findings.v1', 'inventory', 'site', :s, 't', 'd', 'r',
                        'low', 0.5, :st, 'fresh', NOW() - interval '2 days', NOW() - interval '1 day',
                        NOW() - interval '1 day', 'frun_retest', NOW() - interval '1 day')
                """), {"f": finding, "k": "fdk_" + finding[-1] * 64, "s": site, "st": status})

        from app.main import app
        from app.operator_access_store import database_clock
        from app.remediation_retest_api import mount_remediation_retest_routes
        from app.remediation_retest_store import SqlRemediationRetestStore

        # Replace the production routes only for deterministic clock injection.
        # Leaving them in place would shadow the injected routes.
        original = list(app.router.routes)
        self.addCleanup(lambda: app.router.routes.__setitem__(slice(None), original))
        app.router.routes[:] = [route for route in original if "/remediation/retests" not in getattr(route, "path", "")]
        mount_remediation_retest_routes(app, store_factory=lambda context: SqlRemediationRetestStore(
            context, clock=lambda connection: database_clock(connection) + self.offset))

        self.admin = pg.admin()
        _, self.viewer = pg.ready_operator(self.admin, "vera", site="site-a")
        self.responder_summary, self.responder = pg.ready_operator(self.admin, "rory", site="site-a", role="responder")
        self.worker2_summary, self.worker2 = pg.ready_operator(self.admin, "wendy", site="site-a", role="responder")
        self.reviewer_summary, self.reviewer = pg.ready_operator(self.admin, "rita", site="site-a", role="reviewer")
        _, self.foreign = pg.ready_operator(self.admin, "frank", site="site-b", role="reviewer")

    # ----- helpers -----------------------------------------------------------

    def finding(self, finding_id: str) -> dict:
        return self.pg.rows("SELECT * FROM findings WHERE finding_id = :f", f=finding_id)[0]

    def create_body(self, finding_id: str = F_A, key: str = "key-00000001", **extra) -> dict:
        row = self.finding(finding_id)
        body = dict(finding_id=finding_id, idempotency_key=key, method="manual-check",
                    expected_finding_status=row["status"],
                    expected_finding_updated_at=row["updated_at"].isoformat())
        body.update(extra)
        return body

    def create(self, client=None, **kwargs):
        return (client or self.responder).call("POST", BASE, self.create_body(**kwargs))

    def events(self, request_id: str) -> list[dict]:
        return self.pg.rows("SELECT * FROM remediation_retest_events WHERE request_id = :r ORDER BY event_id",
                            r=request_id)

    def evidence(self, at: datetime | None = None, **extra) -> dict:
        body = dict(method="manual-check", observed_at=(at or self.db_now()).isoformat(),
                    summary="Console shows the fixed version", references=["CHG-1042"])
        body.update(extra)
        return body

    def db_now(self) -> datetime:
        return self.pg.rows("SELECT clock_timestamp() AS now")[0]["now"] + self.offset

    def assertRefused(self, reply, status: int, code: str | None = None) -> None:
        self.assertEqual(reply.status, status, reply.body)
        if code is not None:
            self.assertEqual(reply.code, code, reply.body)
        self.assertIn("no-store", reply.header("Cache-Control") or "")

    def while_transaction_blocks(self, lock, request, *, advance=timedelta(0)):
        """Wait for the actual PostgreSQL blocker, not a sleep or an assumed schedule."""
        with ThreadPoolExecutor(max_workers=1) as executor:
            with self.pg.database_engine.begin() as holder:
                pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
                lock(holder)
                future = executor.submit(request)
                deadline = time.monotonic() + 15
                while not future.done() and time.monotonic() < deadline:
                    waiting = self.pg.rows("SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                                           "WHERE datname = current_database() AND :pid = ANY(pg_blocking_pids(pid))) "
                                           "AS waiting", pid=pid)[0]["waiting"]
                    if waiting:
                        break
                    time.sleep(0.02)
                else:
                    # Old implementations can return before the competing transaction commits.
                    self.fail("the request did not serialize with the locked transaction")
                self.offset += advance
            return future.result(timeout=30)

    # ----- creation, scope and idempotency -----------------------------------

    def test_creation_is_scoped_idempotent_and_refuses_duplicates_and_stale_findings(self) -> None:
        self.assertRefused(self.pg.browser().call("POST", BASE, self.create_body()), 401)
        self.assertRefused(self.viewer.call("POST", BASE, self.create_body()), 403)
        self.assertIn(self.foreign.call("POST", BASE, self.create_body()).status, (403, 404))
        self.assertRefused(self.responder.call("POST", BASE, self.create_body(), csrf=False), 403)
        self.assertRefused(self.responder.call("POST", BASE, self.create_body(), origin="https://evil.test"), 403)
        self.assertRefused(self.responder.call("POST", BASE, self.create_body(actor="opr_" + "0" * 32)), 422)
        self.assertEqual(self.pg.rows("SELECT * FROM remediation_retest_requests"), [])

        created = self.create()
        self.assertEqual(created.status, 201, created.body)
        item = created.body["request"]
        self.assertEqual((item["state"], item["revision"], item["attempts"], item["finding_effect"]),
                         ("queued", 1, 0, "none"))
        self.assertEqual((item["site_id"], item["finding_id"], item["created_by"]),
                         ("site-a", F_A, self.responder_summary["operator_id"]))
        self.assertNotIn("lease_digest", item)
        self.assertFalse(created.body["replayed"])

        replay = self.create()
        self.assertEqual(replay.status, 200, replay.body)
        self.assertTrue(replay.body["replayed"])
        self.assertEqual(replay.body["request"]["request_id"], item["request_id"])
        self.assertEqual(len(self.events(item["request_id"])), 1)

        self.assertRefused(self.create(max_attempts=5), 409, "idempotency_conflict")
        self.assertRefused(self.create(key="key-00000002"), 409, "retest_already_active")

        stale_time = self.create_body(finding_id=F_B, key="key-00000003",
                                      expected_finding_updated_at="2026-01-01T00:00:00+00:00")
        self.assertRefused(self.responder.call("POST", BASE, stale_time), 409, "stale_finding")
        stale_status = self.create_body(finding_id=F_B, key="key-00000004", expected_finding_status="active")
        self.assertRefused(self.responder.call("POST", BASE, stale_status), 409, "stale_finding")
        self.assertRefused(self.create(finding_id=F_RESOLVED, key="key-00000005"), 409, "finding_not_retestable")
        # A finding of another site is not found under this site, even for a valid grant here.
        foreign = self.create_body(finding_id=F_A, key="key-00000006")
        foreign["finding_id"] = F_FOREIGN
        self.assertRefused(self.responder.call("POST", BASE, foreign), 404, "finding_not_found")
        self.assertEqual(len(self.pg.rows("SELECT * FROM remediation_retest_requests")), 1)

        # Reads need work.read on the site; another site's operator sees nothing.
        listed = self.viewer.call("POST", BASE + "/query", {})
        self.assertEqual(listed.status, 200, listed.body)
        self.assertEqual([i["request_id"] for i in listed.body["items"]], [item["request_id"]])
        self.assertIn(self.foreign.call("POST", BASE + "/query", {}).status, (403, 404))
        foreign_list = self.foreign.call("POST", "/sites/site-b/remediation/retests/query", {})
        self.assertEqual((foreign_list.status, foreign_list.body["items"]), (200, []))
        self.assertIn(self.foreign.call("POST", f"/sites/site-b/remediation/retests/{item['request_id']}/view",
                                        {}).status, (404,))
        detail = self.viewer.call("POST", f"{BASE}/{item['request_id']}/view", {})
        self.assertEqual([e["event_type"] for e in detail.body["events"]], ["requested"])

    def test_concurrent_duplicate_requests_create_one_retest(self) -> None:
        replies = []

        def attempt(n: int) -> None:
            replies.append(self.create(key=f"key-race-{n:04d}"))

        threads = [threading.Thread(target=attempt, args=(n,)) for n in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(sorted(r.status for r in replies), [201] + [409] * 5, [r.body for r in replies])
        self.assertEqual(len(self.pg.rows("SELECT * FROM remediation_retest_requests")), 1)

    # ----- claim, lease, crash recovery, retry and exhaustion -----------------

    def test_crashed_claim_is_recovered_with_backoff_and_retries_exhaust(self) -> None:
        request_id = self.create(max_attempts=2).body["request"]["request_id"]
        self.assertRefused(self.viewer.call("POST", BASE + "/claim", {"claim_id": claim_id(1)}), 403)

        first = self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(1), "lease_seconds": 60})
        self.assertEqual(first.status, 200, first.body)
        self.assertEqual((first.body["request"]["state"], first.body["request"]["attempts"]), ("claimed", 1))
        # A lost response is replayed with the same claim, without a second attempt.
        again = self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(1), "lease_seconds": 60})
        self.assertEqual((again.status, again.body["request"]["attempts"]), (200, 1))
        # Another worker cannot take a held lease, nor reuse another worker's claim.
        self.assertEqual(self.worker2.call("POST", BASE + "/claim", {"claim_id": claim_id(2)}).body["request"], None)
        self.assertRefused(self.worker2.call("POST", BASE + "/claim", {"claim_id": claim_id(1)}), 409, "claim_reused")

        # The first worker crashes. Its lease expires; the next claim recovers it with backoff.
        self.offset = timedelta(seconds=61)
        nothing = self.worker2.call("POST", BASE + "/claim", {"claim_id": claim_id(3)})
        self.assertEqual((nothing.status, nothing.body["request"]), (200, None))
        row = self.pg.rows("SELECT * FROM remediation_retest_requests")[0]
        self.assertEqual((row["state"], row["attempts"], row["lease_digest"]), ("queued", 1, None))
        self.assertGreater(row["available_at"], self.db_now())
        self.offset += timedelta(seconds=61)
        second = self.worker2.call("POST", BASE + "/claim", {"claim_id": claim_id(4), "lease_seconds": 120})
        self.assertEqual((second.body["request"]["state"], second.body["request"]["attempts"]), ("claimed", 2))

        # The crashed worker returns late: its result and failure are refused, nothing changes.
        late = self.responder.call("POST", f"{BASE}/{request_id}/result",
                                   {"claim_id": claim_id(1), "observation": "condition-absent",
                                    "evidence": self.evidence()})
        self.assertRefused(late, 409, "lease_lost")
        self.assertRefused(self.responder.call("POST", f"{BASE}/{request_id}/heartbeat",
                                               {"claim_id": claim_id(1)}), 409, "lease_lost")
        beat = self.worker2.call("POST", f"{BASE}/{request_id}/heartbeat", {"claim_id": claim_id(4), "lease_seconds": 300})
        self.assertEqual(beat.status, 200, beat.body)

        failed = self.worker2.call("POST", f"{BASE}/{request_id}/failure",
                                   {"claim_id": claim_id(4), "error_code": "target-unavailable", "retryable": True})
        self.assertEqual(failed.status, 200, failed.body)
        self.assertEqual((failed.body["request"]["state"], failed.body["request"]["last_error_code"]),
                         ("exhausted", "target-unavailable"))
        replay = self.worker2.call("POST", f"{BASE}/{request_id}/failure",
                                   {"claim_id": claim_id(4), "error_code": "target-unavailable", "retryable": True})
        self.assertEqual((replay.status, replay.body["request"]["state"]), (200, "exhausted"))
        types = [e["event_type"] for e in self.events(request_id)]
        self.assertEqual(types, ["requested", "claimed", "lease-expired", "claimed", "lease-extended",
                                 "failed", "exhausted"])
        self.assertEqual(self.finding(F_A)["status"], "active")

    def test_an_expired_lease_is_lost_even_before_anyone_reclaims_it(self) -> None:
        rid = self.create().body["request"]["request_id"]
        self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(15), "lease_seconds": 30})
        self.offset = timedelta(seconds=31)  # no reconcile and no other claim has run yet
        for path, body in (("result", {"observation": "condition-absent", "evidence": self.evidence()}),
                           ("heartbeat", {"lease_seconds": 60}),
                           ("failure", {"error_code": "late", "retryable": True})):
            with self.subTest(path=path):
                self.assertRefused(self.responder.call("POST", f"{BASE}/{rid}/{path}",
                                                       {"claim_id": claim_id(15), **body}), 409, "lease_lost")
        row = self.pg.rows("SELECT state, attempts, observation FROM remediation_retest_requests")[0]
        self.assertEqual((row["state"], row["attempts"], row["observation"]), ("claimed", 1, None))
        self.assertEqual(self.responder.call("POST", BASE + "/reconcile", {}).body["lease_expired"], 1)

    def test_lease_expiring_while_waiting_for_row_lock_cannot_mutate(self) -> None:
        rid = self.create().body["request"]["request_id"]
        self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(16), "lease_seconds": 30})
        original = self.pg.rows("SELECT revision, state, lease_expires_at, observation "
                                "FROM remediation_retest_requests WHERE request_id = :r", r=rid)[0]
        def lock(holder):
            holder.execute(text("SELECT 1 FROM remediation_retest_requests WHERE request_id = :r FOR UPDATE"),
                           {"r": rid})
        for path, body in (("heartbeat", {"lease_seconds": 90}),
                           ("result", {"observation": "condition-absent", "evidence": self.evidence()}),
                           ("failure", {"error_code": "late", "retryable": True})):
            with self.subTest(path=path):
                self.offset = timedelta(0)
                reply = self.while_transaction_blocks(lock, lambda: self.responder.call(
                    "POST", f"{BASE}/{rid}/{path}", {"claim_id": claim_id(16), **body}), advance=timedelta(seconds=31))
                self.assertRefused(reply, 409, "lease_lost")
                actual = self.pg.rows("SELECT revision, state, lease_expires_at, observation "
                                      "FROM remediation_retest_requests WHERE request_id = :r", r=rid)[0]
                self.assertEqual(actual, original)
        self.assertEqual(len(self.events(rid)), 2)

    def test_claim_waiting_for_advisory_lock_starts_fresh_lease(self) -> None:
        from app.remediation_retest_contracts import claim_digest
        rid = self.create().body["request"]["request_id"]
        key = f"oaw-remediation-retest-claim:site-a:{claim_digest(claim_id(17))}"
        def lock(holder):
            holder.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"), {"key": key})
        reply = self.while_transaction_blocks(lock, lambda: self.responder.call(
            "POST", BASE + "/claim", {"claim_id": claim_id(17), "lease_seconds": 30}), advance=timedelta(seconds=31))
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(reply.body["request"]["request_id"], rid)
        self.assertGreater(datetime.fromisoformat(reply.body["request"]["lease_expires_at"]), self.db_now())
        self.assertEqual(self.responder.call("POST", BASE + "/claim",
                                             {"claim_id": claim_id(17)}).status, 200)

    def test_retryable_failure_requeues_and_non_retryable_failure_exhausts(self) -> None:
        a = self.create().body["request"]["request_id"]
        self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(10)})
        retry = self.responder.call("POST", f"{BASE}/{a}/failure",
                                    {"claim_id": claim_id(10), "error_code": "window-closed", "retryable": True})
        self.assertEqual((retry.body["request"]["state"], retry.body["request"]["attempts"]), ("queued", 1))
        self.assertEqual(self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(11)}).body["request"], None)
        self.offset = timedelta(minutes=2)
        self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(12)})
        final = self.responder.call("POST", f"{BASE}/{a}/failure",
                                    {"claim_id": claim_id(12), "error_code": "not-applicable", "retryable": False})
        self.assertEqual((final.body["request"]["state"], final.body["request"]["attempts"]), ("exhausted", 2))

    def test_concurrent_workers_claim_distinct_requests(self) -> None:
        ids = {self.create().body["request"]["request_id"],
               self.create(finding_id=F_B, key="key-00000002").body["request"]["request_id"]}
        replies = []

        def work(n: int) -> None:
            client = self.responder if n % 2 else self.worker2
            replies.append(client.call("POST", BASE + "/claim", {"claim_id": claim_id(100 + n)}))

        threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertTrue(all(r.status == 200 for r in replies), [r.body for r in replies])
        claimed = [r.body["request"]["request_id"] for r in replies if r.body["request"]]
        self.assertEqual(sorted(claimed), sorted(ids))
        self.assertEqual({r["attempts"] for r in self.pg.rows("SELECT * FROM remediation_retest_requests")}, {1})

    # ----- results and review -------------------------------------------------

    def test_reviewed_outcomes_are_controlled_and_never_change_the_finding(self) -> None:
        before = self.finding(F_A)
        created = self.create().body["request"]
        request_id = created["request_id"]
        early = self.db_now() - timedelta(days=3)
        self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(20)})
        result = {"claim_id": claim_id(20), "observation": "condition-absent", "evidence": self.evidence()}
        self.assertRefused(self.responder.call("POST", f"{BASE}/{request_id}/result",
                                               {**result, "evidence": self.evidence(at=early)}),
                           422, "evidence_predates_request")
        self.assertRefused(self.responder.call("POST", f"{BASE}/{request_id}/result",
                                               {**result, "evidence": self.evidence(at=self.db_now() + timedelta(hours=1))}),
                           422, "evidence_in_future")
        self.assertRefused(self.worker2.call("POST", f"{BASE}/{request_id}/result",
                                             {**result, "claim_id": claim_id(21)}), 409, "lease_lost")
        submitted = self.responder.call("POST", f"{BASE}/{request_id}/result", result)
        self.assertEqual(submitted.status, 200, submitted.body)
        self.assertEqual((submitted.body["request"]["state"], submitted.body["request"]["observation"]),
                         ("submitted", "condition-absent"))
        self.assertEqual(self.responder.call("POST", f"{BASE}/{request_id}/result", result).status, 200)
        self.assertRefused(self.responder.call("POST", f"{BASE}/{request_id}/result",
                                               {**result, "observation": "inconclusive"}), 409, "result_conflict")

        revision = submitted.body["request"]["revision"]
        review = {"expected_revision": revision, "outcome": "confirmed-remediated", "note": "Evidence reviewed"}
        self.assertRefused(self.viewer.call("POST", f"{BASE}/{request_id}/review", review), 403)
        self.assertRefused(self.responder.call("POST", f"{BASE}/{request_id}/review", review),
                           403, "second_reviewer_required")
        self.assertRefused(self.reviewer.call("POST", f"{BASE}/{request_id}/review",
                                              {**review, "expected_revision": revision - 1}), 409, "revision_conflict")
        self.assertRefused(self.reviewer.call("POST", f"{BASE}/{request_id}/review",
                                              {**review, "outcome": "not-remediated"}), 422, "outcome_not_supported")
        reviewed = self.reviewer.call("POST", f"{BASE}/{request_id}/review", review)
        self.assertEqual(reviewed.status, 200, reviewed.body)
        item = reviewed.body["request"]
        self.assertEqual((item["state"], item["review_outcome"], item["finding_effect"], item["finding_status"]),
                         ("reviewed", "confirmed-remediated", "none", "active"))
        self.assertEqual(self.finding(F_A), before)
        self.assertEqual(self.pg.rows("SELECT * FROM finding_work_items"), [])
        self.assertRefused(self.reviewer.call("POST", f"{BASE}/{request_id}/review",
                                              {**review, "expected_revision": item["revision"]}), 409, "invalid_state")
        # A reviewed retest is closed; a new request for the same finding is allowed.
        self.assertEqual(self.create(key="key-00000009").status, 201)

    def submitted(self, finding: str, n: int) -> tuple[dict, datetime]:
        request_id = self.create(finding_id=finding, key=f"key-seen-{n:04d}").body["request"]["request_id"]
        self.assertIsNotNone(self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(30 + n)}).body["request"])
        observed = self.db_now()
        reply = self.responder.call("POST", f"{BASE}/{request_id}/result",
                                    {"claim_id": claim_id(30 + n), "observation": "condition-absent",
                                     "evidence": self.evidence(at=observed)})
        self.assertEqual(reply.status, 200, reply.body)
        return reply.body["request"], observed

    def test_finding_observed_after_the_evidence_cannot_be_confirmed(self) -> None:
        item, observed = self.submitted(F_B, 0)
        with self.pg.database_engine.begin() as connection:  # newer collected evidence still matches the rule
            connection.execute(text("UPDATE findings SET evidence_observed_at = :t, last_seen_at = :t "
                                    "WHERE finding_id = :f"), {"t": observed + timedelta(seconds=1), "f": F_B})
        review = {"expected_revision": item["revision"], "outcome": "confirmed-remediated", "note": "n"}
        self.assertRefused(self.reviewer.call("POST", f"{BASE}/{item['request_id']}/review", review),
                           409, "finding_observed_after_evidence")
        unknown = self.reviewer.call("POST", f"{BASE}/{item['request_id']}/review", {**review, "outcome": "unknown"})
        self.assertEqual((unknown.status, unknown.body["request"]["review_outcome"]), (200, "unknown"))
        self.assertEqual(self.finding(F_B)["status"], "acknowledged")

    def test_review_serializes_with_newer_finding_evidence(self) -> None:
        item, observed = self.submitted(F_B, 0)
        def collect(holder):
            holder.execute(text("UPDATE findings SET evidence_observed_at=:t, last_seen_at=:t WHERE finding_id=:f"),
                           {"t": observed + timedelta(seconds=1), "f": F_B})
        review = {"expected_revision": item["revision"], "outcome": "confirmed-remediated", "note": "n"}
        reply = self.while_transaction_blocks(collect, lambda: self.reviewer.call(
            "POST", f"{BASE}/{item['request_id']}/review", review))
        self.assertRefused(reply, 409, "finding_observed_after_evidence")
        row = self.pg.rows("SELECT state, revision, review_outcome FROM remediation_retest_requests "
                           "WHERE request_id=:r", r=item["request_id"])[0]
        self.assertEqual((row["state"], row["revision"], row["review_outcome"]),
                         ("submitted", item["revision"], None))

    def test_re_evaluation_of_older_evidence_does_not_block_confirmation(self) -> None:
        item, observed = self.submitted(F_A, 1)
        with self.pg.database_engine.begin() as connection:  # evaluation re-ran on evidence collected before the check
            connection.execute(text("UPDATE findings SET evidence_observed_at = :old, last_seen_at = :now "
                                    "WHERE finding_id = :f"),
                               {"old": observed - timedelta(hours=1), "now": observed + timedelta(minutes=1), "f": F_A})
        confirmed = self.reviewer.call("POST", f"{BASE}/{item['request_id']}/review",
                                       {"expected_revision": item["revision"], "outcome": "confirmed-remediated",
                                        "note": "Checked on the host"})
        self.assertEqual(confirmed.status, 200, confirmed.body)
        self.assertEqual(confirmed.body["request"]["review_outcome"], "confirmed-remediated")
        self.assertEqual(self.finding(F_A)["status"], "active")

    def test_same_claim_id_sent_concurrently_claims_exactly_one_request(self) -> None:
        self.create()
        self.create(finding_id=F_B, key="key-00000002")
        replies = []

        def retry() -> None:
            replies.append(self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(70)}))

        threads = [threading.Thread(target=retry) for _ in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertTrue(all(r.status == 200 for r in replies), [r.body for r in replies])
        self.assertEqual(len({r.body["request"]["request_id"] for r in replies}), 1)
        rows = self.pg.rows("SELECT state, attempts FROM remediation_retest_requests ORDER BY state")
        self.assertEqual([(r["state"], r["attempts"]) for r in rows], [("claimed", 1), ("queued", 0)])

    def test_claim_replay_serializes_with_cancellation(self) -> None:
        rid = self.create().body["request"]["request_id"]
        self.create(finding_id=F_B, key="key-00000002")
        claimed = self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(71)})
        self.assertEqual(claimed.body["request"]["request_id"], rid)
        def cancel(holder):
            # Hold an uncommitted cancellation (including its audit event) at precisely the
            # race boundary. A replay must serialize with it, not observe the prior lease.
            holder.execute(text("""UPDATE remediation_retest_requests SET state='cancelled', revision=revision+1,
                updated_at=clock_timestamp(), lease_owner=NULL, lease_digest=NULL, lease_claimed_at=NULL,
                lease_expires_at=NULL WHERE request_id=:r"""), {"r": rid})
            holder.execute(text("""INSERT INTO remediation_retest_events
                (request_id, site_id, revision, event_type, from_state, to_state, actor_kind, actor_id,
                 attempt, detail, occurred_at)
                SELECT request_id, site_id, revision, 'cancelled', 'claimed', 'cancelled', 'operator', created_by,
                       attempts, '{}'::jsonb, updated_at FROM remediation_retest_requests WHERE request_id=:r"""), {"r": rid})
        reply = self.while_transaction_blocks(cancel, lambda: self.responder.call(
            "POST", BASE + "/claim", {"claim_id": claim_id(71)}))
        self.assertRefused(reply, 409, "claim_reused")
        rows = self.pg.rows("SELECT state, attempts FROM remediation_retest_requests ORDER BY state")
        self.assertEqual([(r["state"], r["attempts"]) for r in rows], [("cancelled", 1), ("queued", 0)])

    def test_lease_lifetime_is_capped_and_audit_history_shows_the_newest_events(self) -> None:
        from app.remediation_retest_contracts import MAX_ATTEMPT_SECONDS

        rid = self.create().body["request"]["request_id"]
        self.assertEqual(self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(80), "lease_seconds": 900}).status, 200)
        cap = self.pg.rows("SELECT lease_claimed_at FROM remediation_retest_requests")[0]["lease_claimed_at"]
        for elapsed in (800, 1600, 2400, 3200):  # a worker that keeps renewing before each lease ends
            self.offset = timedelta(seconds=elapsed)
            beat = self.responder.call("POST", f"{BASE}/{rid}/heartbeat", {"claim_id": claim_id(80), "lease_seconds": 900})
            self.assertEqual(beat.status, 200, beat.body)
        self.assertEqual(datetime.fromisoformat(beat.body["request"]["lease_expires_at"]),
                         cap + timedelta(seconds=MAX_ATTEMPT_SECONDS))
        self.offset = timedelta(seconds=MAX_ATTEMPT_SECONDS - 10)
        self.assertRefused(self.responder.call("POST", f"{BASE}/{rid}/heartbeat",
                                               {"claim_id": claim_id(80), "lease_seconds": 900}), 409, "lease_limit_reached")
        # Synthetic audit rows (append-only inserts) push the history past one page.
        with self.pg.database_engine.begin() as connection:
            revision = self.pg.rows("SELECT revision FROM remediation_retest_requests")[0]["revision"]
            for n in range(1, 251):
                connection.execute(text("""
                    INSERT INTO remediation_retest_events (request_id, site_id, revision, event_type, to_state,
                        actor_kind, attempt, occurred_at)
                    VALUES (:r, 'site-a', :v, 'lease-extended', 'claimed', 'system', 1, NOW())
                """), {"r": rid, "v": revision + n})
        view = self.viewer.call("POST", f"{BASE}/{rid}/view", {}).body
        self.assertEqual((len(view["events"]), view["events_total"], view["events_truncated"]), (200, 256, True))
        self.assertEqual(view["events"][-1]["revision"], revision + 250)
        self.assertEqual(view["events"], sorted(view["events"], key=lambda e: e["event_id"]))

    def test_evidence_method_must_match_and_submitted_results_can_be_cancelled(self) -> None:
        rid = self.create().body["request"]["request_id"]
        self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(90)})
        result = {"claim_id": claim_id(90), "observation": "condition-absent",
                  "evidence": self.evidence(method="collection-review")}
        self.assertRefused(self.responder.call("POST", f"{BASE}/{rid}/result", result), 422, "evidence_method_mismatch")
        submitted = self.responder.call("POST", f"{BASE}/{rid}/result", {**result, "evidence": self.evidence()}).body
        cancelled = self.responder.call("POST", f"{BASE}/{rid}/cancel",
                                        {"expected_revision": submitted["request"]["revision"], "note": "No reviewer"})
        self.assertEqual(cancelled.status, 200, cancelled.body)
        self.assertEqual((cancelled.body["request"]["state"], cancelled.body["request"]["observation"]),
                         ("cancelled", "condition-absent"))
        self.assertEqual(self.create(key="key-00000010").status, 201)

    def test_inconclusive_and_present_results_record_only_controlled_outcomes(self) -> None:
        for n, (finding, observation, outcome) in enumerate(((F_A, "condition-present", "not-remediated"),
                                                             (F_B, "inconclusive", "unknown"))):
            request_id = self.create(finding_id=finding, key=f"key-outcome-{n}").body["request"]["request_id"]
            self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(40 + n)})
            submitted = self.responder.call("POST", f"{BASE}/{request_id}/result",
                                            {"claim_id": claim_id(40 + n), "observation": observation,
                                             "evidence": self.evidence()})
            review = {"expected_revision": submitted.body["request"]["revision"], "note": "n"}
            self.assertRefused(self.reviewer.call("POST", f"{BASE}/{request_id}/review",
                                                  {**review, "outcome": "confirmed-remediated"}),
                               422, "outcome_not_supported")
            done = self.reviewer.call("POST", f"{BASE}/{request_id}/review", {**review, "outcome": outcome})
            self.assertEqual((done.status, done.body["request"]["review_outcome"]), (200, outcome))
        self.assertEqual([r["status"] for r in self.pg.rows(
            "SELECT status FROM findings WHERE finding_id IN (:a, :b) ORDER BY finding_id", a=F_A, b=F_B)],
            ["active", "acknowledged"])

    # ----- assignment, cancellation, reconciliation and audit ------------------

    def test_assignment_and_cancellation(self) -> None:
        created = self.create().body["request"]
        rid, rev = created["request_id"], created["revision"]
        bad = self.responder.call("POST", f"{BASE}/{rid}/assign",
                                  {"expected_revision": rev, "assignee_operator_id": "opr_" + "9" * 32})
        self.assertRefused(bad, 422, "assignee_not_eligible")
        viewer_id = self.pg.rows("SELECT operator_id FROM operator_accounts WHERE username = 'vera'")[0]["operator_id"]
        self.assertRefused(self.responder.call("POST", f"{BASE}/{rid}/assign",
                                               {"expected_revision": rev, "assignee_operator_id": viewer_id}),
                           422, "assignee_not_eligible")
        assigned = self.responder.call("POST", f"{BASE}/{rid}/assign",
                                       {"expected_revision": rev,
                                        "assignee_operator_id": self.worker2_summary["operator_id"]})
        self.assertEqual(assigned.status, 200, assigned.body)
        # Claims honour the assignment.
        self.assertIsNone(self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(50)}).body["request"])
        self.assertRefused(self.responder.call("POST", f"{BASE}/{rid}/cancel",
                                               {"expected_revision": rev, "note": "stale"}), 409, "revision_conflict")
        cancelled = self.responder.call("POST", f"{BASE}/{rid}/cancel",
                                        {"expected_revision": assigned.body["request"]["revision"],
                                         "note": "Change window moved"})
        self.assertEqual(cancelled.body["request"]["state"], "cancelled")
        self.assertIsNone(self.worker2.call("POST", BASE + "/claim", {"claim_id": claim_id(51)}).body["request"])

    def test_repeated_reconciliation_is_idempotent(self) -> None:
        a = self.create().body["request"]["request_id"]
        b = self.create(finding_id=F_B, key="key-00000002").body["request"]["request_id"]
        self.responder.call("POST", BASE + "/claim", {"claim_id": claim_id(60), "lease_seconds": 30})
        with self.pg.database_engine.begin() as connection:  # deterministic evaluation resolves one finding
            connection.execute(text("UPDATE findings SET status = 'resolved', resolved_at = NOW() "
                                    "WHERE finding_id = :f"), {"f": F_B})
        self.offset = timedelta(seconds=31)
        self.assertRefused(self.viewer.call("POST", BASE + "/reconcile", {}), 403)
        first = self.responder.call("POST", BASE + "/reconcile", {})
        self.assertEqual(first.status, 200, first.body)
        self.assertEqual(first.body, {"site_id": "site-a", "lease_expired": 1, "exhausted": 0, "superseded": 1})
        for _ in range(3):
            self.assertEqual(self.responder.call("POST", BASE + "/reconcile", {}).body,
                             {"site_id": "site-a", "lease_expired": 0, "exhausted": 0, "superseded": 0})
        states = {r["request_id"]: r["state"] for r in self.pg.rows("SELECT * FROM remediation_retest_requests")}
        self.assertEqual(states, {a: "queued", b: "superseded"})
        self.assertEqual(len(self.events(a)) + len(self.events(b)), 5)
        # Reconciling another site never touches this one.
        self.assertEqual(self.foreign.call("POST", "/sites/site-b/remediation/retests/reconcile", {}).body["superseded"], 0)

    def test_audit_events_are_append_only_and_follow_finding_removal(self) -> None:
        rid = self.create().body["request"]["request_id"]
        for statement in ("UPDATE remediation_retest_events SET to_state = 'reviewed'",
                          "DELETE FROM remediation_retest_events",
                          "DELETE FROM remediation_retest_requests"):
            with self.subTest(statement=statement), self.assertRaises(DBAPIError):
                with self.pg.database_engine.begin() as connection:
                    connection.execute(text(statement))
        self.assertEqual(len(self.events(rid)), 1)
        with self.pg.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM findings WHERE finding_id = :f"), {"f": F_A})
        self.assertEqual(self.pg.rows("SELECT * FROM remediation_retest_requests"), [])
        self.assertEqual(self.events(rid), [])

    def test_store_rechecks_the_grant_inside_its_own_transaction(self) -> None:
        """Defence in depth: the store refuses even if a caller skipped or raced the HTTP gate."""
        from app.remediation_retest_contracts import RetestCreate
        from app.remediation_retest_store import RetestError, SqlRemediationRetestStore

        def context(username: str) -> dict:
            row = self.pg.rows("""
                SELECT a.operator_id, s.session_id, a.administrator FROM operator_accounts a
                JOIN operator_sessions s ON s.operator_id = a.operator_id
                WHERE a.username = :u AND s.revoked_at IS NULL ORDER BY s.created_at DESC LIMIT 1
            """, u=username)[0]
            return {**row, "site_id": "site-a"}

        payload = RetestCreate.model_validate(self.create_body())
        with self.assertRaises(RetestError) as refused:
            SqlRemediationRetestStore(context("vera")).create(payload)
        self.assertEqual((refused.exception.status, refused.exception.code), (403, "permission_denied"))
        rory = context("rory")
        with self.pg.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM operator_site_grants WHERE operator_id = :o"), {"o": rory["operator_id"]})
        with self.assertRaises(RetestError) as hidden:
            SqlRemediationRetestStore(rory).create(payload)
        self.assertEqual(hidden.exception.status, 404)
        self.assertEqual(self.pg.rows("SELECT * FROM remediation_retest_requests"), [])

    def test_revoked_grant_is_refused(self) -> None:
        rid = self.create().body["request"]["request_id"]
        with self.pg.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM operator_site_grants WHERE operator_id = :o"),
                               {"o": self.responder_summary["operator_id"]})
        reply = self.responder.call("POST", f"{BASE}/{rid}/cancel", {"expected_revision": 1, "note": "x"})
        self.assertIn(reply.status, (403, 404))
        self.assertEqual(self.pg.rows("SELECT state FROM remediation_retest_requests")[0]["state"], "queued")


if __name__ == "__main__":
    unittest.main()
