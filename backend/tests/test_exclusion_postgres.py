import unittest
from datetime import datetime, timezone, timedelta

from tests import test_operator_access_postgres as operators


@unittest.skipUnless(operators.ENABLED, "requires isolated disposable operator PostgreSQL")
class ExclusionPostgres(unittest.TestCase):
    def test_serialization_abort_rolls_back(self):
        from unittest.mock import patch
        from sqlalchemy import text
        from app import exclusion_api
        pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(pg.doCleanups)
        pg.setUp()
        self.addCleanup(pg.tearDown)
        admin = pg.admin()
        pg.reviewed_git_site(datetime.now(timezone.utc)-timedelta(minutes=3),
                             {"host-win-a": (pg.GIT_PUBLISHER, "2.49.0")})
        from app.vulnerability_store import SqlVulnerabilityStore
        mid = SqlVulnerabilityStore().list_matches(site_id="site-a", match_status="affected")["items"][0]["match_id"]
        path = "/sites/site-a/exclusions"
        payload = dict(action="requested", expected_revision=0, kind="risk-acceptance", match_id=mid,
                       justification="Isolated conflict", references=["case-rollback"],
                       expires_at=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat())
        original = exclusion_api.evaluate

        reached = []

        def abort(conn, *args):
            original(conn, *args)
            reached.append(conn.execute(text("SELECT count(*) FROM exclusion_events")).scalar_one())
            conn.execute(text("DO $$ BEGIN RAISE EXCEPTION 'conflict' USING ERRCODE = '40001'; END $$"))

        with patch.object(exclusion_api, "evaluate", side_effect=abort) as attempt:
            self.assertEqual(admin.call("POST", path, payload).status, 409)
            self.assertEqual(attempt.call_count, 1)
            self.assertEqual(reached, [1])
        self.assertEqual(pg.rows("SELECT * FROM exclusion_events"), [])

    def test_scope_history_and_decisions(self):
        from app.vulnerability_store import SqlVulnerabilityStore

        pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(pg.doCleanups)
        pg.setUp()
        self.addCleanup(pg.tearDown)
        now = datetime.now(timezone.utc)
        pg.reviewed_git_site(now-timedelta(minutes=3), {"host-win-a": (pg.GIT_PUBLISHER, "2.49.0")})
        admin = pg.admin()
        _, viewer = pg.ready_operator(admin, "aliceview", site="site-a")
        _, reviewer = pg.ready_operator(admin, "ritareview", site="site-a", role="reviewer")
        _, foreign = pg.ready_operator(admin, "otherreview", site="site-b", role="reviewer")
        path = "/sites/site-a/exclusions"
        def read(client, action="evaluation", **kwargs):
            return client.call("POST", path, dict(action=action, expected_revision=0, **kwargs))

        self.assertEqual(read(pg.browser()).status, 401)
        self.assertIn(read(foreign).status, (403, 404))
        self.assertEqual(viewer.call("POST", path, dict(action="history", expected_revision=0), csrf=False).status, 403)
        self.assertEqual(read(viewer, "history").body["current"], [])
        def match():
            return SqlVulnerabilityStore().list_matches(site_id="site-a", match_status="affected")["items"][0]
        original = match()
        self.assertEqual(read(viewer).body["adjusted_affected_matches"], 1)
        pending = read(viewer, "requested", kind="risk-acceptance", match_id=original["match_id"],
                       justification="Short maintenance hold", references=["case-123"],
                       expires_at=(now+timedelta(hours=2)).isoformat())
        self.assertEqual(pending.status, 200)
        key = pending.body["record_id"]
        approval = dict(action="approved", expected_revision=1, record_id=key)
        self.assertEqual(viewer.call("POST", path, approval).status, 403)
        self.assertIn(foreign.call("POST", path, approval).status, (403, 404))
        accepted = reviewer.call("POST", path, approval)
        self.assertEqual(accepted.status, 200)
        self.assertEqual(accepted.body["adjusted_affected_matches"], 0)
        self.assertEqual(accepted.body["gross_affected_matches"], 1)
        from app.exclusion_api import current_adjustments
        mid = original["match_id"]
        def projection(row=original, site="site-a"):
            return current_adjustments(site, {mid: row}, datetime.now(timezone.utc))
        decision = projection()[mid]
        self.assertEqual((decision["outcome"], decision["record_id"]), ("risk-accepted", key))
        item = pg.body(viewer, "/critical-exposures?site_id=site-a")["items"][0]
        fid = item["finding_id"]
        detail = "/critical-exposures/" + fid
        self.assertEqual(item["applicability"]["exclusion"]["record_id"], key)
        self.assertEqual(pg.body(viewer, detail)["applicability"]["exclusion"]["outcome"], "risk-accepted")
        self.assertEqual(foreign.call("GET", detail).status, 404)
        question = dict(question="Why is this finding affected?", site_id="site-a", finding_id=fid)
        reply = pg.ask(reviewer, question)
        self.assertEqual(reply.status, 200)
        self.assertEqual([e["evidence_id"] for e in reply.body["evidence"]][:2], ["finding:"+fid, mid])
        self.assertIn(key, reply.body["answer"])
        self.assertNotIn("Short maintenance hold", reply.body["answer"])
        self.assertNotIn("justification", decision)
        self.assertNotIn("approver_id", decision)
        self.assertFalse(projection(site="site-b"))
        self.assertFalse(projection(dict(original, component_source_snapshot_id="different")))
        self.assertEqual(reviewer.call("POST", path, approval).status, 409)
        self.assertEqual(read(viewer).body["adjusted_affected_matches"], 0)
        revoked = reviewer.call("POST", path, dict(action="revoked", expected_revision=2, record_id=key))
        self.assertEqual(revoked.body["adjusted_affected_matches"], 1)
        self.assertEqual(projection()[mid]["outcome"], "counted")
        self.assertEqual(pg.body(viewer, detail)["applicability"]["exclusion"]["outcome"], "counted")
        reply = pg.ask(reviewer, question)
        self.assertEqual(reply.status, 200)
        self.assertNotIn(key, reply.body["answer"])
        self.assertEqual(match()["match_status"], "affected")
        self.assertEqual(match()["match_id"], original["match_id"])
        history = read(viewer, "history", record_id=key)
        self.assertIn("no-store", history.header("Cache-Control"))
        self.assertEqual([v["event_type"] for v in history.body["events"]], ["requested", "approved", "revoked"])

        # Boundaries on the actual protected route. Reduce policy ceilings only
        # inside the fixture so the final revision and journal slot are exercised.
        from unittest.mock import patch
        from app import authoritative_exclusions as rules
        from app import exclusion_api
        again = read(viewer, "requested", kind="risk-acceptance", match_id=original["match_id"],
                     justification="Capacity regression", references=["case-124"],
                     expires_at=(now+timedelta(hours=2)).isoformat())
        self.assertEqual(again.status, 200)
        second = again.body["record_id"]
        self.assertEqual(reviewer.call("POST", path, dict(approval, record_id=second)).status, 200)
        with patch.object(rules, "MAX_HISTORY", 3), patch.object(rules, "MAX_GRANTS", 5):
            renew = dict(action="renewed", expected_revision=2, record_id=second, references=["case-125"],
                         expires_at=(now+timedelta(hours=3)).isoformat())
            self.assertEqual(reviewer.call("POST", path, renew).status, 409)
            revoke = dict(action="revoked", expected_revision=2, record_id=second)
            self.assertEqual(viewer.call("POST", path, revoke).status, 403)
            result = reviewer.call("POST", path, revoke)
            self.assertEqual(result.status, 200)
            self.assertEqual(result.body["status"], "recorded-projection-unavailable")
            self.assertIsNone(result.body["projection"])
            self.assertEqual(read(viewer, "history", record_id=second).body["events"][-1]["event_type"], "revoked")
        self.assertEqual(read(viewer).body["adjusted_affected_matches"], 1)

        with patch.object(rules, "MAX_GRANTS", 6):
            retest = dict(action="tested", kind="tested-control", match_id=original["match_id"],
                          expected_revision=0, control_id="test-control", references=["case-126"],
                          outcome="ineffective")
            self.assertEqual(viewer.call("POST", path, retest).status, 403)
            retested = reviewer.call("POST", path, retest)
            self.assertEqual(retested.status, 200)
            self.assertEqual(retested.body["status"], "recorded-projection-unavailable")
            self.assertIsNone(retested.body["projection"])
        checks = read(viewer, "history").body["tests"]
        self.assertEqual([(x["control_id"], x["outcome"]) for x in checks], [("test-control", "ineffective")])

        def paged(store, **kwargs):
            start = kwargs["offset"]
            return {"total": 201, "items": [{"site_id": "site-a", "match_id": str(i)}
                    for i in range(start, min(start+kwargs["limit"], 201))]}
        with patch.object(SqlVulnerabilityStore, "list_matches", paged), patch.object(exclusion_api, "target", return_value=None):
            report = read(viewer)
            self.assertEqual(report.status, 200)
            self.assertEqual(report.body["adjusted_affected_matches"], 201)
