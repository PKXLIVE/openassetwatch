"""End-to-end quarantine with an existing unsigned synthetic Git fixture."""
import unittest
from datetime import datetime, timedelta, timezone

from tests import test_operator_access_postgres as operators


@unittest.skipUnless(operators.ENABLED, "disposable PostgreSQL only")
class IsolationTests(unittest.TestCase):
    def test_quarantine_after_reset(self):
        from app.finding_store import SqlFindingStore
        from app.vulnerability_service import evaluate_vulnerabilities
        from app.vulnerability_store import SqlVulnerabilityStore

        pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(pg.doCleanups)
        pg.setUp()
        self.addCleanup(pg.tearDown)
        pg.reviewed_git_site(datetime.now(timezone.utc)-timedelta(minutes=3),
                             {"host-win-a": (pg.GIT_PUBLISHER, "2.49.0")})
        site = "site-a"
        admin = pg.admin()
        matches = SqlVulnerabilityStore()
        findings = SqlFindingStore()
        path = "/findings?site_id=site-a&rule_id=vulnerable-component"
        first = pg.body(admin, path)
        self.assertEqual(first["total"], 1)
        key = first["items"][0]["finding_id"]
        audit = "SELECT * FROM findings WHERE finding_id=:key"
        previous = pg.rows(audit, key=key)
        self.assertEqual(previous[0]["status"], "active")
        snapshot = pg.rows("SELECT * FROM vulnerability_matches ORDER BY match_id")
        self.assertEqual(len(snapshot), 1)
        with pg.database_engine.connect() as held:
            self.assertEqual(matches.list_matches(site_id=site, connection=held)["total"], 1)
            with pg.admin_engine.connect() as admin_db:
                admin_db.exec_driver_sql(f'ALTER DATABASE "{pg.database_name}" RESET openassetwatch.isolation')
            self.assertEqual(matches.list_matches(site_id=site, connection=held)["total"], 0)
        for phase in ("immediate", "after-evaluation"):
            if phase == "after-evaluation":
                evaluate_vulnerabilities(trigger_type="isolation-reset", requested_by="postgres-test")
            with self.subTest(phase=phase):
                self.assertEqual(pg.body(admin, path)["total"], 0)
                self.assertEqual(pg.body(admin, "/vulnerabilities?site_id=site-a")["total"], 0)
                self.assertIsNone(findings.get_finding(key))
                self.assertIsNone(findings.finding_site(key))
                self.assertIsNone(findings.get_site_risk(site_id=site))
                self.assertEqual(pg.rows(audit, key=key), previous)
                self.assertEqual(pg.rows("SELECT * FROM vulnerability_matches ORDER BY match_id"), snapshot)
