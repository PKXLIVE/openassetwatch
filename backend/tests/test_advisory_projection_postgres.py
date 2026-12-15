"""Removal of an isolation declaration changes reads, never historical evidence."""
from datetime import datetime, timedelta, timezone
import unittest

from tests import test_vendor_history_postgres as vendor


@unittest.skipUnless(vendor.ENABLED, "isolated PostgreSQL required")
class ProjectionTests(unittest.TestCase):
    def test_withdrawn_declaration_quarantines_before_any_evaluation(self):
        from app.decision_store import SqlDecisionStore
        from app.finding_store import SqlFindingStore
        from app.vulnerability_store import SqlVulnerabilityStore

        pg = vendor.VendorHistoryPostgresTests()
        self.addCleanup(pg.doCleanups)
        pg.setUp()
        self.addCleanup(pg.tearDown)
        site = "site-a"
        now = datetime.now(timezone.utc).replace(microsecond=0)
        pg.ingest_linux_packages(site, now-timedelta(minutes=30), {pg.FIXTURE_PACKAGE: "1.4.2"}, "lin-site-a-v1")
        lab = pg.laboratory_source()
        service = pg.service(pg.source(), also=(lab,))
        pg.declare_laboratory()
        run = pg.approved_run(service, lab, pg.signed_catalog(
            lab, pg.laboratory_document(lab, "2026.1", modified="2026-12-01T00:00:00Z"), sequence=1))
        service.activate(run["run_id"], actor="postgres-reviewer")
        pg.tick()
        matches = SqlVulnerabilityStore()
        findings = SqlFindingStore()
        decisions = SqlDecisionStore()
        match = pg.lab_match(site)
        self.assertEqual(match["match_status"], "affected")
        page = findings.list_findings(site_id=site, rule_id="vulnerable-component")
        self.assertEqual(page["total"], 1)
        item = page["items"][0]
        key = item["finding_id"]
        self.assertEqual(findings.finding_site(key), site)
        audit = "SELECT * FROM findings WHERE finding_id=:key"
        before = pg.rows(audit, key=key)
        self.assertTrue(before)
        with pg.database_engine.connect() as held:
            self.assertEqual(matches.list_matches(site_id=site, connection=held)["total"], 1)
            pg.declare_laboratory(None)
            self.assertEqual(matches.list_matches(site_id=site, connection=held)["total"], 0)
        self.assertEqual(findings.list_findings(site_id=site, rule_id="vulnerable-component")["total"], 0)
        self.assertIsNone(findings.get_finding(key))
        self.assertIsNone(findings.finding_site(key))
        self.assertNotIn(key, {f["finding_id"] for f in findings.active_findings(site_id=site)})
        self.assertIsNone(decisions.get_decision(key))
        self.assertNotIn(key, {f["finding_id"] for f in decisions.list_decisions(site_id=site)["items"]})
        self.assertIsNone(findings.get_asset_risk(site_id=site, asset_id=item["asset_id"]))
        self.assertIsNone(findings.get_site_risk(site_id=site))
        self.assertFalse(findings.risk_summary(site_id=site)["sites"])
        self.assertEqual(before, pg.rows(audit, key=key))
        self.assertEqual(pg.lab_match(site), match)
