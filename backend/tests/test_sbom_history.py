"""Exercise the authenticated history contract on the operator suite's disposable PostgreSQL."""
import json
import os
from pathlib import Path
import unittest


@unittest.skipUnless(os.getenv("OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST") == "1", "isolated PostgreSQL required")
class HistoryPostgres(unittest.TestCase):
    def test_asset_history(self):
        from sqlalchemy import text
        from tests.test_operator_access_postgres import OperatorAccessPostgresTests

        pg = OperatorAccessPostgresTests()
        self.addCleanup(pg.doCleanups)
        pg.setUp()
        self.addCleanup(pg.tearDown)
        with pg.database_engine.begin() as c:
            c.execute(text("""INSERT INTO control_tower_assets(asset_key,asset_id,site_id,
                first_seen_at,last_seen_at) VALUES ('key-a','sample','site-a',now(),now())"""))
        admin = pg.admin()
        _, viewer = pg.ready_operator(admin, "sbomviewer", site="site-a")
        _, other = pg.ready_operator(admin, "other", site="site-b")
        base = "/sites/site-a/sbom/sample/"
        history = base + "history"
        self.assertEqual(viewer.call("POST", history, csrf=False).status, 403)
        self.assertEqual(pg.browser().call("POST", history).status, 401)
        self.assertEqual(viewer.call("POST", history).body["events"], [])
        doc = json.loads((Path(__file__).parent / "fixtures/sbom230/cyclonedx.json").read_bytes())
        artifact = doc["metadata"]["component"]["hashes"][0]["content"]
        for version in [1, 2]:
            self.assertEqual(admin.call("POST", base + artifact + "/import", dict(doc, version=version)).status, 200)
        self.assertEqual(admin.call("POST", base + artifact + "/rollback/2").status, 200)
        self.assertIn(other.call("POST", history).status, (403, 404))
        self.assertEqual(viewer.call("POST", base.replace("sample", "absent") + "history").body["events"], [])
        page = viewer.call("POST", history)
        self.assertIn("no-store", page.header("Cache-Control"))
        rows = page.body["events"]
        self.assertEqual([(e["generation"], e["action"], e["revision"]) for e in rows],
                         [(3, "rollback", "1"), (2, "import", "2"), (1, "import", "1")])
        self.assertEqual(rows[0]["digest"], rows[2]["digest"])
        self.assertFalse({"operator_id", "payload", "asset_key"} & set(rows[0]))
        self.assertEqual(viewer.call("POST", history + "?before_generation=2").status, 400)
        cursor = f"?before_generation=2&before_artifact={artifact}"
        self.assertEqual(viewer.call("POST", history + cursor).body["events"], rows[2:])
