import os
import unittest

from app.sbom_export import inventory_rows


class InventoryExport(unittest.TestCase):
    def setUp(self):
        self.row = dict(active=True, site_id="a", asset_id="host", name="pkg", normalized_name="pkg",
                        version="1", normalized_version="1", ecosystem="npm", freshness="fresh",
                        canonical_identifier="pkg:npm/pkg@1", version_evidence_withheld=False,
                        evidence_ids=["private"], metadata_json={"secret": "hidden"})

    def test_site_projection(self):
        rows = [self.row, dict(self.row, asset_id="second")]
        self.assertEqual(len(inventory_rows(rows, "a", None)), 2)
        for invalid in (dict(site_id="b"), dict(asset_id=""), dict(active=False)):
            with self.assertRaises(ValueError):
                inventory_rows([*rows, dict(self.row, **invalid)], "a", None)
        with self.assertRaises(OverflowError):
            inventory_rows(rows * 5001, "a", None)

    def test_public_fields_only(self):
        self.assertEqual(inventory_rows([self.row], "a", "host"),
                         [dict(name="pkg", version="1", freshness="fresh", purl="pkg:npm/pkg@1")])

    def test_version_withheld_and_conflict(self):
        row = dict(self.row, version_evidence_withheld=True)
        self.assertEqual(inventory_rows([row], "a", "host"),
                         [dict(name="pkg", version=None, freshness="fresh", purl=None)])
        for url in ("pkg:npm/pkg@2", "pkg:npm/other@1", "pkg:pypi/pkg@1", "pkg:npm/pkg@1?x=private"):
            item = inventory_rows([dict(self.row, canonical_identifier=url)], "a", "host")[0]
            self.assertIsNone(item["purl"])

    def test_contradicted_inventory_is_not_exportable(self):
        conflict = dict(self.row, active=False, native_presence_active=True)
        with self.assertRaises(ValueError):
            inventory_rows([self.row, conflict], "a", "host")

    def test_scope_and_limits_fail_closed(self):
        for key in ("site_id", "asset_id"):
            with self.assertRaises(ValueError):
                inventory_rows([self.row, dict(self.row, **{key: "b"})], "a", "host")
        with self.assertRaises(OverflowError):
            inventory_rows([self.row] * 10001, "a", "host")
        self.assertEqual(len(inventory_rows([self.row] * 10000, "a", "host")), 10000)


@unittest.skipUnless(os.getenv("OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST") == "1", "isolated PostgreSQL required")
class InventoryExportPostgres(unittest.TestCase):
    def test_authorized_asset_only(self):
        from datetime import datetime, timezone
        from tests.test_operator_access_postgres import OperatorAccessPostgresTests

        pg = OperatorAccessPostgresTests()
        self.addCleanup(pg.doCleanups)
        pg.setUp()
        self.addCleanup(pg.tearDown)
        admin = pg.admin()
        account, viewer = pg.ready_operator(admin, "exportviewer", site="site-a")
        _, other = pg.ready_operator(admin, "otherexport", site="site-b")
        pg.ingest_windows_software("site-a", datetime.now(timezone.utc),
                                   {"host-win-a": (pg.GIT_PUBLISHER, "2.49.0"),
                                    "host-win-b": (pg.GIT_PUBLISHER, "2.48.0")})
        report = "/sites/site-a/sbom/export-site"
        self.assertEqual(pg.browser().call("POST", report).status, 401)
        self.assertEqual(viewer.call("POST", report, csrf=False).status, 403)
        self.assertIn(other.call("POST", report).status, (403, 404))
        site = viewer.call("POST", report)
        self.assertEqual(site.status, 200)
        self.assertIsNone(site.body["asset_id"])
        self.assertEqual(sorted(x["version"] for x in site.body["components"]), ["2.48.0", "2.49.0"])
        path = "/sites/site-a/sbom/host-win-a/export"
        self.assertEqual(pg.browser().call("POST", path).status, 401)
        self.assertEqual(viewer.call("POST", path, csrf=False).status, 403)
        self.assertIn(other.call("POST", path).status, (403, 404))
        self.assertEqual(viewer.call("POST", path.replace("host-win-a", "absent")).status, 404)
        result = viewer.call("POST", path)
        self.assertEqual(result.status, 200)
        self.assertIn("no-store", result.header("Cache-Control"))
        self.assertEqual(result.body["asset_id"], "host-win-a")
        self.assertEqual(result.body["site_id"], "site-a")
        only, = result.body["components"]
        self.assertEqual(only["version"], "2.49.0")
        self.assertEqual(set(only), {"name", "version", "freshness", "purl"})

        # The same evidence cannot support a different version after an interrupted update.
        from sqlalchemy import text

        with pg.database_engine.begin() as conn:
            changed = conn.execute(text("UPDATE asset_components SET version='2.50.0' "
                                        "WHERE site_id='site-a' AND asset_id='host-win-a'"))
            self.assertEqual(changed.rowcount, 1)
        withheld = viewer.call("POST", path)
        self.assertEqual(withheld.status, 200)
        unverified, = withheld.body["components"]
        self.assertIsNone(unverified["version"])
        self.assertIsNone(unverified["purl"])
        with pg.database_engine.begin() as conn:
            conn.execute(text("UPDATE asset_components SET version='2.49.0', active=FALSE "
                              "WHERE site_id='site-a' AND asset_id='host-win-a'"))
        self.assertEqual(viewer.call("POST", path).status, 409)
        self.assertEqual(viewer.call("POST", report).status, 409)
        pg.revoke(admin, account["operator_id"], "site-a")
        self.assertIn(viewer.call("POST", report).status, (401, 403, 404))
