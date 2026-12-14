"""Signed supplemental evidence on a protected detail, disposable PostgreSQL only."""

import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.advisory_store import SqlAdvisoryStore
from app.vulnerability_store import SqlVulnerabilityStore
from tests import test_nvd_snapshot as snapshots
from tests import test_operator_access_postgres as operators
from tests import test_signed_aliases as aliases


@unittest.skipUnless(operators.ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class NvdReaderPostgresTests(unittest.TestCase):
    def test_signed_detail(self):
        pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(pg.doCleanups)
        pg.setUp()
        self.addCleanup(pg.tearDown)
        bundle = aliases.SignedAliases()
        self.addCleanup(bundle.doCleanups)
        bundle.setUp()
        bundle.mapping["observed"].update(publisher=pg.GIT_PUBLISHER, name="Git", architectures=[],
                                          architecture_independent=True, alias_cpe="a:old:git")
        bundle.mapping["canonical"] = dict(vendor="example", product="client")
        bundle.write([dict(bundle.entry, value="a:old:git", target="a:example:client")])
        cve = "CVE-2099-10001"
        catalog, checksum = pg.synthetic_git_catalog(
            affected=[dict(ecosystem="generic", vendor="example", name="client",
                           exact_versions=["2.49.0"], fixed_versions=["2.49.1"])], aliases=[cve])
        now = datetime.now(timezone.utc).replace(microsecond=0)
        # Reuse only the fixture writer. Its unit-test setup mocks identity loading.
        snapshot = snapshots.SnapshotTest()
        snapshot.root = bundle.root
        snapshot.key = Ed25519PrivateKey.generate()
        snapshot.env = dict(OPENASSETWATCH_NVD_SITE="site-a", OPENASSETWATCH_NVD_SEQUENCE="3",
                            OPENASSETWATCH_NVD_DIRECTORY=str(snapshot.root),
                            OPENASSETWATCH_NVD_PUBLIC_KEY=snapshot.key.public_key().public_bytes_raw().hex())
        snapshot.record = dict(vuln=cve, product="cpe:a:example:client", scheme="generic", source="nvd",
                               exact="2.49.0", start_incl=False, end_incl=False, edition="", target="")
        leaf = dict(vulnerable=True, criteria="cpe:2.3:a:example:client:2.49.0:*:*:*:*:*:*:*")
        tree = dict(configurations=[dict(nodes=[dict(operator="OR", cpeMatch=[leaf])])])
        with patch.dict(os.environ, bundle.env):
            SqlAdvisoryStore().import_catalog(catalog=catalog, checksum=checksum, imported_at=now-timedelta(minutes=6))
            pg.ingest_windows_software("site-a", now-timedelta(minutes=5), {"host-win-a": (pg.GIT_PUBLISHER, "2.49.0")})
            row, = SqlVulnerabilityStore().list_matches(site_id="site-a", limit=10)["items"]
            self.assertEqual(row["component_identity"]["mapping"]["alias_digest"],
                             bundle.env["OPENASSETWATCH_ALIAS_MANIFEST_SHA256"])
            admin = pg.admin()
            _, alice = pg.ready_operator(admin, "alice", site="site-a")
            _, bob = pg.ready_operator(admin, "bob", site="site-b")
            item, = pg.body(alice, "/critical-exposures?site_id=site-a")["items"]
            path = "/critical-exposures/" + item["finding_id"]
            for metadata, expected in ((tree, "match"), ({}, "unknown")):
                snapshot.metadata = metadata
                with patch.object(snapshots.fixture, "NOW", now):
                    snapshot.write()
                with patch.dict(os.environ, snapshot.env):
                    self.assertEqual(bob.call("GET", path).status, 404)
                    result = pg.body(alice, path)["applicability"]["nvd_configuration"]
                    self.assertEqual(result["configuration"], expected, result)
                    self.assertEqual(result["source"], "nvd")
                    self.assertEqual(datetime.fromisoformat(result["source_as_of"].replace("Z", "+00:00")),
                                     now-timedelta(hours=2))
                    self.assertEqual(result["revision"], "sha256:" + snapshot.env["OPENASSETWATCH_NVD_MANIFEST_SHA256"])
                    self.assertEqual((result["cve"], result["match_id"], result["vendor_status"]),
                                     (cve, row["match_id"], "affected"))
                    if not metadata:
                        self.assertEqual(result["range_evidence"], "match")
            snapshot.metadata = tree
            with patch.object(snapshots.fixture, "NOW", now):
                snapshot.write(manifest={"sources": [snapshots.source(now-timedelta(days=8))]})
            with patch.dict(os.environ, snapshot.env):
                result = pg.body(alice, path)["applicability"]["nvd_configuration"]
                self.assertEqual(result, {"configuration": "unknown", "reason": "no-verified-configuration"})
