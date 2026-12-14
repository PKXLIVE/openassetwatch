"""Signed supplemental evidence history, disposable PostgreSQL only."""

import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.advisory_store import SqlAdvisoryStore
from tests import test_nvd_snapshot as snapshots
from tests import test_operator_access_postgres as operators
from tests import test_signed_aliases as aliases


@unittest.skipUnless(operators.ENABLED, "requires an explicitly isolated disposable PostgreSQL server")
class NvdLedgerPostgresTests(unittest.TestCase):
    def test_reassessment(self):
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
            from app import main
            from app.canonical_ingestion import endpoint_envelope, ingest
            from app.endpoint_agent_contracts import EndpointInventoryRequest
            with patch("app.canonical_ingestion.endpoint_envelope", wraps=endpoint_envelope) as envelope:
                pg.ingest_windows_software("site-a", now-timedelta(minutes=5),
                                           {"host-win-a": (pg.GIT_PUBLISHER, "2.49.0")})
            payload = envelope.call_args.kwargs["payload"].model_dump(mode="json")
            from pathlib import Path
            from tempfile import TemporaryDirectory
            from sqlalchemy import text
            from app.nvd_assessment_sync import reassess
            from app.nvd_sync import stage

            snapshot.metadata = tree
            scope = dict(site="site-a", authorized_sites=("site-a",))
            with TemporaryDirectory() as directory:
                state = Path(directory)
                for sequence in (3, 4):
                    with patch.object(snapshots.fixture, "NOW", now):
                        snapshot.write(manifest={"sequence": sequence,
                                                 "sources": [snapshots.source(now-timedelta(hours=2))]})
                    snapshot.env["OPENASSETWATCH_NVD_SEQUENCE"] = str(sequence)
                    with patch.dict(os.environ, stage(state, snapshot.env, now)):
                        with self.assertRaises(PermissionError):
                            reassess(state, site="site-a", authorized_sites=("site-b",))
                        self.assertEqual(reassess(state, **scope), 1)
                        self.assertEqual(reassess(state, **scope), 0)
                        if sequence == 3:
                            later = now-timedelta(minutes=3)
                            payload.update(inventory_batch_id="win-site-a-later", observed_at=later.isoformat())
                            payload["software_sources"][0]["observed_at"] = later.isoformat()
                            payload["assets"][0]["components"][0]["observed_at"] = later.isoformat()
                            ack = ingest(endpoint_envelope(payload=EndpointInventoryRequest.model_validate(payload),
                                                          context=pg.windows_agent_context, received_at=later))
                            main._run_canonical_inventory_evaluation(canonical_collection_id=ack.canonical_collection_id)
                            self.assertEqual(reassess(state, **scope), 1)
                with pg.database_engine.connect() as conn:
                    rows = conn.execute(text("SELECT site_id, source_sequence, configuration FROM "
                                             "nvd_supplemental_history ORDER BY event_id")).all()
                    self.assertEqual(rows, [("site-a", s, "match") for s in ("3", "3", "4")])
