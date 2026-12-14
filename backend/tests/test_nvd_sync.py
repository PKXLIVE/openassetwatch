import unittest
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests import test_nvd_snapshot as snapshots
from app.nvd_sync import stage

NOW = snapshots.fixture.NOW


class SyncTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.snap = snapshots.SnapshotTest()
        self.addCleanup(self.snap.doCleanups)
        self.snap.setUp()

    def test_restart_readback_and_replay(self):
        snap = self.snap
        old = dict(snap.env)
        pins = stage(self.state, old, NOW)
        self.assertEqual(pins, stage(self.state, old, NOW))
        snap.write(manifest={"sequence": 4, "sources": [snapshots.source(NOW - timedelta(hours=1))]})
        snap.env["OPENASSETWATCH_NVD_SEQUENCE"] = "4"
        new = stage(self.state, snap.env, NOW)
        with self.assertRaises(ValueError):
            stage(self.state, old, NOW)
        snap.env = new
        self.assertEqual(snap.read()["range_evidence"], "match")
        self.assertNotEqual(pins["OPENASSETWATCH_NVD_DIRECTORY"], new["OPENASSETWATCH_NVD_DIRECTORY"])

    def test_fork_and_regression(self):
        snap = self.snap
        stage(self.state, snap.env, NOW)
        snap.write(status="Modified")
        with self.assertRaises(ValueError):
            stage(self.state, snap.env, NOW)
        snap.write(manifest={"sequence": 5, "sources": [snapshots.source(NOW - timedelta(hours=3))]})
        snap.env["OPENASSETWATCH_NVD_SEQUENCE"] = "5"
        with self.assertRaises(ValueError):
            stage(self.state, snap.env, NOW)

    def test_wrong_signer_and_expired_replay(self):
        snap = self.snap
        with self.assertRaises(ValueError):
            stage(self.state, dict(snap.env, OPENASSETWATCH_NVD_PUBLIC_KEY="00"*32), NOW)
        stage(self.state, snap.env, NOW)
        with self.assertRaises(ValueError):
            stage(self.state, snap.env, NOW + timedelta(hours=2))

    def test_bad_file_or_interrupt_cannot_replace_prior(self):
        snap = self.snap
        prior = stage(self.state, snap.env, NOW)
        snap.write(manifest={"sequence": 4, "sources": [snapshots.source(NOW - timedelta(hours=1))]})
        snap.env["OPENASSETWATCH_NVD_SEQUENCE"] = "4"
        with patch("app.nvd_sync.os.rename", side_effect=OSError):
            with self.assertRaises(OSError):
                stage(self.state, snap.env, NOW)
        (snap.root / "snapshot-products.jsonl.gz").write_bytes(b"bad")
        with self.assertRaises(ValueError):
            stage(self.state, snap.env, NOW)
        snap.env = prior
        self.assertEqual(snap.read()["range_evidence"], "match")
