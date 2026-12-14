import unittest
from datetime import datetime, timezone, timedelta

from app.nvd_assessment_sync import _event


class EventTest(unittest.TestCase):
    def test_idempotent_until_evidence_changes(self):
        row = dict(component_id="component", match_id="match", asset_id="asset",
                   component_source_snapshot_id="one", component_identity={"mapping": {"version": 1}})
        now = datetime.now(timezone.utc)
        result = dict(configuration="unknown", as_of=now)
        first = _event(row, result, "3", "a"*64)
        result["as_of"] = now + timedelta(seconds=1)
        self.assertEqual(first, _event(row, result, "3", "a"*64))
        for key, val in (("component_source_snapshot_id", "two"), ("component_identity", {}),
                         ("advisory_checksum", "new"), ("component_freshness", "stale")):
            self.assertNotEqual(first, _event(dict(row, **{key: val}), result, "3", "a"*64))
        self.assertNotEqual(first, _event(row, result, "4", "b"*64))
