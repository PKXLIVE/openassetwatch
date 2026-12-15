import unittest
import json
from dataclasses import asdict
from datetime import datetime, timezone

from app.exclusion_binding import target, snapshot
from app.authoritative_exclusions import ControlTest, ExclusionSubject


class BindingTests(unittest.TestCase):
    row = dict(site_id="s", asset_id="a", component_id="i", component_source_snapshot_id="s1",
               component_identity={"name":"n"}, component_normalized_version="1", advisory_current=True,
               component_freshness="fresh", component_active=True, match_status="affected", source="src",
               advisory_evidence_state="verified", advisory_checksum="a"*64, advisory_id="adv", match_id="m")

    def test_refuses_uncertainty(self):
        for key, value in dict(component_active=False, advisory_current=False, component_identity=None,
                component_source_snapshot_id=None, component_freshness="stale", advisory_checksum=None,
                match_status="inconclusive", advisory_evidence_state="pending-reevaluation").items():
            self.assertIsNone(target(dict(self.row, **{key:value})),key)

    def test_invalidates_on_drift(self):
        bound = target(self.row)
        for key in ("site_id","component_id","component_source_snapshot_id","component_normalized_version","asset_id"):
            self.assertNotEqual(bound.installation_fingerprint,
                                target(dict(self.row, **{key:"changed"})).installation_fingerprint)
        self.assertNotEqual(bound.advisory_revision,target(dict(self.row, advisory_checksum="b"*64)).advisory_revision)

    def test_json_round_trip(self):
        t = target(self.row)
        subject = ExclusionSubject(t.component_id,t.installation_fingerprint,t.source_id,t.advisory_id,t.advisory_revision)
        now = datetime.now(timezone.utc)
        event = ControlTest("id","s","control",subject,"inconclusive",now,"actor","evidence",now)
        self.assertEqual(event,snapshot(json.loads(json.dumps(asdict(event),default=datetime.isoformat))))
