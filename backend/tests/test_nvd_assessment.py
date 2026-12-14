import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch
from app.product_identity import apply_product_identities, parse_product_mappings
from app.vulnerability_matching import identity_basis

from app.nvd_applicability import Condition
from app.nvd_assessment import assess_persisted_match


NOW = datetime(2026, 12, 14, tzinfo=timezone.utc)
FIELDS = ("a", "example", "client", "*", "*", "*", "*", "*", "*", "*", "*")


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.store = Mock(spec=["applicability_snapshot"])
        self.row = dict(site_id="site", asset_id="asset", component_id="component", match_id="match",
                        component_active=True, advisory_current=True, withdrawn_at=None,
                        advisory_evidence_state="verified", advisory_checksum="revision",
                        component_source_snapshot_id="snapshot", component_freshness="fresh",
                        component_normalized_version="2.10", evaluated_version="2.10", ecosystem="nuget",
                        aliases=["CVE-2026-1234"], match_status="affected", evaluated_status="affected",
                        component_identity={"ecosystem":"nuget", "mapping":{"state":"reviewed",
                            "reviewed_product":{"vendor":"example", "product":"client", "mapping_ref":"mapping@r1"}}})
        catalog = parse_product_mappings(b"""{"schema_version":"oaw.product-mappings.v1","catalog_version":"1",
          "mappings":[{"mapping_id":"pmap-client","revision":1,"status":"reviewed",
          "observed":{"ecosystem":"nuget","publisher":"Example","name":"Client"},
          "canonical":{"vendor":"example","product":"client"},"source":"test",
          "reviewer_basis":"controlled","reviewed_at":"2026-12-01T00:00:00Z"}]}""")
        loader = patch("app.nvd_assessment.load_configured_product_mappings", return_value=catalog)
        loader.start()
        self.addCleanup(loader.stop)
        self.current = dict(ecosystem="nuget", normalized_name="client", vendor="Example", normalized_version="2.10")
        self.row["component_identity"] = identity_basis(apply_product_identities([self.current], catalog)[0])
        self.store.applicability_snapshot.return_value = ({"items":[self.row], "total":1}, self.current)
        self.params = dict(authorized_sites=("site",), site_id="site", asset_id="asset", component_id="component",
                           match_id="match", snapshot_id="snapshot", mapping_ref="pmap-client@r1", cve="CVE-2026-1234",
                           revision="sha256:" + "a"*64, valid_from=NOW, expires=NOW+timedelta(days=1), now=NOW,
                           rule=Condition(FIELDS, start="2.9", end="2.11"), prerequisites=True)

    def assess(self, **changes):
        return assess_persisted_match(self.store, **(self.params | changes))

    def test_current_match(self):
        result = self.assess()
        self.assertEqual(result["configuration"], "match")
        self.assertEqual(result["vendor_status"], "affected")
        self.assertEqual(self.store.applicability_snapshot.call_args.kwargs["authorized_sites"], ("site",))

    def test_same_version_new_identity(self):
        for key in ("vendor", "normalized_name", "architecture", "asset_platform"):
            with self.subTest(key=key), patch.dict(self.current, {key: "changed"}):
                self.assertEqual(self.assess()["reason"], "identity-changed")

    def test_denied(self):
        with self.assertRaises(PermissionError):
            self.assess(authorized_sites=("other",))
        self.store.applicability_snapshot.assert_not_called()

    def test_wrong_scope(self):
        for field in ("site_id", "asset_id", "component_id", "match_id"):
            with self.assertRaises(LookupError):
                self.assess(authorized_sites=("site", "other"), **{field:"other"})

    def test_uncertain(self):
        for changes in (dict(now=self.params["expires"]), dict(prerequisites=None), dict(mapping_ref="new"),
                        dict(snapshot_id="old"), dict(cve="CVE-2026-1235")):
            with self.subTest(changes=changes):
                self.assertEqual(self.assess(**changes)["configuration"], "unknown")

    def test_superseded(self):
        for field, value in (("advisory_current",False), ("component_freshness","aging"),
                             ("component_normalized_version","2.12"), ("component_active",False),
                             ("withdrawn_at",NOW), ("advisory_evidence_state","pending-reevaluation")):
            with self.subTest(field=field):
                before = self.row[field]
                self.row[field] = value
                self.assertEqual(self.assess()["configuration"], "unknown")
                self.row[field] = before

    def test_one_configuration_does_not_overrule_vendor(self):
        result = self.assess(prerequisites=False)
        self.assertEqual(result["configuration"], "excluded")
        self.assertEqual(result["vendor_status"], "affected")

