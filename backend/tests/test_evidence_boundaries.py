import unittest

from pydantic import ValidationError

from app.connector_contracts import ConnectorReceipt
from app.finding_work_contracts import OperatorWorkCreate, OperatorWorkOwner, OperatorWorkStatus


class EvidenceBoundaryTests(unittest.TestCase):
    def test_work_requests_cannot_claim_identity_or_evidence(self):
        for model, fields in [(OperatorWorkCreate, {}), (OperatorWorkOwner, {"expected_revision": 1}),
                              (OperatorWorkStatus, {"status":"done", "expected_revision": 1})]:
            model(**fields)
            for bad in ({"site_id":"another"}, {"principal":"admin"}, {"actor":"admin"}, {"verified":True}):
                with self.assertRaises(ValidationError):
                    model(**fields, **bad)
        for revision in (False, True, 0, -1, "1", 2.5):
            with self.assertRaises(ValidationError):
                OperatorWorkStatus(status="done", expected_revision=revision)
        with self.assertRaises(ValidationError):
            OperatorWorkCreate(owner_label="unpaired")

    def test_tool_receipts_exclude_inventory_authority_and_actions(self):
        base = dict(site_id="north", connector_id="fixture", receipt_id="a"*64, subject_sha256="b"*64,
                    artifact_sha256="c"*64, observed_at="2025-01-01T00:00:00Z")
        package = "pkg:maven/org.example/library@1.0"
        for tool, values in [
            ("syft", dict(purl=package)),
            ("grype", dict(purl=package, matched=False, database_sha256="d"*64, rule="CVE-2021-44228")),
            ("dependency-track", dict(purl=package, count=1)), ("zap", dict(rule="10038")),
            ("nuclei", dict(rule="fixture", count=1)), ("zeek", dict(count=2)), ("opentelemetry", dict(count=1))
        ]:
            data = dict(base, tool=tool, **values)
            ConnectorReceipt(**data)
            for extra in ("assets", "site_grant", "target", "close_finding", "command", "inventory_complete"):
                with self.assertRaises(ValidationError):
                    ConnectorReceipt(**data, **{extra: True})
        for bad in [dict(tool="syft",purl="pkg:maven/org.example/library"),dict(tool="grype",purl=package),
                    dict(tool="zeek",count=True),dict(tool="zap",rule="10038",matched=True)]:
            with self.assertRaises(ValidationError):
                ConnectorReceipt(**base, **bad)
