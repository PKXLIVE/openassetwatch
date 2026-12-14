import json
import unittest
from pathlib import Path

from app.sbom_import import normalize_sbom


class TestSbomImport(unittest.TestCase):
    def setUp(self):
        folder = Path(__file__).parent / "fixtures/sbom230"
        self.raw = [(folder / f"{name}.json").read_bytes() for name in ("cyclonedx", "spdx")]
        self.cdx, self.spdx = map(json.loads, self.raw)

    def test_declared_only(self):
        left, right = [normalize_sbom(data, site_id="a") for data in self.raw]
        self.assertEqual(left.root, right.root)
        self.assertEqual(left.artifact_sha256, right.artifact_sha256)
        self.assertEqual(left.edges, right.edges)
        self.assertEqual(len(left.edges), 2)
        self.assertNotEqual(left.digest, right.digest)
        self.assertEqual(left, normalize_sbom(self.raw[0], site_id="a"))
        self.assertNotEqual(left, normalize_sbom(self.raw[0], site_id="b"))
        self.assertEqual(right.packages[1].declared, ("MIT",))
        self.assertEqual(right.packages[1].concluded, ("Apache-2.0",))
        self.assertEqual(left.packages[1].concluded, ())

    def test_reject_identity_conflicts_and_dangling_edges(self):
        self.cdx["components"][0]["version"] = "99"
        self.spdx["relationships"][0]["relatedSpdxElement"] = "missing"
        for doc in (self.cdx, self.spdx):
            with self.assertRaises(ValueError):
                normalize_sbom(json.dumps(doc).encode(), site_id="a")

    def test_ambiguity(self):
        self.cdx["components"][0]["bom-ref"] = "app"
        refs = self.spdx["packages"][0]["externalRefs"]
        refs.append(refs[0])
        for doc in (self.cdx, self.spdx):
            with self.assertRaises(ValueError):
                normalize_sbom(json.dumps(doc).encode(), site_id="a")

    def test_reject_malformed_or_unbounded(self):
        for data in [b"[" * 2000, b" " * 2097153, b'{"a":1,"a":2}', b'[]', b'null']:
            with self.assertRaises(ValueError):
                normalize_sbom(data, site_id="a")

    def test_no_vex_authority(self):
        self.cdx["vulnerabilities"] = [{"analysis": {"state": "not_affected"}}]
        with self.assertRaises(ValueError):
            normalize_sbom(json.dumps(self.cdx).encode(), site_id="a")
