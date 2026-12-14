"""Offline paired fixture contracts only. No runtime, VEX or ingestion authority."""

import hashlib
import json
import unittest
from pathlib import Path

from app.component_intelligence import parse_purl


FIXTURES = Path(__file__).parent / "fixtures" / "sbom230"
APP = "pkg:generic/s1-app@1.0.0"
LIB = "pkg:generic/s1-lib@2.0.0"
LEAF = "pkg:generic/s1-leaf@3.0.0"


def coordinate(name, version, purl):
    parsed = parse_purl(purl)
    if not parsed or (parsed.name, parsed.version) != (name, version):
        raise ValueError("component identity conflict")
    return parsed.canonical


class SbomEquivalence(unittest.TestCase):
    def setUp(self):
        self.cdx = json.loads((FIXTURES / "cyclonedx.json").read_bytes())
        self.spdx = json.loads((FIXTURES / "spdx.json").read_bytes())

    def test_same_artifact_and_nested_graph(self):
        root = self.cdx["metadata"]["component"]
        packages = self.spdx["packages"]
        nodes = [root, *self.cdx["components"]]
        cdx = {n["bom-ref"]: coordinate(n["name"], n["version"], n["purl"]) for n in nodes}
        spdx = {
            p["SPDXID"]: coordinate(p["name"], p["versionInfo"], p["externalRefs"][0]["referenceLocator"])
            for p in packages
        }
        for records, index in ((nodes, cdx), (packages, spdx)):
            self.assertEqual(len(records), 3)
            self.assertEqual(set(index.values()), {APP, LIB, LEAF})
        self.assertEqual(cdx[root["bom-ref"]], APP)
        described, = self.spdx["documentDescribes"]
        self.assertEqual(spdx[described], APP)
        package = next(p for p in packages if p["SPDXID"] == described)
        digest = hashlib.sha256(b"synthetic s1-app 1.0.0").hexdigest()
        self.assertEqual(root["hashes"], [{"alg": "SHA-256", "content": digest}])
        self.assertEqual(package["checksums"], [{"algorithm": "SHA256", "checksumValue": digest}])
        expected = [(APP, LIB), (LIB, LEAF)]
        self.assertCountEqual(
            [(cdx[d["ref"]], cdx[t]) for d in self.cdx["dependencies"] for t in d["dependsOn"]],
            expected,
        )
        self.assertCountEqual(
            [(spdx[r["spdxElementId"]], spdx[r["relatedSpdxElement"]])
             for r in self.spdx["relationships"] if r["relationshipType"] == "DEPENDS_ON"],
            expected,
        )

    def test_declared_and_concluded_claims_remain_distinct(self):
        p = next(p for p in self.spdx["packages"] if p["name"] == "s1-lib")
        n = next(n for n in self.cdx["components"] if n["name"] == "s1-lib")
        self.assertEqual((p["licenseDeclared"], p["licenseConcluded"]), ("MIT", "Apache-2.0"))
        self.assertEqual(n["licenses"], [{"license": {"id": "MIT", "acknowledgement": "declared"}}])

    def test_conflicting_version_cannot_join_on_name(self):
        component = self.cdx["metadata"]["component"]
        with self.assertRaisesRegex(ValueError, "identity conflict"):
            coordinate(component["name"], "1.0.1", component["purl"])

    def test_document_provenance_is_distinct_from_artifact_identity(self):
        self.assertTrue(self.cdx["serialNumber"].startswith("urn:uuid:"))
        self.assertTrue(self.spdx["documentNamespace"].startswith("https://example.invalid/"))
        self.assertEqual(self.cdx["metadata"]["timestamp"], self.spdx["creationInfo"]["created"])
        self.assertNotEqual(self.cdx["serialNumber"], self.spdx["documentNamespace"])

    def test_scoped_replay_and_later_omission_inputs(self):
        # Fixture oracle for future ingestion. The only observations are declarations.
        def snapshot(site, document):
            digest = hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()
            key = site, document["serialNumber"], document["version"], digest
            return key, frozenset(n["purl"] for n in document["components"])

        original, declared = snapshot("a", self.cdx)
        replay, _ = snapshot("a", json.loads(json.dumps(self.cdx)))
        other, _ = snapshot("b", self.cdx)
        later = dict(self.cdx, version=2, components=[], dependencies=[])
        revision, remaining = snapshot("a", later)
        self.assertEqual(original, replay)
        self.assertNotEqual(original, other)
        self.assertNotEqual(original, revision)
        self.assertEqual(declared - remaining, {LIB, LEAF})
        self.assertEqual(snapshot("a", self.cdx), (original, declared))
