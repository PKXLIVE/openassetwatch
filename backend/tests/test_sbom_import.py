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

    def test_nested_declarations_are_not_dependency_edges(self):
        expected = normalize_sbom(self.raw[0], site_id="a")
        lib, leaf = self.cdx["components"]
        self.cdx["components"] = [leaf]
        leaf["components"] = [lib]
        del lib["licenses"][0]["license"]["acknowledgement"]
        for version in ("1.4", "1.5", "1.6", "1.7"):
            self.cdx["specVersion"] = version
            graph = normalize_sbom(json.dumps(self.cdx).encode(), site_id="a")
            self.assertEqual(graph.edges, expected.edges)
            self.assertEqual(graph.format, "CycloneDX-" + version)
            package = next(p for p in graph.packages if p.ref == "lib")
            self.assertEqual(package.unspecified, ("MIT",))
            self.assertEqual(package.declared + package.concluded, ())

    def test_reverse_spdx_preserves_correlation(self):
        from app.sbom_service import preview
        from unittest.mock import Mock

        edge = self.spdx["relationships"][0]
        edge["spdxElementId"], edge["relatedSpdxElement"] = edge["relatedSpdxElement"], edge["spdxElementId"]
        edge["relationshipType"] = "DEPENDENCY_OF"
        store = Mock()
        store.list_advisories_for_matching.return_value = [
            dict(current=True, canonical_identifier="pkg:generic/s1-leaf", ecosystem="generic",
                 catalog_import_id="i", source="example", checksum="a" * 64, advisory_id="adv",
                 affected_id="entry", exact_versions=["3.0.0"])]
        for v in ("SPDX-2.2", "SPDX-2.3"):
            self.spdx["spdxVersion"] = v
            result = preview(json.dumps(self.spdx).encode(), site_id="a", store=store, allowed_imports={"i"})
            self.assertEqual(result["graph"].format, v)
            self.assertEqual(result["correlations"][0]["dependency_depth"], 2)
            self.assertEqual(result["installation_status"], "unknown")
        self.spdx["relationships"].append(json.loads(self.raw[1])["relationships"][0])
        with self.assertRaises(ValueError):
            normalize_sbom(json.dumps(self.spdx).encode(), site_id="a")

    def test_nested_graph_guards(self):
        lib, leaf = self.cdx["components"]
        for children in ([leaf], None, "bad", [lib.copy()] * 4096):
            lib["components"] = children
            with self.assertRaises(ValueError):
                normalize_sbom(json.dumps(self.cdx).encode(), site_id="a")

    def test_root_contains_inventory_with_explicit_edges(self):
        root = self.cdx["metadata"]["component"]
        root["components"] = self.cdx.pop("components")
        result = normalize_sbom(json.dumps(self.cdx).encode(), site_id="a")
        self.assertEqual(result.edges, normalize_sbom(self.raw[1], site_id="a").edges)
        del self.cdx["dependencies"]
        with self.assertRaises(ValueError):
            normalize_sbom(json.dumps(self.cdx).encode(), site_id="a")

    def test_component_depth_boundary(self):
        nodes = []
        for i in range(17):
            name = "dep-" + str(i)
            nodes.append({"name": name, "bom-ref": name, "version": "1", "purl": "pkg:generic/" + name + "@1"})
        for parent, child in zip(nodes[:15], nodes[1:16]):
            parent["components"] = [child]
        self.cdx["components"] = [nodes[0]]
        self.cdx["dependencies"] = [{"ref": node["bom-ref"], "dependsOn": []} for node in nodes[:16]]
        self.cdx["dependencies"].append({"ref": "app", "dependsOn": []})
        graph = normalize_sbom(json.dumps(self.cdx).encode(), site_id="a")
        self.assertEqual(len(graph.packages), 17)
        self.assertEqual(graph.edges, ())
        nodes[15]["components"] = [nodes[16]]
        self.cdx["dependencies"].append({"ref": nodes[16]["bom-ref"], "dependsOn": []})
        with self.assertRaises(ValueError):
            normalize_sbom(json.dumps(self.cdx).encode(), site_id="a")
