import json
import unittest

from app.product_identity import ProductMappingError, apply_product_identities, parse_product_mappings


def catalog(package=None, version=None, aliases=()):
    observed = dict(ecosystem="generic", publisher="Publisher", name="Tool", platforms=["windows"],
                    architectures=["amd64"])
    if package is not None:
        observed["package_identity"] = package
    if version is not None:
        observed["exact_version"] = version
    if aliases:
        observed["aliases"] = aliases
    mapping = dict(mapping_id="pmap-tool", revision=1, status="reviewed", observed=observed,
                   canonical=dict(vendor="vendor", product="tool"), source="test", reviewer_basis="fixture",
                   reviewed_at="2026-01-01T00:00:00Z")
    return parse_product_mappings(json.dumps({"schema_version":"oaw.product-mappings.v1",
                                             "catalog_version":"1","mappings":[mapping]}).encode())


class BindingTest(unittest.TestCase):
    def test_alias_requires_exact_reviewed_scope(self):
        mapping = catalog("pkg:generic/tools/tool", "1.4", ["Tool Stable (x64)"])
        row = dict(self.row, name="Tool Stable (x64)", normalized_name="tool-stable-x64", normalized_version="1.4")
        self.assertEqual(apply_product_identities([row], mapping)[0]["reviewed_product"]["product"], "tool")
        for key, value in (("name", "Tool Stable x64"), ("name", None), ("normalized_name", "tool-beta"),
                           ("vendor", "other"), ("architecture", None), ("normalized_version", "1.5"),
                           ("canonical_identifier", "pkg:generic/other/tool")):
            self.assertNotIn("reviewed_product", apply_product_identities([{**row, key:value}], mapping)[0])

    def test_ambiguous_alias_is_not_a_vote(self):
        first = catalog(aliases=["Tool Stable"]).mappings[0]
        second = first.model_copy(update={"mapping_id":"pmap-other",
            "canonical":first.canonical.model_copy(update={"product":"other"})})
        both = parse_product_mappings(json.dumps(dict(schema_version="oaw.product-mappings.v1",
            catalog_version="2", mappings=[x.model_dump(mode="json") for x in (first, second)])).encode())
        result = apply_product_identities([dict(self.row, name="Tool Stable", normalized_name="tool-stable")], both)[0]
        self.assertEqual(result["product_identity"]["state"], "conflicted")
        self.assertNotIn("reviewed_product", result)

    def test_invalid_aliases(self):
        for aliases in (["*"], ["unknown"], ["Tool"], ["a b", "a-b"], ["a"*161]):
            with self.assertRaises(ProductMappingError):
                catalog(aliases=aliases)

    def setUp(self):
        self.row = dict(ecosystem="generic", normalized_name="tool", vendor="Publisher", architecture="amd64",
                        asset_platform="windows", canonical_identifier="pkg:generic/tools/tool")

    def test_scoped_binding(self):
        mappings = catalog("pkg:generic/tools/tool")
        for field in ("vendor", "architecture", "asset_platform", "normalized_name", "canonical_identifier"):
            for value in (None, "pkg:generic/other/tool"):
                with self.subTest(field=field, value=value):
                    row = {**self.row, field:value}
                    self.assertNotIn("reviewed_product", apply_product_identities([row], mappings)[0])
        self.assertEqual(apply_product_identities([self.row], mappings)[0]["reviewed_product"]["mapping_ref"],
                         "pmap-tool@r1")

    def test_review_cannot_survive_catalog_loss(self):
        old = apply_product_identities([self.row], catalog())[0]
        new = apply_product_identities([old], None)[0]
        self.assertNotIn("reviewed_product", new)
        self.assertIn("reviewed_product", old)

    def test_invalid_package_scope(self):
        for value in ("garbage", "pkg:generic/tools/tool@1", "pkg:npm/tool", "pkg:generic/tool?arch=x64"):
            with self.subTest(value=value), self.assertRaises(ProductMappingError):
                catalog(value)

    def test_legacy_mapping_still_requires_scope(self):
        legacy = catalog()
        self.assertIn("reviewed_product", apply_product_identities([self.row], legacy)[0])
        self.assertNotIn("reviewed_product", apply_product_identities([{**self.row, "architecture": None}], legacy)[0])

    def test_version_specific_installer_requires_separate_version_evidence(self):
        scoped = catalog(version="24.08")
        for version in (None, "24.8", "24.09", "24.08"):
            row = {**self.row, "normalized_version": version}
            result = apply_product_identities([row], scoped)[0]
            self.assertEqual("reviewed_product" in result, version == "24.08")
