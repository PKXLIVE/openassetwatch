from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.product_identity import (
    ProductMappingError,
    apply_product_identities,
    load_product_mappings,
    parse_product_mappings,
    resolve_product_identity,
)
from app.vulnerability_matching import match_component
from app.vulnerability_service import evaluate_vulnerabilities


NOW = datetime(2026, 12, 8, 4, 0, tzinfo=timezone.utc)
GIT_PUBLISHER = "The Git Development Community"


def mapping(**updates):
    value = {
        "mapping_id": "pmap-git-for-windows",
        "revision": 1,
        "status": "reviewed",
        "observed": {
            "ecosystem": "generic",
            "publisher": GIT_PUBLISHER,
            "name": "Git",
            "platforms": ["windows"],
            "architectures": [],
        },
        "canonical": {"vendor": "git-scm", "product": "git"},
        "source": "Controlled fixture: Windows uninstall registry publisher and display name.",
        "reviewer_basis": "Publisher and display name reviewed against the installer's own metadata.",
        "reviewed_at": "2026-12-08T00:00:00Z",
    }
    value.update(updates)
    return value


def catalog(*mappings):
    return parse_product_mappings(
        json.dumps(
            {
                "schema_version": "oaw.product-mappings.v1",
                "catalog_version": "controlled-fixture-2026.1",
                "mappings": list(mappings) or [mapping()],
            }
        ).encode("utf-8")
    )


def windows_git(**updates):
    value = {
        "component_id": "cmp_" + "1" * 32,
        "site_id": "site-test",
        "asset_id": "asset-test",
        "component_type": "application",
        "ecosystem": "generic",
        "vendor": GIT_PUBLISHER,
        "name": "Git",
        "normalized_name": "git",
        "normalized_version": "2.49.0",
        "canonical_identifier": None,
        "architecture": "amd64",
        "asset_platform": "windows",
        "source_type": "endpoint-collector",
        "source_id": "agent-test",
        "firmware_evidence_type": "unknown",
        "freshness": "fresh",
        "confidence": 0.9,
        "active": True,
        "evidence_ids": ["cpv_" + "4" * 32],
    }
    value.update(updates)
    return value


def synthetic_git_advisory(**updates):
    """Controlled synthetic range for git-scm/git; not a real vulnerability."""

    value = {
        "affected_id": "aff_" + "2" * 32,
        "advisory_id": "adv_" + "3" * 32,
        "ecosystem": "generic",
        "vendor": "git-scm",
        "normalized_name": "git",
        "canonical_identifier": None,
        "ranges": [
            {
                "introduced": "2.0.0",
                "introduced_inclusive": True,
                "fixed": "2.49.1",
                "fixed_inclusive": False,
                "last_affected": None,
                "last_affected_inclusive": True,
            }
        ],
        "exact_versions": [],
        "fixed_versions": ["2.49.1"],
        "architectures": [],
        "platforms": [],
        "current": True,
        "withdrawn_at": None,
    }
    value.update(updates)
    return value


def matched(component, advisory=None):
    return match_component(component, advisory or synthetic_git_advisory(), evaluated_at=NOW)


def reviewed(component, product_catalog=None):
    return apply_product_identities([component], product_catalog or catalog())[0]


class ReviewedProductIdentityTests(unittest.TestCase):
    def test_without_a_reviewed_mapping_a_display_name_stays_a_candidate(self) -> None:
        # The observed publisher is not the advisory vendor: no candidate at all.
        self.assertIsNone(matched(windows_git()))
        self.assertEqual(
            resolve_product_identity(catalog(), windows_git(vendor="Other Publisher"))["state"],
            "unmapped",
        )

    def test_reviewed_mapping_makes_version_applicability_decidable(self) -> None:
        component = reviewed(windows_git())
        identity = component["product_identity"]
        self.assertEqual(identity["state"], "reviewed")
        self.assertEqual((identity["vendor"], identity["product"]), ("git-scm", "git"))
        self.assertEqual(identity["mapping_ref"], "pmap-git-for-windows@r1")
        result = matched(component)
        self.assertEqual(result.match_status, "affected")
        self.assertEqual(
            result.matched_identifier,
            "reviewed-product:git-scm/git@pmap-git-for-windows@r1",
        )
        self.assertIn("reviewed-product-mapping-match", result.reason_codes)
        # The observation, its version and its evidence are untouched.
        self.assertEqual(component["normalized_version"], "2.49.0")
        self.assertEqual(result.evidence_ids[0], "cpv_" + "4" * 32)

    def test_version_boundaries_follow_the_advisory_range(self) -> None:
        cases = {
            "1.9.9": "not-affected",
            "2.0.0": "affected",
            "2.49.0": "affected",
            "2.49.1": "fixed",
            "2.50.0": "fixed",
        }
        for version, status in cases.items():
            with self.subTest(version=version):
                self.assertEqual(
                    matched(reviewed(windows_git(normalized_version=version))).match_status,
                    status,
                )
        self.assertEqual(
            matched(reviewed(windows_git(normalized_version=None))).match_status,
            "version-unknown",
        )

    def test_confusable_publisher_or_name_is_not_mapped(self) -> None:
        for updates in (
            {"vendor": "The Git Development Community Ltd"},
            {"vendor": None},
            {"normalized_name": "git-lfs", "name": "Git LFS"},
        ):
            with self.subTest(updates=updates):
                component = reviewed(windows_git(**updates))
                self.assertEqual(component["product_identity"]["state"], "unmapped")
                self.assertNotIn("reviewed_product", component)
                result = matched(component)
                self.assertTrue(result is None or result.match_status != "affected")

    def test_platform_scope_limits_the_mapping(self) -> None:
        component = reviewed(windows_git(asset_platform="linux"))
        self.assertEqual(component["product_identity"]["state"], "unmapped")

    def test_withdrawn_mapping_is_not_applied(self) -> None:
        component = reviewed(windows_git(), catalog(mapping(status="withdrawn", revision=2)))
        self.assertEqual(component["product_identity"]["state"], "withdrawn")
        self.assertNotIn("reviewed_product", component)
        # Withdrawal removes the identity, not the vulnerability: the pair stays
        # uncertain so reconciliation can never record it as not affected.
        result = matched(component)
        self.assertEqual(result.match_status, "identity-uncertain")
        self.assertIn("reviewed-product-mapping-not-current", result.reason_codes)

    def test_conflicting_reviewed_mappings_stay_ambiguous(self) -> None:
        conflict = catalog(
            mapping(),
            mapping(mapping_id="pmap-git-other", canonical={"vendor": "other-vendor", "product": "git"}),
        )
        component = reviewed(windows_git(), conflict)
        self.assertEqual(component["product_identity"]["state"], "conflicted")
        self.assertEqual(
            component["product_identity"]["candidate_refs"],
            ["pmap-git-for-windows@r1", "pmap-git-other@r1"],
        )
        self.assertNotIn("reviewed_product", component)
        result = matched(component)
        self.assertEqual(result.match_status, "identity-uncertain")
        self.assertIn("reviewed-product-mapping-not-current", result.reason_codes)

    def test_a_reviewed_different_product_never_matches_by_display_name(self) -> None:
        other = catalog(mapping(canonical={"vendor": "example-vendor", "product": "git-client"}))
        self.assertIsNone(matched(reviewed(windows_git(), other)))

    def test_revision_correction_is_cited_without_rewriting_the_observation(self) -> None:
        corrected = catalog(mapping(revision=2))
        component = reviewed(windows_git(), corrected)
        self.assertEqual(component["product_identity"]["mapping_ref"], "pmap-git-for-windows@r2")
        self.assertTrue(matched(component).matched_identifier.endswith("@r2"))

    def test_service_applies_the_configured_mappings(self) -> None:
        class Store:
            def begin_run(self, **_):
                return "run-1"

            def components_for_matching(self, **_):
                return [windows_git()]

            def reconcile(self, *, matches, **_):
                self.matches = matches
                return 0

            def complete_run(self, *args, **kwargs):
                return None

            def fail_run(self, *args, **kwargs):
                return None

        class Advisories:
            def list_advisories_for_matching(self, **_):
                return [synthetic_git_advisory()]

        for product_catalog, statuses in ((None, []), (catalog(), ["affected"])):
            with self.subTest(configured=product_catalog is not None):
                store = Store()
                evaluate_vulnerabilities(
                    trigger_type="manual",
                    store=store,
                    advisory_store=Advisories(),
                    update_findings=False,
                    now=NOW,
                    product_mappings=product_catalog,
                )
                self.assertEqual([item.match_status for item in store.matches], statuses)


class ProductMappingCatalogTests(unittest.TestCase):
    def test_catalog_is_strict(self) -> None:
        bad = (
            {"schema_version": "oaw.product-mappings.v9", "catalog_version": "x", "mappings": []},
            {"schema_version": "oaw.product-mappings.v1", "catalog_version": "x", "mappings": [mapping(extra=1)]},
            {"schema_version": "oaw.product-mappings.v1", "catalog_version": "x", "mappings": [mapping(), mapping()]},
            {"schema_version": "oaw.product-mappings.v1", "catalog_version": "x",
             "mappings": [mapping(observed={**mapping()["observed"], "publisher": ""})]},
        )
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(ProductMappingError):
                    parse_product_mappings(json.dumps(value).encode("utf-8"))
        with self.assertRaises(ProductMappingError):
            parse_product_mappings(b"\xff")

    def test_checksum_is_stable(self) -> None:
        self.assertEqual(catalog().checksum, catalog().checksum)
        self.assertRegex(catalog().checksum, r"^[0-9a-f]{64}$")

    def test_load_requires_an_absolute_regular_file(self) -> None:
        with self.assertRaises(ProductMappingError):
            load_product_mappings("relative.json")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mappings.json"
            path.write_text(
                json.dumps(
                    {"schema_version": "oaw.product-mappings.v1", "catalog_version": "x", "mappings": [mapping()]}
                ),
                encoding="utf-8",
            )
            self.assertEqual(load_product_mappings(path).mappings[0].mapping_id, "pmap-git-for-windows")
            with self.assertRaises(ProductMappingError):
                load_product_mappings(Path(directory))
            if hasattr(os, "symlink"):
                link = Path(directory) / "link.json"
                try:
                    os.symlink(path, link)
                except OSError:
                    return
                with self.assertRaises(ProductMappingError):
                    load_product_mappings(link)


if __name__ == "__main__":
    unittest.main()
