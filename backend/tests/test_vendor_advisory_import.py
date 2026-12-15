"""Reviewed vendor advisory import: offline synthetic vectors only.

Every publisher, product, version and advisory below is fictional laboratory
data. Nothing here asserts that any real product is or is not affected, and
none of it is workstation coverage.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import unittest
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.advisory_bundle import BundleVerificationError
from app.advisory_feed_registry import (
    FeedRegistryDocument,
    FeedSource,
    PublisherKey,
    PublisherKeyringDocument,
    ReviewedFeedRegistry,
    VendorImportBinding,
    load_reviewed_feed_registry,
)
from app.product_identity import apply_product_identities, parse_product_mappings
from app.vendor_advisory_import import (
    VendorImportError,
    VendorImportResult,
    build_bundle_manifest,
    import_vendor_advisories,
    parse_import_profile,
    preview_signed_vendor_import,
    verify_vendor_catalog,
    vendor_profile_digest,
)
from app.vulnerability_matching import match_component


NOW = datetime(2026, 12, 14, tzinfo=timezone.utc)
STAMP = "2026-12-01T00:00:00Z"
PUBLISHER = "Microsoft Corporation"
DISPLAY = "Microsoft Edge"
FAMILY = "edge-stable-lab"
SOURCE_NAME = "Synthetic vendor lab"
LICENSE = "LicenseRef-Internal-Test"
ATTRIBUTION = "Synthetic vendor laboratory data; fictional advisories only."
KEY_ID = "oaw-vendor-import-test-ed25519-2026-01"


def edge_mapping(**updates):
    value = {
        "mapping_id": "pmap-edge-lab",
        "revision": 1,
        "status": "reviewed",
        "observed": {
            "ecosystem": "generic",
            "publisher": PUBLISHER,
            "name": DISPLAY,
            "platforms": ["windows"],
            "architectures": ["amd64"],
        },
        "canonical": {"vendor": "microsoft", "product": FAMILY},
        "source": "Synthetic lab fixture only. No vendor data or real applicability assertion.",
        "reviewer_basis": "Controlled display name, platform, publisher and architecture for negative tests.",
        "reviewed_at": STAMP,
    }
    value.update(updates)
    return value


def mappings(*items):
    return parse_product_mappings(
        json.dumps(
            {
                "schema_version": "oaw.product-mappings.v1",
                "catalog_version": "fixture-1",
                "mappings": list(items) if items else [edge_mapping()],
            }
        ).encode("utf-8")
    )


def profile(**updates):
    value = {
        "schema_version": "oaw.vendor-import-profile.v1",
        "profile_id": "synthetic-edge-lab",
        "input_class": "synthetic",
        "source_name": SOURCE_NAME,
        "publisher": PUBLISHER,
        "accepted_licenses": [LICENSE],
        "license_review": "approved",
        "maximum_source_age_hours": 720,
        "bindings": [
            {"product_id": "edge-stable", "release_channel": "stable", "mapping_ref": "pmap-edge-lab@r1"}
        ],
    }
    value.update(updates)
    return parse_import_profile(json.dumps(value).encode("utf-8"))


def product(**updates):
    value = {
        "product_id": "edge-stable",
        "publisher": PUBLISHER,
        "name": DISPLAY,
        "release_channel": "stable",
        "platforms": ["windows"],
        "architectures": ["amd64"],
        "ranges": [{"introduced": "900.0.0.0", "fixed": "900.0.0.3"}],
    }
    value.update(updates)
    return value


def advisory(**updates):
    value = {
        "id": "OAW-FIXTURE-EDGE-001",
        "revision": 1,
        "aliases": ["CVE-2099-0001"],
        "title": "Synthetic browser boundary",
        "summary": "Fictional version range for an isolated test.",
        "severity": "important",
        "published_at": STAMP,
        "modified_at": STAMP,
        "withdrawn_at": None,
        "products": [product()],
    }
    value.update(updates)
    return value


def vendor_doc(*advisories, **source_updates):
    source = {
        "name": SOURCE_NAME,
        "revision": "lab-2026-12-01.1",
        "license": LICENSE,
        "provenance": "Locally authored fictional data for isolated testing only.",
        "published_at": STAMP,
        "retrieved_at": "2026-12-10T00:00:00Z",
    }
    source.update(source_updates)
    return json.dumps(
        {
            "schema_version": "oaw.vendor-advisory-import.v1",
            "source": source,
            "advisories": list(advisories) if advisories else [advisory()],
        }
    ).encode("utf-8")


def run_import(data=None, *, import_profile=None, catalog=None, previous=None, now=NOW):
    return import_vendor_advisories(
        vendor_doc() if data is None else data,
        profile=import_profile or profile(),
        mappings=catalog or mappings(),
        now=now,
        previous=previous,
    )


def affected_view(result, index=0):
    record = result.catalog.advisories[index]
    target = record.affected[0]
    return {
        "affected_id": "aff_" + "2" * 32,
        "advisory_id": "adv_" + "3" * 32,
        "ecosystem": target.ecosystem,
        "vendor": target.vendor,
        "normalized_name": target.name,
        "canonical_identifier": None,
        "namespace": target.namespace,
        "ranges": [item.model_dump() for item in target.ranges],
        "exact_versions": list(target.exact_versions),
        "fixed_versions": list(target.fixed_versions),
        "architectures": list(target.architectures),
        "platforms": list(target.platforms),
        "current": record.withdrawn_at is None,
        "withdrawn_at": record.withdrawn_at,
    }


def evaluate(result, version, catalog=None, **fields):
    component = {
        "component_id": "cmp_" + "1" * 32,
        "site_id": "site-test",
        "asset_id": "asset-test",
        "component_type": "application",
        "ecosystem": "generic",
        "vendor": PUBLISHER,
        "name": DISPLAY,
        "normalized_name": "microsoft edge",
        "normalized_version": version,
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
    component.update(fields)
    annotated = apply_product_identities([component], catalog or mappings())[0]
    match = match_component(annotated, affected_view(result), evaluated_at=NOW)
    return match.match_status if match else None


def feed_source(bound_profile=None, catalog=None):
    """A test source; ``bound_profile`` pins a reviewed profile as the registry would."""

    base = load_reviewed_feed_registry().source("openassetwatch-synthetic-signed")
    data = base.model_dump(mode="json")
    data.update(
        source_id="synthetic-vendor-lab",
        display_name="Synthetic vendor laboratory",
        retrieval_mode="local-only",
        endpoint=None,
        expected_catalog_source=SOURCE_NAME,
        trusted_publisher_key_ids=[KEY_ID],
        accepted_licenses=[LICENSE],
        required_attribution=ATTRIBUTION,
    )
    if bound_profile is not None:
        catalog = catalog or mappings()
        data["vendor_import"] = VendorImportBinding(
            profile=bound_profile.model_dump(mode="json"),
            profile_sha256=vendor_profile_digest(bound_profile),
            mapping_catalog_version=catalog.catalog_version,
            mapping_catalog_sha256=catalog.checksum,
        ).model_dump(mode="json")
    return FeedSource.model_validate(data)


def registry_for(key, source):
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return ReviewedFeedRegistry(
        FeedRegistryDocument(
            schema_version="oaw.advisory-feed-registry.v1",
            registry_version="vendor-import-test",
            sources=[source],
        ),
        PublisherKeyringDocument(
            schema_version="oaw.advisory-publisher-keyring.v1",
            keyring_version="vendor-import-test",
            keys=[
                PublisherKey(
                    key_id=KEY_ID,
                    publisher_id="openassetwatch-vendor-import-tests",
                    publisher_name="OpenAssetWatch Ephemeral Vendor Import Test Key",
                    algorithm="ed25519",
                    public_key_base64=base64.b64encode(public).decode("ascii"),
                    status="active",
                    not_before=NOW - timedelta(days=30),
                    not_after=NOW + timedelta(days=90),
                )
            ],
        ),
    )


def signed(result, key, source, *, sequence=1):
    manifest = build_bundle_manifest(
        result,
        source=source,
        publisher_key_id=KEY_ID,
        catalog_sequence=sequence,
        created_at=NOW - timedelta(hours=1),
        expires_at=NOW + timedelta(days=30),
    )
    signature = base64.b64encode(key.sign(manifest)) + b"\n"
    return manifest, signature, result.catalog_bytes


class VendorImportCoreTests(unittest.TestCase):
    def test_reviewed_family_imports_with_vendor_provenance(self) -> None:
        result = run_import()

        self.assertEqual(len(result.catalog.advisories), 1)
        record = result.catalog.advisories[0]
        entry = record.affected[0]
        self.assertEqual((entry.ecosystem, entry.vendor, entry.name), ("generic", "microsoft", FAMILY))
        self.assertEqual(entry.architectures, ["amd64"])
        self.assertEqual(entry.platforms, ["windows"])
        self.assertEqual(entry.fixed_versions, ["900.0.0.3"])
        self.assertEqual(record.aliases, ["CVE-2099-0001"])
        self.assertEqual(record.severity, "high")
        self.assertEqual(record.severity_basis, "upstream-categorical")
        self.assertEqual(record.upstream_severity, "important")
        self.assertEqual(result.catalog.source.name, SOURCE_NAME)
        self.assertEqual(result.catalog.source.version, "lab-2026-12-01.1")
        self.assertEqual(result.catalog.source.license, LICENSE)
        self.assertIn("not workstation coverage", result.catalog.source.provenance)
        self.assertTrue(result.catalog.catalog_version.startswith("synthetic-lab:"))
        self.assertEqual(hashlib.sha256(result.catalog_bytes).hexdigest(), result.catalog_checksum)

        report = result.report
        self.assertEqual(report["coverage_claim"], "synthetic-laboratory-not-coverage")
        self.assertEqual(report["source"]["revision"], "lab-2026-12-01.1")
        self.assertEqual(report["source"]["license"], LICENSE)
        self.assertEqual(report["freshness"]["state"], "current")
        self.assertEqual(report["freshness"]["retrieved_at"], "2026-12-10T00:00:00Z")
        self.assertEqual(report["catalog_checksum"], result.catalog_checksum)
        [provenance] = report["records"]
        self.assertEqual(provenance["advisory_id"], "OAW-FIXTURE-EDGE-001")
        self.assertEqual(provenance["vendor_revision"], 1)
        self.assertIsNone(provenance["withdrawn_at"])
        [bound] = provenance["products"]
        self.assertEqual(bound["product_id"], "edge-stable")
        self.assertEqual(bound["publisher"], PUBLISHER)
        self.assertEqual(bound["name"], DISPLAY)
        self.assertEqual(bound["release_channel"], "stable")
        self.assertEqual(bound["architectures"], ["amd64"])
        self.assertEqual(bound["platforms"], ["windows"])
        self.assertEqual(bound["mapping_ref"], "pmap-edge-lab@r1")
        self.assertEqual(bound["canonical"], {"vendor": "microsoft", "product": FAMILY})
        self.assertEqual(report["unreviewed_products"], [])

    def test_import_is_deterministic_and_order_independent(self) -> None:
        first = advisory(id="OAW-FIXTURE-EDGE-001", aliases=["CVE-2099-0001"])
        second = advisory(id="OAW-FIXTURE-EDGE-002", aliases=["CVE-2099-0002"])
        forward = run_import(vendor_doc(first, second))
        reverse = run_import(vendor_doc(second, first))
        self.assertEqual(forward.catalog_bytes, reverse.catalog_bytes)
        self.assertEqual(forward.catalog_checksum, reverse.catalog_checksum)
        # The original document digest is evidence of the exact bytes received.
        forward_digest = forward.report["source"].pop("document_sha256")
        reverse_digest = reverse.report["source"].pop("document_sha256")
        self.assertNotEqual(forward_digest, reverse_digest)
        self.assertEqual(forward.report, reverse.report)

    def test_version_boundaries_follow_the_vendor_range(self) -> None:
        result = run_import()
        for version, expected in [
            ("899.9.9.9", "not-affected"),
            ("900.0.0.0", "affected"),
            ("900.0.0.2", "affected"),
            ("900.0.0.3", "fixed"),
            ("900.0.0.4", "fixed"),
        ]:
            with self.subTest(version=version):
                self.assertEqual(evaluate(result, version), expected)

    def test_identity_controls_never_resolve_to_an_outcome(self) -> None:
        result = run_import()
        for changes in [
            {"vendor": "Other"},
            {"architecture": "arm64"},
            {"asset_platform": "linux"},
            {"name": "Microsoft Edge Beta", "normalized_name": "microsoft edge beta"},
        ]:
            with self.subTest(changes=changes):
                self.assertNotIn(
                    evaluate(result, "900.0.0.2", **changes),
                    ("affected", "fixed", "not-affected"),
                )

    def test_unknown_comparator_and_missing_version_are_not_safety(self) -> None:
        result = run_import()
        self.assertEqual(evaluate(result, "900.0.0.2 (lab build)"), "unsupported-comparison")
        self.assertEqual(evaluate(result, None), "version-unknown")

    def test_fixed_versions_keep_vendor_order_without_duplicates(self) -> None:
        ranges = [
            {"introduced": "900.0.0.0", "fixed": "900.0.0.10"},
            {"introduced": "800.0.0.0", "fixed": "800.0.0.9"},
            {"introduced": "700.0.0.0", "fixed": "900.0.0.10"},
        ]
        result = run_import(vendor_doc(advisory(products=[product(ranges=ranges)])))
        self.assertEqual(result.catalog.advisories[0].affected[0].fixed_versions, ["900.0.0.10", "800.0.0.9"])
        self.assertEqual(evaluate(result, "900.0.0.9"), "affected")
        self.assertEqual(evaluate(result, "900.0.0.10"), "fixed")

    def test_last_affected_and_unbounded_lower_ranges_are_preserved(self) -> None:
        result = run_import(
            vendor_doc(
                advisory(
                    products=[
                        product(ranges=[{"introduced_unbounded": True, "last_affected": "900.0.0.2"}]),
                    ]
                )
            )
        )
        [version_range] = result.catalog.advisories[0].affected[0].ranges
        self.assertTrue(version_range.introduced_unbounded)
        self.assertEqual(version_range.last_affected, "900.0.0.2")
        self.assertEqual(result.catalog.advisories[0].affected[0].fixed_versions, [])
        self.assertEqual(evaluate(result, "1.0.0.0"), "affected")
        self.assertEqual(evaluate(result, "900.0.0.2"), "affected")
        self.assertEqual(evaluate(result, "900.0.0.3"), "not-affected")


class VendorImportRevisionTests(unittest.TestCase):
    def test_corrected_version_is_an_update_with_preserved_revision(self) -> None:
        original = run_import()
        corrected = run_import(
            vendor_doc(
                advisory(
                    revision=2,
                    modified_at="2026-12-05T00:00:00Z",
                    products=[product(ranges=[{"introduced": "900.0.0.0", "fixed": "900.0.0.4"}])],
                ),
                revision="lab-2026-12-05.1",
            ),
            previous=original,
        )
        self.assertEqual(corrected.report["records"][0]["vendor_revision"], 2)
        self.assertEqual(corrected.catalog.advisories[0].affected[0].fixed_versions, ["900.0.0.4"])
        self.assertEqual(evaluate(original, "900.0.0.3"), "fixed")
        self.assertEqual(evaluate(corrected, "900.0.0.3"), "affected")
        self.assertEqual(evaluate(corrected, "900.0.0.4"), "fixed")

    def test_revision_regression_and_equivocation_are_rejected(self) -> None:
        current = run_import(
            vendor_doc(advisory(revision=2, modified_at="2026-12-05T00:00:00Z"), revision="lab-2"),
        )
        with self.assertRaises(VendorImportError) as regression:
            run_import(vendor_doc(advisory(revision=1), revision="lab-3"), previous=current)
        self.assertEqual(regression.exception.code, "revision-regression")

        with self.assertRaises(VendorImportError) as equivocation:
            run_import(
                vendor_doc(
                    advisory(revision=2, modified_at="2026-12-05T00:00:00Z", title="Different text"),
                    revision="lab-3",
                ),
                previous=current,
            )
        self.assertEqual(equivocation.exception.code, "revision-equivocation")

        with self.assertRaises(VendorImportError) as timeline:
            run_import(
                vendor_doc(advisory(revision=3, modified_at="2026-12-03T00:00:00Z"), revision="lab-3"),
                previous=current,
            )
        self.assertEqual(timeline.exception.code, "revision-timeline-invalid")

    def test_same_source_revision_with_different_content_is_rejected(self) -> None:
        original = run_import()
        with self.assertRaises(VendorImportError) as caught:
            run_import(
                vendor_doc(advisory(revision=2, modified_at="2026-12-05T00:00:00Z")),
                previous=original,
            )
        self.assertEqual(caught.exception.code, "source-revision-equivocation")

    def test_withdrawn_revision_is_retained_and_withdraws_matches(self) -> None:
        original = run_import()
        withdrawn = run_import(
            vendor_doc(
                advisory(
                    revision=2,
                    modified_at="2026-12-06T00:00:00Z",
                    withdrawn_at="2026-12-06T00:00:00Z",
                ),
                revision="lab-2026-12-06.1",
            ),
            previous=original,
        )
        record = withdrawn.catalog.advisories[0]
        self.assertEqual(record.withdrawn_at, datetime(2026, 12, 6, tzinfo=timezone.utc))
        self.assertEqual(withdrawn.report["records"][0]["withdrawn_at"], "2026-12-06T00:00:00Z")
        self.assertEqual(withdrawn.report["records"][0]["vendor_revision"], 2)
        self.assertEqual(evaluate(withdrawn, "900.0.0.2"), "advisory-withdrawn")

    def test_silent_removal_is_rejected(self) -> None:
        first = advisory(id="OAW-FIXTURE-EDGE-001", aliases=["CVE-2099-0001"])
        second = advisory(id="OAW-FIXTURE-EDGE-002", aliases=["CVE-2099-0002"])
        original = run_import(vendor_doc(first, second))
        with self.assertRaises(VendorImportError) as caught:
            run_import(vendor_doc(first, revision="lab-2"), previous=original)
        self.assertEqual(caught.exception.code, "advisory-removed-without-withdrawal")

    def test_reversed_withdrawal_is_rejected(self) -> None:
        withdrawn = run_import(
            vendor_doc(
                advisory(revision=2, modified_at="2026-12-06T00:00:00Z", withdrawn_at="2026-12-06T00:00:00Z"),
                revision="lab-2",
            )
        )
        with self.assertRaises(VendorImportError) as caught:
            run_import(
                vendor_doc(advisory(revision=3, modified_at="2026-12-07T00:00:00Z"), revision="lab-3"),
                previous=withdrawn,
            )
        self.assertEqual(caught.exception.code, "withdrawal-reversed")

    def test_previous_import_must_be_internally_consistent(self) -> None:
        original = run_import()
        tampered_report = copy.deepcopy(original.report)
        tampered_report["records"][0]["vendor_revision"] = 0
        tampered_report["records"][0]["aliases"] = []
        forged = VendorImportResult(
            catalog=original.catalog,
            catalog_bytes=original.catalog_bytes,
            catalog_checksum=original.catalog_checksum,
            report=tampered_report,
        )
        stale_bytes = VendorImportResult(
            catalog=original.catalog,
            catalog_bytes=original.catalog_bytes + b" ",
            catalog_checksum=original.catalog_checksum,
            report=original.report,
        )
        for previous in (forged, stale_bytes):
            with self.subTest():
                with self.assertRaises(VendorImportError) as caught:
                    run_import(vendor_doc(revision="lab-2"), previous=previous)
                self.assertEqual(caught.exception.code, "previous-import-invalid")

    def test_older_source_revision_replay_is_rejected(self) -> None:
        first = run_import(vendor_doc(revision="lab-1"))
        second = run_import(
            vendor_doc(advisory(revision=2, modified_at="2026-12-05T00:00:00Z"), revision="lab-2"),
            previous=first,
        )
        self.assertEqual(second.report["source_history"], [{"revision": "lab-1", "catalog_checksum": first.catalog_checksum}])
        with self.assertRaises(VendorImportError) as caught:
            run_import(
                vendor_doc(advisory(revision=3, modified_at="2026-12-06T00:00:00Z"), revision="lab-1"),
                previous=second,
            )
        self.assertEqual(caught.exception.code, "source-revision-equivocation")

    def test_previous_import_from_another_profile_is_rejected(self) -> None:
        original = run_import()
        other = profile(profile_id="synthetic-edge-other")
        with self.assertRaises(VendorImportError) as caught:
            run_import(vendor_doc(revision="lab-2"), import_profile=other, previous=original)
        self.assertEqual(caught.exception.code, "previous-import-mismatch")


class VendorImportAliasTests(unittest.TestCase):
    def assert_code(self, code, data, **kwargs):
        with self.assertRaises(VendorImportError) as caught:
            run_import(data, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_alias_claimed_by_two_advisories_is_rejected(self) -> None:
        self.assert_code(
            "alias-conflict",
            vendor_doc(
                advisory(id="OAW-FIXTURE-EDGE-001", aliases=["CVE-2099-0001"]),
                advisory(id="OAW-FIXTURE-EDGE-002", aliases=["cve-2099-0001"]),
            ),
        )

    def test_alias_naming_another_advisory_is_rejected(self) -> None:
        self.assert_code(
            "alias-conflict",
            vendor_doc(
                advisory(id="OAW-FIXTURE-EDGE-001", aliases=["OAW-FIXTURE-EDGE-002"]),
                advisory(id="OAW-FIXTURE-EDGE-002", aliases=["CVE-2099-0002"]),
            ),
        )

    def test_alias_naming_its_own_advisory_is_rejected(self) -> None:
        self.assert_code("alias-conflict", vendor_doc(advisory(aliases=["oaw-fixture-edge-001"])))

    def test_duplicate_alias_after_normalization_is_rejected(self) -> None:
        self.assert_code("alias-duplicate", vendor_doc(advisory(aliases=["CVE-2099-0001", " cve-2099-0001 "])))

    def test_malformed_alias_is_rejected(self) -> None:
        for alias in ["CVE-99-1", "not an identifier", "", "CVE-2099-0001; DROP"]:
            with self.subTest(alias=alias):
                self.assert_code("alias-malformed", vendor_doc(advisory(aliases=[alias])))

    def test_alias_moved_to_another_advisory_across_revisions_is_rejected(self) -> None:
        original = run_import(
            vendor_doc(
                advisory(id="OAW-FIXTURE-EDGE-001", aliases=["CVE-2099-0001"]),
                advisory(id="OAW-FIXTURE-EDGE-002", aliases=["CVE-2099-0002"]),
            )
        )
        self.assert_code(
            "alias-conflict",
            vendor_doc(
                advisory(id="OAW-FIXTURE-EDGE-001", revision=2, modified_at="2026-12-05T00:00:00Z", aliases=[]),
                advisory(
                    id="OAW-FIXTURE-EDGE-002",
                    revision=2,
                    modified_at="2026-12-05T00:00:00Z",
                    aliases=["CVE-2099-0002", "CVE-2099-0001"],
                ),
                revision="lab-2",
            ),
            previous=original,
        )

    def test_case_insensitive_duplicate_advisory_ids_are_rejected(self) -> None:
        self.assert_code(
            "advisory-duplicate",
            vendor_doc(
                advisory(id="OAW-FIXTURE-EDGE-001", aliases=["CVE-2099-0001"]),
                advisory(id="oaw-fixture-edge-001", aliases=["CVE-2099-0002"]),
            ),
        )


class VendorImportPrerequisiteTests(unittest.TestCase):
    def assert_code(self, code, data=None, **kwargs):
        with self.assertRaises(VendorImportError) as caught:
            run_import(data, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_unbound_products_are_reported_unknown_and_never_emitted(self) -> None:
        beta = product(product_id="edge-beta", name="Microsoft Edge Beta", release_channel="beta")
        result = run_import(vendor_doc(advisory(products=[product(), beta])))
        self.assertEqual(len(result.catalog.advisories[0].affected), 1)
        self.assertEqual(
            result.report["unreviewed_products"],
            [
                {
                    "advisory_id": "OAW-FIXTURE-EDGE-001",
                    "product_id": "edge-beta",
                    "publisher": PUBLISHER,
                    "name": "Microsoft Edge Beta",
                    "release_channel": "beta",
                    "coverage": "unknown",
                }
            ],
        )

    def test_advisory_without_reviewed_products_is_not_emitted(self) -> None:
        beta = product(product_id="edge-beta", name="Microsoft Edge Beta", release_channel="beta")
        result = run_import(
            vendor_doc(
                advisory(),
                advisory(id="OAW-FIXTURE-EDGE-009", aliases=["CVE-2099-0009"], products=[beta]),
            )
        )
        self.assertEqual([record.id for record in result.catalog.advisories], ["OAW-FIXTURE-EDGE-001"])
        self.assertEqual(result.report["unreviewed_advisories"], ["OAW-FIXTURE-EDGE-009"])

    def test_document_without_any_reviewed_product_is_rejected(self) -> None:
        beta = product(product_id="edge-beta", name="Microsoft Edge Beta", release_channel="beta")
        self.assert_code("no-reviewed-products", vendor_doc(advisory(products=[beta])))

    def test_missing_mapping_is_rejected(self) -> None:
        other = edge_mapping(mapping_id="pmap-other-lab", observed={**edge_mapping()["observed"], "name": "Other"})
        self.assert_code("mapping-missing", catalog=mappings(other))

    def test_withdrawn_mapping_is_rejected(self) -> None:
        self.assert_code("mapping-withdrawn", catalog=mappings(edge_mapping(status="withdrawn")))

    def test_superseded_or_unknown_mapping_revision_is_rejected(self) -> None:
        # The catalog holds revision 2; the profile was reviewed against revision 1.
        self.assert_code("mapping-revision-not-current", catalog=mappings(edge_mapping(revision=2)))
        ahead = profile(
            bindings=[{"product_id": "edge-stable", "release_channel": "stable", "mapping_ref": "pmap-edge-lab@r3"}]
        )
        self.assert_code("mapping-missing", catalog=mappings(edge_mapping(revision=2)), import_profile=ahead)

    def test_missing_architecture_platform_or_range_is_rejected(self) -> None:
        for changes in [{"architectures": []}, {"platforms": []}, {"ranges": []}]:
            with self.subTest(changes=changes):
                self.assert_code("document-invalid", vendor_doc(advisory(products=[product(**changes)])))

    def test_range_without_lower_or_upper_boundary_is_rejected(self) -> None:
        for version_range in [
            {"fixed": "900.0.0.3"},
            {"introduced": "900.0.0.0"},
            {"introduced": "900.0.0.0", "fixed": "900.0.0.3", "last_affected": "900.0.0.2"},
            {"introduced": "900.0.0.0", "introduced_unbounded": True, "fixed": "900.0.0.3"},
        ]:
            with self.subTest(version_range=version_range):
                self.assert_code("document-invalid", vendor_doc(advisory(products=[product(ranges=[version_range])])))


class VendorImportAmbiguityTests(unittest.TestCase):
    def assert_code(self, code, data=None, **kwargs):
        with self.assertRaises(VendorImportError) as caught:
            run_import(data, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_release_channel_mismatch_is_rejected(self) -> None:
        self.assert_code("channel-mismatch", vendor_doc(advisory(products=[product(release_channel="beta")])))

    def test_publisher_mismatch_is_rejected(self) -> None:
        self.assert_code("publisher-mismatch", vendor_doc(advisory(products=[product(publisher="Other Publisher")])))

    def test_display_name_outside_the_reviewed_identity_is_rejected(self) -> None:
        self.assert_code("identity-not-reviewed", vendor_doc(advisory(products=[product(name="Microsoft Edge Beta")])))

    def test_architecture_or_platform_widening_is_rejected(self) -> None:
        for changes in [
            {"architectures": ["amd64", "arm64"]},
            {"platforms": ["windows", "macos"]},
        ]:
            with self.subTest(changes=changes):
                self.assert_code("identity-not-reviewed", vendor_doc(advisory(products=[product(**changes)])))

    def test_vendor_scope_narrower_than_the_reviewed_identity_is_rejected(self) -> None:
        # A narrower emitted entry would turn reviewed arm64 installs into "not affected".
        wide = edge_mapping(observed={**edge_mapping()["observed"], "architectures": ["amd64", "arm64"]})
        self.assert_code("identity-scope-mismatch", catalog=mappings(wide))
        wide_platform = edge_mapping(observed={**edge_mapping()["observed"], "platforms": ["windows", "macos"]})
        self.assert_code("identity-scope-mismatch", catalog=mappings(wide_platform))

    def test_unbounded_mapping_scope_is_rejected(self) -> None:
        for field in ("architectures", "platforms"):
            with self.subTest(field=field):
                unbounded = edge_mapping(observed={**edge_mapping()["observed"], field: []})
                self.assert_code("identity-scope-mismatch", catalog=mappings(unbounded))

    def test_unbound_product_resolving_to_a_bound_identity_is_rejected(self) -> None:
        wide = edge_mapping(observed={**edge_mapping()["observed"], "architectures": ["amd64", "arm64"]})
        arm = product(product_id="edge-stable-arm64", architectures=["arm64"])
        both = product(architectures=["amd64", "arm64"])
        self.assert_code("identity-ambiguous", vendor_doc(advisory(products=[both, arm])), catalog=mappings(wide))

    def test_conflicting_reviewed_mapping_is_rejected(self) -> None:
        rival = edge_mapping(mapping_id="pmap-edge-rival", canonical={"vendor": "microsoft", "product": "edge-other"})
        self.assert_code("identity-conflicted", catalog=mappings(edge_mapping(), rival))

    def test_duplicate_product_in_one_advisory_is_rejected(self) -> None:
        self.assert_code("product-duplicate", vendor_doc(advisory(products=[product(), product()])))

    def test_profile_bindings_must_be_unambiguous(self) -> None:
        for bindings in [
            [
                {"product_id": "edge-stable", "release_channel": "stable", "mapping_ref": "pmap-edge-lab@r1"},
                {"product_id": "edge-stable", "release_channel": "beta", "mapping_ref": "pmap-edge-beta@r1"},
            ],
            [
                {"product_id": "edge-stable", "release_channel": "stable", "mapping_ref": "pmap-edge-lab@r1"},
                {"product_id": "edge-beta", "release_channel": "beta", "mapping_ref": "pmap-edge-lab@r1"},
            ],
            [],
        ]:
            with self.subTest(bindings=bindings):
                with self.assertRaises(VendorImportError) as caught:
                    profile(bindings=bindings)
                self.assertEqual(caught.exception.code, "profile-invalid")

    def test_source_name_must_match_the_profile(self) -> None:
        self.assert_code("source-mismatch", vendor_doc(name="Another lab"))


BETA_DISPLAY = "Microsoft Edge Beta"


def beta_mapping(**updates):
    value = edge_mapping(
        mapping_id="pmap-edge-beta-lab",
        observed={**edge_mapping()["observed"], "name": BETA_DISPLAY},
    )
    value.update(updates)
    return value


def two_channel_profile():
    return profile(bindings=[
        {"product_id": "edge-stable", "release_channel": "stable", "mapping_ref": "pmap-edge-lab@r1"},
        {"product_id": "edge-beta", "release_channel": "beta", "mapping_ref": "pmap-edge-beta-lab@r1"},
    ])


def rewritten(result, change):
    """The catalog with one affected entry changed, re-parsed as a signed payload would be."""

    from app.advisory_catalog import parse_catalog_bytes

    value = json.loads(result.catalog_bytes)
    change(value["advisories"][0]["affected"][0])
    return parse_catalog_bytes(json.dumps(value).encode("utf-8"))[0]


class VendorImportExactIdentityTests(unittest.TestCase):
    """Every entry names the exact reviewed mapping and revision it was bound to."""

    def assert_code(self, code, call):
        with self.assertRaises(VendorImportError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)

    def test_two_channels_sharing_one_canonical_name_are_rejected(self) -> None:
        catalog = mappings(edge_mapping(), beta_mapping())
        beta = product(product_id="edge-beta", name=BETA_DISPLAY, release_channel="beta")
        for products in ([product(), beta], [beta, product()], [product()]):
            with self.subTest(products=[item["product_id"] for item in products]):
                self.assert_code("binding-ambiguous", lambda: run_import(
                    vendor_doc(advisory(products=products)), import_profile=two_channel_profile(), catalog=catalog))
        # Distinct canonical products on two channels stay importable.
        distinct = mappings(edge_mapping(), beta_mapping(canonical={"vendor": "microsoft", "product": "edge-beta-lab"}))
        result = run_import(vendor_doc(advisory(products=[product(), beta])), import_profile=two_channel_profile(),
                            catalog=distinct)
        self.assertEqual(
            sorted(entry.namespace for entry in result.catalog.advisories[0].affected),
            ["reviewed-mapping:pmap-edge-beta-lab@r1", "reviewed-mapping:pmap-edge-lab@r1"],
        )

    def test_an_ambiguous_profile_is_refused_at_verification_too(self) -> None:
        catalog = mappings(edge_mapping(), beta_mapping())
        result = run_import()
        self.assert_code("binding-ambiguous", lambda: verify_vendor_catalog(
            result.catalog, profile=two_channel_profile(), mappings=catalog))

    def test_each_entry_names_its_exact_reviewed_mapping(self) -> None:
        result = run_import()
        (entry,) = result.catalog.advisories[0].affected
        self.assertEqual(entry.namespace, "reviewed-mapping:pmap-edge-lab@r1")
        self.assertEqual(result.report["records"][0]["products"][0]["mapping_ref"], "pmap-edge-lab@r1")
        self.assertEqual(result.report["records"][0]["products"][0]["release_channel"], "stable")
        records = verify_vendor_catalog(result.catalog, profile=profile(), mappings=mappings())
        self.assertEqual(records[0]["mapping_refs"], ["pmap-edge-lab@r1"])

    def test_assessment_binds_to_the_exact_mapping_and_revision(self) -> None:
        result = run_import()
        self.assertEqual(evaluate(result, "900.0.0.1"), "affected")
        # The reviewed mapping was revised after import: the entry no longer names it.
        revised = mappings(edge_mapping(revision=2))
        self.assertEqual(evaluate(result, "900.0.0.1", catalog=revised), "identity-uncertain")
        # Another channel's install resolves to another mapping with the same canonical name.
        other = mappings(edge_mapping(), beta_mapping())
        self.assertIsNone(evaluate(result, "900.0.0.1", catalog=other, name=BETA_DISPLAY,
                                   normalized_name="microsoft edge beta"))

    def test_mismatched_revisions_and_target_scope_are_refused_at_verification(self) -> None:
        result = run_import()
        for name, change in (
            ("missing", lambda entry: entry.pop("namespace")),
            ("older", lambda entry: entry.update(namespace="reviewed-mapping:pmap-edge-lab@r0")),
            ("newer", lambda entry: entry.update(namespace="reviewed-mapping:pmap-edge-lab@r2")),
            ("other", lambda entry: entry.update(namespace="reviewed-mapping:pmap-edge-beta-lab@r1")),
            ("platform", lambda entry: entry.update(platforms=["windows", "macos"])),
            ("architecture", lambda entry: entry.update(architectures=["arm64"])),
        ):
            with self.subTest(change=name):
                self.assert_code("vendor-entry-unbound", lambda: verify_vendor_catalog(
                    rewritten(result, change), profile=profile(), mappings=mappings()))
        # The binding names r1 while the reviewed catalog now holds r2.
        self.assert_code("mapping-revision-not-current", lambda: verify_vendor_catalog(
            result.catalog, profile=profile(), mappings=mappings(edge_mapping(revision=2))))


class VendorImportInputTests(unittest.TestCase):
    def assert_code(self, code, data=None, **kwargs):
        with self.assertRaises(VendorImportError) as caught:
            run_import(data, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_malformed_documents_are_rejected(self) -> None:
        cases = {
            "document-invalid-json": [b"{not json", b"\xff\xfe", b"\xef\xbb\xbf" + vendor_doc(), b"[]"],
            "document-duplicate-key": [b'{"schema_version":"a","schema_version":"b"}'],
            "document-too-large": [b" " * ((8 << 20) + 1)],
        }
        for code, payloads in cases.items():
            for payload in payloads:
                with self.subTest(code=code, payload=payload[:20]):
                    self.assert_code(code, payload)

    def test_schema_violations_are_rejected(self) -> None:
        naive = vendor_doc(advisory(published_at="2026-12-01T00:00:00"))
        extra = json.loads(vendor_doc())
        extra["advisories"][0]["supplemental_score"] = 9.8
        wrong_schema = json.loads(vendor_doc())
        wrong_schema["schema_version"] = "oaw.vendor-advisory-import.v2"
        for payload in [naive, json.dumps(extra).encode(), json.dumps(wrong_schema).encode()]:
            with self.subTest(payload=payload[:60]):
                self.assert_code("document-invalid", payload)

    def test_malformed_versions_are_rejected(self) -> None:
        for version in ["900.0.0.x", "900", "900.0.0.3-beta", "", "9" * 12 + ".0"]:
            with self.subTest(version=version):
                self.assert_code(
                    "document-invalid",
                    vendor_doc(advisory(products=[product(ranges=[{"introduced": "900.0.0.0", "fixed": version}])])),
                )

    def test_inverted_or_empty_ranges_are_rejected(self) -> None:
        for version_range in [
            {"introduced": "900.0.0.4", "fixed": "900.0.0.3"},
            {"introduced": "900.0.0.3", "fixed": "900.0.0.3"},
        ]:
            with self.subTest(version_range=version_range):
                self.assert_code(
                    "catalog-invalid",
                    vendor_doc(advisory(products=[product(ranges=[version_range])])),
                )

    def test_freshness_is_enforced(self) -> None:
        self.assert_code("source-future-dated", vendor_doc(retrieved_at="2026-12-15T00:00:00Z"))
        self.assert_code(
            "source-stale",
            vendor_doc(published_at="2026-09-30T00:00:00Z", retrieved_at="2026-10-01T00:00:00Z"),
        )
        self.assert_code("source-timeline-invalid", vendor_doc(published_at="2026-12-11T00:00:00Z"))

    def test_record_timestamps_after_retrieval_are_rejected(self) -> None:
        for changes in [
            {"modified_at": "2099-01-01T00:00:00Z"},
            {"withdrawn_at": "2099-01-01T00:00:00Z"},
            {"published_at": "2099-01-01T00:00:00Z", "modified_at": "2099-01-01T00:00:00Z"},
        ]:
            with self.subTest(changes=changes):
                self.assert_code("record-future-dated", vendor_doc(advisory(**changes)))

    def test_license_must_be_accepted_by_the_profile(self) -> None:
        self.assert_code("license-not-accepted", vendor_doc(license="LicenseRef-Unreviewed"))

    def test_inputs_are_not_mutated(self) -> None:
        data = vendor_doc()
        before = bytes(data)
        run_import(data)
        self.assertEqual(data, before)


class VendorImportSignedPreviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.source = feed_source()
        self.registry = registry_for(self.key, self.source)

    def preview(self, result, manifest, signature, payload, previous_catalog=None, *, import_profile=None, source=None):
        source = source or self.source
        return preview_signed_vendor_import(
            result,
            profile=import_profile or profile(),
            mappings=mappings(),
            manifest_bytes=manifest,
            signature_bytes=signature,
            payload_bytes=payload,
            source=source,
            registry=registry_for(self.key, source) if source is not self.source else self.registry,
            previous_catalog=previous_catalog,
            now=NOW,
        )

    def test_signed_preview_binds_import_provenance_and_never_activates(self) -> None:
        result = run_import()
        manifest, signature, payload = signed(result, self.key, self.source)
        preview = self.preview(result, manifest, signature, payload)

        self.assertEqual(preview["signature_status"], "verified")
        self.assertEqual(preview["added_advisories"], 1)
        self.assertEqual(preview["license_identifier"], LICENSE)
        self.assertEqual(preview["catalog_checksum"], result.catalog_checksum)
        self.assertEqual(preview["coverage_claim"], "synthetic-laboratory-not-coverage")
        self.assertEqual(preview["activation"], "not-activated")
        self.assertFalse(preview["activation_eligible"])
        self.assertEqual(preview["approval"], "explicit-admin-required")
        self.assertEqual(preview["vendor_import"]["records"], result.report["records"])

    def test_licensed_reviewed_input_is_eligible_only_for_explicit_approval(self) -> None:
        licensed = profile(profile_id="licensed-edge-lab", input_class="licensed-vendor")
        result = run_import(import_profile=licensed)
        self.assertEqual(result.report["coverage_claim"], "reviewed-vendor-source")
        self.assertFalse(result.catalog.catalog_version.startswith("synthetic-lab:"))
        bound = feed_source(licensed)
        manifest, signature, payload = signed(result, self.key, bound)
        preview = self.preview(result, manifest, signature, payload, import_profile=licensed, source=bound)
        self.assertTrue(preview["activation_eligible"])
        self.assertEqual(preview["registry_binding"], "pinned")
        self.assertEqual(preview["activation"], "not-activated")
        self.assertEqual(preview["approval"], "explicit-admin-required")

        # Without the registry pinning that exact profile, nothing is eligible.
        manifest, signature, payload = signed(result, self.key, self.source)
        unbound = self.preview(result, manifest, signature, payload, import_profile=licensed)
        self.assertFalse(unbound["activation_eligible"])
        self.assertEqual(unbound["registry_binding"], "unbound")

        pending = profile(profile_id="licensed-edge-lab", input_class="licensed-vendor", license_review="review-required")
        result = run_import(import_profile=pending)
        bound = feed_source(pending)
        manifest, signature, payload = signed(result, self.key, bound)
        preview = self.preview(result, manifest, signature, payload, import_profile=pending, source=bound)
        self.assertFalse(preview["activation_eligible"])
        self.assertEqual(preview["license_review"], "review-required")

    def test_license_approval_comes_from_the_reviewed_profile_not_the_report(self) -> None:
        pending = profile(profile_id="licensed-edge-lab", input_class="licensed-vendor", license_review="review-required")
        result = run_import(import_profile=pending)
        report = copy.deepcopy(result.report)
        report["license_review"] = "approved"
        forged = VendorImportResult(result.catalog, result.catalog_bytes, result.catalog_checksum, report)
        bound = feed_source(pending)
        manifest, signature, payload = signed(result, self.key, bound)
        with self.assertRaises(VendorImportError) as caught:
            self.preview(forged, manifest, signature, payload, import_profile=pending, source=bound)
        self.assertEqual(caught.exception.code, "report-mismatch")
        # A profile edited to say approved no longer matches the pinned digest.
        approved = profile(profile_id="licensed-edge-lab", input_class="licensed-vendor")
        relabelled = run_import(import_profile=approved)
        manifest, signature, payload = signed(relabelled, self.key, bound)
        preview = self.preview(relabelled, manifest, signature, payload, import_profile=approved, source=bound)
        self.assertFalse(preview["activation_eligible"])
        self.assertEqual(preview["registry_binding"], "unbound")

    def test_signed_preview_reports_correction_and_withdrawal(self) -> None:
        original = run_import()
        corrected = run_import(
            vendor_doc(
                advisory(
                    revision=2,
                    modified_at="2026-12-05T00:00:00Z",
                    products=[product(ranges=[{"introduced": "900.0.0.0", "fixed": "900.0.0.4"}])],
                ),
                revision="lab-2",
            ),
            previous=original,
        )
        manifest, signature, payload = signed(corrected, self.key, self.source, sequence=2)
        preview = self.preview(corrected, manifest, signature, payload, original.catalog)
        self.assertEqual((preview["added_advisories"], preview["updated_advisories"]), (0, 1))
        self.assertEqual(preview["withdrawn_advisories"], 0)

        withdrawn = run_import(
            vendor_doc(
                advisory(revision=3, modified_at="2026-12-06T00:00:00Z", withdrawn_at="2026-12-06T00:00:00Z"),
                revision="lab-3",
            ),
            previous=corrected,
        )
        manifest, signature, payload = signed(withdrawn, self.key, self.source, sequence=3)
        preview = self.preview(withdrawn, manifest, signature, payload, corrected.catalog)
        self.assertEqual(preview["withdrawn_advisories"], 1)
        self.assertEqual(preview["withdrawn_advisory_ids"], ["oaw-fixture-edge-001"])

    def test_synthetic_status_comes_from_the_signed_catalog_not_the_report(self) -> None:
        result = run_import()
        report = copy.deepcopy(result.report)
        report.update(input_class="licensed-vendor", coverage_claim="reviewed-vendor-source")
        forged = VendorImportResult(
            catalog=result.catalog,
            catalog_bytes=result.catalog_bytes,
            catalog_checksum=result.catalog_checksum,
            report=report,
        )
        manifest, signature, payload = signed(result, self.key, self.source)
        with self.assertRaises(VendorImportError) as caught:
            self.preview(forged, manifest, signature, payload)
        self.assertEqual(caught.exception.code, "report-mismatch")

        report = copy.deepcopy(result.report)
        report["catalog_checksum"] = "0" * 64
        forged = VendorImportResult(
            catalog=result.catalog,
            catalog_bytes=result.catalog_bytes,
            catalog_checksum=result.catalog_checksum,
            report=report,
        )
        with self.assertRaises(VendorImportError) as caught:
            self.preview(forged, manifest, signature, payload)
        self.assertEqual(caught.exception.code, "report-mismatch")

    def test_invalid_signature_is_rejected(self) -> None:
        result = run_import()
        manifest, _signature, payload = signed(result, self.key, self.source)
        wrong = base64.b64encode(Ed25519PrivateKey.generate().sign(manifest)) + b"\n"
        with self.assertRaises(BundleVerificationError) as caught:
            self.preview(result, manifest, wrong, payload)
        self.assertEqual(caught.exception.code, "signature-invalid")

        manifest, signature, payload = signed(result, self.key, self.source)
        tampered = manifest.replace(b'"catalog_sequence":1', b'"catalog_sequence":2')
        with self.assertRaises(BundleVerificationError) as caught:
            self.preview(result, tampered, signature, payload)
        self.assertEqual(caught.exception.code, "signature-invalid")

    def test_signed_catalog_must_be_the_imported_catalog(self) -> None:
        result = run_import()
        other = run_import(
            vendor_doc(
                advisory(products=[product(ranges=[{"introduced": "900.0.0.0", "fixed": "900.0.0.9"}])]),
                revision="lab-other",
            )
        )
        manifest, signature, payload = signed(other, self.key, self.source)
        with self.assertRaises(VendorImportError) as caught:
            self.preview(result, manifest, signature, payload)
        self.assertEqual(caught.exception.code, "signed-catalog-mismatch")

    def test_manifest_carries_source_license_and_attribution(self) -> None:
        result = run_import()
        manifest = json.loads(signed(result, self.key, self.source)[0])
        self.assertEqual(manifest["license_identifier"], LICENSE)
        self.assertEqual(manifest["attribution"], ATTRIBUTION)
        self.assertEqual(manifest["upstream_provenance"]["source_name"], SOURCE_NAME)
        self.assertEqual(manifest["upstream_provenance"]["source_version"], "lab-2026-12-01.1")
        self.assertEqual(manifest["upstream_provenance"]["retrieved_at"], "2026-12-10T00:00:00Z")
        self.assertEqual(manifest["payload_sha256"], hashlib.sha256(result.catalog_bytes).hexdigest())

    def test_manifest_license_outside_the_source_policy_is_refused(self) -> None:
        result = run_import()
        narrow = FeedSource.model_validate(
            {**self.source.model_dump(mode="json"), "accepted_licenses": ["Apache-2.0"]}
        )
        with self.assertRaises(VendorImportError) as caught:
            build_bundle_manifest(
                result,
                source=narrow,
                publisher_key_id=KEY_ID,
                catalog_sequence=1,
                created_at=NOW,
                expires_at=NOW + timedelta(days=1),
            )
        self.assertEqual(caught.exception.code, "license-not-accepted")


if __name__ == "__main__":
    unittest.main()
