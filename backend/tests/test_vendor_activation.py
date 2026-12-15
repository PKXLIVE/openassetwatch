"""Operational eligibility gate for advisory activation and rollback.

All advisories, products and keys here are locally authored test data with
ephemeral keys. Catalogs used as positive operational controls are unlabelled
by construction, because the gate refuses labelled ones; they assert nothing
about any real product.
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.advisory_bundle import verify_bundle
from app.advisory_catalog import parse_catalog_bytes
from app.advisory_feed_registry import (
    LABORATORY_SOURCES,
    FeedRegistryDocument,
    FeedSource,
    PublisherKey,
    PublisherKeyringDocument,
    ReviewedFeedRegistry,
    VendorImportBinding,
    is_laboratory_source,
    load_reviewed_feed_registry,
)
from app.advisory_mirror import canonical_json_bytes
from app.advisory_store import DirectImportRefused, SqlAdvisoryStore, refuse_unproven_direct_import
from app import advisory_sync_service as sync_module
from app.advisory_sync_service import (
    REVIEWED_FIXTURE_FINGERPRINTS,
    AdvisorySyncService,
    OperationalEligibilityError,
    assess_operational_eligibility,
    compute_fixture_fingerprints,
)
from app.advisory_sync_store import (
    AdvisorySyncStoreError,
    SqlAdvisorySyncStore,
    refuse_unadmitted_import,
)
from app.product_identity import parse_product_mappings
from app.vendor_advisory_import import (
    build_bundle_manifest,
    import_vendor_advisories,
    parse_import_profile,
    vendor_profile_digest,
)


NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
STAMP = "2026-12-01T00:00:00Z"
KEY_ID = "oaw-activation-gate-ed25519-2026-12"
SOURCE_ID = "vendor-notices-operational"
CATALOG_SOURCE = "Example Vendor Security Notices"
LICENSE = "CC-BY-4.0"
ATTRIBUTION = "Example Vendor Security Notices; normalized by OpenAssetWatch."
BACKEND = Path(__file__).resolve().parents[1]


def neutral_catalog(**updates):
    value = {
        "schema_version": "oaw.advisory-catalog.v1",
        "catalog_version": "2026.12.1",
        "source": {
            "name": CATALOG_SOURCE,
            "version": "2026.12.1",
            "license": LICENSE,
            "provenance": "Reviewed export of published vendor notices.",
        },
        "generated_at": STAMP,
        "advisories": [
            {
                "id": "EVN-2026-0101",
                "aliases": ["CVE-2026-90101"],
                "title": "Toolkit parser boundary",
                "summary": "Parser accepts an oversized header.",
                "severity": "high",
                "published_at": STAMP,
                "modified_at": STAMP,
                "affected": [
                    {
                        "ecosystem": "generic",
                        "name": "example-toolkit",
                        "vendor": "example-vendor",
                        "ranges": [{"introduced": "1.0.0", "fixed": "1.4.0"}],
                        "fixed_versions": ["1.4.0"],
                    }
                ],
            }
        ],
    }
    for key, item in updates.items():
        if key == "source":
            value["source"] = {**value["source"], **item}
        else:
            value[key] = item
    return value


def operational_source(**updates):
    base = load_reviewed_feed_registry().source("openassetwatch-synthetic-signed").model_dump(mode="json")
    base.update(
        source_id=SOURCE_ID,
        display_name="Vendor notices (test)",
        retrieval_mode="local-only",
        endpoint=None,
        expected_catalog_source=CATALOG_SOURCE,
        trusted_publisher_key_ids=[KEY_ID],
        accepted_licenses=[LICENSE],
        required_attribution=ATTRIBUTION,
    )
    base.update(updates)
    return FeedSource.model_validate(base)


def registry_for(key, *sources, publisher_id="openassetwatch-gate-tests", publisher_name="Gate Test Key"):
    public = key.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    return ReviewedFeedRegistry(
        FeedRegistryDocument(schema_version="oaw.advisory-feed-registry.v1", registry_version="gate-test", sources=list(sources)),
        PublisherKeyringDocument(
            schema_version="oaw.advisory-publisher-keyring.v1",
            keyring_version="gate-test",
            keys=[
                PublisherKey(
                    key_id=KEY_ID,
                    publisher_id=publisher_id,
                    publisher_name=publisher_name,
                    algorithm="ed25519",
                    public_key_base64=base64.b64encode(public).decode("ascii"),
                    status="active",
                    not_before=NOW - timedelta(days=30),
                    not_after=NOW + timedelta(days=90),
                )
            ],
        ),
    )


def sign_catalog(document, key, source, *, sequence=1):
    catalog, checksum = parse_catalog_bytes(json.dumps(document).encode("utf-8"))
    payload = canonical_json_bytes(catalog)
    manifest = canonical_json_bytes(
        {
            "schema_id": "oaw.advisory-bundle.manifest.v1",
            "schema_version": 1,
            "source_id": source.source_id,
            "publisher_key_id": KEY_ID,
            "catalog_version": catalog.catalog_version,
            "catalog_sequence": sequence,
            "created_at": "2026-12-14T10:00:00Z",
            "expires_at": "2027-01-14T10:00:00Z",
            "payload_name": source.expected_payload_name,
            "payload_kind": "advisory-catalog",
            "payload_media_type": "application/vnd.openassetwatch.advisory-catalog+json",
            "payload_compression": "none",
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "compressed_bytes": len(payload),
            "uncompressed_bytes": len(payload),
            "advisory_count": len(catalog.advisories),
            "alias_count": sum(len(item.aliases) for item in catalog.advisories),
            "reference_count": sum(len(item.references) for item in catalog.advisories),
            "license_identifier": catalog.source.license,
            "attribution": source.required_attribution,
            "upstream_provenance": {
                "source_name": catalog.source.name,
                "source_version": catalog.source.version,
                "dataset_id": f"{source.source_id}:{catalog.source.version}",
                "retrieved_at": "2026-12-14T09:00:00Z",
            },
            "adapter_version": source.adapter_version,
            "minimum_supported_catalog_version": 1,
        }
    )
    signature = base64.b64encode(key.sign(manifest)) + b"\n"
    return manifest, signature, payload


def retained_row(manifest, signature, payload, source, registry, *, catalog_id="afcat_" + "1" * 32, preview=None):
    """The shape ``advisory_feed_catalogs`` retains after verification."""

    bundle = verify_bundle(
        manifest_bytes=manifest, signature_bytes=signature, payload_bytes=payload,
        source=source, registry=registry, now=NOW,
    )
    return {
        "catalog_id": catalog_id,
        "run_id": "afrun_" + "1" * 32,
        "source_id": source.source_id,
        "catalog_version": bundle.manifest.catalog_version,
        "catalog_sequence": bundle.manifest.catalog_sequence,
        "manifest_digest": bundle.manifest_digest,
        "payload_digest": bundle.payload_digest,
        "catalog_checksum": bundle.catalog_checksum,
        "publisher_key_id": bundle.manifest.publisher_key_id,
        "license_identifier": bundle.manifest.license_identifier,
        "manifest_bytes": bundle.manifest_bytes,
        "signature_bytes": bundle.signature,
        "payload_bytes": bundle.payload_bytes,
        "catalog_bytes": bundle.catalog_bytes,
        "preview": preview or {},
        "provenance": bundle.manifest.upstream_provenance.model_dump(mode="json"),
        "active": False,
        "activation_count": 0,
    }


class GateHarness(unittest.TestCase):
    def setUp(self) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.source = operational_source()
        self.registry = registry_for(self.key, self.source)

    def retained(self, document=None, *, source=None, registry=None, preview=None, sequence=1):
        source = source or self.source
        registry = registry or self.registry
        manifest, signature, payload = sign_catalog(document or neutral_catalog(), self.key, source, sequence=sequence)
        return retained_row(manifest, signature, payload, source, registry, preview=preview)

    def assess(self, retained, *, source=None, registry=None, mappings=lambda: None):
        return assess_operational_eligibility(
            source=source or self.source, registry=registry or self.registry, retained=retained, mappings=mappings,
        )

    def assert_refused(self, code, retained, **kwargs):
        with self.assertRaises(OperationalEligibilityError) as caught:
            self.assess(retained, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception


class ClassificationTests(GateHarness):
    def test_reviewed_unlabelled_catalog_on_an_operational_source_is_admitted(self) -> None:
        admission = self.assess(self.retained())
        self.assertEqual((admission["source_class"], admission["input_class"]), ("operational", "reviewed-catalog"))
        self.assertEqual(admission["signals"], [])

    def test_each_synthetic_version_marker_is_refused(self) -> None:
        for version in ("synthetic-lab:edge:1", "synthetic-demo-2026.1", "synthetic-native-software-2026.1", "Synthetic-signed-1"):
            with self.subTest(version=version):
                error = self.assert_refused("eligibility-synthetic-input", self.retained(neutral_catalog(catalog_version=version)))
                self.assertIn("synthetic", error.summary)

    def test_markers_outside_the_version_are_each_enough(self) -> None:
        cases = {
            "source name": neutral_catalog(source={"name": "Example Synthetic Notices"}),
            "provenance": neutral_catalog(source={"provenance": "Fictional records for a demo."}),
            "source version": neutral_catalog(source={"version": "fixture-2026.1"}),
            "test licence": neutral_catalog(source={"license": "LicenseRef-Internal-Test"}),
        }
        for name, document in cases.items():
            with self.subTest(case=name):
                source = operational_source(
                    expected_catalog_source=document["source"]["name"],
                    accepted_licenses=[document["source"]["license"]],
                )
                registry = registry_for(self.key, source)
                retained = self.retained(document, source=source, registry=registry)
                self.assert_refused("eligibility-synthetic-input", retained, source=source, registry=registry)

    def test_a_laboratory_publisher_key_marks_input_synthetic(self) -> None:
        registry = registry_for(self.key, self.source, publisher_id="openassetwatch-synthetic-lab", publisher_name="Lab")
        self.assert_refused("eligibility-synthetic-input", self.retained(registry=registry), registry=registry)

    def test_relabelled_and_unmarked_fixtures_are_refused_by_content(self) -> None:
        # Prefix matching alone is not enough: fixture records stripped of every
        # label are still recognised by identifier and by content digest.
        for path in ("catalogs/synthetic-advisory-catalog.json", "catalogs/synthetic-native-software-advisory-catalog.json",
                     "advisory_feeds/fixtures/openassetwatch-synthetic-signed/catalog.json"):
            fixture = json.loads((BACKEND / path).read_text(encoding="utf-8"))
            relabelled = neutral_catalog(advisories=fixture["advisories"])
            renamed = deepcopy(relabelled)
            for record in renamed["advisories"]:
                record["id"] = "EVN-" + hashlib.sha256(record["id"].encode()).hexdigest()[:10].upper()
            for name, document in (("relabelled", relabelled), ("renamed-identifier", renamed)):
                with self.subTest(fixture=path, case=name):
                    retained = self.retained(document)
                    error = self.assert_refused("eligibility-synthetic-input", retained)
                    self.assertTrue(error.summary)
            mixed = neutral_catalog(advisories=neutral_catalog()["advisories"] + fixture["advisories"][:1])
            with self.subTest(fixture=path, case="one fixture record among reviewed ones"):
                self.assert_refused("eligibility-synthetic-input", self.retained(mixed))

    def test_fixture_fingerprints_are_embedded_and_match_the_reviewed_fixtures(self) -> None:
        # The production image ships only app/, so detection must not depend on fixture files.
        roots = (BACKEND / "catalogs", BACKEND / "advisory_feeds" / "fixtures")
        self.assertEqual(compute_fixture_fingerprints(roots), REVIEWED_FIXTURE_FINGERPRINTS)
        fixture = json.loads((BACKEND / "catalogs" / "synthetic-advisory-catalog.json").read_text(encoding="utf-8"))
        with patch.object(sync_module, "_FIXTURE_ROOTS", ()):
            sync_module._fixture_fingerprints.cache_clear()
            try:
                self.assert_refused("eligibility-synthetic-input", self.retained(neutral_catalog(advisories=fixture["advisories"])))
            finally:
                sync_module._fixture_fingerprints.cache_clear()

    def test_a_fixture_with_edited_text_is_still_recognised_by_its_affected_entries(self) -> None:
        fixture = json.loads((BACKEND / "catalogs" / "synthetic-advisory-catalog.json").read_text(encoding="utf-8"))
        edited = deepcopy(fixture["advisories"][:1])
        edited[0].update(id="EVN-2026-0777", aliases=[], title="Parser boundary", summary="Edited summary.")
        self.assert_refused("eligibility-synthetic-input", self.retained(neutral_catalog(advisories=edited)))

    def test_a_laboratory_source_refuses_content_without_its_own_marker(self) -> None:
        # The laboratory source name is configuration; it does not label the content.
        lab = load_reviewed_feed_registry().source("openassetwatch-synthetic-signed")
        lab = FeedSource.model_validate({**lab.model_dump(mode="json"), "trusted_publisher_key_ids": [KEY_ID]})
        registry = registry_for(self.key, lab)
        real_looking = neutral_catalog(source={"name": lab.expected_catalog_source, "license": "Apache-2.0"})
        self.assert_refused("eligibility-laboratory-input-unmarked", self.retained(real_looking, source=lab, registry=registry),
                            source=lab, registry=registry)
        marked = neutral_catalog(catalog_version="synthetic-signed-2026.9",
                                 source={"name": lab.expected_catalog_source, "license": "Apache-2.0"})
        admission = self.assess(self.retained(marked, source=lab, registry=registry), source=lab, registry=registry)
        self.assertEqual(admission["input_class"], "synthetic-laboratory")

    def test_laboratory_records_that_all_cite_the_project_fixture_tree_are_marked(self) -> None:
        # The synthetic publisher signs records whose source URLs point into the
        # project's own test fixtures; that is content, not configuration.
        lab = load_reviewed_feed_registry().source("openassetwatch-synthetic-signed")
        lab = FeedSource.model_validate({
            **lab.model_dump(mode="json"), "source_id": "openassetwatch-synthetic-osv-pypi",
            "expected_catalog_source": LABORATORY_SOURCES["openassetwatch-synthetic-osv-pypi"],
            "trusted_publisher_key_ids": [KEY_ID],
        })
        self.assertTrue(is_laboratory_source(lab))
        registry = registry_for(self.key, lab)
        prefix = "https://github.com/PKXLIVE/openassetwatch/blob/main/backend/tests/fixtures/osv-pypi/"
        base = neutral_catalog(source={"name": lab.expected_catalog_source, "license": "Apache-2.0"})
        second = deepcopy(base["advisories"][0])
        second.update(id="EVN-2026-0102", aliases=["CVE-2026-90102"])
        marked = deepcopy(base)
        marked["advisories"] = [deepcopy(base["advisories"][0]), deepcopy(second)]
        marked["advisories"][0]["source_record_url"] = prefix + "EVN-2026-0101.yaml"
        marked["advisories"][0]["source_license"] = "Apache-2.0"
        marked["advisories"][1]["source_record_url"] = prefix + "EVN-2026-0102.yaml"
        marked["advisories"][1]["source_license"] = "Apache-2.0"
        admission = self.assess(self.retained(marked, source=lab, registry=registry), source=lab, registry=registry)
        self.assertEqual(admission["input_class"], "synthetic-laboratory")
        self.assertIn("record-fixture-source", admission["signals"])
        # One record from anywhere else, or a path that escapes the tree, is not marked.
        for other in ("https://github.com/PKXLIVE/openassetwatch/blob/main/backend/app/EVN-2026-0102.yaml",
                      prefix + "../../../app/EVN-2026-0102.yaml",
                      "https://example.org/PKXLIVE/openassetwatch/blob/main/backend/tests/fixtures/x.yaml"):
            mixed = deepcopy(marked)
            mixed["advisories"][1]["source_record_url"] = other
            self.assert_refused("eligibility-laboratory-input-unmarked",
                                self.retained(mixed, source=lab, registry=registry), source=lab, registry=registry)
        # The marker labels content as laboratory data on an operational source too.
        self.assert_refused("eligibility-synthetic-input",
                            self.retained(neutral_catalog(advisories=marked["advisories"])))

    def test_an_earlier_synthetic_vendor_report_is_a_signal(self) -> None:
        retained = self.retained(preview={"vendor_import": {"input_class": "synthetic"}})
        self.assert_refused("eligibility-synthetic-input", retained)

    def test_laboratory_sources_are_a_reviewed_allowlist(self) -> None:
        registry = load_reviewed_feed_registry()
        lab = registry.source("openassetwatch-synthetic-signed")
        self.assertTrue(is_laboratory_source(lab))
        self.assertEqual(set(LABORATORY_SOURCES), {"openassetwatch-synthetic-signed", "openassetwatch-synthetic-osv-pypi"})
        # The allowlisted ID alone is not enough: the catalog source must match too.
        impostor = FeedSource.model_validate({**lab.model_dump(mode="json"), "expected_catalog_source": CATALOG_SOURCE})
        self.assertFalse(is_laboratory_source(impostor))
        self.assertFalse(is_laboratory_source(self.source))

    def test_the_isolated_laboratory_fixture_stays_activatable_as_laboratory(self) -> None:
        registry = load_reviewed_feed_registry()
        source = registry.source("openassetwatch-synthetic-signed")
        root = BACKEND / "advisory_feeds" / "fixtures" / source.source_id
        retained = retained_row(
            (root / "manifest.json").read_bytes(), (root / "manifest.ed25519").read_bytes(),
            (root / "catalog.json").read_bytes(), source, registry,
        )
        admission = self.assess(retained, source=source, registry=registry)
        self.assertEqual((admission["source_class"], admission["input_class"]), ("laboratory", "synthetic-laboratory"))
        self.assertIn("catalog-version-marker", admission["signals"])
        self.assertIn("fixture-catalog", admission["signals"])


class RetainedIdentityTests(GateHarness):
    def test_altered_retained_bytes_are_refused(self) -> None:
        retained = self.retained()
        cases = {
            "payload": ("payload_bytes", retained["payload_bytes"].replace(b"1.4.0", b"1.5.0")),
            "signature": ("signature_bytes", bytes(64)),
            "manifest": ("manifest_bytes", retained["manifest_bytes"].replace(b'"catalog_sequence":1', b'"catalog_sequence":2')),
        }
        for name, (field, value) in cases.items():
            with self.subTest(field=name):
                self.assert_refused("eligibility-unsigned-or-altered", {**retained, field: value})

    def test_retained_columns_must_agree_with_the_signed_bytes(self) -> None:
        retained = self.retained()
        other = neutral_catalog(advisories=[{**neutral_catalog()["advisories"][0], "summary": "Edited after signing."}])
        cases = {
            "catalog bytes": {"catalog_bytes": canonical_json_bytes(parse_catalog_bytes(json.dumps(other).encode())[0])},
            "checksum": {"catalog_checksum": "0" * 64},
            "version": {"catalog_version": "2026.12.9"},
            "sequence": {"catalog_sequence": 7},
            "publisher": {"publisher_key_id": "another-key"},
            "licence": {"license_identifier": "MIT"},
            "manifest digest": {"manifest_digest": "0" * 64},
        }
        for name, changes in cases.items():
            with self.subTest(column=name):
                self.assert_refused("eligibility-revision-identity-mismatch", {**retained, **changes})

    def test_an_unknown_publisher_or_source_is_refused(self) -> None:
        retained = self.retained()
        stranger = registry_for(Ed25519PrivateKey.generate(), self.source)
        self.assert_refused("eligibility-unsigned-or-altered", retained, registry=stranger)
        moved = {**retained, "source_id": "another-source"}
        self.assert_refused("eligibility-source-mismatch", moved)
        untrusting = operational_source(trusted_publisher_key_ids=["another-key-id"])
        self.assert_refused("eligibility-unsigned-or-altered", retained, source=untrusting)

    def test_a_licence_the_source_no_longer_accepts_is_refused(self) -> None:
        retained = self.retained()
        narrowed = operational_source(accepted_licenses=["MIT"])
        self.assert_refused("eligibility-unsigned-or-altered", retained, source=narrowed, registry=registry_for(self.key, narrowed))

    def test_a_relabelled_or_refused_preview_cannot_be_activated(self) -> None:
        recorded = {"operational_eligibility": {"status": "eligible", "source_class": "operational", "input_class": "licensed-vendor"}}
        self.assert_refused("eligibility-relabelled", self.retained(preview=recorded))
        refused = {"operational_eligibility": {"status": "refused", "code": "eligibility-synthetic-input"}}
        self.assert_refused("eligibility-preview-refused", self.retained(preview=refused))
        legacy = self.retained(preview={})
        self.assertEqual(self.assess(legacy)["input_class"], "reviewed-catalog")


def git_like_mappings(*, architectures=("x64",), revision=2, version="mapping-test-1"):
    return parse_product_mappings(
        json.dumps(
            {
                "schema_version": "oaw.product-mappings.v1",
                "catalog_version": version,
                "mappings": [
                    {
                        "mapping_id": "pmap-example-toolkit",
                        "revision": revision,
                        "status": "reviewed",
                        "observed": {
                            "ecosystem": "generic",
                            "publisher": "Example Vendor",
                            "name": "Example Toolkit",
                            "platforms": ["windows"],
                            "architectures": list(architectures),
                        },
                        "canonical": {"vendor": "example-vendor", "product": "example-toolkit"},
                        "source": "Test mapping for gate behaviour only.",
                        "reviewer_basis": "Exact publisher, name, platform and architecture.",
                        "reviewed_at": STAMP,
                    }
                ],
            }
        ).encode("utf-8")
    )


def vendor_profile(**updates):
    value = {
        "schema_version": "oaw.vendor-import-profile.v1",
        "profile_id": "example-toolkit-reviewed",
        "input_class": "licensed-vendor",
        "source_name": CATALOG_SOURCE,
        "publisher": "Example Vendor",
        "accepted_licenses": [LICENSE],
        "license_review": "approved",
        "maximum_source_age_hours": 720,
        "bindings": [{"product_id": "example-toolkit", "release_channel": "stable", "mapping_ref": "pmap-example-toolkit@r2"}],
    }
    value.update(updates)
    return parse_import_profile(json.dumps(value).encode("utf-8"))


def vendor_document(*advisories, revision="2026-12-01.1"):
    record = {
        "id": "EVN-2026-0201",
        "revision": 1,
        "aliases": ["CVE-2026-90201"],
        "title": "Toolkit archive boundary",
        "summary": "Archive reader trusts an entry length.",
        "severity": "important",
        "published_at": STAMP,
        "modified_at": STAMP,
        "withdrawn_at": None,
        "products": [
            {
                "product_id": "example-toolkit",
                "publisher": "Example Vendor",
                "name": "Example Toolkit",
                "release_channel": "stable",
                "platforms": ["windows"],
                "architectures": ["x64"],
                "ranges": [{"introduced": "2.0.0", "fixed": "2.4.1"}, {"introduced": "1.0.0", "fixed": "1.9.7"}],
            }
        ],
    }
    return json.dumps(
        {
            "schema_version": "oaw.vendor-advisory-import.v1",
            "source": {
                "name": CATALOG_SOURCE,
                "revision": revision,
                "license": LICENSE,
                "provenance": "Reviewed export of published vendor notices.",
                "published_at": STAMP,
                "retrieved_at": "2026-12-10T00:00:00Z",
            },
            "advisories": list(advisories) or [record],
        }
    ).encode("utf-8")


def bound_source(profile, mappings):
    return operational_source(
        vendor_import=VendorImportBinding(
            profile=profile.model_dump(mode="json"),
            profile_sha256=vendor_profile_digest(profile),
            mapping_catalog_version=mappings.catalog_version,
            mapping_catalog_sha256=mappings.checksum,
        ).model_dump(mode="json")
    )


class VendorBindingTests(GateHarness):
    def vendor_retained(self, profile, mappings, source):
        result = import_vendor_advisories(vendor_document(), profile=profile, mappings=mappings, now=NOW)
        registry = registry_for(self.key, source)
        manifest = build_bundle_manifest(
            result, source=source, publisher_key_id=KEY_ID, catalog_sequence=1,
            created_at=NOW - timedelta(hours=1), expires_at=NOW + timedelta(days=30),
        )
        signature = base64.b64encode(self.key.sign(manifest)) + b"\n"
        return retained_row(manifest, signature, result.catalog_bytes, source, registry), registry

    def test_a_pinned_licensed_vendor_import_is_admitted_with_its_records(self) -> None:
        profile, mappings = vendor_profile(), git_like_mappings()
        source = bound_source(profile, mappings)
        retained, registry = self.vendor_retained(profile, mappings, source)
        admission = self.assess(retained, source=source, registry=registry, mappings=lambda: mappings)
        self.assertEqual(admission["input_class"], "licensed-vendor")
        vendor = admission["vendor"]
        self.assertEqual(vendor["profile_sha256"], vendor_profile_digest(profile))
        self.assertEqual(vendor["mapping_catalog_sha256"], mappings.checksum)
        self.assertEqual([item["advisory_id"] for item in vendor["records"]], ["EVN-2026-0201"])
        self.assertEqual(vendor["records"][0]["mapping_refs"], ["pmap-example-toolkit@r2"])

    def test_licence_review_and_mapping_revision_come_from_the_registry(self) -> None:
        mappings = git_like_mappings()
        pending = vendor_profile(license_review="review-required")
        source = bound_source(pending, mappings)
        retained, registry = self.vendor_retained(pending, mappings, source)
        self.assert_refused("eligibility-license-review-required", retained, source=source, registry=registry, mappings=lambda: mappings)

        approved = vendor_profile()
        source = bound_source(approved, mappings)
        retained, registry = self.vendor_retained(approved, mappings, source)
        for name, configured in (("none configured", None), ("other revision", git_like_mappings(version="mapping-test-2"))):
            with self.subTest(mappings=name):
                self.assert_refused(
                    "eligibility-mapping-revision-mismatch", retained,
                    source=source, registry=registry, mappings=lambda value=configured: value,
                )
        tampered = FeedSource.model_validate(
            {**source.model_dump(mode="json"), "vendor_import": {**source.vendor_import.model_dump(mode="json"), "profile_sha256": "0" * 64}}
        )
        self.assert_refused(
            "eligibility-vendor-profile-digest-mismatch", retained,
            source=tampered, registry=registry_for(self.key, tampered), mappings=lambda: mappings,
        )

    def test_vendor_input_and_binding_must_agree(self) -> None:
        profile, mappings = vendor_profile(), git_like_mappings()
        source = bound_source(profile, mappings)
        retained, registry = self.vendor_retained(profile, mappings, source)
        unbound = operational_source()
        self.assert_refused(
            "eligibility-vendor-binding-contradictory", retained,
            source=unbound, registry=registry_for(self.key, unbound), mappings=lambda: mappings,
        )
        plain = self.retained(source=source, registry=registry)
        self.assert_refused("eligibility-vendor-binding-contradictory", plain, source=source, registry=registry, mappings=lambda: mappings)

    def test_a_synthetic_vendor_profile_never_reaches_an_operational_source(self) -> None:
        mappings = git_like_mappings()
        synthetic = vendor_profile(input_class="synthetic")
        source = bound_source(synthetic, mappings)
        retained, registry = self.vendor_retained(synthetic, mappings, source)
        self.assert_refused("eligibility-synthetic-input", retained, source=source, registry=registry, mappings=lambda: mappings)

    def test_an_entry_outside_the_pinned_mapping_scope_is_refused(self) -> None:
        profile = vendor_profile()
        imported = git_like_mappings()
        widened = git_like_mappings(architectures=("x64", "arm64"))
        source = bound_source(profile, widened)
        retained, registry = self.vendor_retained(profile, imported, source)
        self.assert_refused("eligibility-vendor-entry-unbound", retained, source=source, registry=registry, mappings=lambda: widened)


class _RecordingStore:
    """A store that writes advisory state only through the importer it is given."""

    def __init__(self, retained):
        self.retained = retained
        self.failed = []
        self.importers = []

    def catalog_for_run(self, run_id, include_bytes=False):
        return deepcopy(self.retained)

    def get_catalog(self, catalog_id, include_bytes=False):
        return deepcopy(self.retained)

    def fail_run(self, run_id, *, code, summary, now):
        self.failed.append((run_id, code))

    def activate_run(self, run_id, *, catalog, catalog_checksum, actor, now, catalog_importer=refuse_unadmitted_import):
        self.importers.append(catalog_importer)
        return {"activation_id": "afact_" + "9" * 32, "catalog_id": self.retained["catalog_id"], "action": "activate"}

    def rollback_catalog(self, catalog_id, *, catalog, catalog_checksum, actor, cooldown_seconds, now, catalog_importer=refuse_unadmitted_import):
        self.importers.append(catalog_importer)
        return {"activation_id": "afact_" + "8" * 32, "catalog_id": catalog_id, "action": "rollback"}


class ServiceGateTests(GateHarness):
    def service(self, store, registry=None):
        service = AdvisorySyncService(registry=registry or self.registry, store=store, now=lambda: NOW, mappings=lambda: None)
        service._reevaluate_activation = lambda result, actor: {"status": "skipped-in-unit-test"}  # type: ignore[method-assign]
        return service

    def test_refused_input_is_quarantined_before_the_store_is_asked_to_write(self) -> None:
        retained = self.retained(neutral_catalog(catalog_version="synthetic-demo-2026.1"))
        store = _RecordingStore(retained)
        with self.assertRaises(OperationalEligibilityError) as caught:
            self.service(store).activate("afrun_" + "1" * 32, actor="reviewer")
        self.assertEqual(caught.exception.code, "eligibility-synthetic-input")
        self.assertEqual(store.failed, [("afrun_" + "1" * 32, "eligibility-synthetic-input")])
        self.assertEqual(store.importers, [])

    def test_admitted_input_is_written_only_through_the_admitted_importer(self) -> None:
        store = _RecordingStore(self.retained())
        result = self.service(store).activate("afrun_" + "1" * 32, actor="reviewer")
        self.assertEqual(result["operational_eligibility"]["input_class"], "reviewed-catalog")
        [importer] = store.importers
        self.assertIsNot(importer, refuse_unadmitted_import)
        self.assertIn("_admitted_importer.<locals>", importer.__qualname__)

    def test_rollback_to_a_tampered_unlabelled_row_is_refused_and_writes_nothing(self) -> None:
        legacy = self.retained()
        tampered = {**legacy, "activation_count": 1, "payload_bytes": legacy["payload_bytes"].replace(b"1.4.0", b"1.5.0")}
        store = _RecordingStore(tampered)
        with self.assertRaises(OperationalEligibilityError) as caught:
            self.service(store).rollback(legacy["catalog_id"], actor="reviewer")
        self.assertEqual(caught.exception.code, "eligibility-unsigned-or-altered")
        self.assertEqual(store.importers, [])

    def test_a_store_that_forwards_keywords_is_still_gated(self) -> None:
        inner = _RecordingStore(self.retained(neutral_catalog(catalog_version="synthetic-demo-2026.1")))

        class Forwarding:
            def __getattr__(self, name):
                return getattr(inner, name)

            def activate_run(self, run_id, **values):
                return inner.activate_run(run_id, **values)

        with self.assertRaises(OperationalEligibilityError):
            self.service(Forwarding()).activate("afrun_" + "1" * 32, actor="reviewer")
        self.assertEqual(inner.importers, [])
        self.assertTrue(SqlAdvisorySyncStore.admits_operational_imports)

    def test_a_vendor_admission_passes_through_the_service(self) -> None:
        profile, mappings = vendor_profile(), git_like_mappings()
        source = bound_source(profile, mappings)
        retained, registry = VendorBindingTests.vendor_retained(self, profile, mappings, source)
        store = _RecordingStore(retained)
        service = AdvisorySyncService(registry=registry, store=store, now=lambda: NOW, mappings=lambda: mappings)
        service._reevaluate_activation = lambda result, actor: {"status": "skipped-in-unit-test"}  # type: ignore[method-assign]
        result = service.activate("afrun_" + "1" * 32, actor="reviewer")
        self.assertEqual(result["operational_eligibility"]["input_class"], "licensed-vendor")
        self.assertEqual(result["operational_eligibility"]["vendor_profile_sha256"], vendor_profile_digest(profile))

    def test_rollback_to_an_unprovable_retained_row_is_refused_and_writes_nothing(self) -> None:
        legacy = self.retained(neutral_catalog(catalog_version="synthetic-native-software-2026.1"))
        store = _RecordingStore({**legacy, "activation_count": 1})
        with self.assertRaises(OperationalEligibilityError):
            self.service(store).rollback(legacy["catalog_id"], actor="reviewer")
        self.assertEqual(store.importers, [])
        self.assertEqual(store.failed, [])

    def test_the_verified_preview_records_the_classification(self) -> None:
        source = self.source
        manifest, signature, payload = sign_catalog(neutral_catalog(catalog_version="synthetic-lab:x:1"), self.key, source)
        captured = {}

        class Store(_RecordingStore):
            def active_catalog(self, source_id, include_bytes=False):
                return None

            def save_verified_bundle(self, **values):
                captured.update(values)

            def get_run(self, run_id, include_preview=False):
                return {"run_id": run_id, "preview": captured.get("preview")}

        class Staging:
            def write_artifact(self, *args):
                return None

            def cleanup(self, *args):
                return None

        service = self.service(Store(None))
        service.staging = Staging()
        result = service._verify_and_retain(
            run_id="afrun_" + "2" * 32, source=source, run_directory=Path("."),
            manifest_bytes=manifest, signature_bytes=signature, payload_bytes=payload,
        )
        recorded = result["preview"]["operational_eligibility"]
        self.assertEqual((recorded["status"], recorded["code"]), ("refused", "eligibility-synthetic-input"))
        # The refused input is still retained for review as evidence.
        self.assertEqual(captured["catalog_checksum"], hashlib.sha256(captured["catalog_bytes"]).hexdigest())


class SecondReadMappings:
    """A configured-mappings provider whose answer changes after ``reads`` calls.

    Activation and rollback each read the configuration once for the admission,
    once for the locked re-assessment and once more for vendor history; drifting
    after two reads changes only that last, second read under the lock.
    """

    def __init__(self, pinned, second, *, reads=2):
        self.pinned, self.second, self.reads, self.calls = pinned, second, reads, 0

    def __call__(self):
        self.calls += 1
        return self.pinned if self.calls <= self.reads else self.second


class _LockedConnection:
    """The activation transaction: serves the locked row and records every statement."""

    def __init__(self, retained, *, history=()):
        self.retained, self.history, self.statements = retained, list(history), []

    def execute(self, statement, parameters=None):
        sql = " ".join(str(statement).split())
        self.statements.append(sql)
        row, history = self.retained, self.history

        class Result:
            def mappings(self):
                return self

            def one_or_none(self):
                assert "FOR UPDATE" in sql, sql
                return deepcopy(row)

            def all(self):
                assert "activation_count > 0" in sql, sql
                return deepcopy(history)

            def scalars(self):
                return Foreign()

        class Foreign:
            def all(self):
                assert "FROM advisories" in sql, sql
                return []

        return Result()


class _InvokingStore(_RecordingStore):
    """Runs the importer it is given inside a recorded transaction, as the SQL store does."""

    def __init__(self, retained):
        super().__init__(retained)
        self.connections = []

    def _run(self, catalog_importer, *, catalog, catalog_checksum, now, reactivate_existing):
        connection = _LockedConnection(self.retained)
        self.connections.append(connection)
        return catalog_importer(
            connection, catalog=catalog, checksum=catalog_checksum, imported_at=now, reactivate_existing=reactivate_existing,
        )

    def activate_run(self, run_id, *, catalog, catalog_checksum, actor, now, catalog_importer=refuse_unadmitted_import):
        self.importers.append(catalog_importer)
        return self._run(catalog_importer, catalog=catalog, catalog_checksum=catalog_checksum, now=now, reactivate_existing=False)

    def rollback_catalog(self, catalog_id, *, catalog, catalog_checksum, actor, cooldown_seconds, now, catalog_importer=refuse_unadmitted_import):
        self.importers.append(catalog_importer)
        return self._run(catalog_importer, catalog=catalog, catalog_checksum=catalog_checksum, now=now, reactivate_existing=True)


class VendorMappingSecondReadTests(GateHarness):
    """Vendor history is re-derived only under the exact admitted mapping revision."""

    RUN_ID = "afrun_" + "1" * 32

    def setUp(self) -> None:
        super().setUp()
        self.profile, self.pinned = vendor_profile(), git_like_mappings()
        self.vendor_source = bound_source(self.profile, self.pinned)
        self.vendor_row, self.vendor_registry = VendorBindingTests.vendor_retained(
            self, self.profile, self.pinned, self.vendor_source)

    def run_through_service(self, second, *, rollback):
        store = _InvokingStore(self.vendor_row)
        provider = SecondReadMappings(self.pinned, second)
        service = AdvisorySyncService(registry=self.vendor_registry, store=store, now=lambda: NOW, mappings=provider)
        service._reevaluate_activation = lambda result, actor: {"status": "skipped-in-unit-test"}  # type: ignore[method-assign]
        writes = []

        def base(connection, **values):
            writes.append(values)
            return {"catalog_id": self.vendor_row["catalog_id"], "imported": True}

        service._catalog_importer = lambda **_: base  # type: ignore[method-assign]
        call = (lambda: service.rollback(self.vendor_row["catalog_id"], actor="reviewer")) if rollback else (
            lambda: service.activate(self.RUN_ID, actor="reviewer"))
        return call, store, provider, writes

    def drifted_revisions(self):
        digest_only = git_like_mappings(revision=3)
        self.assertEqual(digest_only.catalog_version, self.pinned.catalog_version)
        self.assertNotEqual(digest_only.checksum, self.pinned.checksum)
        reissued = git_like_mappings(version="mapping-test-2")
        self.assertNotEqual(reissued.catalog_version, self.pinned.catalog_version)
        # A provider that reports another revision for the same digest is refused on the version alone.
        version_only = replace(self.pinned, catalog_version="mapping-test-2")
        self.assertEqual(version_only.checksum, self.pinned.checksum)
        return (
            ("reissued catalog", reissued), ("catalog version only", version_only),
            ("digest only", digest_only), ("absent", None),
        )

    def test_a_second_read_that_drifts_is_refused_before_any_read_or_write(self) -> None:
        for rollback in (False, True):
            for name, second in self.drifted_revisions():
                with self.subTest(rollback=rollback, drift=name):
                    call, store, provider, writes = self.run_through_service(second, rollback=rollback)
                    with self.assertRaises(OperationalEligibilityError) as caught:
                        call()
                    self.assertEqual(caught.exception.code, "eligibility-mapping-revision-mismatch")
                    # Admission, locked re-assessment, then the drifted second read: nothing after it.
                    self.assertEqual(provider.calls, 3)
                    self.assertEqual(writes, [])
                    [connection] = store.connections
                    self.assertEqual(len(connection.statements), 1)
                    self.assertIn("FOR UPDATE", connection.statements[0])
                    # An activation is quarantined; a rollback leaves the retained catalog as it was.
                    expected = [] if rollback else [(self.RUN_ID, "eligibility-mapping-revision-mismatch")]
                    self.assertEqual(store.failed, expected)

    def test_the_same_mapping_revision_read_again_proceeds_to_history_and_import(self) -> None:
        for rollback in (False, True):
            with self.subTest(rollback=rollback):
                reparsed = git_like_mappings()
                self.assertIsNot(reparsed, self.pinned)
                self.assertEqual((reparsed.catalog_version, reparsed.checksum), (self.pinned.catalog_version, self.pinned.checksum))
                call, store, provider, writes = self.run_through_service(reparsed, rollback=rollback)
                result = call()
                self.assertEqual(provider.calls, 3)
                self.assertEqual(len(writes), 1)
                self.assertEqual(writes[0]["reactivate_existing"], rollback)
                self.assertEqual(result["operational_eligibility"]["input_class"], "licensed-vendor")
                [connection] = store.connections
                # Locked row, foreign identifiers, then accepted history, before the import.
                self.assertEqual(len(connection.statements), 3)
                self.assertIn("activation_count > 0", connection.statements[2])
                self.assertEqual(store.failed, [])
                if not rollback:
                    self.assertEqual(result["vendor_lineage"]["new_records"], 1)


class StoreRefusalTests(unittest.TestCase):
    def test_the_sql_store_never_imports_without_an_admitted_importer(self) -> None:
        for method in (SqlAdvisorySyncStore.activate_run, SqlAdvisorySyncStore.rollback_catalog):
            with self.subTest(method=method.__name__):
                default = inspect.signature(method).parameters["catalog_importer"].default
                self.assertIs(default, refuse_unadmitted_import)
        with self.assertRaises(AdvisorySyncStoreError) as caught:
            refuse_unadmitted_import(object(), catalog=None, checksum="0" * 64, imported_at=NOW, reactivate_existing=True)
        self.assertEqual(caught.exception.code, "eligibility-admission-missing")

    def test_direct_writes_cannot_stand_in_for_an_operational_source_or_vendor_import(self) -> None:
        key = Ed25519PrivateKey.generate()
        lab = load_reviewed_feed_registry().source("openassetwatch-synthetic-signed")
        lab = FeedSource.model_validate({**lab.model_dump(mode="json"), "trusted_publisher_key_ids": [KEY_ID]})
        registry = registry_for(key, operational_source(), lab)
        operational, _ = parse_catalog_bytes(json.dumps(neutral_catalog()).encode("utf-8"))
        vendor = import_vendor_advisories(vendor_document(), profile=vendor_profile(), mappings=git_like_mappings(), now=NOW).catalog
        laboratory, _ = parse_catalog_bytes((BACKEND / "catalogs" / "synthetic-advisory-catalog.json").read_bytes())
        with patch("app.advisory_feed_registry.load_reviewed_feed_registry", return_value=registry):
            with self.assertRaises(DirectImportRefused) as caught:
                refuse_unproven_direct_import(operational)
            self.assertEqual(caught.exception.code, "eligibility-direct-operational-source")
            with self.assertRaises(DirectImportRefused) as caught:
                refuse_unproven_direct_import(vendor)
            self.assertEqual(caught.exception.code, "eligibility-direct-vendor-import")
            refuse_unproven_direct_import(laboratory)  # isolated laboratory content stays usable
            # Anything without its own laboratory marker is refused, registered or not.
            unregistered, _ = parse_catalog_bytes(json.dumps(neutral_catalog(source={"name": "Another Notices Feed"})).encode("utf-8"))
            with self.assertRaises(DirectImportRefused) as caught:
                refuse_unproven_direct_import(unregistered)
            self.assertEqual(caught.exception.code, "eligibility-direct-unmarked-input")
            shouting, _ = parse_catalog_bytes(json.dumps(neutral_catalog(
                catalog_version="synthetic-demo-1",
                source={"name": "Fictional Notices", "provenance": "IMPORT PROFILE example-toolkit-reviewed; fictional."},
            )).encode("utf-8"))
            with self.assertRaises(DirectImportRefused) as caught:
                refuse_unproven_direct_import(shouting)
            self.assertEqual(caught.exception.code, "eligibility-direct-vendor-import")
            with patch.object(SqlAdvisoryStore, "ensure_schema", side_effect=AssertionError("no write may begin")):
                with self.assertRaises(DirectImportRefused):
                    SqlAdvisoryStore().import_catalog(catalog=operational, checksum="0" * 64, imported_at=NOW)


if __name__ == "__main__":
    unittest.main()
