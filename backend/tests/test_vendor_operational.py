"""Quarantined advisory input never reaches the Advisor or a misleading API status.

A refused run keeps its retained bytes as evidence, but none of its advisory
content may be offered as a pending update, cited, or counted. Test data only.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from fastapi import HTTPException

from app.ai_advisor import ReadOnlyHubTools, build_tool_context
from app.advisory_sync_service import OperationalEligibilityError
from app.vendor_advisory_import import VendorImportError, check_source_revision, check_vendor_history


NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


def feed_item(suffix: str, *, state="pending_approval", eligibility=None, error_code=None):
    preview = {
        "added_advisories": 3,
        "updated_advisories": 1,
        "withdrawn_advisories": 0,
        "known_exploited_count": 1,
        "changed_advisory_ids": [f"EVN-2026-{suffix}"],
        "expected_match_impact": {"changed_advisory_count": 4},
    }
    if eligibility is not None:
        preview["operational_eligibility"] = eligibility
    return {
        "run_id": "afrun_" + suffix * 32,
        "catalog_id": "afcat_" + suffix * 32,
        "source_id": "vendor-notices-operational",
        "state": state,
        "catalog_version": "2026.12.1",
        "catalog_sequence": 1,
        "publisher_key_id": "oaw-activation-gate-ed25519-2026-12",
        "manifest_digest": "c" * 64,
        "payload_digest": "d" * 64,
        "signature_status": "verified",
        "license_identifier": "CC-BY-4.0",
        "license_status": "approved",
        "attribution_status": "present",
        "reevaluation_status": "not-started",
        "error_code": error_code,
        "created_at": NOW,
        "completed_at": NOW,
        "preview": preview,
    }


REFUSED = {"status": "refused", "code": "eligibility-synthetic-input", "summary": "synthetic input"}
ELIGIBLE = {"status": "eligible", "source_class": "operational", "input_class": "reviewed-catalog", "signals": []}


def tools(*items):
    return ReadOnlyHubTools(sites=[], sensors=[], assets=[], advisory_feed_evidence=list(items), now=NOW)


class QuarantinedFeedEvidenceTests(unittest.TestCase):
    def test_a_refused_preview_is_not_offered_as_a_pending_update(self) -> None:
        hub = tools(feed_item("a", eligibility=REFUSED), feed_item("b", eligibility=ELIGIBLE))
        preview = hub.run("advisory_feed_preview")
        self.assertEqual([item["run_id"] for item in preview["items"]], ["afrun_" + "b" * 32])
        status = {item["run_id"]: item for item in hub.run("advisory_feed_status")["items"]}
        refused = status["afrun_" + "a" * 32]
        self.assertEqual(refused["operational_eligibility"], "refused")
        self.assertEqual(refused["eligibility_code"], "eligibility-synthetic-input")
        self.assertEqual(refused["preview"]["added_advisories"], 0)
        self.assertEqual(refused["preview"]["changed_advisory_ids"], [])
        self.assertEqual(refused["preview"]["expected_match_impact"], {})
        self.assertIsNone(refused["catalog_id"])
        # Signed text from refused input is never projected, not even its version label.
        self.assertIsNone(refused["catalog_version"])
        self.assertEqual(refused["activation_impact"], {})
        self.assertEqual(status["afrun_" + "b" * 32]["operational_eligibility"], "eligible")

    def test_a_run_refused_at_activation_is_quarantined_too(self) -> None:
        hub = tools(feed_item("c", state="failed", eligibility=ELIGIBLE, error_code="eligibility-changed-under-lock"))
        [item] = hub.run("advisory_feed_status")["items"]
        self.assertEqual(item["operational_eligibility"], "refused")
        self.assertEqual(item["preview"]["changed_advisory_ids"], [])

    def test_quarantined_content_is_never_cited(self) -> None:
        hub = tools(feed_item("a", eligibility=REFUSED), feed_item("b", eligibility=ELIGIBLE))
        _, _, evidence = build_tool_context(
            hub, question="Explain the pending advisory feed preview and signature status", site_id=None, asset_id=None,
        )
        identifiers = {item.evidence_id for item in evidence}
        self.assertNotIn("afcat_" + "a" * 32, identifiers)
        self.assertIn("afcat_" + "b" * 32, identifiers)
        [run] = [item for item in evidence if item.evidence_id == "afrun_" + "a" * 32]
        self.assertIn("refused", run.summary)
        self.assertNotIn("license approved", run.summary)

    def test_a_legacy_run_without_a_recorded_classification_says_so(self) -> None:
        [item] = tools(feed_item("d")).run("advisory_feed_status")["items"]
        self.assertEqual(item["operational_eligibility"], "not-recorded")


def record(identifier="EVN-2026-0201", *, modified, digest="a" * 64, withdrawn=None, aliases=("CVE-2026-90201",)):
    return {"advisory_id": identifier, "content_digest": digest, "modified_at": modified,
            "withdrawn_at": withdrawn, "aliases": list(aliases), "mapping_refs": ["pmap-example-toolkit@r2"]}


class VendorHistoryOrderTests(unittest.TestCase):
    def test_revision_order_is_chronological_not_lexical(self) -> None:
        later = record(modified="2026-12-01T10:00:00.500000Z", digest="b" * 64)
        earlier = record(modified="2026-12-01T10:00:00Z")
        with self.assertRaises(VendorImportError) as caught:
            check_vendor_history([earlier], [[later]], foreign_ids=set())
        self.assertEqual(caught.exception.code, "revision-regression")
        # The genuine advance is accepted.
        self.assertEqual(check_vendor_history([later], [[earlier]], foreign_ids=set())["accepted_catalogs"], 1)

    def test_one_instant_written_two_ways_is_one_revision(self) -> None:
        accepted = [[record(modified="2026-12-01T10:00:00Z")]]
        with self.assertRaises(VendorImportError) as caught:
            check_vendor_history([record(modified="2026-12-01T10:00:00.000000Z", digest="c" * 64)], accepted, foreign_ids=set())
        self.assertEqual(caught.exception.code, "revision-equivocation")


class AliasOwnershipHistoryTests(unittest.TestCase):
    """An alias belongs to the first advisory any accepted snapshot gave it, for good."""

    A, B, X = "EVN-2026-0301", "EVN-2026-0302", "CVE-2026-90301"

    def snapshots(self):
        claims = record(self.A, modified="2026-12-01T10:00:00Z", digest="1" * 64, aliases=(self.X,))
        drops = record(self.A, modified="2026-12-02T10:00:00Z", digest="2" * 64, aliases=())
        return claims, drops

    def test_a_dropped_alias_cannot_move_to_another_advisory(self) -> None:
        claims, drops = self.snapshots()
        candidate = [drops, record(self.B, modified="2026-12-03T10:00:00Z", digest="3" * 64, aliases=(self.X,))]
        for history in ([[claims], [drops]], [[drops], [claims]], [[claims, drops]]):
            with self.subTest(order=[len(item) for item in history]):
                with self.assertRaises(VendorImportError) as caught:
                    check_vendor_history(candidate, history, foreign_ids=set())
                self.assertEqual(caught.exception.code, "alias-conflict")

    def test_a_withdrawn_or_rolled_back_claim_still_owns_the_alias(self) -> None:
        withdrawn = record(self.A, modified="2026-12-01T10:00:00Z", digest="4" * 64,
                           withdrawn="2026-12-01T10:00:00Z", aliases=(self.X,))
        candidate = [withdrawn, record(self.B, modified="2026-12-03T10:00:00Z", digest="5" * 64, aliases=(self.X,))]
        with self.assertRaises(VendorImportError) as caught:
            check_vendor_history(candidate, [[withdrawn]], foreign_ids=set())
        self.assertEqual(caught.exception.code, "alias-conflict")
        # A rolled-back snapshot is still accepted history: its claim is not forgotten.
        claims, drops = self.snapshots()
        rolled_back = [[claims], [drops], [claims]]
        candidate = [drops, record(self.B, modified="2026-12-04T10:00:00Z", digest="6" * 64, aliases=(self.X,))]
        with self.assertRaises(VendorImportError) as caught:
            check_vendor_history(candidate, rolled_back, foreign_ids=set())
        self.assertEqual(caught.exception.code, "alias-conflict")

    def test_the_owner_may_reclaim_its_alias_and_others_may_use_new_ones(self) -> None:
        claims, drops = self.snapshots()
        reclaim = record(self.A, modified="2026-12-03T10:00:00Z", digest="7" * 64, aliases=(self.X,))
        self.assertEqual(check_vendor_history([reclaim], [[claims], [drops]], foreign_ids=set())["accepted_catalogs"], 2)
        fresh = record(self.B, modified="2026-12-03T10:00:00Z", digest="8" * 64, aliases=("CVE-2026-90399",))
        check_vendor_history([drops, fresh], [[claims], [drops]], foreign_ids=set())


class IdentifierNamespaceTests(unittest.TestCase):
    """Primary IDs and aliases are one namespace per source, case-folded, over every retained snapshot."""

    A, B, X = "EVN-2026-0401", "EVN-2026-0402", "CVE-2026-90401"

    def history(self):
        claims = record(self.A, modified="2026-12-01T10:00:00Z", digest="a" * 64, aliases=(self.X,))
        drops = record(self.A, modified="2026-12-02T10:00:00Z", digest="b" * 64, aliases=())
        return claims, drops

    def test_rollback_checks_identifier_ownership_without_requiring_newer_revisions(self):
        from app.vendor_advisory_import import check_vendor_identifiers

        claims, drops = self.history()
        check_vendor_identifiers([claims], [[drops]], foreign_ids=set())
        thief = dict(drops, advisory_id=self.X.lower())
        with self.assertRaises(VendorImportError) as caught:
            check_vendor_identifiers([thief], [[claims], [drops]], foreign_ids=set())
        self.assertEqual(caught.exception.code, "alias-conflict")
        with self.assertRaises(VendorImportError) as caught:
            check_vendor_identifiers([drops], [[claims], [thief]], foreign_ids=set())
        self.assertEqual(caught.exception.code, "history-alias-conflict")

    def assert_conflict(self, candidate, history) -> None:
        with self.assertRaises(VendorImportError) as caught:
            check_vendor_history(candidate, history, foreign_ids=set())
        self.assertEqual(caught.exception.code, "alias-conflict")

    def test_a_primary_id_cannot_capture_a_dropped_alias_in_any_case(self) -> None:
        claims, drops = self.history()
        for spelling in (self.X, self.X.lower(), self.X.title()):
            for history in ([[claims], [drops]], [[drops], [claims]]):
                with self.subTest(spelling=spelling, first=history[0][0]["content_digest"][0]):
                    self.assert_conflict([drops, record(spelling, modified="2026-12-03T10:00:00Z", digest="c" * 64, aliases=())],
                                         history)

    def test_an_alias_cannot_capture_a_retained_primary_id_even_after_withdrawal_or_rollback(self) -> None:
        owner = record(self.B, modified="2026-12-01T10:00:00Z", digest="d" * 64, aliases=())
        withdrawn = record(self.B, modified="2026-12-02T10:00:00Z", digest="e" * 64, withdrawn="2026-12-02T10:00:00Z",
                           aliases=())
        claims, drops = self.history()
        for label, history, kept in (
            ("retained", [[drops, owner]], owner),
            ("withdrawn", [[drops, owner], [drops, withdrawn]], withdrawn),
            ("rolled back", [[drops, owner], [drops, withdrawn], [drops, owner]], withdrawn),
        ):
            for spelling in (self.B, self.B.lower()):
                with self.subTest(case=label, spelling=spelling):
                    capture = record(self.A, modified="2026-12-03T10:00:00Z", digest="f" * 64, aliases=(spelling,))
                    self.assert_conflict([capture, kept], history)

    def test_one_candidate_cannot_give_one_identifier_to_two_advisories(self) -> None:
        first = record(self.A, modified="2026-12-01T10:00:00Z", digest="1" * 64, aliases=(self.B.lower(),))
        second = record(self.B, modified="2026-12-01T10:00:00Z", digest="2" * 64, aliases=())
        self.assert_conflict([first, second], [])
        shared = record(self.B, modified="2026-12-01T10:00:00Z", digest="3" * 64, aliases=(self.X.lower(),))
        self.assert_conflict([record(self.A, modified="2026-12-01T10:00:00Z", digest="4" * 64, aliases=(self.X,)), shared], [])

    def test_the_original_owner_keeps_valid_revisions(self) -> None:
        claims, drops = self.history()
        again = record(self.A, modified="2026-12-03T10:00:00Z", digest="5" * 64, aliases=(self.X.lower(),))
        other = record(self.B, modified="2026-12-03T10:00:00Z", digest="6" * 64, aliases=("CVE-2026-90499",))
        self.assertEqual(check_vendor_history([again, other], [[claims], [drops]], foreign_ids=set())["new_records"], 1)


class SourceRevisionTests(unittest.TestCase):
    def test_equivocation_is_refused_far_beyond_the_report_window(self) -> None:
        accepted = [(f"example:r{index}", f"{index:064x}") for index in range(80)]
        with self.assertRaises(VendorImportError) as caught:
            check_source_revision("example:r1", "f" * 64, accepted)
        self.assertEqual(caught.exception.code, "source-revision-equivocation")
        # Same revision and same bytes is idempotent; a new revision is accepted.
        check_source_revision("example:r1", f"{1:064x}", accepted)
        check_source_revision("example:r80", "e" * 64, accepted)


class EligibilityApiErrorTests(unittest.TestCase):
    def test_refusals_map_to_a_bounded_conflict(self) -> None:
        from app.main import _raise_advisory_sync_api_error

        with self.assertRaises(HTTPException) as caught:
            _raise_advisory_sync_api_error(OperationalEligibilityError("eligibility-synthetic-input", "synthetic input refused"))
        self.assertEqual(caught.exception.status_code, 409)
        self.assertEqual(caught.exception.detail, "synthetic input refused")


class ReviewedFingerprintTests(unittest.TestCase):
    """Legacy scope decisions read only the embedded reviewed fingerprints, never a run-time scan."""

    def test_reviewed_only_ignores_fixture_files_found_at_run_time(self) -> None:
        import json as _json
        from unittest.mock import patch

        from app import advisory_sync_service
        from app.advisory_catalog import parse_catalog_bytes

        catalog, checksum = parse_catalog_bytes(_json.dumps({
            "schema_version": "oaw.advisory-catalog.v1", "catalog_version": "2026.12.1",
            "source": {"name": "Example Notices", "version": "2026.12.1", "license": "Apache-2.0",
                       "provenance": "Reviewed export of published notices."},
            "generated_at": "2026-12-01T00:00:00Z", "advisories": []}).encode("utf-8"))
        planted = {"catalog_checksums": (checksum,), "record_identifiers": (), "record_digests": (),
                   "affected_digests": ()}
        advisory_sync_service._fixture_fingerprints.cache_clear()
        self.addCleanup(advisory_sync_service._fixture_fingerprints.cache_clear)
        with patch.object(advisory_sync_service, "compute_fixture_fingerprints", return_value=planted):
            self.assertIn("fixture-catalog", advisory_sync_service.content_signals(catalog, checksum=checksum))
            self.assertNotIn("fixture-catalog", advisory_sync_service.content_signals(
                catalog, checksum=checksum, reviewed_only=True))


if __name__ == "__main__":
    unittest.main()
