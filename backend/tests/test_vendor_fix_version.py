"""Remediation fix selection for an affected match.

A recommended fix must come from the interval that contains the installed
version, be strictly above it under the reviewed comparator, lie outside
every affected interval and exact listing of the same entry, and be the only
such candidate. Array order of ``fixed_versions`` never pairs a fix with an
interval. Without a unique supported fix the match keeps its affected status
and reports no fix, with a reason.
"""

from __future__ import annotations

import random
import unittest
from datetime import datetime, timezone

from app.vulnerability_matching import match_component


NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
MAPPING_REF = "pmap-fictional-toolkit@r2"


def component(**updates):
    value = {
        "component_id": "cmp_" + "1" * 32,
        "site_id": "site-test",
        "asset_id": "asset-test",
        "component_type": "application",
        "ecosystem": "generic",
        "vendor": "Fictional Software Cooperative",
        "normalized_name": "fictional toolkit",
        "normalized_version": "2.5.1",
        "canonical_identifier": None,
        "architecture": "x64",
        "asset_platform": "windows",
        "source_type": "endpoint-collector",
        "source_id": "agent-test",
        "firmware_evidence_type": "unknown",
        "freshness": "fresh",
        "confidence": 0.98,
        "active": True,
        "evidence_ids": ["cpe_demo"],
        "reviewed_product": {
            "vendor": "fictional-cooperative",
            "product": "fictional-toolkit",
            "mapping_ref": MAPPING_REF,
        },
    }
    value.update(updates)
    return value


def interval(introduced=None, fixed=None, *, last_affected=None, fixed_inclusive=False, unbounded=False):
    return {
        "introduced": None if unbounded else introduced,
        "introduced_inclusive": True,
        "introduced_unbounded": unbounded,
        "fixed": fixed,
        "fixed_inclusive": fixed_inclusive,
        "last_affected": last_affected,
        "last_affected_inclusive": True,
    }


def entry(ranges, fixed_versions, **updates):
    value = {
        "affected_id": "aff_" + "2" * 32,
        "advisory_id": "adv_" + "3" * 32,
        "ecosystem": "generic",
        "vendor": "fictional-cooperative",
        "normalized_name": "fictional-toolkit",
        "canonical_identifier": None,
        "ranges": ranges,
        "exact_versions": [],
        "fixed_versions": fixed_versions,
        "architectures": ["x64"],
        "platforms": ["windows"],
        "current": True,
        "withdrawn_at": None,
    }
    value.update(updates)
    return value


# Two release lines: 1.x fixed by 1.9.3, 2.x fixed by 2.6.0. The 1.x fix is
# listed first, so array order alone would recommend a downgrade.
BRANCHES = [interval("1.0.0", "1.9.3"), interval("2.0.0", "2.6.0")]


def evaluate(installed="2.5.1", ranges=BRANCHES, fixed=("1.9.3", "2.6.0"), component_updates=None, **updates):
    return match_component(
        component(normalized_version=installed, **(component_updates or {})),
        entry(list(ranges), list(fixed), **updates),
        evaluated_at=NOW,
    )


class BranchSpecificFixTests(unittest.TestCase):
    def test_disjoint_release_lines_recommend_the_fix_of_the_containing_line(self) -> None:
        for installed, expected in (("2.5.1", "2.6.0"), ("1.2.0", "1.9.3"), ("2.0.0", "2.6.0"), ("1.9.2", "1.9.3")):
            with self.subTest(installed=installed):
                result = evaluate(installed)
                self.assertEqual(result.match_status, "affected")
                self.assertEqual(result.fixed_version, expected)

    def test_fixed_versions_order_never_decides_the_pairing(self) -> None:
        orders = [list(order) for order in (("1.9.3", "2.6.0"), ("2.6.0", "1.9.3"))]
        generator = random.Random(230)
        for _ in range(8):
            values = ["1.9.3", "2.6.0", "3.1.0"]
            generator.shuffle(values)
            orders.append(values)
        for order in orders:
            for ranges in (BRANCHES, list(reversed(BRANCHES))):
                with self.subTest(order=order, ranges=[item["fixed"] for item in ranges]):
                    self.assertEqual(evaluate("2.5.1", ranges=ranges, fixed=order).fixed_version, "2.6.0")
                    self.assertEqual(evaluate("1.2.0", ranges=ranges, fixed=order).fixed_version, "1.9.3")

    def test_exact_boundaries(self) -> None:
        # The fixed boundary itself is not affected; one below it is.
        self.assertNotEqual(evaluate("2.6.0").match_status, "affected")
        self.assertEqual(evaluate("2.5.9").fixed_version, "2.6.0")
        self.assertEqual(evaluate("2.0.0").fixed_version, "2.6.0")
        # An inclusive upper boundary is affected, so it cannot be the fix.
        inclusive = [interval("2.0.0", "2.6.0", fixed_inclusive=True)]
        result = evaluate("2.5.1", ranges=inclusive, fixed=("2.6.0",))
        self.assertEqual(result.match_status, "affected")
        self.assertIsNone(result.fixed_version)
        self.assertIn("fixed-version-unavailable-within-affected-range", result.reason_codes)

    def test_overlapping_intervals_reject_a_fix_inside_another_interval(self) -> None:
        # 2.6.0 ends the first interval but is affected by the second.
        overlapping = [interval("2.0.0", "2.6.0"), interval("2.5.0", "2.7.0")]
        result = evaluate("2.5.1", ranges=overlapping, fixed=("2.6.0", "2.7.0"))
        self.assertEqual(result.match_status, "affected")
        self.assertEqual(result.fixed_version, "2.7.0")
        # Both intervals contain the installed version; only the later fix leaves both.
        both = [interval("2.0.0", "2.6.0"), interval("2.5.0", "2.6.2")]
        self.assertEqual(evaluate("2.5.1", ranges=both, fixed=("2.6.2", "2.6.0")).fixed_version, "2.6.2")

    def test_a_chain_of_intervals_is_not_inferred(self) -> None:
        # 2.6.0 ends the containing interval but starts another; 2.6.5 ends an
        # interval the installed version is not in. Pairing them is inference.
        nested = [interval("2.0.0", "2.6.0"), interval("2.6.0", "2.6.5")]
        result = evaluate("2.5.1", ranges=nested, fixed=("2.6.0", "2.6.5"))
        self.assertEqual(result.match_status, "affected")
        self.assertIsNone(result.fixed_version)
        self.assertIn("fixed-version-unavailable-within-affected-range", result.reason_codes)

    def test_last_affected_and_unbounded_intervals_name_no_fix(self) -> None:
        result = evaluate("2.5.1", ranges=[interval("2.0.0", last_affected="2.9.0")], fixed=("1.9.3",))
        self.assertEqual(result.match_status, "affected")
        self.assertIsNone(result.fixed_version)
        self.assertIn("fixed-version-unavailable-not-stated", result.reason_codes)
        unbounded = evaluate("0.5.0", ranges=[interval(fixed="1.9.3", unbounded=True)], fixed=("1.9.3",))
        self.assertEqual(unbounded.fixed_version, "1.9.3")

    def test_a_fix_the_entry_does_not_list_is_conflicting(self) -> None:
        result = evaluate("2.5.1", fixed=("1.9.3",))
        self.assertEqual(result.match_status, "affected")
        self.assertIsNone(result.fixed_version)
        self.assertIn("fixed-version-unavailable-conflicting", result.reason_codes)
        # An entry that lists no fixed versions relies on the interval boundary.
        self.assertEqual(evaluate("2.5.1", fixed=()).fixed_version, "2.6.0")

    def test_exact_listing_of_the_candidate_rejects_it(self) -> None:
        result = evaluate("2.5.1", exact_versions=["2.6.0"])
        self.assertEqual(result.match_status, "affected")
        self.assertIsNone(result.fixed_version)
        self.assertIn("fixed-version-unavailable-within-affected-range", result.reason_codes)

    def test_exact_list_only_match_has_no_paired_fix(self) -> None:
        result = evaluate("2.5.1", ranges=[], exact_versions=["2.5.1"], fixed=("2.6.0",))
        self.assertEqual(result.match_status, "affected")
        self.assertIsNone(result.fixed_version)
        self.assertIn("fixed-version-unavailable-not-stated", result.reason_codes)

    def test_invalid_or_unsupported_comparator_inputs_name_no_fix(self) -> None:
        # The fix boundary must be strictly above the installed version.
        below = evaluate("2.5.1", ranges=[interval("2.0.0", "2.6.0")], fixed=("2.6.0",))
        self.assertEqual(below.fixed_version, "2.6.0")
        for fixed in ("not a version", "2.6.0;x", "2.6.0/../1"):
            with self.subTest(fixed=fixed):
                result = evaluate(
                    "2.5.1",
                    ranges=[interval("2.0.0", "2.6.0"), {"introduced": "2.5.0", "fixed": fixed}],
                    fixed=("2.6.0", fixed),
                )
                # The invalid boundary cannot be ordered, so no candidate is proven outside it.
                self.assertEqual(result.match_status, "affected")
                self.assertIsNone(result.fixed_version)
                self.assertIn("fixed-version-unavailable-unsupported-comparison", result.reason_codes)

    def test_git_release_comparator_applies_to_the_reviewed_git_product(self) -> None:
        git = {"vendor": "git", "product": "git", "mapping_ref": "pmap-git-for-windows@r2"}
        updates = {"reviewed_product": git}
        ranges = [interval("2.47.0", "2.47.3"), interval("2.48.0", "2.48.2"), interval("2.49.0", "2.50.1")]
        fixed = ("2.50.1", "2.47.3", "2.48.2")
        for installed, expected in (("2.48.1", "2.48.2"), ("2.47.2", "2.47.3"), ("2.50.0", "2.50.1")):
            with self.subTest(installed=installed):
                result = match_component(
                    component(normalized_version=installed, **updates),
                    entry(ranges, list(fixed), vendor="git", normalized_name="git"),
                    evaluated_at=NOW,
                )
                self.assertEqual(result.match_status, "affected")
                self.assertEqual(result.fixed_version, expected)
        # A release candidate is ordered, an unreviewed suffix is not.
        rc = match_component(
            component(normalized_version="2.50.0", **updates),
            entry([interval("2.49.0", "2.50.1-rc1")], ["2.50.1-rc1"], vendor="git", normalized_name="git"),
            evaluated_at=NOW,
        )
        self.assertEqual(rc.fixed_version, "2.50.1-rc1")
        unsupported = match_component(
            component(normalized_version="2.50.0.windows.1", **updates),
            entry([interval("2.49.0", "2.50.1")], ["2.50.1"], vendor="git", normalized_name="git"),
            evaluated_at=NOW,
        )
        self.assertEqual(unsupported.match_status, "unsupported-comparison")
        self.assertIsNone(unsupported.fixed_version)


class AdviceBindingTests(unittest.TestCase):
    def test_affected_status_is_independent_of_fix_availability(self) -> None:
        with_fix = evaluate("2.5.1")
        without_fix = evaluate("2.5.1", fixed=("1.9.3",))
        self.assertEqual((with_fix.match_status, without_fix.match_status), ("affected", "affected"))
        self.assertEqual(with_fix.affected_range, without_fix.affected_range)

    def test_non_affected_outcomes_recommend_nothing(self) -> None:
        cases = {
            "platform": {"component_updates": {"asset_platform": "linux"}},
            "architecture": {"component_updates": {"architecture": "arm64"}},
            "stale": {"component_updates": {"freshness": "stale"}},
            "withdrawn": {"withdrawn_at": NOW},
            "superseded": {"current": False},
            "mapping": {"component_updates": {"reviewed_product": None, "candidate_products": [["fictional-cooperative", "fictional-toolkit"]]}},
            "not-affected": {"installed": "3.0.0"},
            "fixed": {"installed": "2.6.0"},
        }
        for name, case in cases.items():
            with self.subTest(case=name):
                values = dict(case)
                installed = values.pop("installed", "2.5.1")
                result = evaluate(installed, **values)
                self.assertNotEqual(result.match_status, "affected")
                self.assertIsNone(result.fixed_version)

    def test_a_revised_entry_changes_the_advice_deterministically(self) -> None:
        first = evaluate("2.5.1")
        revised = evaluate("2.5.1", ranges=[interval("1.0.0", "1.9.3"), interval("2.0.0", "2.6.1")], fixed=("2.6.1", "1.9.3"))
        self.assertEqual((first.fixed_version, revised.fixed_version), ("2.6.0", "2.6.1"))
        self.assertEqual(evaluate("2.5.1").fixed_version, first.fixed_version)



def sibling(affected_id, ranges, fixed_versions, **updates):
    """Another affected entry of the same advisory."""

    return {**entry(ranges, fixed_versions, affected_id=affected_id, **updates), "checksum": "c" * 64, "activation": 1}


def evaluate_siblings(rows, installed="1.0.0", **component_updates):
    """Evaluate one component against every entry of one advisory through the production run."""

    from app.vulnerability_service import evaluate_vulnerabilities
    from tests.test_product_identity import catalog, mapping
    from tests.test_vulnerability_matching import FakeAdvisoryStore, FakeVulnerabilityStore

    # Resolve the synthetic observed identity through the reviewed catalog, as
    # the production evaluation does. A preexisting annotation has no authority.
    reviewed = catalog(mapping(
        mapping_id="pmap-fictional-toolkit",
        revision=2,
        observed={
            "ecosystem": "generic",
            "publisher": "Fictional Software Cooperative",
            "name": "fictional toolkit",
            "platforms": ["windows"],
            "architectures": ["x64"],
        },
        canonical={"vendor": "fictional-cooperative", "product": "fictional-toolkit"},
        source="Controlled synthetic fixture; no real product identity.",
        reviewer_basis="Fixture review of the exact synthetic publisher, name, platform and architecture.",
        reviewed_at="2026-12-14T00:00:00Z",
    ))
    observed = component(normalized_version=installed, **component_updates)
    observed.pop("reviewed_product")
    store = FakeVulnerabilityStore([observed])
    evaluate_vulnerabilities(
        trigger_type="unit-test", store=store, advisory_store=FakeAdvisoryStore(list(rows)), now=NOW,
        update_findings=False, components=[observed],
        advisory_rows=list(rows), product_mappings=reviewed,
    )
    (match,) = store.matches
    return match


LOW = "aff_" + "1" * 32
HIGH = "aff_" + "9" * 32


class SiblingEntryFixTests(unittest.TestCase):
    """A fix is recommended only when every applicable entry of the advisory agrees it is outside."""

    def assert_never(self, match, version):
        self.assertEqual(match.match_status, "affected")
        self.assertNotEqual(match.fixed_version, version)

    def test_a_fix_inside_a_sibling_interval_is_never_recommended_in_either_order(self) -> None:
        narrow = ([interval("1.0", "2.0")], ["2.0"])
        wide = ([interval("1.0", "3.0")], ["3.0"])
        for first, second in ((LOW, HIGH), (HIGH, LOW)):
            for rows in (
                [sibling(first, *narrow), sibling(second, *wide)],
                [sibling(second, *wide), sibling(first, *narrow)],
            ):
                with self.subTest(order=[(row["affected_id"][-1], row["fixed_versions"]) for row in rows]):
                    match = evaluate_siblings(rows)
                    self.assert_never(match, "2.0")
                    # 3.0 is outside both intervals and is the only such stated fix.
                    self.assertEqual(match.fixed_version, "3.0")
                    self.assertFalse([code for code in match.reason_codes if code.startswith("fixed-version-unavailable-")])

    def test_every_entry_stating_a_fix_must_list_it_in_either_order(self) -> None:
        agrees = sibling(LOW, [interval("1.0", "3.0")], ["3.0"])
        disagrees = sibling(HIGH, [interval("1.0", "3.0")], ["3.1"])
        for rows in ([agrees, disagrees], [disagrees, agrees]):
            with self.subTest(first=rows[0]["fixed_versions"]):
                match = evaluate_siblings(rows)
                self.assertEqual(match.match_status, "affected")
                self.assertIsNone(match.fixed_version)
                self.assertIn("fixed-version-unavailable-conflicting", match.reason_codes)

    def test_a_sibling_for_another_platform_or_product_does_not_constrain_the_fix(self) -> None:
        narrow = sibling(LOW, [interval("1.0", "2.0")], ["2.0"])
        for name, other in (
            ("platform", sibling(HIGH, [interval("1.0", "3.0")], ["3.0"], platforms=["linux"])),
            ("architecture", sibling(HIGH, [interval("1.0", "3.0")], ["3.0"], architectures=["arm64"])),
            ("product", sibling(HIGH, [interval("1.0", "3.0")], ["3.0"], normalized_name="other-toolkit")),
        ):
            for rows in ([narrow, other], [other, narrow]):
                with self.subTest(case=name, first=rows[0]["affected_id"][-1]):
                    self.assertEqual(evaluate_siblings(rows).fixed_version, "2.0")

    def test_a_sibling_on_the_same_platform_with_a_wider_interval_wins_over_a_linux_one(self) -> None:
        rows = [
            sibling(LOW, [interval("1.0", "2.0")], ["2.0"]),
            sibling("aff_" + "5" * 32, [interval("1.0", "9.0")], ["9.0"], platforms=["linux"]),
            sibling(HIGH, [interval("1.0", "3.0")], ["3.0"]),
        ]
        self.assertEqual(evaluate_siblings(rows).fixed_version, "3.0")

    def test_an_uncertain_sibling_comparator_abstains_with_a_reason(self) -> None:
        for bad in ("3.0;x", "not a version"):
            rows = [
                sibling(LOW, [interval("1.0", "2.0")], ["2.0"]),
                sibling(HIGH, [{"introduced": "1.0", "introduced_inclusive": True, "fixed": bad}], [bad]),
            ]
            for ordered in (rows, list(reversed(rows))):
                with self.subTest(bad=bad, first=ordered[0]["affected_id"][-1]):
                    match = evaluate_siblings(ordered)
                    self.assertEqual(match.match_status, "affected")
                    self.assertIsNone(match.fixed_version)
                    self.assertIn("fixed-version-unavailable-unsupported-comparison", match.reason_codes)

    def test_ambiguous_branches_abstain_with_a_reason(self) -> None:
        # Each stated fix lies inside another applicable branch: no upgrade target is proven.
        rows = [
            sibling(LOW, [interval("1.0", "2.0")], ["2.0"]),
            sibling("aff_" + "5" * 32, [interval("1.0", "3.0")], ["3.0"]),
            sibling(HIGH, [interval("3.0", "4.0")], ["4.0"]),
        ]
        generator = random.Random(537)
        for _ in range(6):
            generator.shuffle(rows)
            with self.subTest(order=[row["affected_id"][-1] for row in rows]):
                match = evaluate_siblings(list(rows))
                self.assertEqual(match.match_status, "affected")
                self.assertIsNone(match.fixed_version)
                self.assertIn("fixed-version-unavailable-within-affected-range", match.reason_codes)
                self.assertNotIn("fixed-version-unavailable-not-stated", match.reason_codes)

    def test_a_sibling_listing_only_exact_versions_still_constrains_the_fix(self) -> None:
        rows = [
            sibling(LOW, [interval("1.0", "2.0")], ["2.0"]),
            sibling(HIGH, [], [], exact_versions=["2.0"]),
        ]
        match = evaluate_siblings(rows)
        self.assertEqual(match.match_status, "affected")
        self.assertIsNone(match.fixed_version)
        self.assertIn("fixed-version-unavailable-within-affected-range", match.reason_codes)

    def test_a_single_entry_keeps_its_branch_specific_fix(self) -> None:
        match = evaluate_siblings([sibling(LOW, BRANCHES, ["1.9.3", "2.6.0"])], installed="2.5.1")
        self.assertEqual(match.fixed_version, "2.6.0")


if __name__ == "__main__":
    unittest.main()
