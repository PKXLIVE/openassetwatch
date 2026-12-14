"""Offline supplemental applicability vectors. No feed, parser or product matcher."""

import unittest

from app.version_intelligence import version_satisfies_range


class ApplicabilityContract(unittest.TestCase):
    def test_all_prerequisites_required_even_when_first_is_present(self):
        for kernel, expected in [(True, True), (False, False), (None, None)]:
            for prerequisites in [(True, kernel), (kernel, True)]:
                with self.subTest(prerequisites=prerequisites):
                    self.assertIs(group("AND", True, *prerequisites), expected)

    def test_negation_does_not_make_missing_platform_evidence_positive(self):
        for platform, expected in [(True, False), (False, True), (None, None)]:
            excluded = group("OR", platform, False, negate=True)
            self.assertIs(group("AND", True, excluded), expected)

    def test_alternatives_never_substitute_for_vulnerable_target(self):
        platforms = group("OR", None, True)
        self.assertIs(group("AND", None, platforms), None)
        self.assertIs(group("AND", False, platforms), False)
        self.assertIs(group("AND", True, platforms), True)
        self.assertIs(group("OR", False, None), None)
        self.assertIs(group("AND", False, None), False)

    def test_identity_and_attribute_evidence(self):
        for vendor, attribute, criterion, expected in [
            (None, "x64", "*", None),
            ("other", "x64", "*", False),
            ("example", "x64", "*", True),
            ("example", "x64", "-", False),
            ("example", "-", "-", True),
            ("example", None, "-", None),
            ("example", None, "x64", None),
        ]:
            with self.subTest(vendor=vendor, attribute=attribute, criterion=criterion):
                self.assertIs(target(vendor, attribute, criterion), expected)

    def test_reviewed_numeric_order_and_open_closed_bounds(self):
        for version, start_inclusive, end_inclusive, expected in [
            ("2.8.9", True, True, False),
            ("2.9.0", True, False, True),
            ("2.9.0", False, True, False),
            ("2.10.0", False, False, True),
            ("2.11.0", False, False, False),
            ("2.11.0", False, True, True),
            ("2.12.0", True, True, False),
            ("rolling", True, True, None),
            (None, True, True, None),
        ]:
            with self.subTest(version=version, start=start_inclusive, end=end_inclusive):
                self.assertIs(in_interval(version, start_inclusive, end_inclusive), expected)

    def test_conflict_retains_both_sources(self):
        for vendor, supplemental in [(False, True), (True, False)]:
            self.assertEqual(reconcile(vendor, supplemental), (vendor, supplemental, "conflict"))
        self.assertEqual(reconcile(None, False), (None, False, "unconfirmed"))


# Test-only truth table for already normalized evidence. A false predicate only
# excludes this configuration. It never authorizes a negative finding.
def group(operator, *values, negate=False):
    decisive = {"AND": False, "OR": True}[operator]
    if decisive in values:
        result = decisive
    elif None in values:
        return None
    else:
        result = not decisive
    return not result if negate else result


def target(vendor, observed_hardware, required_hardware):
    # CPE 2.3 application fixture, same product text in every row. Missing
    # vendor represents an unverified identity, not a disjoint identity.
    if vendor is None:
        return None
    if vendor != "example":
        return False
    if required_hardware == "*":
        return True
    if observed_hardware is None:
        return None
    return observed_hardware == required_hardware


def in_interval(version, include_start, include_end):
    # Reviewed NuGet identity only. Do not fall back to generic token ordering.
    status, _ = version_satisfies_range(
        ecosystem="nuget",
        installed_version=version,
        introduced="2.9.0",
        introduced_inclusive=include_start,
        last_affected="2.11.0",
        last_affected_inclusive=include_end,
    )
    return {"affected": True, "not-affected": False}.get(status)


def reconcile(vendor, supplemental):
    if vendor is None or supplemental is None:
        return vendor, supplemental, "unconfirmed"
    return vendor, supplemental, "agreement" if vendor == supplemental else "conflict"
